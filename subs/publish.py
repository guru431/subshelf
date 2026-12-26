"""Файлы подписок и .htaccess с заголовками в каталоге, который отдаёт Apache."""
from __future__ import annotations

import base64
import json
import os
from urllib.parse import parse_qs, urlsplit
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

import httpx

from .external import public_links
from .file_batch import replace_files

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")
# NekoBox (sing-box) получает вариант <токен>.nb по User-Agent. Для управляемых групп
# он без fp из-за совместимости клиентов.
NB_SUFFIX = ".nb"
PUBLIC_FILES = ".subs-manifest.json"
SAFE_HEADER_RE = re.compile(r'^[^\x00-\x1f\x7f"\\]*\Z')


@dataclass(frozen=True)
class GroupOutput:
    token: str
    title: str
    announce: str
    links: list[str]
    expected: int
    keep_previous: bool = True
    preserve_fingerprint: bool = False
    allowed_hosts: set[str] | None = None
    userinfo: str = ""


def render_body(links: list[str]) -> str:
    return base64.b64encode("\n".join(links).encode()).decode()


def without_fp(links: list[str]) -> list[str]:
    result = []
    for link in links:
        body, sep, tag = link.partition("#")
        base, _, query = body.partition("?")
        query = "&".join(p for p in query.split("&") if p.partition("=")[0] != "fp")
        result.append(base + ("?" + query if query else "") + sep + tag)
    return result


def nb_pattern():
    # Literal alternatives work identically in Apache and the ASGI publisher.
    pattern = os.getenv("SUBS_NB_UA", "neko")
    if len(pattern) > 160 or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\|[A-Za-z0-9_-]+)*", pattern):
        raise ValueError("SUBS_NB_UA: разделите имена клиентов знаком |")
    return pattern


def uses_nb_variant(user_agent: str) -> bool:
    return re.search(nb_pattern(), user_agent, re.I) is not None


def nb_variant(links):
    if os.getenv("SUBS_NB_FILTER_XHTTP") == "1":
        filtered = [s for s in links if "xhttp" not in parse_qs(urlsplit(s).query).get("type", [])]
        links = filtered or links
    return links if os.getenv("SUBS_NB_KEEP_FP") == "1" else without_fp(links)


def subscription_info(conn, group, links):
    if not group.userinfo:
        return ""
    if group.source_url:
        if not links:
            return saved_info(conn, group.slug)
        values = getattr(links, "provider", {}).get("traffic", {})
    else:
        samples = conn.execute("SELECT up,down FROM traffic_current WHERE slug=? AND counted_at IS NOT NULL",
                               (group.slug,)).fetchall()
        if not samples:
            return ""
        values = {"upload": sum(r[0] for r in samples), "download": sum(r[1] for r in samples)}
    return "; ".join(f"{key}={values[key]}" for key in ("upload", "download", "total", "expire")
                     if type(values.get(key)) is int and 0 <= values[key] <= 2**63 - 1)


def saved_info(conn, slug):
    row = conn.execute("SELECT userinfo FROM published_headers WHERE slug=?", (slug,)).fetchone()
    return row[0] if row else ""


def _b64h(text: str) -> str:
    return "base64:" + base64.b64encode(text.encode()).decode()


def ascii_header(name: str, value: str) -> str:
    """Encode Unicode settings and headers from older publications for HTTP."""
    if value.isascii():
        return value
    if name in ("profile-title", "announce"):
        return _b64h(value)
    if name == "support-url":
        try:
            return str(httpx.URL(value))
        except httpx.InvalidURL:
            raise ValueError("Некорректная ссылка поддержки") from None
    raise ValueError("Ожидалось числовое значение заголовка подписки")


def should_publish(built: int, expected: int) -> bool:
    # меньше половины ожидаемого — это авария сбора, а не правка группы
    return built > 0 and built * 2 >= expected


def render_htaccess(groups: list[GroupOutput], interval_hours: int, support_url: str) -> str:
    if not SAFE_HEADER_RE.match(support_url):
        raise ValueError("support-url не должен содержать кавычки и переводы строк")
    support_url = ascii_header("support-url", support_url)
    lines = ["# сгенерировано subs, руками не править",
             "",
             "# NekoBox: тот же адрес, файл <токен>.nb",
             "RewriteEngine On",
             "RewriteRule ^$ - [R=404,L]",
             r"RewriteRule (^|/)\. - [R=404,L]",
             "RewriteCond %{HTTP_USER_AGENT} " + nb_pattern() + " [NC]",
             "RewriteCond %{REQUEST_FILENAME}" + NB_SUFFIX + " -f",
             "RewriteRule ^([A-Za-z0-9_-]+)$ $1" + NB_SUFFIX + " [L]",
             ""]
    for g in groups:
        lines += [f'<FilesMatch "^{g.token}(\\{NB_SUFFIX})?$">',
                  '  ForceType "text/plain; charset=utf-8"',
                  f'  Header set profile-title "{_b64h(g.title)}"',
                  f'  Header set profile-update-interval "{int(interval_hours)}"']
        if g.userinfo:
            if not all(re.fullmatch(r"(upload|download|total|expire)=[0-9]{1,19}", part)
                       for part in g.userinfo.split("; ")):
                raise ValueError("Недопустимый subscription-userinfo")
            lines.append(f'  Header set subscription-userinfo "{g.userinfo}"')
        if g.announce:
            lines.append(f'  Header set announce "{_b64h(g.announce)}"')
        if support_url:
            lines.append(f'  Header set support-url "{support_url.replace("%", "%%")}"')
        lines += ['  Header set Cache-Control "no-store"',
                  '  Header set Vary "User-Agent"',
                  '  Header set X-Robots-Tag "noindex"',
                  "</FilesMatch>", ""]
    return "\n".join(lines)


def write_atomic(path: Path, text: str) -> None:
    replace_files(path.parent, {path.name: text.encode()}, 0o644)


def _previous_complete(pub_dir: Path, group: GroupOutput, headers: str) -> bool:
    if f'<FilesMatch "^{group.token}(\\{NB_SUFFIX})?$">' not in headers:
        return False
    try:
        body = (pub_dir / group.token).read_bytes()
        nb_body = (pub_dir / (group.token + NB_SUFFIX)).read_bytes()
        links = base64.b64decode(body, validate=True).decode().splitlines()
    except (FileNotFoundError, UnicodeError, ValueError):
        return False
    if group.allowed_hosts is not None:
        try:
            if any(urlsplit(link).hostname not in group.allowed_hosts for link in links):
                return False
        except ValueError:
            return False
    if group.preserve_fingerprint and public_links(links).rejected:
        return False
    expected_nb = links if group.preserve_fingerprint else nb_variant(links)
    return bool(links) and nb_body == render_body(expected_nb).encode()


def _headers(path):
    try:
        return path.read_text(encoding="utf-8")
    except (FileNotFoundError, UnicodeError):
        return ""


def managed_tokens(directory):
    manifest = directory / PUBLIC_FILES
    if manifest.is_symlink():
        raise ValueError("Недопустимый манифест публикации")
    if manifest.exists():
        tokens = json.loads(manifest.read_text(encoding="utf-8"))
        if not isinstance(tokens, list) or not all(isinstance(t, str) and TOKEN_RE.fullmatch(t) for t in tokens):
            raise ValueError("Неверный манифест публикации")
        return set(tokens)
    return set(re.findall(r'<FilesMatch "\^([a-zA-Z0-9_-]{16,64})\(', _headers(directory / ".htaccess")))


def predict_outcome(pub_dir: Path, group: GroupOutput, headers: str | None = None) -> str:
    if should_publish(len(group.links), group.expected):
        return "published"
    if not group.keep_previous:
        return "not-published"
    if headers is None:
        path = pub_dir / ".htaccess"
        headers = _headers(path)
    return "kept-previous" if _previous_complete(pub_dir, group, headers) else "not-published"


def publish(pub_dir: Path, outputs: list[GroupOutput], interval_hours: int,
            support_url: str, *, replace=replace_files) -> dict[str, str]:
    if not SAFE_HEADER_RE.match(support_url):
        raise ValueError("support-url не должен содержать кавычки и переводы строк")
    if not pub_dir.exists():
        pub_dir.mkdir(mode=0o750, parents=True, exist_ok=True)
        pub_dir.chmod(0o750)
    status: dict[str, str] = {}
    live: list[GroupOutput] = []
    changes: dict[str, bytes | None] = {}
    headers_path = pub_dir / ".htaccess"
    headers = _headers(headers_path)
    for g in outputs:
        if not TOKEN_RE.match(g.token):
            raise ValueError("недопустимый токен")
        status[g.token] = predict_outcome(pub_dir, g, headers)
        if status[g.token] == "published":
            changes[g.token] = render_body(g.links).encode()
            nb_links = g.links if g.preserve_fingerprint else nb_variant(g.links)
            changes[g.token + NB_SUFFIX] = render_body(nb_links).encode()
            live.append(g)
        elif status[g.token] == "kept-previous":
            live.append(g)
        else:
            changes[g.token] = None
            changes[g.token + NB_SUFFIX] = None
    for token in managed_tokens(pub_dir) - {g.token for g in outputs}:
        changes[token] = changes[token + NB_SUFFIX] = None
    changes[PUBLIC_FILES] = json.dumps(sorted(g.token for g in live)).encode()
    changes[".htaccess"] = render_htaccess(live, interval_hours, support_url).encode()
    replace(pub_dir, changes, 0o644)
    return status


def served_problems(pub_dir: Path, public_base: str, token: str, user_agents: dict[str, str],
                    get: Callable[[str, str], tuple[int, Mapping[str, str], str]], *, strict=False) -> list[str]:
    """Отдаёт ли Apache подписку после записи .htaccess. Ошибка в нём — 500 на весь каталог при файлах на месте:
    2026-10-02 sync отчитался published, а поймано ручным curl. Запрос — с User-Agent каждого клиента: neko
    получает <токен>.nb по правилу из .htaccess."""
    problems = []
    expected = {}
    if strict:
        rules = (pub_dir / ".htaccess").read_text(encoding="utf-8")
        block = rules.partition(f'<FilesMatch "^{token}(')[2].partition('</FilesMatch>')[0]
        expected = {key.lower(): ascii_header(key.lower(), value.replace("%%", "%")) for key, value in
                    re.findall(r'Header set ([\w-]+) "([^"]*)"', block)}
    for client, ua in user_agents.items():
        name = token + NB_SUFFIX if uses_nb_variant(ua) else token
        try:
            want = (pub_dir / name).read_text(encoding="utf-8")
            code, headers, text = get(f"{public_base}/{token}", ua)
        except Exception as e:   # нет файла, сеть, TLS, DNS — в тексте ошибки путь или адрес с токеном
            problems.append(f"раздача подписки ({client}): {type(e).__name__}: {str(e).replace(token, '<токен>')}")
            continue
        if code != 200:
            problems.append(f"раздача подписки ({client}): HTTP {code}")
        elif text.strip() != want.strip():
            problems.append(f"раздача подписки ({client}): " + ("HTTP 200, " if strict else "") + "отдаётся не тот файл")
        elif "profile-title" not in headers:
            problems.append(f"раздача подписки ({client}): " + ("HTTP 200, " if strict else "") + "нет заголовка profile-title (.htaccess)")
        elif strict:
            wrong = [key for key in ("profile-title", "profile-update-interval", "announce", "support-url", "subscription-userinfo")
                     if headers.get(key) != expected.get(key)]
            if wrong or "profile-title" not in expected:
                problems.append(f"раздача подписки ({client}): HTTP 200, проверьте заголовки " + ", ".join(wrong))
    return problems


def invalid_variants(cfg, conn, group):
    from . import db

    errors = []
    for suffix, label in (("", "Happ"), (NB_SUFFIX, "NekoBox")):
        try:
            body = (cfg.pub_dir / (group.token + suffix)).read_bytes()
            checksum = db.get_setting(conn, f"body:{group.slug}:{suffix}", "")
            if not base64.b64decode(body, validate=True).strip() or checksum and db.fingerprint(body.decode()) != checksum:
                errors.append(label)
        except (OSError, ValueError):
            errors.append(label)
    return errors
