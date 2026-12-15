"""Файлы подписок и .htaccess с заголовками в каталоге, который отдаёт Apache."""
from __future__ import annotations

import base64
import re
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path

from .file_batch import replace_files

TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}\Z")
# NekoBox (sing-box) получает вариант <токен>.nb по User-Agent. Для управляемых групп
# он без fp из-за совместимости клиентов.
NB_SUFFIX = ".nb"
FP_PARAM_RE = re.compile(r"&fp=[^&#]*")
SAFE_HEADER_RE = re.compile(r'^[^"\r\n\\]*\Z')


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


def render_body(links: list[str]) -> str:
    return base64.b64encode("\n".join(links).encode()).decode()


def without_fp(links: list[str]) -> list[str]:
    return [FP_PARAM_RE.sub("", link) for link in links]


def _b64h(text: str) -> str:
    return "base64:" + base64.b64encode(text.encode()).decode()


def should_publish(built: int, expected: int) -> bool:
    # меньше половины ожидаемого — это авария сбора, а не правка группы
    return built > 0 and built * 2 >= expected


def render_htaccess(groups: list[GroupOutput], interval_hours: int, support_url: str) -> str:
    if not SAFE_HEADER_RE.match(support_url):
        raise ValueError("support-url не должен содержать кавычки и переводы строк")
    lines = ["# сгенерировано subs, руками не править",
             # Индексацию отключает .htaccess. FollowSymLinks для RewriteRule задаёт конфиг сервера.
             "Options -Indexes",
             "",
             "# NekoBox: тот же адрес, файл <токен>.nb",
             "RewriteEngine On",
             "RewriteCond %{HTTP_USER_AGENT} neko [NC]",
             "RewriteCond %{REQUEST_FILENAME}" + NB_SUFFIX + " -f",
             "RewriteRule ^([A-Za-z0-9_-]+)$ $1" + NB_SUFFIX + " [L]",
             ""]
    for g in groups:
        lines += [f'<FilesMatch "^{g.token}(\\{NB_SUFFIX})?$">',
                  '  ForceType "text/plain; charset=utf-8"',
                  f'  Header set profile-title "{_b64h(g.title)}"',
                  f'  Header set profile-update-interval "{int(interval_hours)}"']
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
        from urllib.parse import urlsplit
        try:
            if any(urlsplit(link).hostname not in group.allowed_hosts for link in links):
                return False
        except ValueError:
            return False
    expected_nb = links if group.preserve_fingerprint else without_fp(links)
    return bool(links) and nb_body == render_body(expected_nb).encode()


def predict_outcome(pub_dir: Path, group: GroupOutput, headers: str | None = None) -> str:
    if should_publish(len(group.links), group.expected):
        return "published"
    if not group.keep_previous:
        return "not-published"
    if headers is None:
        path = pub_dir / ".htaccess"
        headers = path.read_text(encoding="utf-8") if path.is_file() else ""
    return "kept-previous" if _previous_complete(pub_dir, group, headers) else "not-published"


def publish(pub_dir: Path, outputs: list[GroupOutput], interval_hours: int,
            support_url: str, *, replace=replace_files) -> dict[str, str]:
    if not SAFE_HEADER_RE.match(support_url):
        raise ValueError("support-url не должен содержать кавычки и переводы строк")
    pub_dir.mkdir(parents=True, exist_ok=True)
    status: dict[str, str] = {}
    live: list[GroupOutput] = []
    changes: dict[str, bytes | None] = {}
    headers_path = pub_dir / ".htaccess"
    headers = headers_path.read_text(encoding="utf-8") if headers_path.is_file() else ""
    for g in outputs:
        if not TOKEN_RE.match(g.token):
            raise ValueError(f"недопустимый токен {g.token!r}")
        status[g.token] = predict_outcome(pub_dir, g, headers)
        if status[g.token] == "published":
            changes[g.token] = render_body(g.links).encode()
            nb_links = g.links if g.preserve_fingerprint else without_fp(g.links)
            changes[g.token + NB_SUFFIX] = render_body(nb_links).encode()
            live.append(g)
        elif status[g.token] == "kept-previous":
            live.append(g)
        else:
            changes[g.token] = None
            changes[g.token + NB_SUFFIX] = None
    keep = {g.token for g in outputs}
    for f in pub_dir.iterdir():  # файлы удалённых и перевыпущенных групп (и их варианты .nb)
        name = f.name.removesuffix(NB_SUFFIX)
        if f.is_file() and TOKEN_RE.match(name) and name not in keep:
            changes[f.name] = None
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
        expected = {key.lower(): value.replace("%%", "%") for key, value in
                    re.findall(r'Header set ([\w-]+) "([^"]*)"', block)}
    for client, ua in user_agents.items():
        name = token + NB_SUFFIX if "neko" in ua.lower() else token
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
            wrong = [key for key in ("profile-title", "profile-update-interval", "announce", "support-url")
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
