"""Загрузка внешней подписки, разбор ссылок и сведений о профиле."""
from __future__ import annotations

import base64
import binascii
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
from hashlib import sha256
from time import monotonic
from urllib.parse import unquote, urlsplit

import httpx

from .config import public_host

MAX_BYTES = 2 * 1024 * 1024
MAX_REDIRECTS = 4
TIMEOUT = 10
USER_AGENT = "v2rayN"
SHARE_SCHEMES = {"vless", "vmess", "trojan", "ss", "ssr", "hysteria2", "hy2", "tuic"}
UNAVAILABLE = {401, 403, 404, 410}
REDIRECTS = {301, 302, 303, 307, 308}
URL_ERROR = "Укажите прямую HTTPS-ссылку на внешнюю подписку"
PROVIDER_FIELDS = ("profile-title", "profile-update-interval", "subscription-userinfo", "announce",
                   "support-url", "profile-web-page-url")


class SourceError(ValueError):
    def __init__(self, message: str, *, keep_previous: bool = True):
        super().__init__(message)
        self.keep_previous = keep_previous


def unsafe_text(value):
    return re.search(r"[\x00-\x1f\x7f-\x9f\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]", value)


def source_url(value: str) -> httpx.URL:
    if not value or unsafe_text(value) or len(value) > 4096 or any(c.isspace() or ord(c) < 32 for c in value):
        raise SourceError(URL_ERROR)
    if "\\" in value:
        raise SourceError(URL_ERROR)
    try:
        url = httpx.URL(value)
    except (httpx.InvalidURL, ValueError):
        raise SourceError(URL_ERROR) from None
    if (url.scheme != "https" or not url.host or url.userinfo or "#" in value
            or (url.port is not None and not 1 <= url.port <= 65535)):
        raise SourceError(URL_ERROR)
    ports = os.getenv("SUBS_SOURCE_PORTS", "")
    if ports and str(url.port or 443) not in {p.strip() for p in ports.split(",")}:
        raise SourceError("Порт внешней подписки не разрешён")
    return url


class LinkBatch(list[str]):
    def __init__(self):
        super().__init__()
        self.formats: dict[str, int] = {}
        self.rejected = 0
        self.reasons: dict[str, int] = {}
        self.provider: dict = {}

    def reject(self, reason: str) -> None:
        self.rejected += 1
        self.reasons[reason] = self.reasons.get(reason, 0) + 1


def _decode(value: str) -> str:
    return base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True).decode()


def valid_traffic_field(name, value):
    if name not in {"upload", "download", "total", "expire"} or type(value) is not int:
        return False
    return 0 <= value <= (253402300799 if name == "expire" else 2**63 - 1)


def valid_provider_url(name, value):
    if (not isinstance(value, str) or not value or len(value) > 4096 or unsafe_text(value)
            or "\\" in value or any(c.isspace() for c in value)):
        return False
    if name == "support_url" and re.fullmatch(r"tg://resolve[?]domain=[a-zA-Z0-9_]{5,32}", value):
        return True
    try:
        url = urlsplit(value)
        return (url.scheme == "https" and bool(url.hostname) and url.username is None
                and url.port != 0 and public_host(url.hostname))
    except ValueError:
        return False


def _provider_metadata(fields: dict[str, str | None]) -> dict:
    fields = {key: value.strip() for key, value in fields.items() if value and len(value) <= 4096}
    info = {}
    for key, name in (("profile-title", "title"), ("announce", "announce")):
        text = fields.get(key, "")
        if text.lower().startswith("base64:"):
            try:
                text = _decode(text.split(":", 1)[1].strip())
            except ValueError:
                continue
        text = " ".join(re.sub(r"[\x00-\x1f\x7f]", " ", text).split())
        if text and (key != "announce" or text != "0"):
            info[name] = text
    interval = fields.get("profile-update-interval", "")
    if re.fullmatch(r"[0-9]{1,6}", interval) and int(interval) > 0:
        info["interval_hours"] = int(interval)
    traffic = {}
    for item in fields.get("subscription-userinfo", "").split(";"):
        name, _, value = (part.strip() for part in item.partition("="))
        name = name.lower()
        if re.fullmatch(r"[0-9]{1,19}", value):
            number = int(value)
            if valid_traffic_field(name, number):
                traffic.setdefault(name, number)
    if traffic:
        info["traffic"] = traffic
    for key, name in (("support-url", "support_url"), ("profile-web-page-url", "profile_url")):
        value = fields.get(key, "")
        if valid_provider_url(name, value):
            info[name] = value
    return info


def _share_endpoint(scheme: str, target: str) -> tuple[str, int] | None:
    try:
        if scheme == "vmess" and "@" not in target:
            data = json.loads(_decode(target))
            if (isinstance(data, dict) and isinstance(data.get("add"), str) and data["add"] and data.get("id")
                    and (type(data["port"]) is int or (isinstance(data["port"], str)
                         and data["port"].isascii() and data["port"].isdecimal()))
                    and 1 <= int(data["port"]) <= 65535):
                return data["add"], int(data["port"])
            return None
        if scheme == "ssr":
            host, port, protocol, method, obfs, password = _decode(target).partition("/?")[0].rsplit(":", 5)
            if host and protocol and method and obfs and _decode(password) and 1 <= int(port) <= 65535:
                return host, int(port)
            return None
        if scheme == "ss" and "@" not in target:
            target = _decode(target.partition("?")[0].rstrip("/"))
        url = urlsplit(f"{scheme}://{target}")
        port = 443 if url.port is None and scheme in {"hy2", "hysteria2"} else url.port
        if not url.hostname or not port or not 1 <= port <= 65535 or not url.username:
            return None
        if scheme == "ss":
            credentials = (f"{unquote(url.username)}:{unquote(url.password)}" if url.password is not None
                           else _decode(unquote(url.username)))
            method, _, password = credentials.partition(":")
            if not (method and password):
                return None
        if scheme == "tuic" and not url.password:
            return None
        return url.hostname, port
    except (ValueError, KeyError, TypeError):
        return None


def _share_links(text: str, headers: dict[str, str | None] | None = None) -> LinkBatch:
    links = LinkBatch()
    seen = set()
    fields = {}
    for line in text.split("\n"):
        line = line.strip()
        if line.startswith("#"):
            key, _, value = line[1:].partition(":")
            key = key.strip().lower()
            if key in PROVIDER_FIELDS:
                fields.setdefault(key, value)
            continue
        scheme, separator, target = line.partition("://")
        scheme = scheme.lower()
        if not separator or scheme not in SHARE_SCHEMES:
            if separator and re.fullmatch("[a-z][a-z0-9+.-]*", scheme):
                links.reject("неподдерживаемая схема")
            continue
        # Имя узла после # может содержать пробелы. В остальной части ссылки они
        # должны быть экранированы. Управляющие символы не допускаются нигде.
        address = target.partition("#")[0]
        if any(c.isspace() for c in address) or unsafe_text(unquote(line)):
            links.reject("пробелы или управляющие символы")
            continue
        if _share_endpoint(scheme, address) is None:
            links.reject(f"неполная или недопустимая ссылка {scheme}")
            continue
        if line not in seen:
            seen.add(line)
            links.append(line)
            links.formats[scheme] = links.formats.get(scheme, 0) + 1
    fields.update({key: headers[key] for key in PROVIDER_FIELDS if headers and headers.get(key)})
    links.provider = _provider_metadata(fields)
    return links


def node_addresses(links: list[str]) -> list[tuple[str, int, str]]:
    """Адреса последнего импорта без строк подключения и учётных данных."""
    nodes = {}
    for link in links:
        scheme, _, target = link.partition("://")
        scheme = scheme.lower()
        if scheme in SHARE_SCHEMES and (endpoint := _share_endpoint(scheme, target.partition("#")[0])):
            host, port = endpoint
            nodes[(host.lower(), port, scheme)] = None
    return list(nodes)


def extract_links(body: bytes, *, headers: dict[str, str | None] | None = None) -> LinkBatch:
    try:
        text = body.decode("utf-8-sig")
        # JSON, YAML и HTML целиком в подписку никогда не попадают.
        if text.lstrip().startswith(("{", "[", "<", "---")):
            raise SourceError("Нужна подписка со списком ссылок, в тексте или Base64")
        links = _share_links(text, headers)
        if not links and not links.rejected:
            compact = re.sub(rb"\s+", b"", body.removeprefix(b"\xef\xbb\xbf"))
            decoded = base64.b64decode(compact + b"=" * (-len(compact) % 4), altchars=b"-_", validate=True)
            links = _share_links(decoded.decode("utf-8-sig"), headers)
    except (UnicodeError, binascii.Error):
        raise SourceError("Нужна подписка со списком ссылок, в тексте или Base64") from None
    if not links:
        raise SourceError("Внешняя подписка не содержит поддерживаемых ссылок")
    return links


def node_fingerprints(links: list[str]) -> set[str]:
    fingerprints = set()
    for link in links:
        target = link.partition("#")[0]
        scheme, _, payload = target.partition("://")
        if scheme.lower() == "vmess":
            # В ссылках VMess имя может находиться в Base64 JSON, в поле ps.
            try:
                data = json.loads(base64.b64decode(payload + "=" * (-len(payload) % 4),
                                                    altchars=b"-_", validate=True))
            except (UnicodeError, ValueError):
                data = None
            if isinstance(data, dict):
                data.pop("ps", None)
                target = "vmess://" + json.dumps(data, sort_keys=True, separators=(",", ":"))
        elif scheme.lower() in SHARE_SCHEMES:
            body, sep = (_decode(payload), "/?") if scheme.lower() == "ssr" else (payload, "?")
            base, _, query = body.partition(sep)
            # Стабильная сортировка сохраняет порядок значений одного ключа.
            params = [p for p in query.split("&") if p and not (
                scheme.lower() == "ssr" and p.partition("=")[0] == "remarks")]
            target = scheme.lower() + "://" + base
            if params:
                target += sep + "&".join(sorted(params, key=lambda p: p.partition("=")[0]))
        fingerprints.add(sha256(target.encode()).hexdigest())
    return fingerprints


def _public_addresses(host: str, port: int) -> list[str]:
    addresses = []
    for _, _, _, _, sockaddr in socket.getaddrinfo(host, port, type=socket.SOCK_STREAM):
        address = ipaddress.ip_address(sockaddr[0])
        check = getattr(address, "ipv4_mapped", None) or address
        if (check.is_global and not check.is_multicast and not check.is_reserved
                and not getattr(check, "is_site_local", False)):
            addresses.append(str(address))
    if not addresses:
        raise SourceError("Хост внешней подписки должен иметь публичный адрес")
    return list(dict.fromkeys(addresses))


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, url: httpx.URL, timeout: float):
        host = url.raw_host.decode("ascii")
        port = url.port or 443
        self.addresses = _public_addresses(host, port)
        self.context = ssl.create_default_context()
        super().__init__(host, port, timeout=timeout, context=self.context)

    def connect(self) -> None:
        # TCP идёт на проверенный IP. Host, SNI и проверка сертификата используют
        # исходное имя, без повторного DNS-резолва при установлении соединения.
        for address in self.addresses:
            try:
                sock = socket.create_connection((address, self.port), self.timeout / len(self.addresses))
                break
            except OSError:
                continue
        else:
            raise OSError("Не удалось соединиться с хостом внешней подписки")
        try:
            sock.settimeout(self.timeout)
            self.sock = self.context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


def fetch_links(value: str) -> LinkBatch:
    url = source_url(value)
    deadline = monotonic() + TIMEOUT
    try:
        for hop in range(MAX_REDIRECTS + 1):
            remaining = deadline - monotonic()
            if remaining <= 0:
                raise TimeoutError
            conn = _PinnedHTTPSConnection(url, remaining)
            try:
                conn.request("GET", url.raw_path.decode("ascii"), headers={"User-Agent": os.getenv("SUBS_SOURCE_UA", USER_AGENT)})
                with conn.getresponse() as response:
                    if response.status in REDIRECTS and response.getheader("Location"):
                        if hop == MAX_REDIRECTS:
                            raise SourceError("Слишком много перенаправлений внешней подписки")
                        url = source_url(str(url.join(response.getheader("Location"))))
                        continue
                    if response.status != 200:
                        raise SourceError(f"Внешняя подписка вернула HTTP {response.status}",
                                          keep_previous=response.status not in UNAVAILABLE)
                    body = bytearray()
                    while len(body) <= MAX_BYTES:
                        if monotonic() >= deadline:
                            raise TimeoutError
                        if getattr(conn, "sock", None):
                            conn.sock.settimeout(max(0.1, deadline - monotonic()))
                        chunk = response.read1(min(65536, MAX_BYTES + 1 - len(body)))
                        if not chunk:
                            if response.length not in (0, None):
                                raise SourceError("Соединение оборвалось до конца внешней подписки")
                            return extract_links(bytes(body), headers={key: response.getheader(key) for key in PROVIDER_FIELDS})
                        body.extend(chunk)
                    raise SourceError("Ответ внешней подписки больше 2 МиБ")
            finally:
                conn.close()
    except SourceError:
        raise
    except (OSError, http.client.HTTPException, httpx.InvalidURL, ValueError):
        # Ошибки транспорта и разбора URL могут содержать исходную секретную ссылку.
        raise SourceError("Не удалось загрузить внешнюю подписку") from None


def source_health(conn, slug):
    row = conn.execute("SELECT * FROM source_health WHERE slug=?", (slug,)).fetchone()
    return dict(row) if row else {}


def public_links(rows) -> LinkBatch:
    kept = LinkBatch()
    kept.provider = getattr(rows, "provider", {})
    kept.rejected = getattr(rows, "rejected", 0)
    kept.reasons = dict(getattr(rows, "reasons", {}))
    for link in rows:
        nodes = node_addresses([link])
        if not nodes or not public_host(nodes[0][0]):
            kept.reject("Непубличный адрес")
        else:
            scheme = link.partition(":")[0].lower()
            kept.formats[scheme] = kept.formats.get(scheme, 0) + 1
            kept.append(link)
    return kept


def check_import(conn, group, result):
    """Decide under the same lock as publication. Approval binds the next fetch to its content."""
    slug = group.slug
    conn.execute("INSERT OR IGNORE INTO source_health(slug) VALUES (?)", (slug,))
    health = source_health(conn, slug)
    if isinstance(result, SourceError):
        count = health["consecutive_unavailable"] + 1 if not result.keep_previous else 0
        conn.execute("UPDATE source_health SET consecutive_unavailable=? WHERE slug=?", (count, slug))
        if count:
            threshold = max(1, int(os.getenv("SUBS_SOURCE_FAILURES", "3")))
            return SourceError(f"{result} · подряд {count}/{threshold}", keep_previous=count < threshold)
        return result
    if result is None:
        return result
    conn.execute("UPDATE source_health SET consecutive_unavailable=0 WHERE slug=?", (slug,))
    drop = int(os.getenv("SUBS_SOURCE_DROP_PERCENT", "0"))
    if drop and not 1 <= drop <= 100:
        raise ValueError("SUBS_SOURCE_DROP_PERCENT: 0–100")
    public = public_links(result)
    count = len(node_addresses(public))
    if not count:
        return SourceError(f"Нет публичных узлов. Отклонено ссылок: {public.rejected}")
    if drop:
        baseline = health["previous_count"]
        if not baseline:
            row = conn.execute("SELECT nodes FROM external_import_nodes WHERE slug=?", (slug,)).fetchone()
            if row:
                baseline = sum(public_host(host) for host, _, _ in json.loads(row[0]))
        digest = sha256("\n".join(sorted(public)).encode()).hexdigest()
        if count * 100 < baseline * (100 - drop) and digest != health["accepted"]:
            conn.execute("UPDATE source_health SET candidate=?, candidate_count=? WHERE slug=?", (digest, count, slug))
            return SourceError(f"Карантин: публичных узлов {count} вместо {baseline}")
    conn.execute("UPDATE source_health SET previous_count=?,candidate=NULL,candidate_count=NULL,accepted=NULL WHERE slug=?",
                 (count, slug))
    return public


def probe_nodes(rows):
    """Only operator-approved public TLS endpoints, with the resolved IP pinned."""
    from .checks.reach import tls_probe
    approved = set(os.getenv("SUBS_SOURCE_PROBE_HOSTS", "").lower().split(","))
    selected = sorted({host for host, port, _ in node_addresses(rows)
                       if host in approved and port == 443 and public_host(host)})
    deadline = monotonic() + 10
    ok = attempted = 0
    for host in selected[:8]:
        if monotonic() >= deadline:
            break
        attempted += 1
        try:
            addresses = _public_addresses(host, 443)
            if addresses and monotonic() < deadline:
                ok += tls_probe("direct", "", addresses[0], 443, min(3, deadline - monotonic()), sni=host).ok
        except (OSError, ValueError):
            continue
    return f"Ответили по TLS: {ok} из {attempted}" if attempted else ""
