"""Проверка TCP и ответа на TLS ClientHello без запуска ядра и скачивания подписки."""
from __future__ import annotations

import ipaddress
import json
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

from ..publish import write_atomic
from ..model import snapshot_from_json
from ..transports import BY_KEY
from .channels import SocksError, http_connect, socks5_connect, socks_address
from .proxy import HTTP_KINDS, http_proxy
from .runner import Stage

PORT = 443          # у всех наших серверов на 443 стоит SSLH, он же точка входа всех транспортов
WORKERS = 4         # ограничение на модем; TLS без объёма заморозку по отпечатку не вызывает
TIMEOUT = 6.0

Probe = Callable[..., Stage]        # (kind, address, host, port, timeout) → Stage


@dataclass(frozen=True)
class Target:
    name: str
    host: str
    port: int
    role: str       # server | open | closed


@dataclass(frozen=True)
class Reach:
    target: Target
    ok: bool
    seconds: float
    detail: str = ""
    issue: str = ""


# Контроли. open — в белых списках у всех операторов: не прошёл, значит канал лежит и про серверы
# говорить нечего. closed — заведомо не в списках: прошёл, значит зона сейчас не включена.
CONTROLS = (
    Target("контроль ya.ru", "ya.ru", 443, "open"),
    # ipinfo.io, а не yahoo.com: Yahoo и так недоступен из РФ, и зона определялась бы везде. ipinfo
    # этот же проект опрашивает на каждом канале (channels.EGRESS_URLS) — значит обычно он отвечает
    Target("контроль ipinfo.io", "ipinfo.io", 443, "closed"),
)

VERDICTS = {
    "dead": "ни одна цель не ответила, проверьте канал",
    "zone": "ответы контролей различаются, возможна фильтрация",
    "open": "оба контрольных адреса ответили",
    "unknown": "недостаточно данных для вывода о канале",
}


def targets(server_domains: Iterable[tuple[str, str]], port: int = PORT,
            controls: Iterable[Target] = CONTROLS) -> list[Target]:
    """(имя сервера, домен) → цели. Домен без адреса пропускаем: проверять нечего."""
    out = [Target(name, domain, port, "server") for name, domain in server_domains if domain]
    return out + list(controls)


def published_host(server, transports: list[str]) -> str:
    if not server.domain:
        return ""
    available = snapshot_from_json(server.snapshot) if server.snapshot else {}
    key = next((key for key in transports if key in available), transports[0] if transports else None)
    return f"{BY_KEY[key].host}.{server.domain}" if key else ""


def _connect(kind: str, address: str, host: str, port: int, timeout: float) -> socket.socket:
    if kind == "socks":
        phost, pport = socks_address(address)
        s = socket.create_connection((phost, pport), timeout)
        try:
            s.settimeout(timeout)
            socks5_connect(s, host, port)
        except BaseException:
            s.close()                   # отказ или молчание прокси: сокет не висит до сборщика мусора
            raise
        return s
    if kind in HTTP_KINDS:
        proxy = http_proxy(kind, address)
        try:
            s = socket.create_connection((proxy.host, proxy.port), timeout)
        except socket.gaierror as error:
            raise OSError(f"имя прокси {proxy.host} не резолвится: {error}") from error
        try:
            if kind == "https":
                s = ssl.create_default_context().wrap_socket(s, server_hostname=proxy.host)
            http_connect(s, proxy, host, port)
        except BaseException:
            s.close()
            raise
        return s
    source = (address, 0) if kind == "bind" else None
    s = socket.create_connection((host, port), timeout, source_address=source)
    s.settimeout(timeout)
    return s


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _tls_over_tls(sock: socket.socket, ctx: ssl.SSLContext, name: str | None, timeout: float) -> None:
    """Рукопожатие с целью внутри уже шифрованного туннеля HTTPS-прокси."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_hostname=name)
    deadline = time.monotonic() + timeout
    while True:
        done = False
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            pass
        else:
            done = True
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError
        sock.settimeout(remaining)
        try:
            pending = outgoing.read()
            if pending:
                sock.sendall(pending)
            if done:
                return
            data = sock.recv(16384)
        except ssl.SSLError as error:
            raise OSError(f"TLS до прокси: {error.reason or error}") from error
        if not data:
            raise ssl.SSLEOFError("туннель закрыт до ответа цели")
        incoming.write(data)


def tls_probe(kind: str, address: str, host: str, port: int, timeout: float = TIMEOUT) -> Stage:
    """Соединение плюс настоящий ClientHello. Она же — стадия «сеть до сервера» полного прогона (worker).

    Одного SOCKS-ответа мало: Dante на модемах отвечает «успех», не дождавшись SYN до цели, поэтому
    в зоне «белых списков» проба «TCP открылся» (стадия net до 2026-10-13) зелёная для любого адреса.
    Признак здесь — пришёл ли хоть байт в ответ на ClientHello: алерт TLS тоже годится, он доказывает,
    что путь есть.
    """
    t0 = time.monotonic()
    try:
        sock = _connect(kind, address, host, port, timeout)
    except socket.gaierror as e:
        return Stage(False, time.monotonic() - t0, f"имя {host} не резолвится: {e}", "dns")
    except (OSError, SocksError) as e:
        return Stage(False, time.monotonic() - t0, f"соединение до {host}:{port} не открылось: {e}", "connect")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False                       # проверяем путь, а не сертификат
        ctx.verify_mode = ssl.CERT_NONE
        name = None if _is_ip(host) else host
        if kind == "https":
            _tls_over_tls(sock, ctx, name, timeout)
        else:
            with ctx.wrap_socket(sock, server_hostname=name):
                pass
    except TimeoutError:
        return Stage(False, time.monotonic() - t0, "таймаут ответа на ClientHello", "timeout")
    except ssl.SSLError as e:
        if not (e.reason and "ALERT" in e.reason):
            return Stage(False, time.monotonic() - t0, f"рукопожатие не завершилось: {e.reason or e}", "tls")
        return Stage(True, time.monotonic() - t0, f"TLS: {e.reason}")
    except OSError as e:
        return Stage(False, time.monotonic() - t0, f"соединение оборвалось: {e}", "closed")
    finally:
        sock.close()
    return Stage(True, time.monotonic() - t0)


def probe_all(probe: Probe, kind: str, address: str, items: list[Target],
              timeout: float = TIMEOUT, workers: int = WORKERS) -> list[Reach]:
    def one(t: Target) -> Reach:
        s = probe(kind, address, t.host, t.port, timeout)
        return Reach(t, s.ok, s.seconds, s.detail, s.issue)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, items))


def verdict(results: list[Reach]) -> str:
    by_role = {r.target.role: r for r in results if r.target.role in ("open", "closed")}
    opened, closed = by_role.get("open"), by_role.get("closed")
    if opened is None or closed is None or "dns" in (opened.issue, closed.issue):
        return "unknown"
    if opened.ok and closed.ok:
        return "open"
    if opened.ok and not closed.ok:
        return "zone"
    return "unknown" if any(result.ok for result in results) else "dead"


def summary(channel: str, results: list[Reach], at: str) -> dict:
    servers = [r for r in results if r.target.role == "server"]
    passed = [r.target.name for r in servers if r.ok]
    return {
        "channel": channel,
        "at": at,
        "verdict": verdict(results),
        "targets": sorted([[r.target.name, r.target.host, r.target.port] for r in servers]),
        "servers_total": len(servers),
        "servers_passed": len(passed),
        "passed": sorted(passed),
        "failed": sorted(r.target.name for r in servers if not r.ok),
        "controls": [{"host": r.target.host, "ok": r.ok, "issue": r.issue, "detail": r.detail}
                     for r in results if r.target.role in ("open", "closed")],
    }


def write_status(status_dir: Path, data: dict) -> Path:
    status_dir.mkdir(parents=True, exist_ok=True)
    path = status_dir / f"reach-{data['channel']}.json"
    # через tmp + replace: оборванная запись не стирает прежнюю сводку (её читают дашборд и Zabbix)
    write_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return path


def read_status(status_dir: Path, channel: str, generation: str | None = None) -> dict | None:
    """Последняя сводка канала. Нет файла или он испорчен — считаем, что проверки не было."""
    try:
        data = json.loads((status_dir / f"reach-{channel}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if (isinstance(data, dict) and isinstance(data.get("verdict"), str) and data["verdict"] in VERDICTS
            and all(type(data.get(k)) is int for k in ("servers_total", "servers_passed"))
            and 0 <= data["servers_passed"] <= data["servers_total"] and isinstance(data.get("at"), str)
            and (generation is None or generation == data.get("generation", ""))):
        return data
    return None


def save_current_status(conn, status_dir: Path, channel, data: dict) -> bool:
    from .db import get_channel
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        current = get_channel(conn, channel.name)
        if current is None or (current.kind, current.address, current.generation) != (
                channel.kind, channel.address, channel.generation):
            return False
        write_status(status_dir, dict(data, generation=channel.generation))
    return True


def status_text(data: dict | None) -> str:
    if not data:
        return "Нет корректной сводки проверки адресов"
    head = VERDICTS[data["verdict"]]
    return f"{head}: {data['servers_passed']} из {data['servers_total']} · {data['at'][:16].replace('T', ' ')}"


def report(data: dict, results: list[Reach]) -> str:
    lines = [f"{data['channel']}: {VERDICTS[data['verdict']]}; "
             f"серверов прошло {data['servers_passed']} из {data['servers_total']}"]
    for r in sorted(results, key=lambda x: (x.target.role != "server", x.target.name)):
        mark = "+" if r.ok else "-"
        why = "" if r.ok else f"  {r.detail}"
        lines.append(f"  {mark} {r.target.name:<22} {r.target.host}:{r.target.port}  {r.seconds:.2f} c{why}")
    return "\n".join(lines)
