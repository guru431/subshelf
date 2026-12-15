"""Быстрая проверка: проходит ли TCP до наших серверов через канал. Без ядер, подписки и объёма.

Полный прогон канала — это ядро на ячейку и минуты на каждую; в зоне «белых списков» он весь красный,
хотя ответ известен после первого соединения: адрес назначения не пропускают. Здесь только
TCP-рукопожатие до каждого сервера плюс два контроля, десяток секунд на канал. Чем отличается от
`names`: там проверяются имена в ClientHello, здесь — сам адрес, до всякого TLS.
"""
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
from .channels import SocksError, socks5_connect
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


# Контроли. open — в белых списках у всех операторов: не прошёл, значит канал лежит и про серверы
# говорить нечего. closed — заведомо не в списках: прошёл, значит зона сейчас не включена.
CONTROLS = (
    Target("контроль ya.ru", "ya.ru", 443, "open"),
    # ipinfo.io, а не yahoo.com: Yahoo и так недоступен из РФ, и зона определялась бы везде. ipinfo
    # этот же проект опрашивает на каждом канале (channels.EGRESS_URLS) — значит обычно он отвечает
    Target("контроль ipinfo.io", "ipinfo.io", 443, "closed"),
)

VERDICTS = {
    "dead": "канал недоступен: не прошёл даже контроль, который в белых списках",
    "zone": "зона «белых списков» включена",
    "open": "зоны нет, фильтр по адресу не применяется",
}


def targets(server_domains: Iterable[tuple[str, str]], port: int = PORT,
            controls: Iterable[Target] = CONTROLS) -> list[Target]:
    """(имя сервера, домен) → цели. Домен без адреса пропускаем: проверять нечего."""
    out = [Target(name, domain, port, "server") for name, domain in server_domains if domain]
    return out + list(controls)


def _connect(kind: str, address: str, host: str, port: int, timeout: float) -> socket.socket:
    if kind == "socks":
        phost, _, pport = address.rpartition(":")
        s = socket.create_connection((phost, int(pport)), timeout)
        try:
            s.settimeout(timeout)
            socks5_connect(s, host, port)
        except BaseException:
            s.close()                   # отказ или молчание прокси: сокет не висит до сборщика мусора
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
        return Stage(False, time.monotonic() - t0, f"имя {host} не резолвится: {e}")
    except (OSError, SocksError) as e:
        return Stage(False, time.monotonic() - t0, f"соединение до {host}:{port} не открылось: {e}")
    try:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False                       # проверяем путь, а не сертификат
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(sock, server_hostname=None if _is_ip(host) else host):
            pass
    except (socket.timeout, TimeoutError):               # тишина — так выглядит фильтр по адресу
        return Stage(False, time.monotonic() - t0, "ответа на ClientHello нет: адрес не пропускают")
    except ssl.SSLError as e:                            # алерт, отказ, обрыв — ответ пришёл, путь есть
        return Stage(True, time.monotonic() - t0, f"TLS: {e.reason or e}")
    except OSError as e:
        return Stage(True, time.monotonic() - t0, f"ответ есть, но соединение оборвано: {e}")
    finally:
        sock.close()
    return Stage(True, time.monotonic() - t0)


def probe_all(probe: Probe, kind: str, address: str, items: list[Target],
              timeout: float = TIMEOUT, workers: int = WORKERS) -> list[Reach]:
    def one(t: Target) -> Reach:
        s = probe(kind, address, t.host, t.port, timeout)
        return Reach(t, s.ok, s.seconds, s.detail)

    with ThreadPoolExecutor(max_workers=workers) as pool:
        return list(pool.map(one, items))


def verdict(results: list[Reach]) -> str:
    by_role = {r.target.role: r for r in results if r.target.role in ("open", "closed")}
    opened = by_role.get("open")
    if opened is not None and not opened.ok:
        return "dead"
    closed = by_role.get("closed")
    if closed is not None and closed.ok:
        return "open"
    return "zone"


def summary(channel: str, results: list[Reach], at: str) -> dict:
    servers = [r for r in results if r.target.role == "server"]
    passed = [r.target.name for r in servers if r.ok]
    return {
        "channel": channel,
        "at": at,
        "verdict": verdict(results),
        "servers_total": len(servers),
        "servers_passed": len(passed),
        "passed": sorted(passed),
        "failed": sorted(r.target.name for r in servers if not r.ok),
    }


def write_status(status_dir: Path, data: dict) -> Path:
    status_dir.mkdir(parents=True, exist_ok=True)
    path = status_dir / f"reach-{data['channel']}.json"
    # через tmp + replace: оборванная запись не стирает прежнюю сводку (её читают дашборд и Zabbix)
    write_atomic(path, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
    return path


def read_status(status_dir: Path, channel: str) -> dict | None:
    """Последняя сводка канала. Нет файла или он испорчен — считаем, что проверки не было."""
    try:
        return json.loads((status_dir / f"reach-{channel}.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None


def status_text(data: dict | None) -> str:
    if not data:
        return "адреса не проверялись"
    head = {"dead": "канал не отвечает", "zone": "зона", "open": "фильтра нет"}[data["verdict"]]
    return f"{head}: {data['servers_passed']} из {data['servers_total']} · {data['at'][:16].replace('T', ' ')}"


def report(data: dict, results: list[Reach]) -> str:
    lines = [f"{data['channel']}: {VERDICTS[data['verdict']]}; "
             f"серверов прошло {data['servers_passed']} из {data['servers_total']}"]
    for r in sorted(results, key=lambda x: (x.target.role != "server", x.target.name)):
        mark = "+" if r.ok else "-"
        why = "" if r.ok else f"  {r.detail}"
        lines.append(f"  {mark} {r.target.name:<22} {r.target.host}:{r.target.port}  {r.seconds:.2f} c{why}")
    return "\n".join(lines)
