"""Проверка имён Reality: ввод, проверка цели через туннель и измерение по адресу сервера,
сведения об имени, вердикт. Сеть и процессы — через переданные функции: в тестах они подменяются."""
from __future__ import annotations

import ipaddress
import logging
import math
import os
import re
import secrets
import shutil
import socket
import subprocess
from functools import lru_cache

from ..diagnostics import redact
from .proc import child_env
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from ..model import snapshot_from_json
from ..publish import write_atomic
from ..transports import TRANSPORTS
from .asn import local_networks, lookup_asn
from .channels import curl_proxy_config, curl_route
from .cores import BY_CLIENT, build_config
from .proc import CoreNotReady, SubprocessExec, curl_config, ready_core
from .proxy import HTTP_KINDS, authority

MAX_NAMES = 20
SCOPES = ("ru", "foreign", "all")
DPI_MB, DPI_SECONDS, TARGET_SECONDS = 0.06, 3.5, 1.0
_LABEL = re.compile(r"(?!-)[a-z0-9-]{1,63}(?<!-)")
_SCHEME = re.compile(r"^[a-z][a-z0-9+.-]*://")


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def _is_hostname(host: str) -> bool:
    if len(host) > 253 or "." not in host or _is_ip(host):
        return False
    labels = host.split(".")
    return all(_LABEL.fullmatch(x) for x in labels) and not labels[-1].isdigit()


def normalize_names(text: str) -> list[str]:
    """Строки формы → имена хостов. Терпит то, что вставляют из браузера: схему, путь, порт, регистр, точку
    в конце; повторы убирает. Ошибка — с перечнем непонятых строк."""
    out, bad = [], []
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        host = _SCHEME.sub("", line.lower())
        host = re.split(r"[/?#]", host, maxsplit=1)[0].rsplit("@", 1)[-1]
        host = re.sub(r":\d+$", "", host).rstrip(".")
        if not _is_hostname(host):
            bad.append(line)
        elif host not in out:
            out.append(host)
    if bad:
        raise ValueError("не имя хоста: " + ", ".join(bad[:5]) + (" …" if len(bad) > 5 else ""))
    if not out:
        raise ValueError("нужно хотя бы одно имя")
    if len(out) > MAX_NAMES:
        raise ValueError(f"не больше {MAX_NAMES} имён за раз (сейчас {len(out)})")
    return out


def scope_servers(servers, scope: str) -> list[str]:
    """Набор имён по стране сервера: RU — российский, остальные — зарубежный."""
    if scope not in SCOPES:
        raise ValueError(f"набор серверов: {', '.join(SCOPES)}")
    return [s.name for s in servers
            if s.enabled and (scope == "all" or (s.country.upper() == "RU") == (scope == "ru"))]


def direct_channel(channels) -> str | None:
    """Часть target идёт на первом прямом канале («Дом»): нужен туннель до сервера, а не путь до него."""
    return next((ch.name for ch in channels if ch.kind == "direct" and ch.klass == "wired" and ch.enabled), None)


def plan_cells(names: list[str], servers: list[str], channels) -> list[tuple[str, str, str, str]]:
    """(part, channel, server, name). Имена сервера подряд: пакет исполнителя — один сервер канала."""
    direct = direct_channel(channels)
    cells = []
    for ch in channels:
        for srv in servers:
            if ch.name == direct:
                cells += [("target", ch.name, srv, n) for n in names]
            cells += [("dpi", ch.name, srv, n) for n in names]
    return cells


def pair_cost(channels) -> dict[str, float]:
    """Цена пары «имя × сервер» для оценки в форме: ячеек, секунд самого загруженного канала, МБ мобильных."""
    has_direct = direct_channel(channels) is not None
    return {"cells": len(channels) + int(has_direct),
            "seconds": DPI_SECONDS + (TARGET_SECONDS if has_direct else 0.0),
            "mobile_mb": DPI_MB * sum(ch.klass == "mobile" for ch in channels)}


VOLUME_BYTES = 48 * 1024        # контрольный объём одного соединения
# Apache серверов отдаёт ~330 Б и рвёт keep-alive после 101 запроса (замер 2026-10-07): одно соединение HTTP/1.1
# несёт ≤ 33 КБ. Сервер сам закрыл соединение позже этого порога — объём считается проверенным
MIN_CONN_BYTES = 30 * 1024
MAX_REQUESTS = 600
# Контроль пути: то же, что у кандидата, но с именем, которое никто не режет и не держит Reality-inbound — SSLH
# ведёт его в тот же Apache. Не прошёл — виноват путь до сервера, а не имена (свой домен сервера — другой vhost)
CONTROL_NAME = os.getenv("SUBS_CONTROL_NAME", "www.example.com").strip()
SKIP_RC = {5, 6, 7, 97}         # прокси, имя, TCP до сервера — дело не в имени: ячейка «неполно»


@dataclass
class NameResult:
    status: str         # target: ok | fail | skipped;  dpi: ok | blocked | reset | frozen | skipped
    detail: str = ""
    timings: dict[str, float] = field(default_factory=dict)


def _num(text: str) -> int:
    try:
        return int(float(text))
    except ValueError:
        return 0


def dpi_route(kind: str, address: str) -> list[str]:
    """Как channels.curl_route, но socks5, а не socks5h: адрес сервера задаёт --resolve, а при socks5h имя
    резолвил бы хост канала и --resolve не действовал бы."""
    return curl_route(kind, address, remote_dns=False)


def handshake_args(route: list[str], name: str, ip: str, *, connect_to=False) -> list[str]:
    return ["-k", "-sS", "--http2", "-o", "/dev/null", "-w", "%{http_code} %{size_download}", "--max-time", "8",
            *dpi_destination(name, ip, connect_to), *route, f"https://{name}/x0"]


def dpi_destination(name: str, ip: str, connect_to: bool) -> list[str]:
    # Для HTTP CONNECT адрес назначения должен увидеть прокси. SNI и Host остаются именем из URL.
    if connect_to:
        return ["--connect-to", f"{name}:443:{authority(ip, 443)}"]
    literal = f"[{ip}]" if ":" in ip else ip
    return ["--resolve", f"{name}:443:{literal}"]


def classify_handshake(rc: int, err: str, secs: float) -> NameResult | None:
    """None — рукопожатие прошло (любой HTTP-ответ); иначе итог ячейки."""
    if rc == 0:
        return None
    t, why = {"handshake": round(secs, 2)}, f"curl rc={rc}: {err.strip()}"
    if rc == 28:
        return NameResult("blocked", f"рукопожатие не завершилось: {why}", t)
    if rc in SKIP_RC:
        return NameResult("skipped", f"до сервера не дойти: {why}", t)
    return NameResult("reset", f"рукопожатие оборвано: {why}", t)


def volume_config(name: str, ip: str, n: int, *, connect_to=False) -> str:
    """Конфиг curl -K: n запросов подряд в одном вызове — curl ведёт их по одному соединению (h2 или
    keep-alive). Не --parallel: на HTTP/1.1 это десятки TLS и заморозка ТСПУ по числу соединений."""
    option, value = dpi_destination(name, ip, connect_to)
    lines = [f'{option[2:]} = "{value}"']
    for i in range(1, n + 1):
        lines += [f'url = "https://{name}/x{i}"', 'output = "/dev/null"']
    return "\n".join(lines) + "\n"


def volume_args(route: list[str]) -> list[str]:
    """--max-time — на каждый запрос, --fail-early — выход на первом зависшем: заморозка видна за 10 с, а не
    по таймауту всего процесса."""
    return ["-k", "-sS", "--http2", "--fail-early", "--max-time", "10",
            "-w", "%{http_code} %{size_download} %{num_connects}\n", *route]


def classify_volume(rc: int, out: str, err: str, n: int, secs: float) -> NameResult:
    rows = [r for r in (ln.split() for ln in out.splitlines()) if len(r) == 3]
    t = {"volume": round(secs, 2)}
    if not rows:                    # ни одной строки -w: процесс снят по таймауту — это не заморозка
        return NameResult("skipped", f"объём не измерен: curl rc={rc}: {err.strip()}", t)
    done = [r for r in rows if r[0] != "000"]
    got = sum(_num(r[1]) for r in done)
    conns = sum(_num(r[2]) for r in rows)
    if rc == 0 and len(done) == n and got < VOLUME_BYTES:
        return NameResult("skipped", f"Недостаточно данных: все {n} ответов получены, всего {got} байт", t)
    if len(done) < n or got < VOLUME_BYTES:
        return NameResult("frozen", f"объём оборвался: ответов {len(done)} из {n}, {got // 1024} КБ, "
                                    f"curl rc={rc}: {err.strip()}", t)
    reconnect = next((i for i, r in enumerate(rows) if i and _num(r[2])), len(rows))
    first = sum(_num(r[1]) for r in rows[:reconnect])
    if first < min(VOLUME_BYTES, MIN_CONN_BYTES):
        return NameResult("skipped", f"сервер закрыл соединение после {first // 1024} КБ — объём в одном "
                                     f"соединении не проверить", t)
    return NameResult("ok", f"{n} запросов, {got // 1024} КБ, соединений {conns}, в первом {first // 1024} КБ", t)


def run_dpi(curl, kind: str, address: str, name: str, ip: str) -> NameResult:
    """Путь «имя → адрес сервера» через канал: рукопожатие, затем объём в одном соединении."""
    route = dpi_route(kind, address)
    config = curl_proxy_config(kind, address)
    connect_to = kind in HTTP_KINDS
    rc, out, err, secs = curl(handshake_args(route, name, ip, connect_to=connect_to), 15, config)
    bad = classify_handshake(rc, err, secs)
    if bad is not None:
        return bad
    size = _num(out.split()[-1]) if out.split() else 0
    if size < 64:
        return NameResult("skipped", f"ответ пустой ({size} байт) — объём не измерить",
                          {"handshake": round(secs, 2)})
    n = min(MAX_REQUESTS, math.ceil(VOLUME_BYTES / size) + 1)
    if n * size < VOLUME_BYTES:
        return NameResult("skipped", f"Недостаточно данных: {size} байт × {n} запросов ниже порога",
                          {"handshake": round(secs, 2)})
    # потолок процесса — по числу запросов: 150 подряд по мобильному каналу идут десятки секунд
    rc2, out2, err2, secs2 = curl(volume_args(route), 30 + n * 0.5,
                                config + volume_config(name, ip, n, connect_to=connect_to))
    res = classify_volume(rc2, out2, err2, n, secs2)
    res.timings["handshake"] = round(secs, 2)
    return res


def target_args(name: str) -> list[str]:
    return ["-sS", "-o", "/dev/null", "-w", "%{http_version} %{http_code}", "--tlsv1.3", "--curves", "X25519",
            "--http2", "--max-time", "15", f"https://{name}/"]


def classify_target(rc: int, out: str, err: str, secs: float) -> NameResult:
    t, parts = {"target": round(secs, 2)}, out.split()
    if rc == 0 and parts and parts[0] == "2":
        return NameResult("ok", f"h2, HTTP {parts[1] if len(parts) > 1 else '—'}", t)
    if rc == 0:
        return NameResult("fail", f"нет h2: ответ по HTTP/{parts[0] if parts else '?'}", t)
    return NameResult("fail", f"curl rc={rc}: {err.strip()}", t)


def pick_transport(specs: dict, states: dict, channel: str, server: str):
    """Ссылка сервера для части target: первый транспорт, который сейчас работает на этом канале у Happ;
    такого нет — первый, чья ссылка есть в подписке. → (транспорт, LinkSpec) или (None, None)."""
    have = [t.key for t in TRANSPORTS if (server, t.key) in specs]
    for key in have:
        st = states.get((channel, "happ", server, key))
        if st is not None and st["status"] == "ok":
            return key, specs[(server, key)]
    return (have[0], specs[(server, have[0])]) if have else (None, None)


def run_target(ex, spec, kind: str, address: str, names: list[str], reply_url: str) -> dict[str, NameResult]:
    """Одно ядро Xray на сервер — все имена через его туннель; имя резолвит сервер (socks5h). Сначала —
    контроль туннеля: если не работает он сам, имена не виноваты (ячейки «неполно», а не «не годится»)."""
    user, password = secrets.token_hex(6), secrets.token_hex(12)   # отдельные учётные данные для каждой проверки
    try:
        core, port = ready_core(ex, "xray", lambda p: build_config(BY_CLIENT["happ"], spec, kind, address,
                                                                  p, user, password))
    except CoreNotReady as e:
        return {n: NameResult("skipped", f"ядро не поднялось: {redact(e, spec.uuid, address, password)}") for n in names}
    except OSError as e:
        return {n: NameResult("skipped", f"ядро не запустилось: {redact(e, spec.uuid, address, password)}") for n in names}
    try:
        proxy = curl_config({"proxy": f"socks5h://{user}:{password}@127.0.0.1:{port}"})   # пароль — не в argv
        rc, _, err, _ = ex.curl(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "15", reply_url],
                                20, proxy)
        if rc != 0:
            return {n: NameResult("skipped", f"туннель сервера не работает: curl rc={rc}: {err.strip()}")
                    for n in names}
        results = {}
        for n in names:
            rc, out, err, secs = ex.curl(target_args(n), 20, proxy)
            results[n] = classify_target(rc, out, err, secs)
        return results
    finally:
        core.stop()


def resolve_ipv4(host: str) -> str | None:
    try:
        return socket.getaddrinfo(host, 443, socket.AF_UNSPEC, socket.SOCK_STREAM)[0][4][0]
    except OSError:
        return None


WHITELIST_URL = "https://raw.githubusercontent.com/hxehex/russia-mobile-internet-whitelist/main/whitelist.txt"


@dataclass
class Lookup:
    """Внешние вызовы сведений — подменяются в тестах."""
    a: Callable[[str], list[str]]           # A-записи через локальный DNS (127.0.0.1)
    txt: Callable[[str], list[str]]         # TXT-записи (Team Cymru)
    whitelist: Callable[[], set[str]]       # белый список мобильных операторов


def parse_cymru_origin(txt: str) -> str:
    """'"13238 208398 | 37.9.64.0/21 | RU | ripencc | 2008-02-15"' → 'AS13238' (первый из origin)."""
    first = txt.strip().strip('"').split("|")[0].split()
    return f"AS{first[0]}" if first and first[0].isdigit() else ""


def parse_cymru_name(txt: str) -> str:
    """'"13238 | RU | ripencc | 2004-04-07 | YANDEX, RU"' → 'YANDEX'."""
    parts = [p.strip() for p in txt.strip().strip('"').split("|")]
    return parts[4].split(",")[0].strip() if len(parts) >= 5 else ""


def whitelist_status(name: str, entries: set[str]) -> str:
    if name in entries:
        return "да"
    labels = name.split(".")
    if any(".".join(labels[i:]) in entries for i in range(1, len(labels) - 1)):
        return "родитель в списке"
    return "нет"


def used_by(name: str, servers) -> list[str]:
    """«ru01: xhttp-reality» — где имя уже стоит Reality-именем (снимки панелей, Endpoint.sni)."""
    out = []
    for s in servers:
        if s.snapshot:
            out += [f"{s.name}: {key}" for key, ep in snapshot_from_json(s.snapshot).items() if ep.sni == name]
    return out


def is_private(addr: str) -> bool:
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    return not ip.is_global or ip.is_multicast or ip.is_reserved


def gather_info(names: list[str], servers, lookup: Lookup, ru_rule: bool, budget: float = 20.0,
                clock=time.monotonic) -> dict[str, dict]:
    """Сведения §2.3; на вердикт не влияют, поэтому любой сбой — «?», а не ошибка формы.
    ru_rule — подсветка требования владельца для российского набора: AS13238 и имя на .ru.
    budget — на все запросы (§2.3, 20 с): после него оставшиеся сведения — «?», форма не висит минутами."""
    deadline = clock() + budget
    try:
        wl = lookup.whitelist()
    except Exception:
        wl = None
    info = {}
    txt = lru_cache(maxsize=256)(lookup.txt)
    networks = local_networks()
    allowed = os.getenv("SUBS_NAME_ASNS", "AS13238").upper().split(",")
    suffixes = tuple(os.getenv("SUBS_NAME_TLDS", ".ru").lower().split(","))
    for n in names:
        d = {"addr": "", "asn": "?", "as_name": "", "rpz": None, "used": used_by(n, servers),
             "whitelist": "?" if wl is None else whitelist_status(n, wl), "rule_ok": None}
        try:
            addrs = lookup.a(n) if clock() < deadline else []
        except Exception:
            addrs = []
        if addrs:
            d["addr"], d["rpz"] = addrs[0], any(is_private(a) for a in addrs)
        public = next((a for a in addrs if not is_private(a)), "")
        if public and networks is not None:
            d["asn"], d["as_name"] = lookup_asn(networks, public)
        elif public and ipaddress.ip_address(public).version == 4 and clock() < deadline:
            try:
                rev = ".".join(reversed(public.split(".")))
                origin = parse_cymru_origin(next(iter(txt(f"{rev}.origin.asn.cymru.com")), ""))
                if origin:
                    d["asn"] = origin
                    if clock() < deadline:
                        d["as_name"] = parse_cymru_name(next(iter(txt(f"{origin}.asn.cymru.com")), ""))
            except Exception:
                pass
        if ru_rule:
            d["rule_ok"] = (None if d["asn"] == "?" else d["asn"] in allowed) if n.endswith(suffixes) else False
        info[n] = d
    return info


def dig(qtype: str, name: str) -> list[str]:
    executable = shutil.which("dig")
    if not executable:
        logging.getLogger(__name__).warning("Для проверки имён нужна программа dig в PATH")
        return []
    resolver = os.getenv("SUBS_RESOLVER", "127.0.0.1")
    r = subprocess.run([executable, "+short", "+time=2", "+tries=1", "@" + resolver, qtype, name],
                       capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=6, env=child_env())
    return [ln.strip() for ln in r.stdout.splitlines() if ln.strip() and not ln.startswith(";")]


def load_whitelist(cache: Path, curl, now_ts: float, max_age: float = 86400.0) -> set[str]:
    """Кэш на сутки; не скачался — прежний кэш, и следующая попытка тоже через сутки (иначе каждая форма ждала бы
    недоступный GitHub); нет и кэша — OSError (сведение «?»)."""
    failed = cache.with_suffix(".failed")
    if not cache.exists() and failed.exists() and now_ts - failed.stat().st_mtime < 300:
        raise OSError("Белый список временно недоступен")
    if not cache.exists() or now_ts - cache.stat().st_mtime >= max_age:
        rc, out, _, _ = curl(["-sS", "--fail", "--max-time", "8", os.getenv("SUBS_WHITELIST_URL", WHITELIST_URL)], 12)
        if rc == 0 and out.strip():
            write_atomic(cache, out)        # обрыв записи не оставит обрезанный список кэшем на сутки
        elif cache.exists():
            os.utime(cache, (now_ts, now_ts))
        else:
            write_atomic(failed, "")
            os.utime(failed, (now_ts, now_ts))
    return {ln.strip().lower() for ln in cache.read_text(encoding="utf-8").splitlines()
            if ln.strip() and not ln.lstrip().startswith("#")}


def default_lookup(cache: Path) -> Lookup:
    """Вызовы dig к локальному DNS и curl за белым списком. Кэш рядом с checks.sqlite."""
    curl = SubprocessExec({}).curl
    return Lookup(a=lambda n: [x for x in dig("A", n) if _is_ip(x)], txt=lambda q: dig("TXT", q),
                  whitelist=lambda: load_whitelist(cache, curl, time.time()))


DPI_RU = {"blocked": "срезано на рукопожатии", "reset": "рукопожатие оборвано", "frozen": "замерзает на объёме"}


def _servers_text(servers: list[str]) -> str:
    uniq = sorted(set(servers))
    return ", ".join(uniq) if len(uniq) <= 3 else f"{len(uniq)} серв."


def verdict(cells, titles: dict[str, str]) -> dict[str, dict]:
    """По имени: ok — всё прошло; bad — есть отказ (виден сразу, даже пока тест идёт); running — отказов нет,
    часть в очереди; partial — отказов нет, но часть не выполнилась (канал, ссылка, ядро). Причины —
    по каналу и виду отказа: «МегаФон: срезано на рукопожатии (6 серв.)», «цель: нет h2 (ru01)»."""
    by_name: dict[str, list] = {}
    for c in cells:
        by_name.setdefault(c["name"], []).append(c)
    out = {}
    for name, cs in by_name.items():
        bad: dict[str, list[str]] = {}
        missing = waiting = 0
        for c in cs:
            if c["state"] != "done":
                waiting += 1
            elif c["part"] == "target" and c["status"] == "fail":
                bad.setdefault(f"цель: {c['detail'].split(':')[0]}", []).append(c["server"])
            elif c["part"] == "dpi" and c["status"] in DPI_RU:
                who = titles.get(c["channel"], c["channel"])
                bad.setdefault(f"{who}: {DPI_RU[c['status']]}", []).append(c["server"])
            elif c["status"] == "skipped":
                missing += 1
        if bad:
            out[name] = {"kind": "bad", "reasons": [f"{k} ({_servers_text(v)})" for k, v in bad.items()]}
        elif waiting:
            out[name] = {"kind": "running", "reasons": []}
        elif missing:
            out[name] = {"kind": "partial", "reasons": [f"не выполнено ячеек: {missing} — подробности в матрице"]}
        elif not any(c["part"] == "target" for c in cs):     # §2.1: без прямого канала цель не проверить
            out[name] = {"kind": "partial", "reasons": ["цель не проверялась: нет включённого прямого канала проводного класса"]}
        else:
            out[name] = {"kind": "ok", "reasons": []}
    return out
