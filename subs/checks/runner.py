"""Одна ячейка: ядро на свободном порту → стадии через curl → итог."""
from __future__ import annotations

import secrets

from ..diagnostics import redact
from dataclasses import dataclass, field
from typing import Protocol

from .cores import IGNORED, Client, build_config, supports
from .parse import LinkSpec
from .proc import CoreNotReady, curl_config, ready_core
from .settings import Probe


@dataclass
class Stage:
    ok: bool
    seconds: float = 0.0
    detail: str = ""
    issue: str = ""


@dataclass
class CellResult:
    status: str                  # ok | degraded | fail | unsupported | skipped
    stage: str = ""              # net | core | reply | volume | parallel | link | channel
    timings: dict[str, float] = field(default_factory=dict)
    detail: str = ""
    params: dict[str, str] = field(default_factory=dict)
    core_version: str = ""

    @property
    def bad(self) -> bool:
        return self.status in ("fail", "degraded")

    @property
    def frozen(self) -> bool:
        """Обрыв на объёме или параллели: адрес канала мог попасть в заморозку ТСПУ."""
        return self.status == "degraded"


class Core(Protocol):
    def wait_ready(self, port: int, timeout: float) -> bool: ...
    def log_tail(self) -> str: ...
    def stop(self) -> None: ...


class Exec(Protocol):
    def start(self, core: str, config: dict) -> Core: ...
    def curl(self, args: list[str], timeout: float, stdin: str = "") -> tuple[int, str, str, float]: ...
    def version(self, core: str) -> str: ...
    def sleep(self, seconds: float) -> None: ...


def classify(reply: Stage, volume: Stage | None, parallel: Stage | None) -> tuple[str, str]:
    if not reply.ok:
        if reply.issue == "service":
            return "skipped", "reply"
        return "fail", "reply"
    if volume is not None and not volume.ok:
        return "skipped" if volume.issue == "service" else "degraded", "volume"
    if parallel is not None and not parallel.ok:
        return "skipped" if parallel.issue == "service" else "degraded", "parallel"
    return "ok", ""


def _int(text: str) -> int:
    try:
        return int(float(text))
    except (ValueError, OverflowError):
        return 0


def reply_stage(ex: Exec, proxy_conf: str, probe: Probe) -> Stage:
    rc, out, err, secs = ex.curl(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "15",
                                  probe.reply_url], 20, proxy_conf)
    code = out.strip()
    ok = rc == 0 and code in ("200", "204")
    issue = "service" if rc == 0 and _int(code) >= 300 else ""
    return Stage(ok, secs, "" if ok else f"curl rc={rc}, HTTP {code or '—'}: {err.strip()}", issue)


def volume_stage(ex: Exec, proxy_conf: str, probe: Probe) -> Stage:
    timeout = max(20, probe.volume_bytes // 32768)
    rc, out, err, secs = ex.curl(["-sS", "-o", "/dev/null", "-w", "%{http_code} %{size_download}", "--max-time", str(timeout),
                                  probe.volume_url], timeout + 5, proxy_conf)
    code, _, size = out.strip().partition(" ")
    got = _int(size)
    ok = rc == 0 and code in ("200", "206") and got >= probe.volume_bytes
    issue = "service" if _int(code) >= 300 else ""
    return Stage(ok, secs, "" if ok else
                 f"HTTP {code or '—'}, получено {got} из {probe.volume_bytes} байт, curl rc={rc}: {err.strip()}",
                 issue)


def parallel_stage(ex: Exec, proxy_conf: str, probe: Probe) -> Stage:
    n = probe.parallel_n
    timeout = max(20, n * probe.parallel_bytes // 131072)
    # --http1.1: иначе curl уложит все запросы в одно HTTP/2-соединение, а нужно n отдельных TLS
    args = ["-sS", "--http1.1", "--parallel", "--parallel-immediate", "--parallel-max", str(n),
            "--max-time", str(timeout), "-w", "%{http_code} %{size_download}\\n"]
    for _ in range(n):
        args += ["-o", "/dev/null", probe.parallel_url]
    rc, out, err, secs = ex.curl(args, timeout + 10, proxy_conf)
    replies = [line.split() for line in out.splitlines() if line.strip()]
    sizes = [(r[0], _int(r[1])) if len(r) == 2 else ("—", 0) for r in replies]
    short = [(code, size) for code, size in sizes if code not in ("200", "206") or size < probe.parallel_bytes]
    good = len(replies) - len(short)
    ok = rc == 0 and good == n
    # код короткого ответа отличает отказ сайта (429, 403) от обрыва в пути (000 — ответа не было)
    shorts = "; ".join(f"HTTP {code}, {size} байт" for code, size in short)
    return Stage(ok, secs, "" if ok else f"полностью пришло {good} из {n} параллельных ответов"
                 f"{f' (ошибки: {shorts})' if shorts else ''}, curl rc={rc}: {err.strip()}",
                 "service" if len(replies) == n and short and all(_int(code) >= 300 for code, _ in short) else "")


def run_cell(ex: Exec, probe: Probe, client: Client, spec: LinkSpec, kind: str, address: str) -> CellResult:
    params = spec.shown(IGNORED[client.core])
    version = ex.version(client.core)
    if not supports(client, spec):
        return CellResult("unsupported", params=params, core_version=version)
    user, password = secrets.token_hex(6), secrets.token_hex(12)  # сокет ядра может быть доступен локальным клиентам
    def diagnostic(text):
        from .proxy import HTTP_KINDS, http_proxy
        secret = http_proxy(kind, address).password if kind in HTTP_KINDS else ""
        return redact(text, password, spec.uuid, address, secret)

    try:
        core, port = ready_core(ex, client.core, lambda p: build_config(client, spec, kind, address, p, user, password))
    except CoreNotReady as e:
        return CellResult("fail", "core", detail=diagnostic(e), params=params, core_version=version)
    except OSError as e:
        return CellResult("fail", "core", detail=f"ядро не запустилось: {diagnostic(e)}", params=params, core_version=version)
    try:
        proxy = curl_config({"proxy": f"socks5h://{user}:{password}@127.0.0.1:{port}"})   # пароль — не в argv
        reply = reply_stage(ex, proxy, probe)
        if not reply.ok:
            ex.sleep(probe.reply_retry_delay)
            reply = reply_stage(ex, proxy, probe)
        volume = volume_stage(ex, proxy, probe) if reply.ok else None
        parallel = parallel_stage(ex, proxy, probe) if volume is not None and volume.ok else None
        status, stage = classify(reply, volume, parallel)
        stages = {"reply": reply, "volume": volume, "parallel": parallel}
        timings = {k: round(v.seconds, 2) for k, v in stages.items() if v is not None}
        detail = f"{stages[stage].detail}\n{core.log_tail()}".strip() if stage else ""
        return CellResult(status, stage, timings, diagnostic(detail), params, version)
    finally:
        core.stop()
