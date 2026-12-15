"""Одна ячейка: ядро на свободном порту → стадии через curl → итог."""
from __future__ import annotations

import secrets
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
        return "fail", "reply"
    if volume is not None and not volume.ok:
        return "degraded", "volume"
    if parallel is not None and not parallel.ok:
        return "degraded", "parallel"
    return "ok", ""


def _int(text: str) -> int:
    try:
        return int(float(text))
    except ValueError:
        return 0


def reply_stage(ex: Exec, proxy_conf: str, probe: Probe) -> Stage:
    rc, out, err, secs = ex.curl(["-sS", "-o", "/dev/null", "-w", "%{http_code}", "--max-time", "15",
                                  probe.reply_url], 20, proxy_conf)
    code = out.strip()
    ok = rc == 0 and code in ("200", "204")
    return Stage(ok, secs, "" if ok else f"curl rc={rc}, HTTP {code or '—'}: {err.strip()}")


def volume_stage(ex: Exec, proxy_conf: str, probe: Probe) -> Stage:
    rc, out, err, secs = ex.curl(["-sS", "-o", "/dev/null", "-w", "%{size_download}", "--max-time", "20",
                                  probe.volume_url], 25, proxy_conf)
    got = _int(out.strip())
    ok = rc == 0 and got >= probe.volume_bytes
    return Stage(ok, secs, "" if ok else f"получено {got} из {probe.volume_bytes} байт, curl rc={rc}: {err.strip()}")


def parallel_stage(ex: Exec, proxy_conf: str, probe: Probe) -> Stage:
    n = probe.parallel_n
    # --http1.1: иначе curl уложит все запросы в одно HTTP/2-соединение, а нужно n отдельных TLS
    args = ["-sS", "--http1.1", "--parallel", "--parallel-immediate", "--parallel-max", str(n),
            "--max-time", "20", "-w", "%{http_code} %{size_download}\\n"]
    for _ in range(n):
        args += ["-o", "/dev/null", probe.parallel_url]
    rc, out, err, secs = ex.curl(args, 30, proxy_conf)
    replies = [line.split() for line in out.splitlines() if line.strip()]
    sizes = [(r[0], _int(r[1])) if len(r) == 2 else ("—", 0) for r in replies]
    short = [(code, size) for code, size in sizes if size < probe.parallel_bytes]
    good = len(replies) - len(short)
    ok = rc == 0 and good == n
    # код короткого ответа отличает отказ сайта (429, 403) от обрыва в пути (000 — ответа не было)
    shorts = "; ".join(f"HTTP {code}, {size} байт" for code, size in short)
    return Stage(ok, secs, "" if ok else f"полностью пришло {good} из {n} параллельных ответов"
                                         f"{f' (короткие: {shorts})' if shorts else ''}, curl rc={rc}: {err.strip()}")


def run_cell(ex: Exec, probe: Probe, client: Client, spec: LinkSpec, kind: str, address: str) -> CellResult:
    params = spec.shown(IGNORED[client.core])
    version = ex.version(client.core)
    if not supports(client, spec):
        return CellResult("unsupported", params=params, core_version=version)
    user, password = secrets.token_hex(6), secrets.token_hex(12)  # сокет ядра может быть доступен локальным клиентам
    try:
        core, port = ready_core(ex, client.core, lambda p: build_config(client, spec, kind, address, p, user, password))
    except CoreNotReady as e:
        return CellResult("fail", "core", detail=str(e), params=params, core_version=version)
    except OSError as e:
        return CellResult("fail", "core", detail=f"ядро не запустилось: {e}", params=params, core_version=version)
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
        return CellResult(status, stage, timings, detail, params, version)
    finally:
        core.stop()
