"""Запуск клиентского ядра и curl. Всё, что трогает процессы, — здесь; логика — в runner."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from .cores import CORE_ENV


def curl_config(opts: dict[str, str]) -> str:
    """Опции для `curl -K -`, чтобы токен подписки и пароль ядра передавались через stdin."""
    def quote(v: str) -> str:
        return v.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r")
    return "".join(f'{k} = "{quote(v)}"\n' for k, v in opts.items())


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def ready_core(ex, core_name: str, build):
    """Запустить ядро, повторив привязку при занятости выбранного порта."""
    for attempt in range(3):
        port = _free_port()
        core = ex.start(core_name, build(port))
        ready = False
        try:
            ready = core.wait_ready(port, 5.0)
            if ready:
                return core, port
            detail = core.log_tail()
        finally:
            if not ready:
                core.stop()
        if attempt == 2 or "address already in use" not in detail.lower():
            raise CoreNotReady(detail)


class CoreNotReady(RuntimeError):
    pass


class CoreProcess:
    def __init__(self, proc: subprocess.Popen, workdir: Path, log):
        self.proc, self.workdir, self._log = proc, workdir, log

    def wait_ready(self, port: int, timeout: float) -> bool:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                return False
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                    return self.proc.poll() is None
            except OSError:
                time.sleep(0.1)
        return False

    def log_tail(self, limit: int = 1500) -> str:
        self._log.flush()
        data = (self.workdir / "core.log").read_bytes()[-limit:]
        return data.decode("utf-8", "replace").strip()

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(3)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(3)
        self._log.close()
        shutil.rmtree(self.workdir, ignore_errors=True)


class SubprocessExec:
    def __init__(self, binaries: dict[str, Path]):
        self.binaries = binaries

    def start(self, core: str, config: dict) -> CoreProcess:
        workdir = Path(tempfile.mkdtemp(prefix="subs-check-"))  # 0700: в конфиге UUID и пароль входа
        cfg = workdir / "config.json"
        cfg.write_text(json.dumps(config), encoding="utf-8")
        log = open(workdir / "core.log", "wb")
        try:
            proc = subprocess.Popen([str(self.binaries[core]), "run", "-c", str(cfg)], stdout=log,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True,
                                    env={**os.environ, **CORE_ENV.get(core, {})})
        except OSError:
            log.close()
            shutil.rmtree(workdir, ignore_errors=True)
            raise
        return CoreProcess(proc, workdir, log)

    def curl(self, args: list[str], timeout: float, stdin: str = "") -> tuple[int, str, str, float]:
        """stdin — конфиг curl (`curl_config`): то, что нельзя показывать в /proc/*/cmdline."""
        t0 = time.monotonic()
        try:
            r = subprocess.run(["curl", *(["-K", "-"] if stdin else []), *args], capture_output=True, text=True,
                               timeout=timeout, input=stdin)
            return r.returncode, r.stdout, r.stderr, time.monotonic() - t0
        except subprocess.TimeoutExpired:
            return 28, "", f"curl не уложился в {timeout:.0f} с", time.monotonic() - t0

    def version(self, core: str) -> str:
        return self.binaries[core].name

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)
