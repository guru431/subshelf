"""Запуск клиентского ядра и curl. Всё, что трогает процессы, — здесь; логика — в runner."""
from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import signal
import time
from pathlib import Path

from .cores import CORE_ENV
from ..diagnostics import redact

_START_LOCK = threading.Lock()


def child_env():
    return {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "SSL_CERT_FILE", "SSL_CERT_DIR", "TZ", "SystemRoot") if k in os.environ}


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
    with _START_LOCK:
        return _start_ready(ex, core_name, build)


def _start_ready(ex, core_name, build):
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
        with (self.workdir / "core.log").open("rb") as stream:
            stream.seek(max(0, stream.seek(0, os.SEEK_END) - limit))
            return redact(stream.read(limit).decode("utf-8", "replace").strip())

    def stop(self) -> None:
        try:
            if self.proc.poll() is None:
                terminate(self.proc)
                try:
                    self.proc.wait(3)
                except subprocess.TimeoutExpired:
                    terminate(self.proc, force=True)
                    self.proc.wait(3)
        finally:
            if hasattr(self, "registry"):
                self.registry.discard(self.proc)
            self._log.close()
            shutil.rmtree(self.workdir, ignore_errors=True)


def terminate(process, force=False):
    try:
        if os.name == "posix":
            os.killpg(process.pid, signal.SIGKILL if force else signal.SIGTERM)
        elif force:
            process.kill()
        else:
            process.terminate()
    except ProcessLookupError:
        pass


class SubprocessExec:
    def __init__(self, binaries: dict[str, Path]):
        self.binaries = binaries
        self.processes = set()
        self.stopping = threading.Event()

    def shutdown(self):
        self.stopping.set()
        for proc in self.processes.copy():
            if proc.poll() is None:
                terminate(proc, force=True)

    def start(self, core: str, config: dict) -> CoreProcess:
        workdir = Path(tempfile.mkdtemp(prefix="subs-check-"))  # 0700: в конфиге UUID и пароль входа
        cfg = workdir / "config.json"
        log = None
        try:
            cfg.write_text(json.dumps(config), encoding="utf-8")
            log = open(workdir / "core.log", "wb")
            proc = subprocess.Popen([str(self.binaries[core]), "run", "-c", str(cfg)], stdout=log,
                                    stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, start_new_session=True,
                                    env={**child_env(), **CORE_ENV.get(core, {})})
            self.processes.add(proc)
            process = CoreProcess(proc, workdir, log)
            process.registry = self.processes
            return process
        except BaseException:
            if log:
                log.close()
            shutil.rmtree(workdir, ignore_errors=True)
            raise

    def curl(self, args, timeout, stdin="", *, max_bytes=8 << 20):
        start = time.monotonic()
        executable = shutil.which("curl")
        if not executable:
            raise FileNotFoundError("Не найден curl в PATH")
        command = [executable, "-q", *(["-K", "-"] if stdin else []), *args]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              start_new_session=True, env=child_env()) as process:
            self.processes.add(process)
            exceeded = threading.Event()

            def read(pipe, output, limit):
                while block := pipe.read(65536):
                    if len(output) + len(block) > limit:
                        exceeded.set()
                        terminate(process, force=True)
                        break
                    output.extend(block)

            output, errors = bytearray(), bytearray()
            threads = [threading.Thread(target=read, args=spec, daemon=True) for spec in
                       ((process.stdout, output, max_bytes), (process.stderr, errors, 65536))]
            for thread in threads:
                thread.start()
            try:
                try:
                    process.stdin.write(stdin.encode())
                    process.stdin.close()
                except BrokenPipeError:
                    pass
                process.wait(timeout)
            except subprocess.TimeoutExpired:
                terminate(process, force=True)
                process.wait()
                return 28, "", f"curl не уложился в {timeout:.0f} с", time.monotonic() - start
            finally:
                self.processes.discard(process)
                for thread in threads:
                    thread.join()
            if exceeded.is_set():
                return 63, "", "Превышен размер ответа", time.monotonic() - start
            err = errors.decode("utf-8", "replace")
            return process.returncode, output.decode("utf-8", "replace"), redact(err), time.monotonic() - start

    def version(self, core: str) -> str:
        return self.binaries[core].name

    def sleep(self, seconds: float) -> None:
        time.sleep(seconds)
