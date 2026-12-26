import os
from pathlib import Path
import io
import subprocess

import pytest

from subs.checks import proc


class FakePopen:

    def __init__(self, args, **kw):
        self.calls.append((args, kw))

    def poll(self):
        return 0


def test_singbox_runs_with_calibrated_godebug_xray_untouched(monkeypatch):
    monkeypatch.setattr(FakePopen, "calls", [], raising=False)
    monkeypatch.setattr(proc.subprocess, "Popen", FakePopen)
    ex = proc.SubprocessExec({"sing-box": Path("/x/sing-box-1.12.19"), "xray": Path("/x/xray-26.7.28")})
    ex.start("sing-box", {}).stop()
    ex.start("xray", {}).stop()
    (_, sb), (_, xr) = FakePopen.calls[-2:]
    assert sb["env"]["GODEBUG"] == "tlsmlkem=1,cpu.aes=off"     # калибровка 2026-10-02: так шлёт NekoBox
    assert "GODEBUG" not in xr["env"]
    assert sb["env"]["PATH"] == os.environ["PATH"]


def test_curl_config_quotes_and_goes_to_stdin(monkeypatch):
    conf = proc.curl_config({"url": 'https://x/a"b\\c', "user-agent": "UA\nproxy = evil"})
    assert conf == 'url = "https://x/a\\"b\\\\c"\nuser-agent = "UA\\nproxy = evil"\n'   # перевод строки не рвёт строку
    seen = []

    class Run:
        returncode = 0

        def __init__(self, cmd, **kwargs):
            seen.append((cmd, kwargs))
            self.stdin, self.stdout, self.stderr = io.BytesIO(), io.BytesIO(b"\xffok"), io.BytesIO()

        def wait(self, timeout=None):
            if timeout == 1:
                raise subprocess.TimeoutExpired("curl", timeout)

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            pass

    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.example.org")
    monkeypatch.setattr(proc.subprocess, "Popen", Run)
    monkeypatch.setattr(proc.shutil, "which", lambda name: "/opt/tools/" + name)
    monkeypatch.setattr(proc, "terminate", lambda *a, **k: None)
    ex = proc.SubprocessExec({})
    assert ex.curl(["-sS"], 5, conf)[1] == "�ok"
    assert seen[0][0] == ["/opt/tools/curl", "-q", "-K", "-", "-sS"]
    assert not any("PROXY" in key.upper() for key in seen[0][1]["env"])
    assert ex.curl([], 1)[0] == 28
    assert ex.curl([], 5, max_bytes=1)[0] == 63
    monkeypatch.setattr(proc.shutil, "which", lambda name: None)
    with pytest.raises(FileNotFoundError, match="curl.*PATH"):
        ex.curl([], 5)
