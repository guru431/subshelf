import os
from pathlib import Path
from types import SimpleNamespace

from subs.checks import proc


class FakePopen:
    calls: list = []

    def __init__(self, args, **kw):
        FakePopen.calls.append((args, kw))

    def poll(self):
        return 0


def test_singbox_runs_with_calibrated_godebug_xray_untouched(monkeypatch):
    monkeypatch.setattr(proc.subprocess, "Popen", FakePopen)
    ex = proc.SubprocessExec({"sing-box": Path("/x/sing-box-1.12.19"), "xray": Path("/x/xray-26.7.28")})
    ex.start("sing-box", {}).stop()
    ex.start("xray", {}).stop()
    (_, sb), (_, xr) = FakePopen.calls[-2:]
    assert sb["env"]["GODEBUG"] == "tlsmlkem=1,cpu.aes=off"     # калибровка 2026-10-02: так шлёт NekoBox
    assert xr["env"].get("GODEBUG") == os.environ.get("GODEBUG")
    assert sb["env"]["PATH"] == os.environ["PATH"]


def test_curl_config_quotes_and_goes_to_stdin(monkeypatch):
    conf = proc.curl_config({"url": 'https://x/a"b\\c', "user-agent": "UA\nproxy = evil"})
    assert conf == 'url = "https://x/a\\"b\\\\c"\nuser-agent = "UA\\nproxy = evil"\n'   # перевод строки не рвёт строку
    seen = []
    monkeypatch.setattr(proc.subprocess, "run",
                        lambda cmd, **kw: seen.append((cmd, kw)) or SimpleNamespace(returncode=0, stdout="", stderr=""))
    ex = proc.SubprocessExec({})
    ex.curl(["-sS"], 5, conf)
    ex.curl(["-sS", "https://y"], 5)
    assert seen[0][0] == ["curl", "-K", "-", "-sS"] and seen[0][1]["input"] == conf
    assert seen[1][0] == ["curl", "-sS", "https://y"] and seen[1][1]["input"] == ""
