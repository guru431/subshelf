from subs.checks.cores import BY_CLIENT
from subs.checks.parse import parse_vless
from subs.checks import proc
from subs.checks.runner import Stage, classify, parallel_stage, run_cell
from subs.checks.settings import Probe
from subs.links import build_link, remark
from subs.model import Endpoint

PROBE = Probe("https://r.example/204", "https://d.example/?bytes=131072", 131072,
              "https://d.example/?bytes=32768", 32768, 6)
U = "0b9e7c1e-1111-4222-8333-944455556666"


def spec(transport, **kw):
    return parse_vless(build_link("es02.nodes.example.org", Endpoint(transport, 1, **kw), U,
                                  remark("es02", "EE", transport)).replace("&fp=firefox", ""))


class FakeCore:
    def __init__(self, ready=True):
        self.ready, self.stopped = ready, False

    def wait_ready(self, port, timeout):
        return self.ready

    def log_tail(self):
        return "журнал ядра"

    def stop(self):
        self.stopped = True


def test_core_retries_with_a_different_port_on_bind_collision(monkeypatch):
    busy, ready = FakeCore(False), FakeCore()
    busy.log_tail = lambda: "listen: address already in use"
    ports = iter([15001, 15002])
    monkeypatch.setattr(proc, "_free_port", lambda: next(ports))
    started = []

    class Exec:
        def start(self, core, port):
            started.append(port)
            return ready if busy.stopped else busy

    assert proc.ready_core(Exec(), "xray", lambda port: port) == (ready, 15002)
    assert started == [15001, 15002] and busy.stopped


class FakeExec:
    def __init__(self, replies=("204",), volume=131072, parallel=(32768,) * 6, ready=True, start_error=None):
        self.replies, self.volume, self.parallel = list(replies), volume, parallel
        self.core, self.start_error = FakeCore(ready), start_error
        self.started, self.calls, self.stdins, self.slept = [], [], [], []

    def start(self, core, config):
        if self.start_error:
            raise self.start_error
        self.started.append((core, config))
        return self.core

    def curl(self, args, timeout, stdin=""):
        self.calls.append(args)
        self.stdins.append(stdin)
        if "--parallel" in args:   # элемент — размер (HTTP 200) или «код размер»
            return 0, "".join(f"{n if isinstance(n, str) else f'200 {n}'}\n" for n in self.parallel), "", 1.5
        if "%{http_code}" in args:
            code = self.replies.pop(0) if len(self.replies) > 1 else self.replies[0]
            ok = code in ("200", "204")
            return (0 if ok else 28), code, "" if ok else "Operation timed out", 0.3
        return (0 if self.volume >= 131072 else 18), f"200 {self.volume}", "", 0.8

    def version(self, core):
        return f"{core}-test"

    def sleep(self, seconds):
        self.slept.append(seconds)


def test_classify():
    ok, bad = Stage(True), Stage(False)
    assert classify(bad, None, None) == ("fail", "reply")
    assert classify(ok, bad, None) == ("degraded", "volume")
    assert classify(ok, ok, bad) == ("degraded", "parallel")
    assert classify(ok, ok, ok) == ("ok", "")


def test_parallel_stage_does_not_count_a_bare_http_code_as_bytes():
    probe = Probe("https://r.example", "https://d.example", 100, "https://d.example", 100, 2)
    result = parallel_stage(FakeExec(parallel=(100, "200")), "", probe)
    assert not result.ok
    assert "пришло 1 из 2" in result.detail


def test_all_stages_pass():
    ex = FakeExec()
    r = run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage) == ("ok", "") and set(r.timings) == {"reply", "volume", "parallel"}
    assert r.core_version == "xray-test" and r.params["fp"] == "" and ex.core.stopped


def test_socks_inbound_password_matches_curl_proxy():
    ex = FakeExec()
    run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    acc = ex.started[0][1]["inbounds"][0]["settings"]["accounts"][0]
    assert ex.stdins[0].startswith(f'proxy = "socks5h://{acc["user"]}:{acc["pass"]}@127.0.0.1:')
    assert len(acc["pass"]) == 24


def test_core_password_never_in_curl_argv():
    # пароль входа ядра — только в конфиге на stdin: argv curl виден всем через /proc/*/cmdline
    ex = FakeExec()
    run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    password = ex.started[0][1]["inbounds"][0]["settings"]["accounts"][0]["pass"]
    assert len(ex.calls) == 3 and all(password in s for s in ex.stdins)
    assert not any(password in a for args in ex.calls for a in args)
    assert not any("--proxy" in args for args in ex.calls)


def test_result_params_flag_what_the_core_does_not_apply():
    s = parse_vless(build_link("es02.nodes.example.org", Endpoint("tcp-tls", 1), U, remark("es02", "EE", "tcp-tls"))
                    .replace("?type=", "?pqv=X&newthing=1&type=", 1))
    r = run_cell(FakeExec(), PROBE, BY_CLIENT["happ"], s, "direct", "")
    assert r.params["unknown"] == "newthing" and r.params["ignored"] == "pqv"


def test_reply_retried_once_after_pause():
    ex = FakeExec(replies=("000", "204"))
    assert run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "").status == "ok"
    assert ex.slept == [30.0]


def test_reply_failing_twice_is_fail_with_log():
    ex = FakeExec(replies=("000",))
    r = run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage) == ("fail", "reply") and "журнал ядра" in r.detail and ex.core.stopped


def test_short_volume_is_freeze_and_parallel_skipped():
    ex = FakeExec(volume=16384)
    r = run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage, r.frozen, r.bad) == ("degraded", "volume", True, True)
    assert not any("--parallel" in c for c in ex.calls) and "16384" in r.detail


def test_parallel_partial_is_degraded():
    ex = FakeExec(parallel=(32768,) * 5 + (1200,))
    r = run_cell(ex, PROBE, BY_CLIENT["nekobox"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage) == ("degraded", "parallel") and "5 из 6" in r.detail
    call = next(c for c in ex.calls if "--parallel" in c)
    assert "--http1.1" in call and "--parallel-immediate" in call and call.count("-o") == 6


def test_parallel_short_reply_shows_http_code():
    # rc=0 и короткий ответ (2026-10-02, him → ru01): без кода не отличить отказ сайта от обрыва в пути
    r = run_cell(FakeExec(parallel=(32768,) * 5 + ("429 0",)), PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage) == ("skipped", "parallel") and "HTTP 429, 0 байт" in r.detail


def test_nekobox_xhttp_is_unsupported_without_starting_core():
    ex = FakeExec()
    r = run_cell(ex, PROBE, BY_CLIENT["nekobox"], spec("xhttp-tls", path="/x"), "direct", "")
    assert r.status == "unsupported" and ex.started == [] and ex.calls == []


def test_core_not_ready_is_core_failure():
    ex = FakeExec(ready=False)
    r = run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage, r.detail) == ("fail", "core", "журнал ядра") and ex.core.stopped


def test_missing_core_binary_is_a_cell_failure():
    ex = FakeExec(start_error=FileNotFoundError(2, "No such file", "/var/lib/subshelf/data/cores/xray-9.9"))
    r = run_cell(ex, PROBE, BY_CLIENT["happ"], spec("tcp-tls"), "direct", "")
    assert (r.status, r.stage) == ("fail", "core") and "ядро не запустилось" in r.detail
