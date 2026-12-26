import base64
from contextlib import closing
from datetime import datetime, timedelta
import json
import sqlite3
from shutil import copyfile
from types import SimpleNamespace

import pytest

from subs import db as sdb
from subs.checks import db as cdb
from subs.checks import jobs
from subs.checks import names as nm
from subs.checks import reach
from subs.checks.names import NameResult
from subs.checks.parse import identify, parse_vless, split_subscription
from subs.checks.runner import CellResult, Stage
from subs.checks.worker import COOLDOWN, MAX_CHANNELS, Worker
from subs.links import build_link, remark
from subs.model import Endpoint

T0 = "2026-10-01T12:00:00"
U = "0b9e7c1e-1111-4222-8333-944455556666"
TRS = ["tcp-tls", "tcp-reality", "xhttp-reality", "ws"]   # в порядке TRANSPORTS — в нём идут ячейки
DOMAINS = {"pl01.nodes.example.org": "pl01", "uk01.nodes.example.org": "uk01"}


def body(servers):
    lines = [build_link(f"{s}.nodes.example.org", Endpoint(t, 1, sni="tcp.example.org", sid="1", pbk="P", path="/p"), U,
                        remark(s, "PL", t)) for s in servers for t in TRS]
    return base64.b64encode("\n".join(lines).encode()).decode()


class Ex:
    """curl исполнителя: выход канала и файл подписки. Стадии ячеек идут через подставной runner."""
    def __init__(self, sub=None, egress=None):
        self.sub = sub
        self.egress = egress or {"direct": ("198.51.100.17", "AS64498 NCNet"),
                                 "socks": ("198.51.100.151", "AS64496 MTS PJSC")}

    def curl(self, args, timeout, stdin=""):
        kind = "socks" if "--proxy" in args else "bind" if "--interface" in args else "direct"
        url = args[-1] + stdin
        if "ipinfo" in url and kind in self.egress:
            ip, org = self.egress[kind]
            return 0, json.dumps({"ip": ip, "org": org}), "", 0.1
        if "subscriptions.example.org" in url and self.sub:
            return 0, self.sub, "", 0.2
        return 22, "", "HTTP 503", 0.1

    def version(self, core):
        return f"{core}-t"


class Runner:
    def __init__(self, results=None):
        self.results, self.calls = results or {}, []

    def __call__(self, ex, probe, client, spec, kind, address):
        server, transport = identify(spec, DOMAINS)
        self.calls.append((server, transport, client.key, kind, address))
        return self.results.get((server, transport, client.key), CellResult("ok", params=spec.shown()))


@pytest.fixture
def env(tmp_path, sqlite_templates, documentation_egress):
    registry, checks = sqlite_templates
    spath, cpath = tmp_path / "s.sqlite", tmp_path / "c.sqlite"
    copyfile(registry, spath)
    copyfile(checks, cpath)
    with closing(sdb.connect(spath)) as s, closing(cdb.connect(cpath)) as c:
        for i, n in enumerate(["pl01", "uk01"]):
            sdb.upsert_server(s, sdb.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                            domain=f"{n}.nodes.example.org", country="PL", position=i))
        sdb.create_group(s, "my", "_My", ["pl01", "uk01"], TRS, "", T0)
        sdb.set_setting(s, "check_mail_to", "operator@example.org")
        cdb.seed_channels(c, [
            cdb.Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired"),
            cdb.Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile", position=1),
        ])
    opened = []

    def opener(connect, path):
        def open_():
            opened.append(connect(path))
            return opened[-1]
        return open_
    # соединения, открытые тестом, закрываются здесь, а не сборщиком мусора: pytest -W error падал на ResourceWarning
    yield SimpleNamespace(s=spath, c=cpath, status=tmp_path / "status",
                          checks=opener(cdb.connect, cpath), subs=opener(sdb.connect, spath))
    for conn in opened:
        conn.close()


def enqueue(env, **scope):
    c, s = cdb.connect(env.c), sdb.connect(env.s)
    try:
        return jobs.enqueue(c, s, "manual", "тест", T0, **scope)
    finally:
        c.close()
        s.close()


def make(env, ex, runner, probe=None, sleeps=None, letters=None, started=None, now=None, **extra):
    clock = {"t": 0.0}

    def sleep(seconds):
        if sleeps is not None:
            sleeps.append(seconds)
        clock["t"] += seconds

    def start_thread(fn):
        started.append(fn)
        return SimpleNamespace(is_alive=lambda: True)

    return Worker(lambda: cdb.connect(env.c), lambda: sdb.connect(env.s), ex, "https://subscriptions.example.org", env.status,
                  now or (lambda: T0), clock=lambda: clock["t"], sleep=sleep,
                  send=lambda *a: letters.append(a) if letters is not None else None,
                  start_thread=start_thread if started is not None else None,
                  net_probe=probe or (lambda kind, address, host, port: Stage(True, 0.1)),
                  cell_runner=runner, **extra)


def test_worker_recovers_queue_before_retrying_ticks(env, monkeypatch, caplog):
    calls, sleeps = [], []
    worker = make(env, Ex(), Runner(), sleeps=sleeps)
    original = cdb.requeue_running

    def requeue(conn):
        calls.append("requeue")
        if len(calls) == 1:
            raise sqlite3.DatabaseError("database disk image is malformed")
        original(conn)

    def tick():
        calls.append("tick")
        if calls.count("tick") == 1:
            raise sqlite3.OperationalError("database is locked")
        raise KeyboardInterrupt

    monkeypatch.setattr(cdb, "requeue_running", requeue)
    monkeypatch.setattr(worker, "tick", tick)
    with pytest.raises(KeyboardInterrupt):
        worker.run_forever()
    assert calls == ["requeue", "requeue", "tick", "tick"]
    assert sleeps == [4.0, 8.0]
    assert "database disk image is malformed" in caplog.text
    assert "database is locked" in caplog.text and "in tick" in caplog.text


def test_run_channel_checks_every_cell_in_order(env):
    enqueue(env, channels=["home"])
    runner = Runner()
    make(env, Ex(sub=body(["pl01", "uk01"])), runner).run_channel("home")
    c = env.checks()
    assert len(cdb.states(c)) == 16                      # 2 сервера × 4 транспорта × 2 клиента
    assert cdb.get_state(c, ("home", "nekobox", "pl01", "xhttp-reality"))["status"] == "unsupported"
    assert [x[:3] for x in runner.calls][:3] == [("pl01", "tcp-tls", "happ"), ("pl01", "tcp-tls", "nekobox"),
                                                 ("pl01", "tcp-reality", "happ")]
    assert len(runner.calls) == 14                       # xhttp у NekoBox не запускается
    assert cdb.channels_with_work(c) == [] and (env.status / "checks-wired.stamp").exists()
    run = cdb.last_channel_runs(c)["home"]
    assert run["egress_ok"] == 1 and json.loads(run["subs"]) == {"happ": "ok", "nekobox": "ok"}


def test_socks_channel_passes_route_to_runner_and_probe(env):
    enqueue(env, channels=["mts"], servers=["pl01"], clients=["happ"])
    probes, runner = [], Runner()
    make(env, Ex(sub=body(["pl01", "uk01"])), runner,
         probe=lambda *a: probes.append(a) or Stage(True, 0.1)).run_channel("mts")
    assert {x[3:] for x in runner.calls} == {("socks", "192.0.2.20:43132")}
    assert len(probes) == 4 and all(p[:2] == ("socks", "192.0.2.20:43132") for p in probes)


def at(minutes: float) -> str:
    return (datetime.fromisoformat(T0) + timedelta(minutes=minutes)).isoformat(timespec="seconds")


def test_freeze_defers_rest_of_server_without_blocking_channel(env):
    enqueue(env, channels=["home"], clients=["happ"])
    runner = Runner({("pl01", TRS[0], "happ"): CellResult("degraded", "volume")})
    sleeps, clock = [], {"now": T0}
    w = make(env, Ex(sub=body(["pl01", "uk01"])), runner, sleeps=sleeps, now=lambda: clock["now"])
    w.run_channel("home")
    order = [(s, t) for s, t, *_ in runner.calls]
    assert order == [("pl01", TRS[0]), *[("uk01", t) for t in TRS]]   # остаток pl01 — после паузы
    assert sleeps == []                                   # канал не стоит: пауза — в очереди, а не в потоке
    c = env.checks()
    assert cdb.channels_with_work(c, at(9)) == [] and cdb.channels_with_work(c, at(10)) == ["home"]
    clock["now"] = at(10)
    w.run_channel("home")
    assert [(s, t) for s, t, *_ in runner.calls[5:]] == [("pl01", t) for t in TRS[1:]]


def test_freeze_after_pause_defers_rest_again(env):
    # 2026-10-02: вторая заморозка (H tcp-tls) не давала паузы — следующие ячейки сервера мерились внутри блока
    enqueue(env, channels=["home"], clients=["happ"])
    runner = Runner({("pl01", TRS[0], "happ"): CellResult("degraded", "parallel"),
                     ("pl01", TRS[2], "happ"): CellResult("degraded", "parallel")})
    clock = {"now": T0}
    w = make(env, Ex(sub=body(["pl01", "uk01"])), runner, now=lambda: clock["now"])
    w.run_channel("home")
    clock["now"] = at(10)
    w.run_channel("home")
    assert [(s, t) for s, t, *_ in runner.calls[5:]] == [("pl01", TRS[1]), ("pl01", TRS[2])]
    clock["now"] = at(19)
    w.run_channel("home")
    assert len(runner.calls) == 7                         # ws — не раньше, чем через 10 минут после второй заморозки
    clock["now"] = at(20)
    w.run_channel("home")
    assert runner.calls[7][:2] == ("pl01", TRS[3])


def test_freeze_also_holds_other_queued_cells_of_that_server(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"], transports=["tcp-reality"])
    runner = Runner({("pl01", "tcp-reality", "happ"): CellResult("degraded", "parallel")})
    clock = {"now": T0}
    w = make(env, Ex(sub=body(["pl01", "uk01"])), runner, now=lambda: clock["now"])
    w.run_channel("home")
    c = env.checks()
    jobs.enqueue(c, env.subs(), "manual", "ещё", at(1), channels=["home"], clients=["happ"],
                 transports=["ws"])                       # pl01 ws и uk01 ws, поставленные после заморозки
    clock["now"] = at(1)
    w.run_channel("home")
    assert [(s, t) for s, t, *_ in runner.calls[1:]] == [("uk01", "ws")]    # pl01 ещё на паузе
    clock["now"] = at(10)
    w.run_channel("home")
    assert runner.calls[-1][:2] == ("pl01", "ws")


def test_lost_proxy_stops_current_server_and_rest_of_batch(env):
    _, total = enqueue(env, channels=["mts"])
    assert total > 2
    ex = Ex(body(["pl01", "uk01"]))
    calls = []

    def lost(*args):
        calls.append(args)
        ex.egress.clear()
        return Stage(False, 0.1, "proxy offline", "proxy")

    make(env, ex, Runner(), probe=lost).run_channel("mts")
    results = env.checks().execute("SELECT status,stage FROM results").fetchall()
    assert 0 < len(calls) <= 2 and len(results) == total
    assert {tuple(row) for row in results} == {("skipped", "channel")}


def test_wrong_egress_skips_channel(env):
    enqueue(env, channels=["mts"])
    runner = Runner()
    make(env, Ex(sub=body(["pl01"]), egress={"socks": ("198.51.100.17", "AS64498 NCNet")}), runner).run_channel("mts")
    c = env.checks()
    assert runner.calls == [] and cdb.states(c) == {}
    run = cdb.last_channel_runs(c)["mts"]
    assert run["egress_ok"] == 0 and "ожидался asn:AS64496" in run["detail"]
    assert cdb.channels_with_work(c) == []


def test_freeze_under_mark_does_not_pause_server(env):
    # 2026-10-02: TLS uk01 замерзает каждый раз — пауза на каждую ячейку растягивала uk01 на часы, очередь не пустела
    enqueue(env, channels=["home"], clients=["happ"])
    c = env.checks()
    cdb.add_mark(c, "mute", "", "uk01", "", "", "ТСПУ режет TLS uk01", T0)
    runner = Runner({("uk01", t, "happ"): CellResult("degraded", "volume") for t in ("tcp-tls", "ws")})
    make(env, Ex(sub=body(["pl01", "uk01"])), runner).run_channel("home")
    assert [(s, t) for s, t, *_ in runner.calls if s == "uk01"] == [("uk01", t) for t in TRS]   # без паузы
    assert cdb.channels_with_work(c, T0) == [] and c.execute("SELECT COUNT(*) FROM pauses").fetchone()[0] == 0


class FlakyEgress(Ex):
    """Первая самопроверка выхода не проходит (LTE переподключается), повтор — проходит."""
    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self.egress_calls = 0

    def curl(self, args, timeout, stdin=""):
        if "ipinfo" in args[-1] + stdin or "ip.sb" in args[-1] + stdin:
            self.egress_calls += 1
            if self.egress_calls <= 2:                    # оба адреса первой попытки
                return 28, "", "curl: (28) Connection timed out", 10.0
        return super().curl(args, timeout, stdin)


def test_egress_failure_is_retried_before_skipping_channel(env):
    # 2026-10-02 12:43: modem — ipinfo не ответил, ip.sb дал 403, и весь прогон (224 ячейки) ушёл в «канал неисправен»
    enqueue(env, channels=["mts"], servers=["pl01"], clients=["happ"])
    runner, sleeps = Runner(), []
    make(env, FlakyEgress(sub=body(["pl01"])), runner, sleeps=sleeps).run_channel("mts")
    c = env.checks()
    assert len(runner.calls) == 4 and sleeps == [30.0]
    assert cdb.last_channel_runs(c)["mts"]["egress_ok"] == 1


def test_subscription_unreachable_everywhere(env):
    enqueue(env, channels=["mts"], servers=["pl01"], clients=["happ"])
    runner = Runner()
    make(env, Ex(sub=None), runner).run_channel("mts")
    c = env.checks()
    st = cdb.get_state(c, ("mts", "happ", "pl01", "tcp-tls"))
    res = cdb.get_result(c, st["last_result"])
    assert (st["status"], res["stage"]) == ("fail", "download") and "HTTP 503" in res["detail"]
    assert runner.calls == []


def test_record_is_atomic_and_idempotent(env, monkeypatch):
    enqueue(env, channels=["home"], clients=["happ"], servers=["pl01"], transports=["ws"])
    worker = make(env, Ex(), Runner())
    c = env.checks()
    item, = cdb.take_cells(c, "home")
    failure = CellResult("fail", "reply")
    with monkeypatch.context() as patch:
        def crash(*args, **kwargs):
            raise RuntimeError("interrupted")

        patch.setattr(cdb, "finish_cell", crash)
        with pytest.raises(RuntimeError, match="interrupted"):
            worker._record(c, item, failure, [])
    assert not cdb.history(c, item.cell) and not cdb.transitions(c, item.cell)
    assert not cdb.get_state(c, item.cell)
    cdb.requeue_running(c)
    retry, = cdb.take_cells(c, "home")
    worker._record(c, retry, failure, [])
    worker._record(c, retry, failure, [])
    assert len(cdb.history(c, retry.cell)) == 1
    assert cdb.get_state(c, retry.cell)["fail_streak"] == 1


def test_changed_group_does_not_consume_previous_work_or_state(env):
    scope = dict(channels=["home"], clients=["happ"], servers=["pl01"], transports=["ws"])
    enqueue(env, **scope)
    c, s = env.checks(), env.subs()
    worker = make(env, Ex(sub=body(["pl01"])), Runner())
    worker.run_channel("home")
    cell = ("home", "happ", "pl01", "ws")
    assert cdb.states(c, jobs.versions(s))[cell]["status"] == "ok"
    enqueue(env, **scope)
    sdb.create_group(s, "other", "Other", ["pl01"], ["ws"], "", T0)
    sdb.set_setting(s, "check_group", "other")
    assert not cdb.states(c, jobs.versions(s))
    assert enqueue(env, **scope)[1] == 1
    cdb.set_channel(c, "home", alerts_on=1)
    make(env, Ex(), Runner()).run_channel("home")
    assert len(cdb.history(c, cell)) == 2 and not cdb.pending_notes(c)
    assert cdb.get_state(c, cell)["fail_streak"] == 1
    assert cdb.transitions(c, cell)[0]["old"] == "new"


def test_entirely_skipped_batch_preserves_worker_error_and_last_check(env):
    s, c = env.subs(), env.checks()
    enqueue(env, channels=["home"], clients=["happ"], servers=["pl01"], transports=["ws"])
    cdb.requeue_failed_channel(c, "home", T0, "offline")
    with s:
        s.execute("INSERT INTO publication_links VALUES ('my','pl01','ws','changed','changed')")
    make(env, Ex(), Runner()).run_channel("home")
    assert not cdb.channels_with_work(c) and not cdb.last_channel_runs(c)
    assert cdb.worker_errors(c)["home"]["detail"] == "offline"
    assert not (env.status / "checks-wired.stamp").exists()


def test_worker_rejects_stale_served_link_and_skips_superseded_job(env):
    s, c = env.subs(), env.checks()
    scope = dict(channels=["home"], clients=["happ"], servers=["pl01"], transports=["ws"])
    enqueue(env, **scope)
    with s:
        s.execute("INSERT INTO publication_links VALUES ('my','pl01','ws','changed','changed')")
    assert enqueue(env, **scope)[1] == 1
    runner = Runner()
    make(env, Ex(sub=body(["pl01"])), runner).run_channel("home")
    results = cdb.history(c, ("home", "happ", "pl01", "ws"))
    assert len(results) == 1 and results[0]["stage"] == "version"
    assert not runner.calls


def test_link_verification_uses_served_variant_for_each_user_agent(env, monkeypatch):
    s, c = env.subs(), env.checks()
    monkeypatch.setenv("SUBS_NB_UA", "neko|custom")
    sdb.set_setting(s, "check_ua_happ", "Custom/1")
    sdb.set_setting(s, "check_ua_nekobox", "Standard/1")
    subscription = body(["pl01"])
    spec = parse_vless(split_subscription(subscription)[0])
    assert identify(spec, DOMAINS) == ("pl01", "tcp-tls")
    with s:
        s.execute("INSERT INTO publication_links VALUES ('my','pl01','tcp-tls','other',?)",
                  (sdb.fingerprint(spec.key()),))
    enqueue(env, channels=["home"], servers=["pl01"], transports=["tcp-tls"])
    runner = Runner()
    worker = make(env, Ex(sub=subscription), runner)
    queries = []
    s.set_trace_callback(queries.append)
    worker._run_taken(c, s, cdb.get_channel(c, "home"), cdb.take_cells(c, "home", T0, claim=False))
    assert [call[2] for call in runner.calls] == ["happ"]
    assert cdb.history(c, ("home", "nekobox", "pl01", "tcp-tls"))[0]["stage"] == "version"
    assert len([q for q in queries if "nb_digest" in q]) == 1


def test_late_result_from_previous_route_is_history_only(env):
    enqueue(env, channels=["mts"], clients=["happ"], servers=["pl01"], transports=["ws"])
    c = env.checks()
    item, = cdb.take_cells(c, "mts")
    ch = cdb.get_channel(c, "mts")
    old = ch.generation
    ch.address = "192.0.2.100:1080"
    cdb.upsert_channel(c, ch)
    assert cdb.get_channel(c, "mts").generation != old
    cdb.save_channel_run(c, "mts", True, "", "", "", "", {}, T0, generation=old)
    make(env, Ex(), Runner())._record(c, item, CellResult("ok"), [])
    assert not cdb.states(c) and not cdb.last_channel_runs(c)
    assert len(cdb.history(c, item.cell)) == 1


def test_startup_digest_does_not_infer_mass_failure_from_bad_subset(env):
    c = env.checks()
    cdb.set_channel(c, "home", alerts_on=1)
    cdb.save_channel_run(c, "home", True, "", "", "", "", {}, T0)
    for server in ("aa", "bb", "cc", "dd"):
        for transport in TRS:
            cell = ("home", "happ", server, transport)
            status = "fail" if transport == "ws" else "ok"
            rid = cdb.save_result(c, None, "manual", cell, CellResult(status, "reply"), T0)
            cdb.put_state(c, cell, status=status, since=T0, last_at=T0, last_result=rid, fail_streak=2)
    make(env, Ex(), Runner())._initial_digest(c, T0)
    assert not cdb.get_channel(c, "home").mass
    assert [n.kind for n in cdb.pending_notes(c)] == ["cell"] * 4


def test_net_failure_skips_core_for_whole_server(env):
    enqueue(env, channels=["home"], servers=["uk01"], clients=["happ"])
    runner = Runner()
    make(env, Ex(sub=body(["pl01", "uk01"])), runner,
         probe=lambda *a: Stage(False, 8.0, "TCP до vtr.uk01.nodes.example.org:443 не проходит: timed out")).run_channel("home")
    c = env.checks()
    assert runner.calls == [] and {st["status"] for st in cdb.states(c).values()} == {"fail"}


def test_net_stage_needs_server_answer_not_socks_reply(env):
    # 2026-10-12, backup в зоне «белых списков»: проба «SOCKS ответил» была зелёной для 14 серверов из 14,
    # каждая ячейка шла дальше и падала на «ответе» через ~70 с — прогон канала на 4 часа
    w = Worker(env.checks, env.subs, Ex(), "https://subscriptions.example.org", env.status, lambda: T0)
    assert w.net_probe is reach.tls_probe


def test_tick_one_thread_per_channel_max_five(env):
    c = env.checks()
    for i in range(5):
        cdb.upsert_channel(c, cdb.Channel(f"x{i}", f"x{i}", "direct", "", "ip:192.0.2.1", "wired", position=10 + i))
    c.close()
    enqueue(env)                                          # работа на 7 каналах
    started = []
    w = make(env, Ex(sub=body(["pl01"])), Runner(), started=started)
    w.tick()
    assert len(started) == MAX_CHANNELS == 5
    w.tick()
    assert len(started) == 5                              # живые потоки не дублируются


def test_crash_in_cell_releases_cells(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"])

    def boom(*a):
        raise RuntimeError("bug")
    make(env, Ex(sub=body(["pl01"])), boom).run_channel("home")
    c = env.checks()
    cdb.close_finished_jobs(c, T0)
    assert cdb.active_jobs(c) == [] and cdb.channels_with_work(c) == []


def test_crash_in_one_cell_does_not_drop_the_rest(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"])

    class R(Runner):
        def __call__(self, ex, probe, client, spec, kind, address):
            if identify(spec, DOMAINS) == ("pl01", "tcp-tls"):
                raise RuntimeError("bug")
            return super().__call__(ex, probe, client, spec, kind, address)
    runner = R()
    make(env, Ex(sub=body(["pl01"])), runner).run_channel("home")
    c = env.checks()
    st = cdb.states(c)
    assert len(st) == 4 and st[("home", "happ", "pl01", "ws")]["status"] == "ok"
    bad = st[("home", "happ", "pl01", "tcp-tls")]
    res = cdb.get_result(c, bad["last_result"])
    assert (bad["status"], res["stage"]) == ("fail", "core") and "внутренняя ошибка: RuntimeError: bug" in res["detail"]
    assert cdb.channels_with_work(c) == []


def test_disabled_channel_drops_its_queue(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"])
    c = env.checks()
    cdb.set_channel(c, "home", enabled=0)
    runner = Runner()
    make(env, Ex(sub=body(["pl01"])), runner).run_channel("home")
    assert runner.calls == [] and cdb.channels_with_work(c) == [] and cdb.states(c) == {}


def test_idle_tick_sends_digest(env):
    c = env.checks()
    cdb.add_note(c, "cell", "mts", "ru01 TCP TLS (H): не работает", T0, "happ", "ru01", "tcp-tls")
    c.close()
    letters = []
    make(env, Ex(), Runner(), letters=letters).tick()
    assert len(letters) == 1 and letters[0][2] == "operator@example.org"


def test_digest_waits_for_idle_unless_note_is_old(env):
    c = env.checks()
    cdb.add_note(c, "cell", "mts", "свежая", T0, "happ", "ru01", "tcp-tls")
    c.close()
    enqueue(env, channels=["home"])
    letters, started = [], []
    w = make(env, Ex(sub=body(["pl01"])), Runner(), letters=letters, started=started)
    w.tick()
    assert len(started) == 1 and letters == []          # канал занят, запись свежая — ждём конца волны
    c = env.checks()
    cdb.add_note(c, "mass", "mts", "давняя", "2026-10-01T11:00:00")
    c.close()
    w.tick()
    assert len(letters) == 1                            # затяжной прогон не держит письмо дольше 30 минут


def test_finished_jobs_close_while_other_channel_busy(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"])
    make(env, Ex(sub=body(["pl01"])), Runner()).run_channel("home")
    enqueue(env, channels=["mts"])
    make(env, Ex(), Runner(), started=[]).tick()
    c = env.checks()
    assert len(cdb.active_jobs(c)) == 1                 # выполненное задание закрыто, хотя mts занят


def test_stamp_written_after_each_batch(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"])
    seen = []

    class R(Runner):
        def __call__(self, ex, probe, client, spec, kind, address):
            if not self.calls:                          # пока идёт первый пакет, cron ставит следующий
                enqueue(env, channels=["home"], servers=["uk01"], clients=["happ"])
            seen.append((env.status / "checks-wired.stamp").exists())
            return super().__call__(ex, probe, client, spec, kind, address)
    worker = make(env, Ex(sub=body(["pl01", "uk01"])), R())
    worker.run_channel("home")
    assert not any(seen)
    worker.run_channel("home")
    assert seen[0] is False and seen[-1] is True        # метка для Zabbix — после каждого пакета


def test_net_failure_is_retried_once_before_verdict(env):
    enqueue(env, channels=["mts"], servers=["pl01"], clients=["happ"])
    answers = [Stage(False, 8.0, "timed out"), Stage(True, 0.1)]
    probes, sleeps, runner = [], [], Runner()
    make(env, Ex(sub=body(["pl01"])), runner, sleeps=sleeps,
         probe=lambda *a: probes.append(a) or (answers.pop(0) if answers else Stage(True, 0.1))).run_channel("mts")
    assert len(probes) == 5 and sleeps == [30.0] and len(runner.calls) == 4


def name_test(env, names_, servers, channels=("home",)):
    c = env.checks()
    chans = [cdb.get_channel(c, n) for n in channels]
    return cdb.create_name_test(c, list(names_), list(servers), "custom", {},
                                nm.plan_cells(list(names_), list(servers), chans), T0,
                                revisions={s.name: s.revision for s in sdb.list_servers(env.subs())})


class Dpi:
    def __init__(self, results=None):
        self.results, self.calls = results or {}, []

    def __call__(self, curl, kind, address, name, ip):
        self.calls.append((kind, address, name, ip))
        return self.results.get(name, NameResult("ok", "ok", {"handshake": 0.1}))


class Target:
    def __init__(self):
        self.calls = []

    def __call__(self, ex, spec, kind, address, names_, reply_url):
        self.calls.append((spec.host, kind, list(names_)))
        return {n: NameResult("ok", "h2, HTTP 200") for n in names_}


def test_name_cells_after_regular_and_outside_matrix(env):
    enqueue(env, channels=["home"], servers=["pl01"], clients=["happ"])
    tid = name_test(env, ["a.example.org", "b.example.org"], ["pl01"])
    runner, dpi, target = Runner(), Dpi(), Target()
    worker = make(env, Ex(sub=body(["pl01", "uk01"])), runner, dpi_runner=dpi, target_runner=target,
                  resolve=lambda host: "192.0.2.43")
    worker.run_channel("home")
    assert not dpi.calls
    worker.run_channel("home")
    c = env.checks()
    assert len(runner.calls) == len(TRS) and len(dpi.calls) == 3              # обычные — раньше
    assert target.calls == [("vtt.pl01.nodes.example.org", "direct", ["a.example.org", "b.example.org"])]  # tcp-tls работает — он и взят
    assert dpi.calls[:2] == [("direct", "", nm.CONTROL_NAME, "192.0.2.43"), ("direct", "", "a.example.org", "192.0.2.43")]
    rows = cdb.name_cells(c, tid)
    assert {(r["part"], r["status"]) for r in rows} == {("target", "ok"), ("dpi", "ok")}
    assert "(через tcp-tls)" in next(r for r in rows if r["part"] == "target")["detail"]
    assert len(cdb.states(c)) == len(TRS)                                      # матрица — только обычные ячейки
    assert c.execute("SELECT COUNT(*) FROM results").fetchone()[0] == len(TRS)
    assert not [n for n in cdb.pending_notes(c) if "a.example.org" in n.text]


def test_name_freeze_pauses_pair_and_defers_rest(env):
    tid = name_test(env, ["a.example.org", "b.example.org"], ["pl01", "uk01"])
    clock = {"now": T0}
    w = make(env, Ex(sub=body(["pl01", "uk01"])), Runner(), dpi_runner=Dpi({"a.example.org": NameResult("frozen", "x")}),
             target_runner=Target(), resolve=lambda host: "192.0.2.43", now=lambda: clock["now"])
    w.run_channel("home")                         # пакет pl01; после него поток отдаёт слот
    w.run_channel("home")                         # пакет uk01
    c = env.checks()
    left = {(r["server"], r["name"]) for r in cdb.name_cells(c, tid) if r["state"] == "queued"}
    assert left == {("pl01", "b.example.org"), ("uk01", "b.example.org")}
    assert cdb.channels_with_work(c, T0) == []
    assert cdb.channels_with_work(c, at(COOLDOWN / 60 + 1)) == ["home"]


def test_name_cells_skipped_on_wrong_egress(env):
    tid = name_test(env, ["a.example.org"], ["pl01"], channels=("mts",))
    ex = Ex(sub=body(["pl01"]), egress={"socks": ("192.0.2.1", "AS64502 Cloudflare")})
    make(env, ex, Runner(), dpi_runner=Dpi(), target_runner=Target(), sleeps=[]).run_channel("mts")
    row = cdb.name_cells(env.checks(), tid)[0]
    assert row["status"] == "skipped" and row["detail"].startswith("канал:")


def test_unresolved_server_and_missing_link_are_skipped(env):
    tid = name_test(env, ["a.example.org"], ["uk01"])
    dpi, target = Dpi(), Target()
    make(env, Ex(sub=body(["pl01"])), Runner(), dpi_runner=dpi, target_runner=target,
         resolve=lambda host: None).run_channel("home")
    rows = {r["part"]: r for r in cdb.name_cells(env.checks(), tid)}
    assert dpi.calls == [] and target.calls == []
    assert rows["dpi"]["status"] == "skipped" and "адрес сервера uk01" in rows["dpi"]["detail"]
    assert rows["target"]["status"] == "skipped" and "нет ссылки uk01" in rows["target"]["detail"]


def test_tick_closes_finished_name_tests(env):
    tid = name_test(env, ["a.example.org"], ["pl01"])
    c = env.checks()
    cdb.take_name_cells(c, "home")
    for r in cdb.name_cells(c, tid):
        cdb.finish_name_cell(c, r["id"], "ok", "", {}, T0)
    make(env, Ex(), Runner(), started=[]).tick()
    assert cdb.name_test(env.checks(), tid)["finished_at"] == T0


def test_failed_path_control_skips_dpi_instead_of_blaming_names(env):
    tid = name_test(env, ["a.example.org"], ["pl01"])
    dpi, sleeps = Dpi({nm.CONTROL_NAME: NameResult("blocked", "таймаут")}), []
    make(env, Ex(sub=body(["pl01"])), Runner(), dpi_runner=dpi, target_runner=Target(),
         resolve=lambda host: "192.0.2.43", sleeps=sleeps).run_channel("home")
    rows = {r["part"]: r for r in cdb.name_cells(env.checks(), tid)}
    assert [x[2] for x in dpi.calls] == [nm.CONTROL_NAME, nm.CONTROL_NAME] and sleeps == [30.0]
    assert rows["dpi"]["status"] == "skipped" and "контроль пути" in rows["dpi"]["detail"]
    assert rows["target"]["status"] == "ok"


def test_names_batch_yields_channel_slot(env):
    tid = name_test(env, ["a.example.org"], ["pl01", "uk01"])
    make(env, Ex(sub=body(["pl01", "uk01"])), Runner(), dpi_runner=Dpi(), target_runner=Target(),
         resolve=lambda host: "192.0.2.43").run_channel("home")
    left = {r["server"] for r in cdb.name_cells(env.checks(), tid) if r["state"] == "queued"}
    assert left == {"uk01"}                       # поток отдал слот: остальное — со следующего tick


def test_disable_after_first_cell_skips_rest_of_batch(env):
    c = env.checks()
    job, count = enqueue(env, servers=["pl01"], transports=["ws"], channels=["home"])
    assert count == 2
    calls = []

    def measure(*args):
        calls.append(1)
        cdb.set_channel(c, "home", enabled=False)
        return CellResult("ok")

    make(env, Ex(sub=body(["pl01"])), measure).run_channel("home")
    assert len(calls) == 1
    [totals] = cdb.job_details(c, T0)
    assert totals["id"] == job and totals["skipped"] == 1 and totals["reasons"] == ["канал выключен"]


def test_name_test_route_is_fixed_at_creation(env):
    tid = name_test(env, ["test.example.org"], ["pl01"], channels=("mts",))
    c = env.checks()
    ch = cdb.get_channel(c, "mts")
    ch.address = "192.0.2.31:1080"
    ch.title = "Другой"
    cdb.upsert_channel(c, ch)
    cdb.requeue_failed_channel(c, "mts", T0, "offline")
    make(env, Ex(), Runner(), resolve=lambda _: pytest.fail("unexpected DNS")).run_channel("mts")
    [cell] = cdb.name_cells(c, tid)
    assert cell["status"] == "skipped" and "маршрут" in cell["detail"]
    assert cell["channel_title"] == "МТС"
    assert cdb.worker_errors(c)["mts"]["detail"] == "offline"


def test_failed_mail_records_retry_and_success_clears_error(env):
    c = env.checks()
    cdb.add_note(c, "channel", "mts", "отказ", T0)
    worker = make(env, Ex(), Runner())

    def unavailable(*args):
        raise FileNotFoundError("missing")

    worker.send = unavailable
    worker._flush(c)
    status = c.execute("SELECT * FROM mail_status").fetchone()
    assert status["failed_at"] == T0 and status["retry_at"] == "2026-10-01T12:05:00"
    assert cdb.pending_notes(c)
    worker.send = lambda *args: None
    worker.sleep(301)
    worker._flush(c)
    assert not cdb.pending_notes(c)
    assert c.execute("SELECT failed_at FROM mail_status").fetchone()[0] is None


@pytest.mark.parametrize("pause", [True, False])
def test_worker_rechecks_scope_and_payload_between_cells(env, pause):
    enqueue(env, servers=["pl01"], transports=["ws"], channels=["home"])
    s, c = env.subs(), env.checks()
    calls = []

    def measure(*args):
        calls.append(1)
        sdb.set_group_enabled(s, "my", False)
        return CellResult("ok")

    if not pause:
        sdb.set_setting(s, "check_parallel_n", "32")
    make(env, Ex(sub=body(["pl01"])), measure).run_channel("home")
    assert len(calls) == int(pause)
    [job] = cdb.job_details(c, T0)
    assert job["skipped"] == 2 - len(calls) and job["reasons"]


def test_name_test_skips_changed_server_before_network(env):
    tid = name_test(env, ["test.example.org"], ["pl01"])
    s = env.subs()
    server = sdb.get_server(s, "pl01")
    server.domain = "moved.example.org"
    sdb.upsert_server(s, server)
    make(env, Ex(), Runner(), resolve=lambda _: pytest.fail("unexpected DNS")).run_channel("home")
    cells = cdb.name_cells(env.checks(), tid)
    assert len(cells) == 2 and all(r["status"] == "skipped" and "цель" in r["detail"] for r in cells)


@pytest.mark.parametrize("channel", ["home", "mts"])
def test_name_test_skips_server_removed_during_checks(env, channel, monkeypatch):
    tid = name_test(env, ["test.example.org"], ["pl01"], channels=[channel])
    s, c = env.subs(), env.checks()
    ex = Ex(sub=body(["pl01"]))
    curl = ex.curl

    def remove_server():
        sdb.detach_server(s, "pl01")
        sdb.remove_server(s, "pl01", "removed", T0)

    def remove_on_fetch(args, timeout, stdin=""):
        if "subscriptions.example.org" in stdin:
            remove_server()
        return curl(args, timeout, stdin)

    def remove_on_control(curl, kind, address, name, ip):
        assert name == nm.CONTROL_NAME
        remove_server()
        return NameResult("ok")

    monkeypatch.setattr(ex, "curl", remove_on_fetch)
    target = Target()
    make(env, ex, Runner(), dpi_runner=remove_on_control, target_runner=target,
         resolve=lambda host: "192.0.2.43").run_channel(channel)
    cells = cdb.name_cells(c, tid)
    assert cells and all(r["status"] == "skipped" and "цель" in r["detail"] for r in cells)
    assert not cdb.worker_errors(c) and not target.calls


def test_cancelling_last_event_clears_retry(env):
    c = env.checks()
    cdb.add_note(c, "channel", "mts", "отказ", T0)
    with c:
        c.execute("UPDATE mail_status SET reason='failed',retry_at=?", (T0,))
    cdb.set_channel(c, "mts", alerts_off=True)
    assert tuple(c.execute("SELECT reason,retry_at FROM mail_status").fetchone()) == ("failed", None)
