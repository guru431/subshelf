import pytest

from subs import db as sdb
from subs.checks import db as cdb
from subs.checks import jobs
from subs.transports import TRANSPORTS

T0 = "2026-10-01T12:00:00"
ALL = [t.key for t in TRANSPORTS]


@pytest.fixture
def env(tmp_path):
    s = sdb.connect(tmp_path / "s.sqlite")
    for i, n in enumerate(["pl01", "uk01"]):
        sdb.upsert_server(s, sdb.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                        domain=f"{n}.nodes.example.org", country="PL", position=i))
    sdb.create_group(s, "my", "_My", ["pl01", "uk01"], ALL, "", T0)
    c = cdb.connect(tmp_path / "c.sqlite")
    cdb.upsert_channel(c, cdb.Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired"))
    cdb.upsert_channel(c, cdb.Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile", position=1))
    cdb.upsert_channel(c, cdb.Channel("backup", "backup", "bind", "192.0.2.21", "asn:", "mobile", enabled=False,
                                      position=2))
    yield c, s
    c.close()
    s.close()


def test_full_matrix_order_and_disabled_channel(env):
    c, s = env
    cells = jobs.cells_for(c, s, T0)
    assert len(cells) == 2 * 2 * 8 * 2          # каналы × серверы × транспорты × клиенты; backup выключен
    assert cells[:3] == [("home", "happ", "pl01", "tcp-tls"), ("home", "nekobox", "pl01", "tcp-tls"),
                         ("home", "happ", "pl01", "tcp-reality")]


def test_filters(env):
    c, s = env
    assert len(jobs.cells_for(c, s, T0, klass="mobile")) == 32
    assert len(jobs.cells_for(c, s, T0, channels=["mts"], servers=["uk01"], clients=["happ"])) == 8
    assert jobs.cells_for(c, s, T0, pairs={("pl01", "ws")}, channels=["home"]) == [
        ("home", "happ", "pl01", "ws"), ("home", "nekobox", "pl01", "ws")]


def test_blocked_cells_skipped_only_when_asked(env):
    c, s = env
    cdb.add_mark(c, "block", "home", "uk01", "", "", "провайдер режет IP", T0)
    assert len(jobs.cells_for(c, s, T0, channels=["home"])) == 32
    assert len(jobs.cells_for(c, s, T0, channels=["home"], with_blocked=False)) == 16


def test_enqueue_dedups_and_estimates(env):
    c, s = env
    job, n = jobs.enqueue(c, s, "schedule", "по расписанию: wired", T0, klass="wired")
    assert job and n == 32
    assert jobs.enqueue(c, s, "schedule", "повтор", T0, klass="wired") == (None, 0)
    assert jobs.estimate_mb(240) == 77


def test_missing_group_is_an_error(env):
    c, s = env
    sdb.set_setting(s, "check_group", "nope")
    with pytest.raises(ValueError, match="nope"):
        jobs.cells_for(c, s, T0)
