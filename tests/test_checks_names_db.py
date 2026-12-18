import json
from contextlib import closing

import pytest

from subs.checks import db as cdb

T0 = "2026-10-07T02:00:00"
CELLS = [("target", "home", "ru01", "a.example.org"), ("dpi", "home", "ru01", "a.example.org"), ("dpi", "home", "ru02", "a.example.org"),
         ("dpi", "mts", "ru01", "a.example.org")]


@pytest.fixture
def c():
    with closing(cdb.connect(":memory:")) as conn:
        yield conn


def test_create_and_take_one_server_batch(c):
    tid = cdb.create_name_test(c, ["a.example.org"], ["ru01", "ru02"], "ru", {"a.example.org": {"asn": "AS13238"}}, CELLS, T0)
    t = cdb.name_test(c, tid)
    assert json.loads(t["names"]) == ["a.example.org"] and json.loads(t["info"])["a.example.org"]["asn"] == "AS13238"
    assert cdb.channels_with_work(c, T0) == ["home", "mts"]
    assert [(x.part, x.server) for x in cdb.take_name_cells(c, "home", T0)] == [("target", "ru01"), ("dpi", "ru01")]
    assert [x.server for x in cdb.take_name_cells(c, "home", T0)] == ["ru02"]
    assert cdb.take_name_cells(c, "home", T0) == []


def test_regular_channels_first_in_work_list(c):
    cdb.create_name_test(c, ["a.example.org"], ["ru01"], "ru", {}, [("dpi", "home", "ru01", "a.example.org")], T0)
    cdb.create_job(c, "manual", "t", [("mts", "happ", "ru01", "tcp-tls")], T0)
    assert cdb.channels_with_work(c, T0) == ["mts", "home"]


def test_finish_close_and_list(c):
    tid = cdb.create_name_test(c, ["a.example.org"], ["ru01"], "ru", {}, CELLS[:2], T0)
    for x in cdb.take_name_cells(c, "home", T0):
        cdb.finish_name_cell(c, x.id, "ok", "d" * 3000, {"handshake": 0.2}, T0)
    cdb.close_finished_name_tests(c, T0)
    row = cdb.list_name_tests(c)[0]
    assert (row["done"], row["total"], row["finished_at"]) == (2, 2, T0)
    assert len(cdb.name_cells(c, tid)[0]["detail"]) == 2000


def test_defer_pauses_pair_for_regular_and_name_cells(c):
    cdb.create_name_test(c, ["a.example.org", "b.example.org"], ["ru01"], "ru", {},
                         [("dpi", "home", "ru01", "a.example.org"), ("dpi", "home", "ru01", "b.example.org")], T0)
    a, b = cdb.take_name_cells(c, "home", T0)
    cdb.finish_name_cell(c, a.id, "frozen", "", {}, T0)
    cdb.defer_name_cells(c, "home", "ru01", [b.id], "2026-10-07T02:10:00")
    assert cdb.channels_with_work(c, T0) == [] and cdb.take_name_cells(c, "home", T0) == []
    cdb.create_job(c, "manual", "t", [("home", "happ", "ru01", "tcp-tls")], T0)
    assert cdb.take_cells(c, "home", T0) == []                               # пауза держит и обычные ячейки
    assert [x.name for x in cdb.take_name_cells(c, "home", "2026-10-07T02:11:00")] == ["b.example.org"]


def test_requeue_running_and_abandon(c):
    tid = cdb.create_name_test(c, ["a.example.org"], ["ru01"], "ru", {}, CELLS, T0)
    cdb.take_name_cells(c, "home", T0)
    cdb.requeue_running(c)
    assert all(r["state"] == "queued" for r in cdb.name_cells(c, tid))
    cdb.abandon(c, "mts")
    mts = [r for r in cdb.name_cells(c, tid) if r["channel"] == "mts"]
    assert (mts[0]["state"], mts[0]["status"]) == ("done", "skipped")


def test_delete_channel_refuses_with_queued_name_cells(c):
    cdb.upsert_channel(c, cdb.Channel("modem", "modem", "socks", "192.0.2.24:34032", "asn:AS64499", "mobile"))
    cdb.create_name_test(c, ["a.example.org"], ["ru01"], "ru", {}, [("dpi", "modem", "ru01", "a.example.org")], T0)
    with pytest.raises(ValueError, match="проверяется"):
        cdb.delete_channel(c, "modem")


def test_purge_keeps_last_and_unfinished(c):
    ids = [cdb.create_name_test(c, ["a.example.org"], ["ru01"], "ru", {}, [("dpi", "home", "ru01", "a.example.org")], T0)
           for _ in range(4)]
    cdb.take_name_cells(c, "home")
    for tid in ids[:3]:
        for r in cdb.name_cells(c, tid):
            cdb.finish_name_cell(c, r["id"], "ok", "", {}, T0)
    cdb.close_finished_name_tests(c, T0)
    cdb.purge_name_tests(c, keep=1)
    assert [r["id"] for r in cdb.list_name_tests(c)] == [ids[3]]
    assert c.execute("SELECT COUNT(*) FROM name_cells").fetchone()[0] == 1
