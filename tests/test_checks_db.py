import gc
import sqlite3
import warnings
from contextlib import closing
from types import SimpleNamespace

import pytest

from subs import db as sdb
from subs.checks import db as cdb
from subs.checks import settings

T0 = "2026-10-01T12:00:00"
HOME = cdb.Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired")
MTS = cdb.Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile", position=1)
CELL = ("home", "happ", "pl01", "tcp-tls")


@pytest.fixture
def conn():
    with closing(cdb.connect(":memory:")) as c:
        cdb.seed_channels(c, [HOME, MTS])
        yield c


def res(status="ok", stage=""):
    return SimpleNamespace(status=status, stage=stage, timings={"reply": 0.3}, detail="", params={"fp": ""},
                           core_version="xray-t")


@pytest.mark.parametrize("connect", [cdb.connect, sdb.connect], ids=["checks", "subs"])
def test_connect_to_broken_file_closes_connection(tmp_path, connect):
    bad = tmp_path / "c.sqlite"
    bad.write_bytes(b"not a database" * 100)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        with pytest.raises(sqlite3.DatabaseError):
            connect(bad)
        gc.collect()
    assert [w for w in caught if issubclass(w.category, ResourceWarning)] == []


def test_channels_roundtrip_and_validation(conn):
    assert [c.name for c in cdb.list_channels(conn)] == ["home", "mts"]
    cdb.set_channel(conn, "mts", enabled=0, alerts_on=1)
    assert [c.name for c in cdb.list_channels(conn, enabled_only=True)] == ["home"]
    assert cdb.get_channel(conn, "mts").alerts_on is True
    cdb.upsert_channel(conn, MTS)                          # правка канала не сбрасывает служебные флаги
    assert cdb.get_channel(conn, "mts").alerts_on is True
    with pytest.raises(ValueError):
        cdb.upsert_channel(conn, cdb.Channel("x", "x", "vpn", "", "", "wired"))
    with pytest.raises(ValueError, match="хост:порт"):     # subs check channels set --address без порта
        cdb.upsert_channel(conn, cdb.Channel("mts", "МТС", "socks", "192.0.2.20", "asn:AS64496", "mobile"))
    with pytest.raises(ValueError):
        cdb.set_channel(conn, "mts", name="other")


def test_enable_validates_and_normalizes_the_updated_route(conn):
    cdb.set_channel(conn, "mts", enabled=False)
    before = cdb.get_channel(conn, "mts")
    with pytest.raises(ValueError, match="хост:порт"):
        cdb.set_channel(conn, "mts", enabled=True, address="proxy.example.org")
    assert cdb.get_channel(conn, "mts") == before
    cdb.set_channel(conn, "mts", enabled=True, address=" Proxy.example.org:8080 ", expect="asn:as64497")
    updated = cdb.get_channel(conn, "mts")
    assert updated.enabled and updated.address == "proxy.example.org:8080" and updated.expect == "asn:AS64497"
    with pytest.raises(ValueError):
        cdb.set_channel(conn, "mts", expect="")


@pytest.mark.parametrize("recovery", ["restart", "defer"])
def test_requeued_cells_keep_one_change_job(conn, recovery):
    change, _ = cdb.create_job(conn, "change", "changed", [CELL], T0)
    taken = cdb.take_cells(conn, "home")
    manual, _ = cdb.create_job(conn, "manual", "urgent", [CELL], T0)
    if recovery == "restart":
        cdb.requeue_running(conn)
    else:
        cdb.defer_server(conn, "home", "pl01", [taken[0].id], T0)
    assert [t.job_id for t in cdb.take_cells(conn, "home", T0)] == [change]
    cdb.close_finished_jobs(conn, T0)
    assert manual not in {row["id"] for row in cdb.active_jobs(conn)}


def test_old_database_gets_alerts_off_column(tmp_path):
    # база, созданная до 2026-10-13: колонки alerts_off у каналов нет — connect её добавляет
    old_schema = cdb.SCHEMA.replace("    alerts_off INTEGER NOT NULL DEFAULT 0,\n", "")
    assert old_schema != cdb.SCHEMA
    path = tmp_path / "old.sqlite"
    raw = sqlite3.connect(path)
    raw.executescript(old_schema)
    raw.execute("INSERT INTO channels (name, title, kind, address, expect, klass, alerts_on) "
                "VALUES ('backup', 'backup', 'socks', '192.0.2.23:34032', 'asn:AS64496', 'mobile', 1)")
    raw.commit()
    raw.close()
    c, again = cdb.connect(path), cdb.connect(path)        # второе подключение колонку уже видит
    try:
        ch = cdb.get_channel(c, "backup")
        assert ch.alerts_off is False and ch.alerts_on is True
        cdb.set_channel(c, "backup", alerts_off=True)
        cdb.upsert_channel(c, ch)                          # правка параметров выключатель не сбрасывает
        assert cdb.get_channel(again, "backup").alerts_off is True
    finally:
        c.close()
        again.close()


def test_add_channel_goes_last_and_name_is_unique(conn):
    cdb.add_channel(conn, cdb.Channel("dacha", "Дача", "socks", "203.0.113.1:1080", "ip:192.0.2.4", "wired"))
    ch = cdb.get_channel(conn, "dacha")
    assert ch.position == 2 and ch.enabled and not ch.alerts_on and ch.first_run_at is None
    with pytest.raises(ValueError, match="уже есть"):
        cdb.add_channel(conn, cdb.Channel("dacha", "Другая", "socks", "203.0.113.2:1080", "ip:192.0.2.5", "wired"))
    assert cdb.get_channel(conn, "dacha").title == "Дача"


def test_job_totals_survive_purge(conn):
    job, _ = cdb.create_job(conn, "manual", "run", [CELL], T0)
    item, = cdb.take_cells(conn, CELL[0])
    cdb.finish_cell(conn, item.id, skipped=True)
    cdb.close_finished_jobs(conn, T0)
    cdb.purge(conn, "2026-09-01", "2026-10-10")
    row, = cdb.job_details(conn, T0)
    assert row["expired"] and row["done"] == row["total"] == row["skipped"] == 1
    assert not cdb.retryable_cells(conn, job)


def fill_channel(conn, name):
    cell = (name, "happ", "pl01", "tcp-tls")
    job, _ = cdb.create_job(conn, "manual", "x", [cell], T0)
    [t] = cdb.take_cells(conn, name)
    rid = cdb.save_result(conn, job, "manual", cell, res("fail", "net"), T0)
    cdb.finish_cell(conn, t.id)
    cdb.put_state(conn, cell, status="fail", since=T0, last_at=T0, last_result=rid)
    cdb.add_transition(conn, cell, "new", "fail", "manual", "", T0)
    cdb.save_channel_run(conn, name, True, "192.0.2.4", "AS64496", "", "", {}, T0)
    cdb.add_mark(conn, "block", name, "pl01", "", "", "провайдер", T0)
    cdb.add_note(conn, "cell", name, "не отправлено", T0)
    cdb.add_note(conn, "cell", name, "отправлено", T0)
    cdb.mark_sent(conn, [cdb.pending_notes(conn)[-1].id], T0)


def test_delete_socks_channel_with_everything_it_owns(conn):
    fill_channel(conn, "mts")
    fill_channel(conn, "home")
    cdb.delete_channel(conn, "mts")
    assert cdb.get_channel(conn, "mts") is None
    for table in ("job_cells", "cell_state", "results", "transitions", "channel_runs", "marks"):
        assert conn.execute(f"SELECT COUNT(*) FROM {table} WHERE channel='mts'").fetchone()[0] == 0, table
        assert conn.execute(f"SELECT COUNT(*) FROM {table} WHERE channel='home'").fetchone()[0] == 1, table
    assert [n.channel for n in cdb.pending_notes(conn)] == ["home"]     # отправленные — история, остаются


def test_delete_channel_refuses_direct_unknown_and_busy(conn):
    with pytest.raises(ValueError, match="только прокси"):
        cdb.delete_channel(conn, "home")
    with pytest.raises(ValueError, match="нет канала"):
        cdb.delete_channel(conn, "nope")
    cdb.create_job(conn, "manual", "x", [("mts", "happ", "pl01", "ws")], T0)
    with pytest.raises(ValueError, match="сейчас проверяется"):
        cdb.delete_channel(conn, "mts")
    cdb.take_cells(conn, "mts")                                        # running — тоже нельзя
    with pytest.raises(ValueError, match="сейчас проверяется"):
        cdb.delete_channel(conn, "mts")
    assert cdb.get_channel(conn, "mts") is not None


def test_seed_does_not_overwrite(conn):
    assert cdb.seed_channel(conn, cdb.Channel("home", "Другое", "direct", "", HOME.expect, "wired")) is False


def test_cancel_job_preserves_started_and_moved_cells(conn):
    a = ("home", "happ", "node01", "ws")
    b = ("home", "happ", "node02", "ws")
    d = ("home", "happ", "node03", "ws")
    original, _ = cdb.create_job(conn, "manual", "", [a, b, d], T0)
    batch = cdb.take_cells(conn, "home", claim=False)
    assert cdb.start_cell(conn, batch[0])
    replacement, _ = cdb.create_job(conn, "change", "", [b], T0)
    assert cdb.cancel_job(conn, original) == 1
    assert not cdb.start_cell(conn, batch[1])
    assert not cdb.start_cell(conn, batch[2])
    assert not cdb.retryable_cells(conn, original)
    [next_cell] = cdb.take_cells(conn, "home")
    assert next_cell.cell == b and next_cell.job_id == replacement
    assert cdb.get_channel(conn, "home").title == "Дом"


def test_job_dedup_only_against_queued(conn):
    cells = [CELL, ("home", "nekobox", "pl01", "tcp-tls")]
    job, n = cdb.create_job(conn, "manual", "x", cells, T0)
    assert job and n == 2
    assert cdb.create_job(conn, "manual", "x", cells, T0) == (None, 0)
    taken = cdb.take_cells(conn, "home")
    assert [t.cell for t in taken] == cells and taken[0].reason == "manual"
    _, n2 = cdb.create_job(conn, "change", "после изменения", cells, T0)
    assert n2 == 2                  # выполняющиеся ставятся заново: проверка после изменения обязана пройти
    assert cdb.channels_with_work(conn) == ["home"]


def test_change_job_takes_over_queued_cell(conn):
    # ячейка, стоящая от расписания, переходит в задание «после изменения»: иначе регресс не даст письма сразу
    original, _ = cdb.create_job(conn, "schedule", "по расписанию", [CELL], T0)
    job, n = cdb.create_job(conn, "change", "после изменения", [CELL, ("home", "nekobox", "pl01", "tcp-tls")], T0)
    assert job and n == 2
    cdb.close_finished_jobs(conn, T0)
    old = next(j for j in cdb.job_details(conn, T0) if j["id"] == original)
    [transfer] = old["transfers"]
    assert transfer["amount"] == 1 and transfer["destination"] == job and not old["expired"]
    taken = cdb.take_cells(conn, "home")
    assert [(t.job_id, t.reason) for t in taken] == [(job, "change")] * 2
    assert cdb.create_job(conn, "manual", "x", [CELL], T0) != (None, 0)   # выполняется — ставится заново


class ReadsQueue:
    """Соединение, которое сразу после чтения очереди проверяет: параллельный писатель уже не войдёт."""

    def __init__(self, conn, path):
        self.conn, self.path, self.reads = conn, path, 0

    def execute(self, sql, *args):
        cur = self.conn.execute(sql, *args)
        if sql.lstrip().startswith("SELECT") and "state='queued'" in sql:
            self.reads += 1
            other = sqlite3.connect(self.path, timeout=0)
            try:
                with pytest.raises(sqlite3.OperationalError, match="locked"):
                    other.execute("BEGIN IMMEDIATE")
            finally:
                other.close()
        return cur

    def __getattr__(self, name):
        return getattr(self.conn, name)

    def __enter__(self):
        return self.conn.__enter__()

    def __exit__(self, *exc):
        return self.conn.__exit__(*exc)


@pytest.mark.parametrize("call", [
    lambda c: cdb.take_cells(c, "home"),
    lambda c: cdb.take_name_cells(c, "home"),
    lambda c: cdb.create_job(c, "change", "после изменения", [CELL], T0),
], ids=["take_cells", "take_name_cells", "create_job"])
def test_queue_is_read_and_written_in_one_transaction(tmp_path, call):
    # авторевью 2026-10-03 и 2026-10-10: очередь читалась вне транзакции — задание «после изменения», вклинившись
    # между чтением и записью, оставляло взятой ячейке причину расписания, а два create_job разом дублировали ячейку
    path = tmp_path / "c.sqlite"
    with closing(cdb.connect(path)) as conn:
        cdb.seed_channels(conn, [HOME, MTS])
        cdb.create_job(conn, "schedule", "по расписанию", [CELL], T0)
        cdb.create_name_test(conn, ["a.example.org"], ["pl01"], "ru", {}, [("dpi", "home", "pl01", "a.example.org")], T0)
        spy = ReadsQueue(conn, path)
        call(spy)
        assert spy.reads


def test_channels_with_work_in_queue_order(conn):
    # не по алфавиту: при 7 каналах и 5 слотах backup/modem ждали бы всех остальных
    cdb.create_job(conn, "manual", "x", [("mts", "happ", "pl01", "ws")], T0)
    cdb.create_job(conn, "manual", "x", [CELL], T0)
    assert cdb.channels_with_work(conn) == ["mts", "home"]


def test_purge_drops_done_cells_after_a_day(conn):
    cdb.create_job(conn, "manual", "x", [CELL], T0)
    [t] = cdb.take_cells(conn, "home")
    cdb.finish_cell(conn, t.id)
    cdb.close_finished_jobs(conn, T0)
    cdb.purge(conn, "2026-09-01T00:00:00", "2026-10-01T11:00:00")
    assert conn.execute("SELECT COUNT(*) FROM job_cells").fetchone()[0] == 1   # задание закрыто позже границы
    cdb.purge(conn, "2026-09-01T00:00:00", "2026-10-02T12:00:00")
    assert conn.execute("SELECT COUNT(*) FROM job_cells").fetchone()[0] == 0
    assert conn.execute("SELECT COUNT(*) FROM jobs").fetchone()[0] == 1        # само задание — 30 дней


def test_requeue_abandon_and_close(conn):
    cdb.create_job(conn, "manual", "x", [CELL], T0)
    cdb.take_cells(conn, "home")
    cdb.requeue_running(conn)
    assert cdb.channels_with_work(conn) == ["home"]
    cdb.take_cells(conn, "home")
    assert cdb.active_jobs(conn)[0]["done"] == 0
    cdb.abandon(conn, "home")
    cdb.close_finished_jobs(conn, T0)
    assert cdb.active_jobs(conn) == []


def test_results_state_history(conn):
    rid = cdb.save_result(conn, 1, "manual", CELL, res("fail", "reply"), T0)
    assert cdb.get_result(conn, rid)["stage"] == "reply"
    cdb.put_state(conn, CELL, status="fail", since=T0, last_at=T0, last_result=rid, fail_streak=1)
    cdb.put_state(conn, CELL, alerted=1)
    st = cdb.get_state(conn, CELL)
    assert st["fail_streak"] == 1 and st["alerted"] == 1
    assert list(cdb.states(conn)) == [CELL]
    assert [h["status"] for h in cdb.history(conn, CELL)] == ["fail"]
    cdb.add_transition(conn, CELL, "new", "fail", "manual", "вручную", T0)
    assert cdb.transitions(conn, CELL)[0]["new"] == "fail"
    with pytest.raises(ValueError):
        cdb.put_state(conn, CELL, bogus=1)


def test_block_candidates_and_servers_down(conn):
    rid = cdb.save_result(conn, 1, "schedule", ("mts", "happ", "uk01", "tcp-tls"), res("fail", "net"), T0)
    cdb.put_state(conn, ("mts", "happ", "uk01", "tcp-tls"), status="fail", since=T0, last_at=T0, last_result=rid)
    cdb.put_state(conn, ("home", "happ", "uk01", "tcp-tls"), status="ok", since=T0, last_at=T0)
    for ch in ("home", "mts"):
        cdb.put_state(conn, (ch, "happ", "him", "tcp-tls"), status="fail", since=T0, last_at=T0)
    assert cdb.block_candidates(conn) == [("mts", "uk01", 1)]
    assert cdb.works_elsewhere(conn, ("mts", "happ", "uk01", "tcp-tls"))
    assert cdb.servers_down(conn) == {"him"}


def test_channel_runs(conn):
    cdb.save_channel_run(conn, "mts", True, "198.51.100.151", "AS64496", "AS64496 MTS PJSC", "", {"happ": "ok"}, T0)
    cdb.save_channel_run(conn, "mts", False, "", "", "", "не ответил", {}, "2026-10-01T13:00:00")
    r = cdb.last_channel_runs(conn)["mts"]
    assert r["egress_ok"] == 0 and r["detail"] == "не ответил"


def test_marks_rules(conn):
    with pytest.raises(ValueError):
        cdb.add_mark(conn, "block", "", "uk01", "", "", "провайдер", T0)       # блокировка — только на канал
    with pytest.raises(ValueError):
        cdb.add_mark(conn, "mute", "", "him", "", "", "  ", T0)                # без причины нельзя
    with pytest.raises(ValueError):
        cdb.add_mark(conn, "block", "site2", "uk01", "", "", "провайдер", T0, until="2026-12-01")
    mid = cdb.add_mark(conn, "block", "site2", "uk01", "", "", "домашний провайдер режет IP", T0)
    cdb.add_mark(conn, "mute", "", "him", "", "", "нет DNS-записей", T0)
    marks = cdb.list_marks(conn)
    assert cdb.active_mark(marks, ("site2", "nekobox", "uk01", "ws"), "block", T0).id == mid
    assert cdb.active_mark(marks, ("home", "happ", "uk01", "ws"), "block", T0) is None
    assert cdb.active_mark(marks, ("mts", "happ", "him", "ws"), "mute", T0) is not None
    cdb.delete_mark(conn, mid)
    assert len(cdb.list_marks(conn)) == 1


def test_mute_until_lasts_through_that_day(conn):
    # «до 2026-10-01» — включая весь этот день, а не до его начала
    cdb.add_mark(conn, "mute", "mts", "ru01", "", "", "авария у провайдера", T0, until="2026-10-01")
    marks = cdb.list_marks(conn)
    assert marks[0].until == "2026-10-01T23:59:59"
    assert cdb.active_mark(marks, ("mts", "happ", "ru01", "ws"), "mute", T0) is not None
    assert cdb.active_mark(marks, ("mts", "happ", "ru01", "ws"), "mute", "2026-10-01T23:59:59+00:00")
    assert cdb.active_mark(marks, ("mts", "happ", "ru01", "ws"), "mute", "2026-10-02T00:00:00") is None


def test_mute_until_must_be_iso_date(conn):
    with pytest.raises(ValueError, match="ГГГГ-ММ-ДД"):
        cdb.add_mark(conn, "mute", "mts", "ru01", "", "", "авария", T0, until="05.10.2026")   # сразу считалась истёкшей
    assert cdb.list_marks(conn) == []


def test_bad_cells_with_stage(conn):
    rid = cdb.save_result(conn, 1, "schedule", CELL, res("fail", "reply"), T0)
    cdb.put_state(conn, CELL, status="fail", since=T0, last_at=T0, last_result=rid)
    cdb.put_state(conn, ("home", "nekobox", "pl01", "tcp-tls"), status="ok", since=T0, last_at=T0)
    [r] = cdb.bad_cells(conn)
    assert (r["channel"], r["client"], r["server"], r["transport"], r["status"], r["stage"]) == (*CELL, "fail", "reply")


def test_notes_and_purge(conn):
    cdb.add_note(conn, "cell", "mts", "ru01 TCP TLS (H): не работает", T0, "happ", "ru01", "tcp-tls")
    [n] = cdb.pending_notes(conn)
    assert n.server == "ru01"
    cdb.mark_sent(conn, [n.id], T0)
    assert cdb.pending_notes(conn) == []
    cdb.save_result(conn, 1, "manual", CELL, res(), "2026-08-01T00:00:00")
    cdb.save_result(conn, 1, "manual", CELL, res(), T0)
    cdb.purge(conn, "2026-09-01T00:00:00")
    assert len(cdb.history(conn, CELL)) == 1


def test_settings_defaults_override_and_probe(tmp_path):
    s = sdb.connect(tmp_path / "s.sqlite")
    assert settings.get(s, "check_group") == "my"
    settings.put(s, "check_parallel_n", "4")
    p = settings.probe(s)
    assert p.parallel_n == 4 and p.volume_url == "https://speed.cloudflare.com/__down?bytes=131072"
    assert p.parallel_url.endswith("bytes=32768") and p.reply_retry_delay == 30.0
    assert settings.core_versions(s) == {"xray": settings.DEFAULTS["check_core_xray"],
                                         "sing-box": settings.DEFAULTS["check_core_sing-box"]}
    with pytest.raises(ValueError):
        settings.put(s, "check_nonsense", "1")
    s.close()


def test_cancel_immediately_finalizes_and_never_retries(conn):
    cell = ("home", "happ", "node01", "ws")
    job, _ = cdb.create_job(conn, "manual", "", [cell], T0)
    assert cdb.cancel_job(conn, job, T0) == 1
    assert not cdb.active_jobs(conn) and not cdb.retryable_cells(conn, job)
    [detail] = cdb.job_details(conn, T0)
    assert detail["cancelled"] == 1 and detail["skipped"] == 0 and detail["finished_at"] == T0


def test_route_change_retires_mark_and_requires_new_traffic_estimate(conn):
    cell = ("home", "happ", "node01", "ws")
    cdb.add_mark(conn, "block", "home", "node01", "", "", "провайдер", T0)
    versions = {cell[2:]: "my:v1"}
    job, _ = cdb.create_job(conn, "manual", "", [cell], T0, versions=versions)
    [taken] = cdb.take_cells(conn, "home")
    cdb.finish_cell(conn, taken.id, skipped=True)
    cdb.set_channel(conn, "home", klass="mobile")
    routes = {"home": cdb.get_channel(conn, "home").generation}
    assert not cdb.list_marks(conn) and cdb.list_marks(conn, obsolete=True)
    assert cdb.retry_plan(conn, job, versions, routes) == ([], [cell])


def test_delete_channel_waits_for_other_channels_in_job(conn):
    cells = [(ch, "happ", "pl01", "ws") for ch in ("home", "mts")]
    cdb.create_job(conn, "manual", "", cells, T0)
    cdb.abandon(conn, "mts")
    with pytest.raises(ValueError):
        cdb.delete_channel(conn, "mts")
    cdb.abandon(conn, "home")
    cdb.delete_channel(conn, "mts")
    cdb.close_finished_jobs(conn, T0)
    [job] = cdb.job_details(conn, T0)
    assert job["skipped"] == job["total"] == 2
