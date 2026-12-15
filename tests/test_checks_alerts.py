from types import SimpleNamespace

import pytest

from subs.checks import db as cdb
from subs.checks.alerts import Done, evaluate_run, flush, render_digest, update_state

T0 = "2026-10-01T12:00:00"


def R(status, stage="", detail=""):
    return SimpleNamespace(status=status, stage=stage, detail=detail, bad=status in ("fail", "degraded"))


@pytest.fixture
def c(tmp_path):
    conn = cdb.connect(tmp_path / "c.sqlite")
    cdb.upsert_channel(conn, cdb.Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired"))
    cdb.upsert_channel(conn, cdb.Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile",
                                         position=1))
    cdb.set_channel(conn, "home", alerts_on=1)
    cdb.set_channel(conn, "mts", alerts_on=1)
    yield conn
    conn.close()


def run(c, channel, results, reason="schedule", now=T0, egress_ok=True, description=""):
    """Как исполнитель: состояние каждой ячейки, затем оценка прогона. Возвращает тексты неотправленных писем."""
    done = []
    for cell, res in results:
        old = update_state(c, cell, res, None, reason, description, now)
        done.append(Done(cell, res, reason, description, old))
    evaluate_run(c, cdb.get_channel(c, channel), egress_ok, "выход 192.0.2.4, ожидался asn:AS64496", done, now)
    return [n.text for n in cdb.pending_notes(c)]


def cells(channel, server="ru01", n=4):
    return [(channel, "happ", server, t) for t in ["tcp-tls", "ws-tls", "grpc-tls", "ws", "tcp-reality"][:n]]


def mixed(channel, bad_cell, status="fail", stage="reply"):
    return [(x, R(status, stage) if x == bad_cell else R("ok")) for x in cells(channel)]


def sent(c):
    cdb.mark_sent(c, [n.id for n in cdb.pending_notes(c)], T0)


def test_update_state_tracks_streaks_and_transitions(c):
    cell = ("home", "happ", "ru01", "tcp-tls")
    assert update_state(c, cell, R("skipped", "channel"), None, "schedule", "", T0) is None
    assert cdb.get_state(c, cell) is None
    assert update_state(c, cell, R("ok"), 1, "schedule", "", T0) == "new"
    update_state(c, cell, R("fail", "reply"), 2, "schedule", "", "2026-10-01T13:00:00")
    update_state(c, cell, R("fail", "reply"), 3, "schedule", "", "2026-10-01T14:00:00")
    st = cdb.get_state(c, cell)
    assert (st["status"], st["since"], st["fail_streak"], st["ok_streak"]) == ("fail", "2026-10-01T13:00:00", 2, 0)
    assert [t["new"] for t in cdb.transitions(c, cell)] == ["fail", "ok"]


def test_wired_channel_alerts_on_second_consecutive_failure_once(c):
    bad = ("home", "happ", "ru01", "tcp-tls")
    assert run(c, "home", mixed("home", bad)) == []
    notes = run(c, "home", mixed("home", bad))
    assert notes == ["ru01 TCP TLS (H): не работает — нет ответа"]
    sent(c)
    assert run(c, "home", mixed("home", bad)) == []


def test_mobile_channel_alerts_on_first_failure(c):
    notes = run(c, "mts", mixed("mts", ("mts", "happ", "ru01", "ws-tls"), "degraded", "parallel"))
    assert notes == ["ru01 WS TLS (H): деградация — обрыв при параллельных соединениях"]


def test_regression_after_change_alerts_immediately(c):
    run(c, "home", [(x, R("ok")) for x in cells("home")])
    notes = run(c, "home", mixed("home", ("home", "happ", "ru01", "tcp-tls")), reason="change",
                description="после изменения: ru01 tcp-tls: fp — → random")
    assert len(notes) == 1 and notes[0].startswith("регресс после изменения [после изменения: ru01 tcp-tls")


def test_blocked_and_muted_cells_are_silent(c):
    cdb.add_mark(c, "block", "mts", "ru01", "tcp-tls", "", "МТС режет", T0)
    cdb.add_mark(c, "mute", "", "ru01", "ws-tls", "", "авария", T0)
    results = [(("mts", "happ", "ru01", "tcp-tls"), R("fail", "reply")),
               (("mts", "happ", "ru01", "ws-tls"), R("fail", "reply")),
               (("mts", "happ", "ru01", "grpc-tls"), R("ok")), (("mts", "happ", "ru01", "ws"), R("ok"))]
    assert run(c, "mts", results) == []


def test_channel_with_alerts_off_is_silent(c):
    # backup, 2026-10-13: роутер в зоне «белых списков» — красное всё и всегда, а сам он переносной
    cdb.set_channel(c, "mts", alerts_off=True)
    all_down = [(x, R("fail", "reply")) for srv in ("ru01", "pl01", "de01") for x in cells("mts", srv, 2)]
    assert run(c, "mts", all_down) == []                              # ни ячеек, ни «массового отказа»
    assert run(c, "mts", [], egress_ok=False) == []                   # ни «канал неисправен»
    ch = cdb.get_channel(c, "mts")
    assert not ch.broken and not ch.mass
    cdb.set_channel(c, "mts", alerts_on=0, first_run_at="2026-09-01T00:00:00")
    assert run(c, "mts", all_down) == [] and not cdb.get_channel(c, "mts").alerts_on   # льготная неделя не включает
    cdb.set_channel(c, "mts", alerts_off=False)
    assert len(run(c, "mts", all_down)) == 1                          # включили обратно — письма идут


def test_unblock_suggested_once_after_three_ok(c):
    cdb.add_mark(c, "block", "mts", "uk01", "", "", "провайдер", T0)
    cell = ("mts", "happ", "uk01", "tcp-tls")
    others = [(x, R("ok")) for x in cells("mts", "ru01", 3)]
    for _ in range(2):
        assert run(c, "mts", [(cell, R("ok")), *others]) == []
    notes = run(c, "mts", [(cell, R("ok")), *others])
    assert len(notes) == 1 and "работает 3 проверки подряд" in notes[0]
    sent(c)
    assert run(c, "mts", [(cell, R("ok")), *others]) == []


def test_unblock_dashboard_counts_from_current_mark_without_mail(c):
    from subs.web.checks import _unblock

    cell = ("mts", "happ", "uk01", "tcp-tls")
    for _ in range(2):
        update_state(c, cell, R("ok"), None, "manual", "", T0)
    for _ in range(2):
        mark = cdb.add_mark(c, "block", "mts", "uk01", "", "", "провайдер", T0)
        for count in (1, 2, 3):
            update_state(c, cell, R("ok"), None, "manual", "", T0)
            tips = _unblock(cdb.states(c), cdb.list_marks(c), {"mts": "МТС"}, T0)
            assert bool(tips) == (count == 3)
        cdb.delete_mark(c, mark)


def test_net_failure_with_server_working_elsewhere_suggests_block_once(c):
    cdb.save_channel_run(c, "home", True, "192.0.2.1", "", "", "", {}, T0)
    for x in cells("home", "uk01"):
        update_state(c, x, R("ok"), None, "schedule", "", T0)
    results = [(("mts", "happ", "uk01", "tcp-tls"), R("fail", "net", "TCP до vtt.uk01.nodes.example.org:443 не проходит")),
               *[(x, R("ok")) for x in cells("mts", "ru01")]]
    run(c, "mts", results)
    assert [n.kind for n in cdb.pending_notes(c)] == ["suggest_block"]
    sent(c)
    assert run(c, "mts", results) == []


def wide(channel, status="fail"):
    """Пакет по четырём серверам: три сломаны, один работает."""
    return [(x, R(status, "reply")) for s in ("ru01", "de01", "se02") for x in cells(channel, s, 2)] + [
        ((channel, "happ", "pl01", "ws"), R("ok"))]


def test_mass_failure_collapses_to_one_note(c):
    notes = run(c, "mts", wide("mts"))
    assert len(notes) == 1 and "массовый отказ — 6 из 7" in notes[0]
    sent(c)
    assert run(c, "mts", wide("mts")) == [] and cdb.get_channel(c, "mts").mass is True
    assert run(c, "mts", [(("mts", "happ", "ru01", "ws"), R("ok"))]) == []    # одна ячейка массовость не снимает
    assert cdb.get_channel(c, "mts").mass is True
    run(c, "mts", wide("mts", "ok"))
    assert cdb.get_channel(c, "mts").mass is False


def test_broken_channel_one_note(c):
    assert run(c, "mts", [], egress_ok=False) == ["канал МТС неисправен: выход 192.0.2.4, ожидался asn:AS64496"]
    sent(c)
    assert run(c, "mts", [], egress_ok=False) == []
    run(c, "mts", [])
    assert cdb.get_channel(c, "mts").broken is False


def test_no_letters_until_marked_or_seven_days(c):
    cdb.set_channel(c, "mts", alerts_on=0)
    bad = mixed("mts", ("mts", "happ", "ru01", "tcp-tls"))
    assert run(c, "mts", bad) == [] and cdb.get_channel(c, "mts").first_run_at == T0
    assert run(c, "mts", bad, now="2026-10-05T12:00:00") == []
    assert len(run(c, "mts", bad, now="2026-10-09T12:00:00")) == 1
    assert cdb.get_channel(c, "mts").alerts_on is True


def N(kind, channel, text, server="", client="happ"):
    return cdb.Note(0, T0, kind, channel, client, server, "", text)


def test_digest_groups_and_collapses():
    notes = [N("channel", "backup", "канал backup неисправен: …"),
             N("cell", "mts", "ru01 TCP TLS (H): не работает — нет ответа", "ru01"),
             N("cell", "home", "him TCP TLS (H): не работает — сеть до сервера", "him"),
             N("cell", "mts", "him WS (H): не работает — сеть до сервера", "him"),
             N("suggest_block", "site2", "uk01 TCP TLS (H): …", "uk01"),
             N("suggest_block", "site2", "uk01 WS (N): …", "uk01", "nekobox"),
             N("unblock", "mts", "uk01 TCP TLS (H) на канале МТС … можно снять", "uk01")]
    subject, body = render_digest(notes, {"him"}, {"mts": "МТС", "site2": "site2", "home": "Дом", "backup": "backup"})
    assert subject == "subs: проверки — 7 событий"
    assert "канал backup неисправен" in body
    assert "him: не работает ни с одного канала" in body and "him WS" not in body
    assert ("похоже на блокировку провайдером: uk01 на канале site2 — сеть до сервера не проходит, "
            "с других каналов работает (2 яч.)") in body
    assert "МТС, H:\n  – ru01 TCP TLS (H): не работает — нет ответа" in body
    assert "можно снять" in body


def test_flush_sends_one_letter_and_marks_sent(c):
    cdb.add_note(c, "cell", "mts", "ru01 TCP TLS (H): не работает", T0, "happ", "ru01", "tcp-tls")
    letters = []
    assert flush(c, lambda s, b, to: letters.append((s, b, to)), "operator@example.org", "https://dashboard.example.org/checks", T0) == 1
    assert letters[0][2] == "operator@example.org" and "Дашборд: https://dashboard.example.org/checks" in letters[0][1]
    assert cdb.pending_notes(c) == []
    assert flush(c, lambda *a: letters.append(a), "x", "y", T0) == 0 and len(letters) == 1


def test_disable_alerts_discards_pending_and_rejects_late_notes(c):
    cdb.add_note(c, "channel", "mts", "mобильный старый", T0)
    cdb.add_note(c, "channel", "home", "домашний новый", T0)
    cdb.set_channel(c, "mts", alerts_off=True)
    cdb.add_note(c, "channel", "mts", "мобильный из работающего пакета", T0)
    letters = []
    assert flush(c, lambda _, body, __: letters.append(body), "x", "y", T0) == 1
    assert "домашний новый" in letters[0] and "обильный" not in letters[0]
    cdb.set_channel(c, "mts", alerts_off=False)
    assert cdb.pending_notes(c) == []


def test_one_server_batch_is_regression_not_mass(c):
    run(c, "home", [(x, R("ok")) for x in cells("home", n=5)])
    notes = run(c, "home", [(x, R("fail", "reply")) for x in cells("home", n=5)], reason="change",
                description="после изменения: ru01 tcp-reality: pbk A → B")
    assert len(notes) == 5 and all(n.startswith("регресс после изменения") for n in notes)
    assert cdb.get_channel(c, "home").mass is False


def test_mute_retracts_pending_cell_and_resets_failure_notification(c):
    cell = ("mts", "happ", "uk01", "ws")
    assert run(c, "mts", [(cell, R("fail"))])
    mark = cdb.add_mark(c, "mute", "mts", "uk01", "", "", "работы", T0)
    assert not flush(c, lambda *_: pytest.fail("muted"), "test@example.org", "", T0)
    cdb.delete_mark(c, mark)
    assert run(c, "mts", [(cell, R("fail"))])


def test_server_wide_unblock_requires_both_clients(c):
    from subs.web.checks import _unblock
    cdb.add_mark(c, "block", "mts", "uk01", "", "", "провайдер", T0)
    for _ in range(3):
        assert not run(c, "mts", [(("mts", "happ", "uk01", "ws"), R("ok")),
                                  (("mts", "nekobox", "uk01", "ws"), R("fail"))])
    [tip] = _unblock(cdb.states(c), cdb.list_marks(c), {}, T0)
    assert not tip["complete"] and "1/2" in tip["text"]


def test_new_small_group_not_suppressed_by_previous_mass_failure(c):
    run(c, "home", wide("home"))
    sent(c)
    small = ("home", "happ", "ru01", "ws")
    versions = {small[2:]: "small:v1"}
    for status in ("ok", "fail", "fail"):
        res = R(status)
        old = update_state(c, small, res, None, "schedule", "", T0, version="small:v1")
        evaluate_run(c, cdb.get_channel(c, "home"), True, "",
                     [Done(small, res, "schedule", "", old)], T0, versions=versions)
    assert not cdb.get_channel(c, "home").mass
    assert [n.kind for n in cdb.pending_notes(c)] == ["cell"]


@pytest.mark.parametrize("changed", [True, False])
def test_recovery_only_for_delivered_comparable_failures(c, changed):
    from subs.checks.runner import CellResult

    ch = cdb.get_channel(c, "mts")
    cell = ("mts", "happ", "ru01", "tcp-tls")
    versions = {cell[2:]: "my:current"}

    def observe(status, at):
        res = CellResult(status, "reply")
        probe = "changed" if changed and status == "ok" else "original"
        rid = cdb.save_result(c, None, "manual", cell, res, at, observation=dict(probe=probe))
        old = update_state(c, cell, res, rid, "manual", "", at, version=versions[cell[2:]])
        evaluate_run(c, ch, True, "", [Done(cell, res, "manual", "", old)], at, versions=versions, recoveries=True)

    observe("fail", T0)
    assert flush(c, lambda *_: None, "x", "", T0, versions) == 1
    observe("ok", "2026-10-01T12:35:00")
    if changed:
        assert not cdb.pending_notes(c)
        return
    [note] = cdb.pending_notes(c)
    assert note.kind == "recovered" and "35 мин" in note.text
    assert not flush(c, lambda *_: pytest.fail("stale"), "x", "", T0, {cell[2:]: "other:new"})


def test_current_scope_applies_to_unblock_delivery(c):
    cell = ("mts", "happ", "ru01", "tcp-tls")
    cdb.add_mark(c, "block", "mts", "ru01", "", "", "test", T0)
    cdb.put_state(c, ("mts", "happ", "ru01", "ws"), status="fail", version="my:old", since=T0, last_at=T0)
    for client in ("happ", "nekobox"):
        cdb.put_state(c, ("mts", client, "ru01", "tcp-tls"), status="ok", version="my:new", ok_streak=3, since=T0, last_at=T0)
    cdb.add_note(c, "unblock", "mts", "test", T0, "happ", "ru01", "tcp-tls")
    assert flush(c, lambda *_: None, "x", "", T0, {cell[2:]: "my:new"}) == 1
