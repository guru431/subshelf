import base64
import copy
import json
import sqlite3
from contextlib import closing
from shutil import copyfile

import pytest

from factory import server_inbounds
from subs import db
from subs.panel import PanelError
from subs.publish import NB_SUFFIX
from subs.sync import preview_sync, run_sync
from subs.transports import TRANSPORTS, client_email

T0 = "2026-09-29T12:00:00"


def NOW():
    return T0


class FakePanel:
    def __init__(self):
        self.inbounds = server_inbounds()
        self.offline = False
        self.fail_add = False
        self.calls = []

    def list_inbounds(self):
        if self.offline:
            raise PanelError("offline")
        return copy.deepcopy(self.inbounds)

    def add_client(self, email, uuid, inbound_id, flow=""):
        assert email.startswith("cl_g-")
        if self.fail_add:
            raise PanelError("Duplicate email")
        self.calls.append(("add", email, uuid, inbound_id, flow))
        next(i for i in self.inbounds if i["id"] == inbound_id)["settings"]["clients"].append(
            {"email": email, "id": uuid})

    def del_client(self, email):
        assert email.startswith("cl_g-")
        self.calls.append(("del", email))
        for ib in self.inbounds:
            cl = ib["settings"].get("clients")
            if cl is not None:
                ib["settings"]["clients"] = [c for c in cl if c["email"] != email]

    def enable_client(self, email, enabled):
        for inbound in self.inbounds:
            for c in inbound["settings"].get("clients", []):
                if c["email"] == email:
                    c["enable"] = enabled
                    return
        raise AssertionError("unknown client")

    def restart_xray(self):
        self.calls.append(("restart",))

    def close(self):
        pass


@pytest.fixture
def env(tmp_path, sqlite_templates):
    registry, _ = sqlite_templates
    db_path = tmp_path / "t.sqlite"
    copyfile(registry, db_path)
    with closing(db.connect(db_path)) as conn:
        panels = {n: FakePanel() for n in ("pl01", "de02", "se02")}
        for i, n in enumerate(panels):
            db.upsert_server(conn, db.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                             domain=f"{n}.nodes.example.org", country="PL", position=i))
        pub = tmp_path / "pub"

        def sync():
            return run_sync(conn, lambda s: panels[s.name], pub, NOW)

        yield conn, panels, pub, sync


def lines(pub, token):
    return base64.b64decode((pub / token).read_text()).decode().splitlines()


def group(conn, slug="fam", servers=("pl01", "de02"), transports=("tcp-reality", "ws")):
    return db.create_group(conn, slug, "Семья", list(servers), list(transports), "", T0)


def test_new_group_gets_clients_on_all_eight_inbounds_and_is_published(env):
    conn, panels, pub, sync = env
    g = group(conn)
    rep = sync()
    for n in ("pl01", "de02"):
        adds = [c for c in panels[n].calls if c[0] == "add"]
        assert len(adds) == len(TRANSPORTS) and all(c[2] == g.uuid for c in adds)
        assert ("add", client_email("fam", "tcp-reality"), g.uuid, 2, "xtls-rprx-vision") in adds
        assert ("add", client_email("fam", "ws"), g.uuid, 8, "") in adds
    assert panels["se02"].calls == []
    assert len(lines(pub, g.token)) == 4
    assert rep.groups["fam"] == "published 4/4"


def test_strict_isolated_group_pause_revoke_and_restart(env):
    registry, panels, pub, sync = env
    g = group(registry, servers=["pl01"])
    sync()

    def policy(paused):
        db.set_policy(registry, "fam", db.get_group(registry, "fam").version, paused=paused, strict=True,
                      isolated=True, userinfo=True, unpublish=lambda token: (pub / token).unlink(missing_ok=True))

    def clients():
        return [c for ib in panels["pl01"].inbounds for c in ib["settings"].get("clients", [])
                if c["email"].startswith("cl_g-fam_")]

    policy(False)
    assert sync().groups["fam"] == "published 2/2"
    ids = {c["id"] for c in clients()}
    assert len(clients()) == len(ids) == 2 and g.uuid not in ids
    assert {line.partition("@")[0].removeprefix("vless://") for line in lines(pub, g.token)} == ids
    policy(True)
    sync()
    assert not (pub / g.token).exists() and all(not c["enable"] for c in clients())
    policy(False)
    db.set_group_enabled(registry, g.slug, True)
    sync()
    assert all(c["enable"] for c in clients()) and {c["id"] for c in clients()} == ids
    db.rotate_group(registry, g.slug, revoked_at=T0)
    operation = db.list_revocations(registry)[0]
    assert {row[0] for row in registry.execute("SELECT uuid_hash FROM revoked_keys WHERE operation=?",
                                              (operation.id,))} == {db.fingerprint(i) for i in ids}
    sync()
    assert not db.pending_revocations(registry)
    db.request_restart(registry, operation.id)
    sync()
    assert ("restart",) in panels["pl01"].calls
    assert registry.execute("SELECT restarted_at FROM revocation_servers WHERE revocation_id=?",
                            (operation.id,)).fetchone()[0] == T0


def test_second_sync_is_idempotent(env):
    conn, panels, pub, sync = env
    group(conn)
    sync()
    before = {n: len(p.calls) for n, p in panels.items()}
    sync()
    assert {n: len(p.calls) for n, p in panels.items()} == before


def test_offline_server_uses_cached_snapshot(env):
    conn, panels, pub, sync = env
    g = group(conn, transports=["tcp-reality"])
    sync()
    panels["de02"].offline = True
    rep = sync()
    assert rep.servers["de02"].startswith("ошибка")
    assert len(lines(pub, g.token)) == 2
    assert db.get_server(conn, "de02").last_error == "offline"


def test_changed_panel_does_not_publish_snapshot_for_old_address(env):
    conn, panels, pub, sync = env
    g = group(conn, servers=["pl01"], transports=["tcp-tls"])
    sync()
    assert lines(pub, g.token)
    server = db.get_server(conn, "pl01")
    server.panel_url = "https://new.example.org/p"
    server.domain = "New.Example.org"
    db.upsert_server(conn, server)
    panels["pl01"].offline = True
    result = sync()
    assert db.get_server(conn, "pl01").snapshot is None
    assert result.groups["fam"] == "not-published 0/1" and result.problems
    assert not (pub / g.token).exists() and result.changes["fam"]["addresses"]


@pytest.mark.parametrize("failure", ["status", "commit"])
def test_publication_restores_previous_files_on_sqlite_failure(env, failure):
    conn, panels, pub, sync = env
    group(conn, servers=["pl01"], transports=["tcp-tls"])
    sync()
    before = {path.name: path.read_bytes() for path in pub.iterdir()}
    db.update_group(conn, "fam", "Семья", ["pl01"], ["ws"], "")
    if failure == "status":
        conn.executescript("""CREATE TRIGGER broken_publish BEFORE UPDATE OF status ON groups
            BEGIN SELECT RAISE(ABORT, 'status failed'); END;""")
    else:
        conn.executescript("""CREATE TABLE deferred_failure (key TEXT REFERENCES groups(slug)
            DEFERRABLE INITIALLY DEFERRED);
            CREATE TRIGGER broken_publish AFTER UPDATE OF status ON groups
            BEGIN INSERT INTO deferred_failure VALUES ('absent'); END;""")
    with pytest.raises(sqlite3.IntegrityError):
        sync()
    assert {path.name: path.read_bytes() for path in pub.iterdir()} == before
    assert db.get_group(conn, "fam").status == "pending"


def test_sync_forecast_leaves_database_panels_and_files_unchanged(env):
    conn, panels, pub, sync = env
    group(conn, servers=["pl01"], transports=["tcp-tls"])
    sync()
    before = conn.total_changes, list(panels["pl01"].calls), sorted(pub.iterdir())
    [plan] = preview_sync(conn, pub)
    assert (plan["status"], plan["built"], plan["expected"]) == ("published", 1, 1)
    assert (conn.total_changes, panels["pl01"].calls, sorted(pub.iterdir())) == before


def test_group_below_half_is_not_published_until_servers_answer(env):
    conn, panels, pub, sync = env
    panels["de02"].offline = panels["se02"].offline = True
    g = group(conn, servers=["pl01", "de02", "se02"], transports=["tcp-reality"])
    assert sync().groups["fam"] == "not-published 1/3"
    assert not (pub / g.token).exists()
    panels["de02"].offline = panels["se02"].offline = False
    assert sync().groups["fam"] == "published 3/3"


def test_empty_database_never_deletes_clients(env):  # необратимая операция
    conn, panels, pub, sync = env
    for p in panels.values():
        p.inbounds = server_inbounds({"tcp-reality": [(client_email("lost", "tcp-reality"), "U")]})
    sync()  # пустая база: ни групп, ни очереди
    group(conn, servers=["pl01"])
    sync()  # есть группа, но чужой cl_g-lost_* не её — не трогаем
    assert not any(c[0] == "del" for p in panels.values() for c in p.calls)


def test_pending_delete_waits_for_offline_server(env):
    conn, panels, pub, sync = env
    group(conn)
    sync()
    for n in db.update_group(conn, "fam", "Семья", ["pl01"], ["tcp-reality", "ws"], ""):
        for t in TRANSPORTS:
            db.queue_delete(conn, n, client_email("fam", t.key))
    panels["de02"].offline = True
    sync()
    assert len(db.pending_deletes(conn)) == len(TRANSPORTS)
    panels["de02"].offline = False
    sync()
    assert db.pending_deletes(conn) == []
    assert len([c for c in panels["de02"].calls if c[0] == "del"]) == len(TRANSPORTS)


def test_waiting_deletes_are_reported_until_server_answers(env):
    conn, panels, pub, sync = env
    group(conn)
    sync()
    for n in db.update_group(conn, "fam", "Семья", ["pl01"], ["tcp-reality", "ws"], ""):
        for t in TRANSPORTS:
            db.queue_delete(conn, n, client_email("fam", t.key))
    panels["de02"].offline = True
    line = f"de02: ждут удаления или проверки отсутствия: {len(TRANSPORTS)} операций — сервер не ответил или выключен"
    assert line in sync().problems
    panels["de02"].offline = False
    rep = sync()
    assert db.pending_deletes(conn) == []
    assert not any("ждут удаления" in p for p in rep.problems)


def test_removed_and_readded_server_ends_with_clients(env):
    conn, panels, pub, sync = env
    g = group(conn)
    sync()
    for t in TRANSPORTS:
        db.queue_delete(conn, "de02", client_email("fam", t.key))  # убрали и сразу вернули
    sync()
    snap_clients = [c["id"] for ib in panels["de02"].inbounds for c in ib["settings"].get("clients", [])]
    assert snap_clients.count(g.uuid) == len(TRANSPORTS)


def test_rotation_replaces_group_clients_and_link(env):
    conn, panels, pub, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    r = db.rotate_group(conn, "fam")
    sync()
    calls = panels["pl01"].calls
    assert len([c for c in calls if c[0] == "del"]) == len(TRANSPORTS)
    assert len([c for c in calls if c[0] == "add" and c[2] == r.uuid]) == len(TRANSPORTS)
    assert not (pub / g.token).exists() and (pub / r.token).exists()


def test_deleted_group_reports_each_node_until_it_recovers(env):
    conn, panels, _, sync = env
    g = group(conn)
    sync()
    db.delete_group(conn, g.slug, revoked_at=T0)
    panels["de02"].offline = True
    sync()

    op, = db.list_revocations(conn)
    assert not db.get_group(conn, g.slug)
    assert op.created_at == T0 and op.action == "delete"
    assert op.servers == {"de02": (None, "панель недоступна или список входов неполон"), "pl01": (T0, "")}
    assert op.token_hash == db.fingerprint(g.token)

    panels["de02"].offline = False
    sync()
    op, = db.list_revocations(conn)
    assert op.servers == {"de02": (T0, ""), "pl01": (T0, "")}


def test_panel_delete_success_without_removal_is_retried(env, monkeypatch):
    conn, panels, _, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    db.delete_group(conn, g.slug)
    with monkeypatch.context() as patch:
        patch.setattr(panels["pl01"], "del_client", lambda _: None)
        sync()
    op, = db.list_revocations(conn)
    assert op.servers["pl01"] == (None, "клиенты ещё в очереди удаления")
    assert len(db.pending_deletes(conn)) == len(TRANSPORTS)
    sync()
    assert db.list_revocations(conn)[0].servers["pl01"] == (T0, "")


def test_incomplete_revocation_readback_stays_pending_after_queue_drains(env, monkeypatch):
    conn, panels, _, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    db.delete_group(conn, g.slug)
    panel = panels["pl01"]
    first_reads = iter([True, True, False])
    list_inbounds = panel.list_inbounds
    with monkeypatch.context() as patch:
        patch.setattr(panel, "list_inbounds",
                      lambda: list_inbounds() if next(first_reads) else [{"protocol": "vless"}])
        sync()
    assert db.pending_deletes(conn) == []
    op, = db.list_revocations(conn)
    assert op.servers["pl01"] == (None, "не удалось подтвердить список клиентов")
    sync()
    assert db.list_revocations(conn)[0].servers["pl01"] == (T0, "")


def test_two_rotations_track_each_old_key_for_the_same_slug(env):
    conn, panels, _, sync = env
    first = group(conn, servers=["pl01"])
    sync()
    second = db.rotate_group(conn, first.slug, revoked_at=T0)
    third = db.rotate_group(conn, first.slug, revoked_at=T0)
    sync()
    ops = db.list_revocations(conn)
    assert [op.token_hash for op in ops] == [db.fingerprint(x.token) for x in (second, first)]
    assert [op.servers["pl01"] for op in ops] == [(T0, ""), (T0, "")]
    clients = [c["id"] for inbound in panels["pl01"].inbounds
               for c in inbound["settings"].get("clients", [])]
    assert set(clients) == {third.uuid}


def test_old_key_under_other_email_is_reported_without_deleting_that_client(env):
    conn, panels, _, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    panels["pl01"].inbounds[1]["settings"]["clients"].append({"id": g.uuid, "email": "other"})
    db.delete_group(conn, g.slug)
    sync()
    assert db.pending_deletes(conn) == []
    op, = db.list_revocations(conn)
    assert op.servers["pl01"] == (None, "старый ключ ещё присутствует в списке панели")
    assert ("del", "other") not in panels["pl01"].calls


@pytest.mark.parametrize("rotate", [False, True])
def test_revocation_during_panel_fetch_never_republishes_old_token(env, monkeypatch, rotate):
    conn, panels, pub, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    panel = panels["pl01"]
    list_inbounds = panel.list_inbounds
    db_path = conn.execute("PRAGMA database_list").fetchone()["file"]

    def revoke_then_list():
        monkeypatch.setattr(panel, "list_inbounds", list_inbounds)
        with closing(db.connect(db_path)) as other:
            operation = db.rotate_group if rotate else db.delete_group
            operation(other, g.slug)
        (pub / g.token).unlink()
        (pub / (g.token + NB_SUFFIX)).unlink()
        return list_inbounds()

    panel.calls.clear()
    monkeypatch.setattr(panel, "list_inbounds", revoke_then_list)
    sync()
    assert not (pub / g.token).exists() and not (pub / (g.token + NB_SUFFIX)).exists()
    assert not any(call[0] == "add" and call[2] == g.uuid for call in panel.calls)
    if rotate:
        fresh = db.get_group(conn, g.slug)
        assert all(fresh.uuid in link for link in lines(pub, fresh.token))


def test_disabled_clients_are_neither_repaired_nor_kept_in_old_publication(env):
    conn, panels, pub, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    panel = panels["pl01"]
    panel.calls.clear()
    for inbound in panel.inbounds:
        for client in inbound["settings"].get("clients", []):
            client["enable"] = False
    rep = sync()
    assert rep.groups[g.slug] == "not-published 0/2"
    assert any("клиент группы отключён" in problem for problem in rep.problems)
    assert panel.calls == []
    assert not (pub / g.token).exists() and not (pub / (g.token + NB_SUFFIX)).exists()


def test_two_groups_on_one_server_do_not_mix(env):  # Review Focus 3
    conn, panels, pub, sync = env
    a = group(conn, slug="ga", servers=["pl01"], transports=["tcp-reality"])
    b = group(conn, slug="gb", servers=["pl01"], transports=["tcp-reality"])
    sync()
    assert all(a.uuid in link and b.uuid not in link for link in lines(pub, a.token))
    assert all(b.uuid in link and a.uuid not in link for link in lines(pub, b.token))


def test_panel_error_on_one_server_does_not_stop_others(env):  # Review Focus 4
    conn, panels, pub, sync = env
    panels["pl01"].fail_add = True
    g = group(conn, transports=["tcp-reality"])
    rep = sync()
    assert any(c[0] == "add" for c in panels["de02"].calls)
    assert any("pl01" in p and "Duplicate email" in p for p in rep.problems)
    assert rep.groups["fam"] == "published 1/2"
    assert len(lines(pub, g.token)) == 1


def test_disabled_server_is_excluded(env):  # Review Focus 5
    conn, panels, pub, sync = env
    group(conn, transports=["tcp-reality"])
    s = db.get_server(conn, "de02")
    s.enabled = False
    db.upsert_server(conn, s)
    rep = sync()
    assert panels["de02"].calls == []
    assert rep.groups["fam"] == "published 1/1"
    assert any("de02" in p for p in rep.problems)


def test_restart_after_add_setting(env):
    conn, panels, pub, sync = env
    db.set_setting(conn, "restart_after_add", "1")
    group(conn, servers=["pl01"])
    sync()
    sync()
    assert panels["pl01"].calls.count(("restart",)) == 1


def test_queued_delete_in_disabled_inbound_is_really_deleted(env):
    conn, panels, pub, sync = env
    group(conn)
    sync()
    email = client_email("fam", "tcp-reality")
    for ib in panels["de02"].inbounds:
        if ib["id"] == 2:
            ib["enable"] = False  # парсер такой вход пропускает, клиент в нём остаётся
    for n in db.update_group(conn, "fam", "Семья", ["pl01"], ["tcp-reality", "ws"], ""):
        db.queue_delete(conn, n, email)
    sync()
    assert ("del", email) in panels["de02"].calls
    assert db.pending_deletes(conn) == []
    assert email not in [c["email"] for ib in panels["de02"].inbounds
                         for c in ib["settings"].get("clients", [])]


def test_panel_factory_error_does_not_stop_other_servers(env):
    conn, panels, pub, sync = env
    g = group(conn, transports=["tcp-reality"])

    def factory(s):
        if s.name == "de02":
            raise ValueError("bad url")
        return panels[s.name]

    rep = run_sync(conn, factory, pub, NOW)
    assert rep.servers["de02"].startswith("ошибка")
    assert db.get_server(conn, "de02").last_error == "bad url"
    assert rep.groups["fam"] == "published 1/2"
    assert len(lines(pub, g.token)) == 1


def test_non_panel_error_on_add_does_not_stop_others(env):
    conn, panels, pub, sync = env

    class Boom(FakePanel):
        def add_client(self, email, uuid, inbound_id, flow=""):
            raise RuntimeError("boom")

    panels["pl01"] = Boom()
    g = group(conn, transports=["tcp-reality"])
    rep = sync()
    assert any(c[0] == "add" for c in panels["de02"].calls)
    assert any("pl01" in p and "boom" in p for p in rep.problems)
    assert rep.groups["fam"] == "published 1/2"
    assert len(lines(pub, g.token)) == 1


def test_unknown_group_client_is_reported_and_not_deleted(env):
    conn, panels, pub, sync = env
    lost = client_email("lost", "tcp-reality")
    panels["pl01"].inbounds = server_inbounds({"tcp-reality": [(lost, "U")]})
    group(conn, servers=["pl01"])
    rep = sync()
    assert f"pl01: незнакомый клиент {lost} (не удаляется)" in rep.problems
    assert not any(c[0] == "del" for c in panels["pl01"].calls)


def test_disabled_group_clients_are_not_reported_unknown(env):
    conn, panels, pub, sync = env
    group(conn, servers=["pl01"])
    group(conn, slug="oth", servers=["pl01"], transports=["tcp-reality"])
    sync()
    db.set_group_enabled(conn, "fam", False)
    rep = sync()
    assert not any("незнакомый" in p for p in rep.problems)


def test_sync_result_is_persisted(env):
    conn, panels, pub, sync = env
    panels["pl01"].inbounds = server_inbounds(
        {"tcp-reality": [(client_email("lost", "tcp-reality"), "U")]})
    group(conn, servers=["pl01"])
    rep = sync()
    assert db.get_setting(conn, "last_sync_at", "") == T0
    assert rep.problems
    assert json.loads(db.get_setting(conn, "last_sync_problems", "")) == rep.problems


def test_on_published_receives_group_links(env):
    conn, panels, pub, _ = env
    db.create_group(conn, "family", "Семья", ["pl01"], ["ws"], "", T0)
    got = {}
    run_sync(conn, lambda s: panels[s.name], pub, NOW, on_published=got.update)
    links, status = got["family"]
    assert status == "published" and len(links) == 1 and links[0].startswith("vless://")


def test_served_check_gets_first_served_token_and_reports(env):
    conn, panels, pub, _ = env
    g = db.create_group(conn, "family", "Семья", ["pl01"], ["ws"], "", T0)
    db.create_group(conn, "other", "Другие", ["pl01"], ["ws"], "", T0)
    seen = []
    rep = run_sync(conn, lambda s: panels[s.name], pub, NOW,
                   check_served=lambda token: seen.append(token) or ["раздача подписки (happ): HTTP 500"])
    assert seen == [g.token]                              # один запрос: .htaccess общий для всех групп
    assert "раздача подписки (happ): HTTP 500" in rep.problems
    assert "раздача подписки (happ): HTTP 500" in json.loads(db.get_setting(conn, "last_sync_problems", ""))


def test_served_check_skipped_without_served_groups_and_never_breaks_sync(env):
    conn, panels, pub, _ = env
    seen = []
    run_sync(conn, lambda s: panels[s.name], pub, NOW, check_served=seen.append)
    assert seen == []                                     # раздавать нечего
    db.create_group(conn, "family", "Семья", ["pl01"], ["ws"], "", T0)

    def boom(_):
        raise RuntimeError("сломался сам запрос")
    rep = run_sync(conn, lambda s: panels[s.name], pub, NOW, check_served=boom)
    assert "раздача подписки: RuntimeError: сломался сам запрос" in rep.problems
    assert rep.groups["family"].startswith("published")


def test_on_published_error_does_not_break_sync(env):
    conn, panels, pub, _ = env
    db.create_group(conn, "family", "Семья", ["pl01"], ["ws"], "", T0)

    def boom(_):
        raise RuntimeError("checks.sqlite занята")
    rep = run_sync(conn, lambda s: panels[s.name], pub, NOW, on_published=boom)
    assert any(p.startswith("проверки:") for p in rep.problems)
    assert rep.groups["family"].startswith("published")


def test_foreign_registry_cannot_clean_publication(env):
    conn, _, pub, sync = env
    g = group(conn)
    sync()
    before = (pub / g.token).read_bytes()
    with closing(db.connect(":memory:")) as other, pytest.raises(ValueError, match="реестр"):
        run_sync(other, None, pub, NOW)
    assert (pub / g.token).read_bytes() == before
    db.delete_group(conn, g.slug)
    sync()
    assert not (pub / g.token).exists()


def test_detach_then_revoke_pins_original_panel(env):
    conn, panels, _, sync = env
    g = group(conn, servers=["pl01"])
    sync()
    db.detach_server(conn, "pl01")
    db.delete_group(conn, g.slug)
    srv = db.get_server(conn, "pl01")
    srv.panel_url = "https://other.example.org/p"
    db.upsert_server(conn, srv)
    panels["pl01"] = FakePanel()
    assert sync().problems
    assert len(db.pending_deletes(conn)) == len(TRANSPORTS)
    assert db.pending_revocations(conn)[0]["server"] == "pl01"
    db.confirm_panel_move(conn, "pl01")
    sync()
    assert not db.pending_revocations(conn) and not db.pending_deletes(conn)


def test_failed_restart_retries_and_uppercase_uuid_is_stable(env, monkeypatch):
    conn, panels, pub, sync = env
    g = group(conn, servers=["pl01"])
    db.set_setting(conn, "restart_after_add", "1")
    panel = panels["pl01"]
    original = panel.restart_xray
    monkeypatch.setattr(panel, "restart_xray", lambda: (_ for _ in ()).throw(PanelError("restart")))
    assert sync().problems
    for ib in panel.inbounds:
        for cl in ib["settings"].get("clients", []):
            cl["id"] = cl["id"].upper()
    monkeypatch.setattr(panel, "restart_xray", original)
    panel.calls.clear()
    assert sync().groups[g.slug] == "published 2/2"
    assert panel.calls == [("restart",)]
    sync()
    assert panel.calls == [("restart",)]
    assert not db.panel_work(conn)


def test_refresh_failure_removes_only_deleted_clients_and_recovers(env, monkeypatch):
    conn, panels, pub, sync = env
    g = group(conn, servers=["pl01"], transports=["ws"])
    sync()
    db.detach_server(conn, "pl01")
    db.update_group(conn, g.slug, g.title, ["pl01"], ["ws"], "")
    db.set_group_enabled(conn, g.slug, True)
    panel = panels["pl01"]
    first = panel.list_inbounds()
    with monkeypatch.context() as patch:
        reads = iter([first, None])
        patch.setattr(panel, "list_inbounds", lambda: next(reads))
        report = sync()
    assert "перечитать" in report.servers["pl01"]
    snapshot = db.get_server(conn, "pl01").snapshot
    assert snapshot and "cl_g-fam_" not in snapshot
    assert not (pub / g.token).exists()
    assert sync().groups[g.slug] == "published 1/1"


def test_invalid_path_does_not_break_other_group_or_offline_retry(env):
    conn, panels, pub, sync = env
    bad = group(conn, servers=["pl01"], transports=["ws"])
    good = group(conn, slug="good", servers=["de02"], transports=["ws"])
    for inbound in panels["pl01"].inbounds:
        if inbound["id"] == 8:
            inbound["streamSettings"]["wsSettings"]["path"] = 123
    report = sync()
    assert any("pl01 ws" in p for p in report.problems)
    assert not (pub / bad.token).exists() and (pub / good.token).exists()
    panels["pl01"].offline = True
    data = json.loads(db.get_server(conn, "de02").snapshot)
    data["ws"]["path"] = 123
    db.save_snapshot(conn, "pl01", json.dumps(data), T0)
    assert sync().groups["good"] == "published 1/1"


def test_serving_rotation_and_composition_diffs(env):
    conn, panels, pub, _ = env
    first = group(conn, slug="aa", servers=["pl01"], transports=["ws"])
    second = group(conn, slug="bb", servers=["pl01"], transports=["ws"])
    seen = []

    def run():
        return run_sync(conn, lambda s: panels[s.name], pub, NOW, check_served=seen.append)

    run()
    db.update_group(conn, first.slug, first.title, ["pl01"], ["tcp-tls"], "")
    report = run()
    assert report.changes["aa"]["removed"] == [("pl01", "ws")]
    assert report.changes["aa"]["added"] == [("pl01", "tcp-tls")]
    assert report.changes["aa"]["excluded"] == [("pl01", "ws")]
    assert conn.execute("SELECT COUNT(*) FROM serving_checks").fetchone()[0] == 2
    run()
    assert seen == [first.token, second.token, first.token]


def test_cli_checks_owner_before_creating_database_and_reports_confirmation_failure(
        env, tmp_path, monkeypatch, capsys):
    import os
    from dataclasses import replace

    from subs import cli
    from subs.config import from_env

    conn, panels, pub, _ = env
    cfg = replace(from_env({"SUBS_HOME": str(tmp_path)}), db=tmp_path / "t.sqlite", public_base="https://subscriptions.example.edu")
    monkeypatch.setattr(cli.sys, "platform", "linux")
    cfg.lock.parent.mkdir()
    monkeypatch.setattr(cli, "from_env", lambda: cfg)
    monkeypatch.setattr(cli, "_lock", lambda p: os.open(p, os.O_CREAT | os.O_RDWR, 0o600))
    monkeypatch.setattr(cli, "now_iso", NOW)
    monkeypatch.setattr(cli, "PanelClient", lambda *args: panels["pl01"])
    monkeypatch.setattr(cli, "served_problems", lambda *args, **kw: [])
    g = group(conn, servers=["pl01"], transports=["ws"])
    assert cli.main(["sync"]) == cli.main(["doctor", "--publication"]) == 0
    for folder in (cfg.pub_dir, cfg.export_dir):
        marker = folder / ".subs-owner"
        saved = marker.read_bytes()
        marker.unlink()
        assert cli.main(["doctor", "--publication"]) == 1
        assert ".subs-owner" in capsys.readouterr().out
        marker.write_bytes(saved)
    backup = cfg
    for pub_path in [pub, tmp_path / "other"]:
        cfg = replace(backup, db=tmp_path / "missing.sqlite", pub_dir=pub_path)
        assert cli.main(["sync"]) == 2 and not cfg.db.exists()
        assert "SUBS_DB" in capsys.readouterr().err
        assert (pub / g.token).is_file() and (cfg.export_dir / "fam.png").is_file()
    cfg = backup
    (pub / g.token).write_bytes(b"broken")
    (cfg.export_dir / "fam.txt").unlink()
    assert cli.main(["doctor", "--publication"]) == 1
    report = capsys.readouterr().out
    assert "fam" in report and "txt" in report and g.token not in report
    db.rotate_group(conn, g.slug)
    panel = panels["pl01"]
    original = panel.list_inbounds
    reads = iter([True, True, True, False])
    monkeypatch.setattr(panel, "list_inbounds", lambda: original() if next(reads) else None)
    assert cli.main(["sync"]) == 1
    run = db.sync_runs(conn)[0]
    assert run["status"] == "частично" and "отзыв №" in str(run["detail"]["problems"])


def test_pairs_and_snapshot_warning_survive_publication(env):
    from subs.checks import jobs
    conn, panels, pub, sync = env
    names = ["pl01", "de02", "se02"]
    keys = ["tcp-tls", "ws", "grpc-tls"]
    g = db.create_group(conn, "my", "Family", names, keys, "", T0,
                        selection=[f"{n}:{k}" for n, k in zip(names, keys)])
    assert sync().groups[g.slug] == "published 3/3"
    assert len(lines(pub, g.token)) == 3 and set(jobs.versions(conn)) == set(zip(names, keys))
    old = db.get_group(conn, "my")
    db.update_group(conn, "my", g.title, names, keys, "", labels="new", selection=g.selection)
    assert db.get_group(conn, "my").status == "published 3/3"
    db.update_group(conn, "my", "New", names, keys, "Text", selection=g.selection)
    assert db.get_group(conn, "my").status == "pending" and (pub / g.token).exists()
    panels["pl01"].offline = True
    assert sync().groups["my"] == "published 3/3"
    assert "pl01" in db.release(conn, old)["warnings"]
    assert db.get_group(conn, "my").status == "published 3/3"


def test_pause_invalidates_measurements_and_old_serve_check(env):
    from subs.checks import jobs
    conn, _, _, sync = env
    g = group(conn, slug="my")
    sync()
    before = jobs.versions(conn)
    old = db.release(conn, g)["version"]
    db.set_group_enabled(conn, "my", False)
    db.set_group_enabled(conn, "my", True)
    assert before != jobs.versions(conn)
    sync()
    assert before != jobs.versions(conn)
    assert not db.store_serving(conn, g, old, [], T0)


def test_dry_run_counts_only_clients_needed_for_usable_pairs(env):
    from subs.model import parse_inbounds, snapshot_to_json
    conn, panels, pub, _ = env
    group(conn, servers=["pl01"], transports=[t.key for t in TRANSPORTS])
    snapshot = parse_inbounds(panels["pl01"].inbounds)
    db.save_snapshot(conn, "pl01", snapshot_to_json(snapshot), T0)
    before = conn.total_changes
    [plan] = preview_sync(conn, pub)
    assert plan["built"] == 0 and plan["after_creation"] == len(plan["needs_client"]) == plan["expected"] == 8
    assert not plan["remaining_issues"] and conn.total_changes == before and not panels["pl01"].calls


def test_verified_batch_and_offline_restore(env, tmp_path, monkeypatch, capsys):
    import os

    from subs import cli, webauth
    from subs.checks import db as cdb
    from subs.config import from_env
    from subs.doctor import readiness
    from subs.export import export_groups

    conn, _, pub, sync = env
    for key in list(os.environ):
        if key.startswith("SUBS_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("SUBS_HOME", str(tmp_path))
    monkeypatch.setenv("SUBS_PUBLIC_BASE", "https://subscriptions.example.edu")
    cfg = from_env()
    cfg.db.parent.mkdir(exist_ok=True)
    for slug in ("ok", "bad", "newone"):
        group(conn, slug=slug, servers=["pl01"], transports=["ws"])
    sync()
    db.set_setting(conn, "check_group", "ok")
    groups = db.list_groups(conn)
    for g in groups:
        if g.slug != "newone":
            issues = ["(happ) HTTP 503"] if g.slug == "bad" else []
            db.store_serving(conn, g, db.release(conn, g)["version"], issues, T0, cfg.public_base)
    export_groups(cfg.export_dir, [(g.slug, g.title, g.token) for g in groups], cfg.public_base,
                  owner=db.get_setting(conn, "registry_id", ""))
    with closing(db.connect(cfg.db)) as dest:
        conn.backup(dest)
    with closing(cdb.connect(cfg.checks_db)):
        pass
    assert cli.main(["export", "--verified-only", "batch"]) == 0
    report = capsys.readouterr().out
    assert "HTTP" not in report and "ошибка" in report and "не проверено" in report
    assert all(g.token not in report for g in groups)
    assert {p.name for p in (cfg.export_dir / "batch").iterdir()} == {"ok.png", "ok.txt", "groups-index.tsv"}
    assert cli.main(["doctor", "--restore", str(tmp_path)]) == 1
    assert "web-auth" in capsys.readouterr().out
    webauth.set_password(cfg.web_auth, "admin", "private-password", iterations=1000)
    def snapshot():
        return {p: p.read_bytes() for p in tmp_path.rglob("*") if p.is_file()}
    before = snapshot()
    assert cli.main(["doctor", "--restore", str(tmp_path)]) == 0
    output = capsys.readouterr().out
    assert "private-password" not in output and "admin" not in output and all(g.token not in output for g in groups)
    assert snapshot() == before
    token = db.get_group(conn, "ok").token
    (pub / (token + ".nb")).write_text("test")
    assert ("Публикация NekoBox", False) in [(name, ok) for name, ok, _ in readiness(cfg, conn, T0)]
