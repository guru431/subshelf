import os
import sqlite3
import subprocess
import sys
from contextlib import closing

import pytest

from subs import db

NOW = "2026-09-29T12:00:00"


@pytest.mark.skipif(os.name != "posix", reason="POSIX process locks")
def test_reopening_database_preserves_sqlite_locks(tmp_path):
    path = tmp_path / "groups #1.sqlite"
    probe = """
import fcntl, sys
with open(sys.argv[1], 'r+b') as f:
    try:
        fcntl.lockf(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        sys.exit(0)
    sys.exit('SQLite lock was released')
"""
    with closing(db.connect(path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        with closing(db.connect(path)) as reader:
            assert reader.execute("PRAGMA user_version").fetchone()[0] > 0
            subprocess.run([sys.executable, "-c", probe, str(path)], check=True, timeout=5)


def test_database_does_not_follow_symlinks(tmp_path):
    target = tmp_path / "groups.sqlite"
    link = tmp_path / "link"
    try:
        link.symlink_to(target)
    except OSError as exc:
        pytest.skip(str(exc))
    with pytest.raises(OSError):
        db.connect(link)
    assert not target.exists()
    target.touch()
    with pytest.raises(OSError):
        db.connect(link)
    assert target.stat().st_size == 0


@pytest.fixture
def conn():
    with closing(db.connect(":memory:")) as c:
        for i, n in enumerate(["pl01", "de02"]):
            db.upsert_server(c, db.Server(name=n, panel_url=f"https://10.0.0.{i}:1/p", api_token="t",
                                          domain=f"{n}.nodes.example.org", country="PL", position=i))
        yield c


def make(conn, **kw):
    args = dict(slug="family", title="Семья", servers=["pl01"], transports=["tcp-reality"], announce="")
    args.update(kw)
    return db.create_group(conn, now=NOW, **args)


def test_create_group_generates_uuid_and_token(conn):
    g = make(conn)
    assert len(g.token) == 32 and len(g.uuid) == 36
    assert db.get_group(conn, "family") == g


@pytest.mark.parametrize("kwargs,msg", [
    (dict(slug="Семья"), "Идентификатор"),
    (dict(slug="family\n"), "Идентификатор"),
    (dict(slug="new"), "занят дашбордом"),
    (dict(title="x" * 26), "Название"),
    (dict(title="  "), "Название"),
    (dict(servers=[]), "сервер"),
    (dict(servers=["nope"]), "Неизвестные серверы"),
    (dict(transports=[]), "протокол"),
    (dict(transports=["tcp"]), "Неизвестные протоколы"),
    (dict(announce="x" * 201), "Объявление"),
])
def test_create_group_validation(conn, kwargs, msg):
    with pytest.raises(ValueError, match=msg):
        make(conn, **kwargs)


def test_duplicate_slug_rejected(conn):
    make(conn)
    with pytest.raises(ValueError, match="уже есть"):
        make(conn)


def test_update_returns_removed_servers_and_keeps_identity(conn):
    g = make(conn, servers=["pl01", "de02"])
    assert db.update_group(conn, "family", "Дом", ["pl01"], ["ws"], "привет") == ["de02"]
    g2 = db.get_group(conn, "family")
    assert (g2.title, g2.servers, g2.transports, g2.announce) == ("Дом", ["pl01"], ["ws"], "привет")
    assert (g2.uuid, g2.token) == (g.uuid, g.token)


def test_rotate_changes_uuid_and_token(conn):
    g = make(conn)
    r = db.rotate_group(conn, "family")
    assert r.uuid != g.uuid and r.token != g.token


def test_delete_returns_servers(conn):
    make(conn, servers=["pl01", "de02"])
    assert db.delete_group(conn, "family") == ["pl01", "de02"]
    assert db.get_group(conn, "family") is None


@pytest.mark.parametrize("action", [
    lambda c, unpublish: db.delete_group(c, "family", unpublish=unpublish),
    lambda c, unpublish: db.rotate_group(c, "family", unpublish=unpublish),
    lambda c, unpublish: db.update_group(c, "family", "Дом", ["pl01"], ["ws"], "", unpublish=unpublish),
])
def test_revocation_rolls_back_if_queue_insert_fails(conn, action):
    g = make(conn, servers=["pl01", "de02"])
    revoked = []
    conn.executescript("""
        CREATE TRIGGER queue_failure BEFORE INSERT ON pending_deletes
        WHEN EXISTS (SELECT 1 FROM pending_deletes)
        BEGIN SELECT RAISE(ABORT, 'queue failure'); END;
    """)
    with pytest.raises(sqlite3.IntegrityError, match="queue failure"):
        action(conn, revoked.append)
    assert db.get_group(conn, g.slug) == g
    assert db.pending_deletes(conn) == []
    assert db.list_revocations(conn) == []
    assert revoked == []


def test_status_keeps_published_at_when_none(conn):
    make(conn)
    db.set_group_status(conn, "family", "published 1/1", NOW)
    db.set_group_status(conn, "family", "kept-previous 0/1", None)
    g = db.get_group(conn, "family")
    assert (g.status, g.published_at) == ("kept-previous 0/1", NOW)


def test_revocation_rolls_back_if_tracking_cannot_be_saved(conn):
    g = make(conn)
    conn.executescript("""
        CREATE TRIGGER tracking_failure BEFORE INSERT ON revocation_servers
        BEGIN SELECT RAISE(ABORT, 'tracking failure'); END;
    """)
    unpublished = []
    with pytest.raises(sqlite3.IntegrityError, match="tracking failure"):
        db.delete_group(conn, g.slug, unpublish=unpublished.append)
    assert db.get_group(conn, g.slug) == g
    assert db.pending_deletes(conn) == [] and db.list_revocations(conn) == []
    assert unpublished == []


def test_list_groups_enabled_only(conn):
    make(conn)
    make(conn, slug="work")
    db.set_group_enabled(conn, "work", False)
    assert [g.slug for g in db.list_groups(conn, enabled_only=True)] == ["family"]


def test_pending_deletes_queue(conn):
    db.queue_delete(conn, "pl01", "cl_g-aa_VLESS-ws")
    db.queue_delete(conn, "pl01", "cl_g-aa_VLESS-ws")
    items = db.pending_deletes(conn)
    assert [(s, e) for _, s, e in items] == [("pl01", "cl_g-aa_VLESS-ws")]
    db.done_delete(conn, items[0][0])
    assert db.pending_deletes(conn) == []


def test_sync_lock_owner_reaps_interrupted_run_and_preserves_waiters(conn):
    orphan = db.begin_sync_run(conn, "CLI", NOW)
    db.claim_sync_run(conn, orphan, NOW)
    waiter = db.begin_sync_run(conn, "CLI", NOW)
    for _ in range(55):
        run = db.begin_sync_run(conn, "CLI", NOW)
        db.claim_sync_run(conn, run, NOW)
        db.finish_sync_run(conn, run, NOW, "готово", {})
    assert not conn.execute("SELECT 1 FROM sync_runs WHERE id=?", (orphan,)).fetchone()
    assert conn.execute("SELECT status FROM sync_runs WHERE id=?", (waiter,)).fetchone()[0] == "waiting"


def test_revocations_are_added_to_legacy_db_without_discarding_the_queue(tmp_path):
    path = tmp_path / "legacy.sqlite"
    with closing(sqlite3.connect(path)) as conn:
        old_schema = db.SCHEMA.split("CREATE TABLE IF NOT EXISTS revocations", 1)[0]
        conn.executescript(old_schema)
        db.queue_delete(conn, "pl01", "cl_g-legacy_VLESS-ws")
    with closing(db.connect(path)) as conn:
        assert db.list_revocations(conn) == []
        assert db.pending_deletes(conn) == [(1, "pl01", "cl_g-legacy_VLESS-ws")]


def test_queue_delete_refuses_foreign_clients(conn):
    with pytest.raises(ValueError):
        db.queue_delete(conn, "pl01", "cl_old_VLESS-ws")


def test_settings_default_and_set(conn):
    assert db.get_setting(conn, "interval_hours", "1") == "1"
    db.set_setting(conn, "interval_hours", "6")
    assert db.get_setting(conn, "interval_hours", "1") == "6"


def test_snapshot_and_error_bookkeeping(conn):
    db.save_error(conn, "pl01", "timeout", NOW)
    db.save_snapshot(conn, "pl01", "{}", "2026-09-29T12:15:00")
    s = db.get_server(conn, "pl01")
    assert (s.snapshot, s.snapshot_at, s.last_error) == ("{}", "2026-09-29T12:15:00", None)
    db.save_error(conn, "pl01", "down", "2026-09-29T12:30:00")
    s = db.get_server(conn, "pl01")
    assert (s.snapshot, s.last_error) == ("{}", "down")


@pytest.mark.parametrize("name,msg", [("fi01\n", "Имя сервера"), ("new", "занято дашбордом")])
def test_server_name_validation(conn, name, msg):
    with pytest.raises(ValueError, match=msg):
        db.upsert_server(conn, db.Server(name=name, panel_url="https://192.0.2.9:1/p", api_token="t",
                                         domain="fi01.nodes.example.org", country="FI"))


def test_servers_ordered_by_position(conn):
    assert [s.name for s in db.list_servers(conn)] == ["pl01", "de02"]


def test_create_group_deduplicates_servers_and_transports(conn):
    g = make(conn, servers=["pl01", "de02", "pl01"], transports=["ws", "ws", "tcp-reality"])
    stored = db.get_group(conn, "family")
    assert stored.servers == ["pl01", "de02"]
    assert stored.transports == ["tcp-reality", "ws"]
    assert stored == g


def test_update_group_deduplicates_servers_and_transports(conn):
    make(conn, servers=["pl01", "de02"])
    db.update_group(conn, "family", "Дом", ["de02", "pl01", "de02"], ["ws", "tcp-reality", "ws"], "")
    stored = db.get_group(conn, "family")
    assert stored.servers == ["pl01", "de02"]
    assert stored.transports == ["tcp-reality", "ws"]


def test_group_follows_registry_and_transport_order(conn):
    """Порядок групп — общий: серверы по position реестра (и после её смены), протоколы по TRANSPORTS."""
    make(conn, servers=["de02", "pl01"], transports=["ws", "grpc-reality", "tcp-reality", "tcp-tls"])
    g = db.get_group(conn, "family")
    assert g.servers == ["pl01", "de02"]
    assert g.transports == ["tcp-tls", "tcp-reality", "grpc-reality", "ws"]
    de02 = db.get_server(conn, "de02")
    de02.position = -1
    db.upsert_server(conn, de02)
    assert [x.servers for x in db.list_groups(conn)] == [["de02", "pl01"]]


def test_stale_group_does_not_unpublish_or_queue_deletes(conn):
    g = make(conn, servers=["pl01", "de02"])
    db.update_group(conn, g.slug, "Новое", g.servers, g.transports, "", labels="ab")
    with pytest.raises(db.EditConflict):
        db.update_group(conn, g.slug, g.title, ["pl01"], g.transports, "text",
                        version=g.version, unpublish=lambda _: pytest.fail("unpublished"))
    assert not db.pending_deletes(conn)
    assert db.get_group(conn, g.slug).labels == "ab"


def test_reused_slug_has_no_external_source_or_history(conn):
    g = make(conn, servers=[], transports=[], upstream="https://first.example/test", labels="first")
    with conn:
        db.record_external_import(conn, g.slug, {"a"}, NOW, rows=["vless://u@node.example:443"])
        conn.execute("INSERT INTO source_health(slug,previous_count) VALUES (?,1)", (g.slug,))
    db.delete_group(conn, g.slug, revoked_at=NOW)
    make(conn)
    current = db.get_group(conn, g.slug)
    assert not current.source_url and not current.labels and current.instance != g.instance
    assert not db.external_import_history(conn, g.slug) and db.external_import_nodes(conn, g.slug) is None
    assert not conn.execute("SELECT 1 FROM source_health WHERE slug=?", (g.slug,)).fetchone()


def test_external_history_survives_switch(conn):
    g = make(conn, servers=[], transports=[], upstream="https://first.example/test")
    with conn:
        db.record_external_import(conn, g.slug, {"a"}, NOW)
    db.update_group(conn, g.slug, g.title, [], [], "", upstream="https://second.example/test")
    assert len(db.external_import_history(conn, g.slug)) == 1
    with conn:
        db.record_external_import(conn, g.slug, {"b"}, NOW)
    latest, older = db.external_import_history(conn, g.slug)
    assert latest["series"] != older["series"]
    assert latest["removed"] == 0
