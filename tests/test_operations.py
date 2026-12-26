from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import Mock
import base64
import os
import re
import subprocess
import zipfile

from fastapi.testclient import TestClient
import pytest

from factory import server_inbounds
from subs import backup, cli, db, external, file_batch, locking, panel, publish, webauth
from subs.checks import alerts, notify, proc
from subs.checks import db as checks
from subs.config import from_env, read_inventory
from subs.export import export_groups
from subs.public import create_publisher
from subs.sync import run_sync
from subs.web.app import create_app

AT = "2026-12-17T10:00:00+00:00"
BASE = "https://subscriptions.example.org"
TOKEN = "S" * 24


def test_online_backup_sealed_rollback_and_integrity(tmp_path, monkeypatch):
    cfg = from_env({"SUBS_HOME": str(tmp_path / "source"), "SUBS_PUBLIC_BASE": BASE})
    monkeypatch.setenv("SUBS_HOME", str(tmp_path / "source"))
    monkeypatch.setattr("subs.doctor.public_base_error", lambda _: "")
    webauth.set_password(cfg.web_auth, "admin", "test-password", iterations=1000)
    archive, dest = tmp_path / "copy.zip", tmp_path / "restored"
    with closing(db.connect(cfg.db)) as registry, closing(checks.connect(cfg.checks_db)) as queue:
        db.set_setting(registry, "latest", "in-wal")
        checks.operation_note(queue, "queue", "event", AT)
        db.set_setting(registry, "registry_id", "x")
        publish.publish(cfg.pub_dir, [], 1, "")
        (cfg.pub_dir / ".subs-owner").write_bytes(b"x")
        export_groups(cfg.export_dir, [], cfg.public_base, owner="x")
        backup.backup(cfg, archive)
        with pytest.raises(FileExistsError):
            backup.backup(cfg, archive)
    if os.name == "posix":
        assert archive.stat().st_mode & 0o777 == 0o600
    report = backup.restore(archive, dest, cfg)
    assert all(ok for _, ok, _ in report), report
    with closing(db.connect(dest / "data/subs.sqlite")) as registry, \
            closing(checks.connect(dest / "data/checks.sqlite")) as queue:
        assert db.get_setting(registry, "latest", "") == "in-wal"
        assert checks.pending_notes(queue)[0].text == "event"
    with pytest.raises(ValueError):
        backup.restore(archive, dest, cfg)
    with zipfile.ZipFile(archive) as source, zipfile.ZipFile(tmp_path / "bad.zip", "w") as bad:
        for name in source.namelist():
            bad.writestr(name, b"wrong" if name.endswith("web-auth") else source.read(name))
    with pytest.raises(ValueError, match="SHA-256"):
        backup.restore(tmp_path / "bad.zip", tmp_path / "bad", cfg)
    assert not (tmp_path / "bad").exists()


def test_restore_publication_after_failed_rollback(tmp_path, monkeypatch):
    name = TOKEN
    target = tmp_path / name
    target.write_bytes(b"old")
    real = os.replace

    def fail(src, dest):
        if Path(dest) == target and Path(src).read_bytes() == b"old":
            raise OSError("disk full")
        real(src, dest)

    with monkeypatch.context() as mp:
        mp.setattr(os, "replace", fail)
        with pytest.raises(ExceptionGroup):
            with file_batch.file_batch(tmp_path, {name: b"new"}, 0o644, publication=True):
                raise ValueError("commit failed")
    assert target.read_bytes() == b"new"
    orphan = tmp_path / (file_batch.PUBLICATION_PREFIX + "interrupted")
    orphan.mkdir()
    file_batch.recover_publication(tmp_path, "")
    assert target.read_bytes() == b"old" and not orphan.exists()


def test_publisher_matches_variants_and_rejects_non_tokens(tmp_path, monkeypatch):
    monkeypatch.setenv("SUBS_NB_UA", "neko|exclave|matsuri")
    monkeypatch.setenv("SUBS_NB_FILTER_XHTTP", "1")
    links = ["vless://u@node.example.org:443?fp=firefox&type=tcp",
             "vless://v@alt.example.org:443?type=xhttp"]
    output = publish.GroupOutput(TOKEN, "Test", "", links, 2, userinfo="upload=2; download=4")
    with pytest.raises(ValueError):
        publish.render_htaccess([replace(output, userinfo="total=1\ninvalid")], 1, "")
    extra = tmp_path / "apple-app-site-association"
    extra.write_bytes(b"foreign")
    publish.publish(tmp_path, [output], 1, "")
    with TestClient(create_publisher(tmp_path)) as client:
        for key in (".htaccess", ".subs-owner", publish.PUBLIC_FILES, extra.name, TOKEN + ".nb", "docs"):
            assert client.get("/" + key).status_code == 404
        assert client.get("/" + TOKEN).text == publish.render_body(links)
        reply = client.get("/" + TOKEN, headers={"User-Agent": "Exclave"})
        assert base64.b64decode(reply.text) == b"vless://u@node.example.org:443?type=tcp"
        assert reply.headers["subscription-userinfo"] == output.userinfo
    publish.publish(tmp_path, [], 1, "")
    assert extra.is_file() and not (tmp_path / TOKEN).exists()


def test_publisher_serves_unicode_headers_and_support_link_for_get_and_head(tmp_path):
    output = publish.GroupOutput(TOKEN, "Семья", "Обновление", ["test"], 1)
    publish.publish(tmp_path, [output], 1, "https://support.example.org/я%20x")
    path = tmp_path / ".htaccess"
    rules = path.read_text(encoding="utf-8")
    assert "%%D1%%8F%%20x" in rules
    expected = {"profile-title": "base64:" + base64.b64encode(output.title.encode()).decode(),
                "announce": "base64:" + base64.b64encode(output.announce.encode()).decode(),
                "support-url": "https://support.example.org/%D1%8F%20x"}
    # A pre-existing rules file may still have raw UTF-8 header values.
    legacy = rules.replace(expected["profile-title"], output.title).replace(expected["announce"], output.announce)
    legacy = legacy.replace("%%D1%%8F", "я")
    with TestClient(create_publisher(tmp_path)) as client:
        for contents in (rules, legacy):
            path.write_text(contents, encoding="utf-8")
            for method in ("GET", "HEAD"):
                reply = client.request(method, "/" + TOKEN)
                assert reply.status_code == 200
                assert {name: reply.headers[name] for name in expected} == expected
                assert bool(reply.content) == (method == "GET")


@pytest.mark.parametrize("sessions", ["0", "1"])
def test_login_rate_limit_returns_retry_after(tmp_path, monkeypatch, sessions):
    cfg = from_env({"SUBS_HOME": str(tmp_path), "SUBS_WEB_SESSIONS": sessions})
    webauth.set_password(cfg.web_auth, "admin", "test-password", iterations=1000)
    monkeypatch.setattr(webauth, "check", Mock(return_value=False))
    clock = Mock()
    clock.monotonic.return_value = 10
    monkeypatch.setattr("subs.web.access.time", clock)
    with TestClient(create_app(cfg, now=lambda: AT), base_url=BASE) as client:
        def attempt():
            if cfg.web_sessions:
                return client.post("/login", data={"user": "admin", "password": "bad"}, headers={"Origin": BASE})
            return client.get("/", auth=("admin", "bad"))

        for _ in range(12):
            assert attempt().status_code == 401
        denied = attempt()
        assert denied.status_code == 429 and denied.headers.get("retry-after") == "30"
        assert webauth.check.call_count == 12
        clock.monotonic.return_value += 30
        assert attempt().status_code == 401 and webauth.check.call_count == 13


def test_cookie_session_origin_csrf_logout_and_audit(tmp_path):
    cfg = from_env({"SUBS_HOME": str(tmp_path), "SUBS_WEB_SESSIONS": "1"})
    webauth.set_password(cfg.web_auth, "admin", "test-password", iterations=1000)
    origin = {"Origin": BASE}
    with TestClient(create_app(cfg, now=lambda: AT), base_url=BASE, follow_redirects=False) as client:
        data = {"user": "admin", "password": "test-password"}
        assert client.post("/login", data=data).status_code == 403
        logged = client.post("/login", data=data, headers=origin)
        assert logged.status_code == 303
        assert all(k in logged.headers["set-cookie"].lower() for k in ("secure", "httponly", "samesite=strict"))
        page = client.get("/?error=bogus-content")
        assert "bogus-content" not in page.text and page.headers["cache-control"] == "no-store"
        token = re.search(r'const csrf = "([^"]+)"', page.text)[1]
        assert client.post("/settings", headers=origin).status_code == 403
        data = {"interval_hours": "1", "_csrf": token}
        assert client.post("/settings", headers=origin, data=data).status_code == 303
        assert client.post("/logout", headers=origin, data=data).status_code == 303
        assert client.get("/").status_code == 401
    with closing(db.connect(cfg.db)) as registry:
        assert tuple(registry.execute("SELECT actor,action,result FROM audit_log").fetchone()) == (
            "admin", "save_settings", 303)


def test_quarantine_approval_is_bound_to_content(tmp_path, monkeypatch):
    monkeypatch.setenv("SUBS_SOURCE_DROP_PERCENT", "50")
    public = [f"vless://u@n{i}.example.org:443#N" for i in range(4)]
    nodes = public[:]
    monkeypatch.setattr(external, "fetch_links", lambda _: nodes)
    with closing(db.connect(":memory:")) as conn:
        g = db.create_group(conn, "up", "Provider", [], [], "", AT, upstream=BASE)
        run_sync(conn, None, tmp_path, lambda: AT)
        nodes[:] = public[:1] + ["vless://x@127.0.0.1:1#Expired"]
        assert run_sync(conn, None, tmp_path, lambda: AT).groups["up"].startswith("kept-previous")
        assert external.source_health(conn, g.slug)["candidate_count"] == 1
        with conn:
            conn.execute("UPDATE source_health SET accepted=candidate")
        nodes[0] = public[1]
        assert run_sync(conn, None, tmp_path, lambda: AT).groups["up"].startswith("kept-previous")
        with conn:
            conn.execute("UPDATE source_health SET accepted=candidate")
        run_sync(conn, None, tmp_path, lambda: AT)
        assert base64.b64decode((tmp_path / g.token).read_bytes()).decode() == public[1]


def test_examples_import_and_recover(tmp_path):
    examples = Path(__file__).resolve().parents[1] / "examples"
    with closing(checks.connect(":memory:")) as queue:
        channels = [checks.Channel(**row) for row in read_inventory(examples / "channels.json")]
        assert all(checks.seed_channels(queue, channels))
    with closing(db.connect(":memory:")) as conn:
        inventory = read_inventory(examples / "servers.json")
        node = inventory[0]
        path = tmp_path / node["name"] / "proxy"
        path.mkdir(parents=True)
        (path / "_3x-ui.txt").write_text(f"server: https://{node['host']}:443/api\nuser: test\npass: t\n")
        cli.import_servers(conn, tmp_path, inventory, make_token=lambda *a: "t", now=lambda: AT)
        export_groups(tmp_path / "out", [("my", "Family", TOKEN)], BASE)
        p = Mock()
        inbounds = server_inbounds()
        key = "00000000-0000-4000-8000-000000000001"
        inbounds[1]["settings"]["clients"].append({"email": "cl_g-my_VLESS-tcp-tls", "id": key})
        p.list_inbounds.return_value = inbounds
        assert backup.recover(conn, tmp_path / "out/groups-index.tsv", AT, lambda _: p, tmp_path / "pub") == 0
        group = db.get_group(conn, "my")
        assert not group.enabled and group.token == TOKEN and group.uuid == key


def test_core_timeout_and_mta(monkeypatch, tmp_path):
    process = Mock()
    process.poll.return_value = None
    process.wait.side_effect = [subprocess.TimeoutExpired("core", 3), 0]
    terminate = Mock()
    monkeypatch.setattr(proc, "terminate", terminate)
    work = tmp_path / "core"
    work.mkdir()
    core = proc.CoreProcess(process, work, (work / "core.log").open("wb"))
    core.stop()
    assert not work.exists()
    terminate.assert_called_with(process, force=True)
    run = Mock()
    monkeypatch.setattr(subprocess, "run", run)
    monkeypatch.setenv("SUBS_PANEL_VERIFY_TLS", "false")
    assert not panel._verify_tls()
    monkeypatch.delenv("SUBS_PANEL_VERIFY_TLS")
    assert panel._verify_tls()
    monkeypatch.delenv("SUBS_NOTIFY_TRANSPORT", raising=False)
    monkeypatch.setattr(proc.shutil, "which", lambda name: "/opt/tools/" + name)
    alerts.send_mail("Test", "Message", "operator@example.org")
    assert run.call_args.args[0][0] == "/opt/tools/sendmail"
    assert b"To: operator@example.org" in run.call_args.kwargs["input"]
    monkeypatch.setattr(proc.shutil, "which", lambda name: None)
    with pytest.raises(FileNotFoundError, match="sendmail"):
        alerts.send_mail("Test", "Message", "operator@example.org")
    assert run.call_count == 1


def test_operation_digest_retries_without_sql_lock(tmp_path):
    cfg = from_env({"SUBS_HOME": str(tmp_path)})
    with closing(db.connect(cfg.db)) as registry:
        db.set_setting(registry, "check_mail_to", "operator@example.org")
        notify.sync_events(cfg, registry, ["https://example.org/secret"], {}, AT)
    with closing(checks.connect(cfg.checks_db)) as queue:
        def deliver(subject, body, to):
            with closing(checks.connect(cfg.checks_db)) as other:
                other.execute("BEGIN IMMEDIATE")
            assert "secret" not in body and "Синхронизация" in body
            raise OSError("offline")

        with pytest.raises(OSError):
            alerts.flush(queue, deliver, "operator@example.org", "", AT)
        assert alerts.flush(queue, Mock(), "operator@example.org", "", AT) == 1
        assert not checks.pending_notes(queue)


def test_system_checks_use_active_notification_transport_and_dig_path(tmp_path, monkeypatch):
    from subs import doctor

    cfg = from_env({"SUBS_HOME": str(tmp_path / "empty")})
    probe = Mock(return_value=True)
    monkeypatch.setattr(doctor, "command_ok", probe)
    monkeypatch.setattr(doctor.shutil, "which", lambda name: "/opt/tools/" + name)
    monkeypatch.setenv("SUBS_NOTIFY_TRANSPORT", "webhook")
    monkeypatch.delenv("SUBS_NOTIFY_URL", raising=False)
    with closing(db.connect(":memory:")) as registry:
        db.set_setting(registry, "check_mail_to", "operator@example.org")
        report = {name: ok for name, ok, _ in doctor.system_checks(cfg, registry)}
        assert report["DNS"] and "sendmail" not in report
        assert not report["Уведомления"]
        assert probe.call_args.args[0][0] == "/opt/tools/dig"
        monkeypatch.setenv("SUBS_NOTIFY_TRANSPORT", "sendmail")
        report = {name: ok for name, ok, _ in doctor.system_checks(cfg, registry)}
        assert report["sendmail"]
        monkeypatch.setattr(doctor.shutil, "which", lambda name: None)
        report = {name: ok for name, ok, _ in doctor.system_checks(cfg, registry)}
        assert not report["sendmail"] and not report["DNS"] and probe.call_count == 2


def test_default_digest_transport_uses_configured_recipient(monkeypatch):
    monkeypatch.delenv("SUBS_NOTIFY_TRANSPORT", raising=False)
    monkeypatch.setenv("SUBS_CHECK_MAIL_TO", "default@example.org")
    monkeypatch.setattr(proc.shutil, "which", lambda name: "/opt/tools/" + name)
    send = Mock()
    monkeypatch.setattr(subprocess, "run", send)
    with closing(db.connect(":memory:")) as registry, closing(checks.connect(":memory:")) as queue:
        db.set_setting(registry, "check_mail_to", "operator@example.org")
        checks.operation_note(queue, "sync", "event", AT)
        checks.operation_note(queue, "sync", "event", AT)
        assert alerts.flush(queue, alerts.send_mail, notify.destination(registry), "", AT) == 1
        assert b"To: operator@example.org" in send.call_args.kwargs["input"]
    notify.send_digest("Report", "Message https://node.example.org/private-path")
    assert b"To: default@example.org" in send.call_args.kwargs["input"]
    assert b"private-path" not in send.call_args.kwargs["input"]


def test_provider_expiry_alert_reads_unix_seconds(tmp_path, monkeypatch):
    cfg = from_env({"SUBS_HOME": str(tmp_path)})
    monkeypatch.setenv("SUBS_NOTIFY_TRANSPORT", "sendmail")
    rows = external.extract_links(b"#subscription-userinfo: expire=1798761600\nvless://u@node.example:443")
    with closing(db.connect(":memory:")) as registry:
        db.set_setting(registry, "check_mail_to", "operator@example.org")
        group = db.create_group(registry, "up", "Provider", [], [], "", AT, upstream=BASE)
        with registry:
            db.record_external_import(registry, group.slug, external.node_fingerprints(rows), AT, rows=rows)
        notify.sync_events(cfg, registry, [], {}, "2026-12-25T00:00:00+00:00")
        assert not cfg.checks_db.exists()
        notify.sync_events(cfg, registry, [], {}, "2026-12-25T00:00:01+00:00")
        with closing(checks.connect(cfg.checks_db)) as queue:
            [note] = checks.pending_notes(queue)
            assert note.channel == "@expiry-up"


@pytest.mark.parametrize("transport", ["telegram", "ntfy", "webhook", "unknown"])
def test_queue_requires_a_configured_remote_destination(tmp_path, monkeypatch, transport):
    cfg = from_env({"SUBS_HOME": str(tmp_path)})
    monkeypatch.setenv("SUBS_NOTIFY_TRANSPORT", transport)
    monkeypatch.setenv("SUBS_TELEGRAM_TOKEN", "test-token")
    monkeypatch.setenv("SUBS_TELEGRAM_CHAT", " ")
    monkeypatch.delenv("SUBS_NOTIFY_URL", raising=False)
    with closing(db.connect(":memory:")) as registry:
        notify.sync_events(cfg, registry, ["failed"], {}, AT)
        assert not cfg.checks_db.exists()
        monkeypatch.setenv("SUBS_NOTIFY_URL", "https://events.example.org/digest")
        monkeypatch.setenv("SUBS_TELEGRAM_CHAT", "test-chat")
        if transport == "unknown":
            assert not notify.destination(registry)
            return
        assert notify.destination(registry) == transport
        notify.sync_events(cfg, registry, ["failed"], {}, AT)
        with closing(checks.connect(cfg.checks_db)) as queue:
            assert len(checks.pending_notes(queue)) == 1
        if transport == "telegram":
            monkeypatch.delenv("SUBS_TELEGRAM_TOKEN")
            assert not notify.destination(registry)


@pytest.mark.parametrize("url", ["", "http://events.example.org", "https://user:private@events.example.org"])
def test_invalid_notification_url_is_delivery_error(monkeypatch, url):
    monkeypatch.setenv("SUBS_NOTIFY_TRANSPORT", "webhook")
    monkeypatch.setenv("SUBS_NOTIFY_URL", url)
    client = Mock()
    monkeypatch.setattr(notify.httpx, "Client", client)
    with pytest.raises(OSError, match="HTTPS") as error:
        notify.send_digest("Report", "Message")
    assert not notify.destination(None)
    assert "private" not in str(error.value)
    client.assert_not_called()


@pytest.mark.skipif(os.name != "nt", reason="Windows msvcrt")
def test_windows_wait_retries_only_lock_contention(tmp_path, monkeypatch):
    import errno
    import msvcrt
    from contextlib import ExitStack

    lock = tmp_path / "traffic.lock"
    with ExitStack() as owner:
        assert owner.enter_context(locking.exclusive(lock))
        with locking.exclusive(lock) as acquired:
            assert not acquired
        sleeps = []

        def release_after_retries(delay):
            sleeps.append(delay)
            if len(sleeps) == 12:
                owner.close()

        monkeypatch.setattr("time.sleep", release_after_retries)
        with locking.exclusive(lock, wait=True) as acquired:
            assert acquired and len(sleeps) == 12
    monkeypatch.setattr(msvcrt, "locking", Mock(side_effect=OSError(errno.EBADF, "bad fd")))
    with pytest.raises(OSError, match="bad fd"), locking.exclusive(lock, wait=True):
        pytest.fail("unexpected lock acquisition")


@pytest.mark.skipif(os.name != "posix", reason="POSIX flock")
def test_cli_sync_takes_exclusive_lock(tmp_path):
    import fcntl
    lock = tmp_path / "nested/sync.lock"
    fd = cli._lock(lock)
    try:
        with lock.open("r+") as another, pytest.raises(BlockingIOError):
            fcntl.flock(another, fcntl.LOCK_EX | fcntl.LOCK_NB)
    finally:
        os.close(fd)


def test_offline_asn_uses_specific_entry_without_external_asn_lookup(tmp_path, monkeypatch, caplog, documentation_egress):
    from subs.checks import channels

    networks = tmp_path / "networks"
    networks.write_bytes(b"192.0.2.0/24 AS64496 One\n192.0.2.3/32\nbad-secret AS64496\n"
                         b"192.0.2.3/32 invalid\n\xff\n192.0.2.0/28 AS64497 Two\n")
    monkeypatch.setenv("SUBS_ASN_DB", str(networks))

    def curl(args, *rest):
        assert args[-1] == channels.ZONE_IP_URL
        return 0, '"192.0.2.3"', "", 0

    result = channels.check_egress(curl, "direct", "", "asn:AS64497")
    assert result.ok and result.asn == "AS64497" and result.org == "Two"
    assert all(f"строка {n}" in caplog.text for n in (2, 3, 4, 5))
    assert "bad-secret" not in caplog.text


def test_migration_of_unversioned_registry_with_publication(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    with closing(sqlite3.connect(path)) as old:
        old.executescript(db.SCHEMA)
        with old:
            old.execute("INSERT INTO groups(slug,title,servers,transports,uuid,token,created_at) "
                        "VALUES ('old','Old','[]','[]','key',?,?)", (TOKEN, "2026-10-10T12:00:00"))
    with closing(db.read_copy(path)) as preview:
        assert db.get_group(preview, "old").token == TOKEN
    with closing(sqlite3.connect(path)) as old:
        assert old.execute("PRAGMA user_version").fetchone()[0] == 0
    with closing(db.connect(path)) as registry:
        group = db.get_group(registry, "old")
        assert not group.paused and not group.isolated and group.token == TOKEN
        assert group.created_at.endswith("+00:00")
        assert registry.execute("PRAGMA foreign_key_check").fetchall() == []


def test_notification_redaction_and_status_retry(monkeypatch):
    import httpx
    response = Mock(is_success=False, status_code=503)
    stream = Mock()
    stream.__enter__ = Mock(return_value=response)
    stream.__exit__ = Mock(return_value=False)
    send = Mock(return_value=stream)
    monkeypatch.setattr(httpx.Client, "stream", send)
    monkeypatch.setenv("SUBS_NOTIFY_TRANSPORT", "webhook")
    monkeypatch.setenv("SUBS_NOTIFY_URL", "https://events.example.org/digest")
    with pytest.raises(OSError, match="503"):
        notify.send_digest("Report", "https://example.org/private-source")
    assert "private-source" not in send.call_args.kwargs["json"]["text"]
    assert send.call_args.kwargs["json"]["event_type"] == "subshelf.digest"
