import json
import sqlite3
from contextlib import closing
from dataclasses import replace

import png
import pytest
import qrcode
from fastapi.testclient import TestClient

from conftest import basic
from factory import server_inbounds
from subs import db
from subs.checks import db as cdb
from subs.config import Config
from subs.transports import TRANSPORTS
from subs.web.app import create_app

T0 = "2026-09-29T12:00:00"
FORM = {"slug": "family", "title": "Семья", "servers": ["pl01", "de02"],
        "transports": ["tcp-reality", "ws"], "announce": ""}


class Panel:
    def list_inbounds(self):
        return server_inbounds()

    def close(self):
        pass


def make_cfg(tmp_path, web_auth_path):
    return Config(db=tmp_path / "t.sqlite", pub_dir=tmp_path / "pub", public_base="https://subscriptions.example.org",
                  root_path="/subs", lock=tmp_path / "l", log=tmp_path / "log",
                  checks_db=tmp_path / "c.sqlite", web_auth=web_auth_path)


@pytest.fixture
def web(tmp_path, web_auth):
    path, headers = web_auth
    cfg = make_cfg(tmp_path, path)
    conn = db.connect(cfg.db)
    for i, n in enumerate(["pl01", "de02"]):
        db.upsert_server(conn, db.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                         domain=f"{n}.nodes.example.org", country="PL", position=i))
    triggered = []
    app = create_app(cfg, trigger_sync=lambda: triggered.append(1), panel_for=lambda s: Panel(),
                     now=lambda: T0)
    yield TestClient(app, headers=headers), conn, triggered
    conn.close()


@pytest.mark.parametrize("headers", [
    {},
    basic("admin", "wrong"),
    basic("root", "pw"),
    {"Authorization": "Basic !!!"},
    {"Authorization": "Bearer pw"},
], ids=["нет", "пароль", "логин", "мусор", "не-basic"])
def test_dashboard_requires_own_basic_auth(tmp_path, web_auth, headers):
    """Сокет открыт всем процессам www-data: пароль проверяет само приложение, не только Apache."""
    c = TestClient(create_app(make_cfg(tmp_path, web_auth[0]), trigger_sync=lambda: None, now=lambda: T0))
    r = c.get("/", headers=headers)
    assert r.status_code == 401 and r.headers["www-authenticate"] == 'Basic realm="subs"'
    r = c.post("/groups/new", data=FORM, headers=headers, follow_redirects=False)
    assert r.status_code == 401
    with closing(db.connect(tmp_path / "t.sqlite")) as conn:
        assert db.get_group(conn, "family") is None
    assert c.get("/", headers=web_auth[1]).status_code == 200


def test_icons_without_password_rest_of_static_with_it(tmp_path, web_auth):
    """iOS берёт apple-touch-icon без пароля: открыты только два файла иконки, остальное — 401."""
    c = TestClient(create_app(make_cfg(tmp_path, web_auth[0]), trigger_sync=lambda: None, now=lambda: T0))
    r = c.get("/static/icon.svg")
    assert r.status_code == 200 and r.headers["content-type"] == "image/svg+xml" and b"<svg" in r.content
    r = c.get("/static/apple-touch-icon.png")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert r.content[:8] == b"\x89PNG\r\n\x1a\n" and r.content[16:24] == (180).to_bytes(4, "big") * 2
    assert c.get("/static/../app.py").status_code == 401
    assert c.get("/static/app.py").status_code == 401
    assert c.get("/static/app.py", headers=web_auth[1]).status_code == 404
    assert c.post("/static/icon.svg").status_code == 401
    page = c.get("/", headers=web_auth[1]).text
    assert 'rel="icon" type="image/svg+xml" href="/subs/static/icon.svg"' in page
    assert 'rel="apple-touch-icon" href="/subs/static/apple-touch-icon.png"' in page


def test_dashboard_without_password_file_fails_closed(tmp_path, web_auth):
    c = TestClient(create_app(make_cfg(tmp_path, tmp_path / "nope"), trigger_sync=lambda: None,
                              now=lambda: T0))
    r = c.get("/", headers=web_auth[1])
    assert r.status_code == 503 and "пароль дашборда не задан" in r.text


def publish_local(path, group):
    path.mkdir(exist_ok=True)
    for suffix in ("", ".nb"):
        (path / (group.token + suffix)).write_text("publication")


def test_groups_page_survives_broken_checks_db(web, tmp_path, monkeypatch):
    """Сбой checks.sqlite не должен ронять страницу с QR-кодами (и проверку здоровья deploy.sh)."""
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    publish_local(tmp_path / "pub", db.get_group(conn, "family"))
    with closing(cdb.connect(tmp_path / "c.sqlite")):
        pass

    def broken(_):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(cdb, "states", broken)
    r = c.get("/")
    assert r.status_code == 200 and db.get_group(conn, "family").token in r.text


def test_create_group_redirects_and_triggers_sync(web):
    c, conn, triggered = web
    r = c.post("/groups/new", data=FORM, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/subs/"
    assert db.get_group(conn, "family").servers == ["pl01", "de02"] and triggered == [1]


def test_launch_failure_reports_saved_change_and_keeps_toggle_idempotent(web, tmp_path, web_auth):
    _, conn, _ = web
    cfg = make_cfg(tmp_path, web_auth[0])

    def fail():
        raise OSError("лог недоступен")

    c = TestClient(create_app(cfg, trigger_sync=fail, now=lambda: T0), headers=web_auth[1])
    response = c.post("/groups/new", data=FORM, follow_redirects=False)
    assert response.status_code == 303 and "sync_error=" in response.headers["location"]
    assert db.get_group(conn, "family").enabled
    for _ in range(2):
        response = c.post("/groups/family/toggle", data={"enabled": "0"}, follow_redirects=False)
        assert response.status_code == 303 and "sync_error=" in response.headers["location"]
    assert not db.get_group(conn, "family").enabled


def test_external_group_form_lifecycle(web, tmp_path):
    client, conn, triggered = web
    source = "https://provider.example/secret-upstream"
    form = {"slug": "other", "title": "Внешняя", "external": "true", "source_url": source}
    assert "HTTPS-ссылка внешней подписки" in client.get("/groups/new?external=1").text
    invalid = client.post("/groups/new", data={**form, "source_url": "happ://secret-upstream"})
    assert invalid.status_code == 400 and "secret-upstream" not in invalid.text
    assert client.post("/groups/new", data=form, follow_redirects=False).status_code == 303
    group = db.get_group(conn, "other")
    assert group.source_url == source and group.servers == []
    edit = client.get("/groups/other")
    assert edit.headers["Cache-Control"] == "no-store"
    assert source not in edit.text and source not in client.get("/").text
    assert client.post("/groups/other", data={"title": "Внешняя VPN"},
                       follow_redirects=False).status_code == 303
    assert db.get_group(conn, "other").source_url == source

    pub = tmp_path / "pub"
    pub.mkdir()
    for suffix in ("", ".nb"):
        (pub / (group.token + suffix)).write_text("previous")
    new_source = "https://new.example/secret-upstream"
    assert client.post("/groups/other", data={"title": group.title, "source_url": new_source},
                       follow_redirects=False).status_code == 303
    assert db.get_group(conn, "other").source_url == new_source
    assert list(pub.iterdir()) == []

    (pub / group.token).write_text("previous")
    assert client.post("/groups/other/toggle", data={"enabled": "0"}, follow_redirects=False).status_code == 303
    assert not db.get_group(conn, "other").enabled and list(pub.iterdir()) == []
    rotated = client.post("/groups/other/rotate", follow_redirects=False)
    assert rotated.headers["location"] == "/subs/revocations"
    assert db.get_group(conn, "other").token != group.token
    assert db.get_group(conn, "other").source_url == new_source
    deleted = client.post("/groups/other/delete", follow_redirects=False)
    assert deleted.headers["location"] == "/subs/revocations"
    assert db.get_group(conn, "other") is None
    assert conn.execute("SELECT COUNT(*) FROM external_sources").fetchone()[0] == 0
    assert "Доступом к узлам управляет внешний провайдер" in client.get("/revocations").text
    assert triggered == [1] * 6


def test_dashboard_at_domain_root_without_prefix(tmp_path, web_auth):
    """Прод с 2026-10-21: дашборд — корень dashboard.example.org (SUBS_ROOT_PATH не задан), ссылки без //."""
    cfg = replace(make_cfg(tmp_path, web_auth[0]), root_path="")
    c = TestClient(create_app(cfg, trigger_sync=lambda: None, now=lambda: T0), headers=web_auth[1])
    with closing(db.connect(cfg.db)) as conn:
        db.upsert_server(conn, db.Server(name="pl01", panel_url="https://h:1/p", api_token="t",
                                         domain="pl01.nodes.example.org", country="PL", position=0))
    r = c.post("/groups/new", data={**FORM, "servers": ["pl01"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/"
    with closing(db.connect(cfg.db)) as conn:
        publish_local(cfg.pub_dir, db.get_group(conn, "family"))
    page = c.get("/").text
    assert 'href="/groups/family/qr.png"' in page and 'href="/checks"' in page and 'href="//' not in page


def test_invalid_title_shows_error(web):
    c, conn, triggered = web
    r = c.post("/groups/new", data={**FORM, "title": "x" * 26})
    assert r.status_code == 400 and "Название" in r.text
    assert db.get_group(conn, "family") is None and triggered == []


def test_edit_removing_server_queues_its_eight_clients(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    r = c.post("/groups/family", data={**FORM, "servers": ["pl01"]}, follow_redirects=False)
    assert r.status_code == 303
    pend = db.pending_deletes(conn)
    assert len(pend) == len(TRANSPORTS) and {s for _, s, _ in pend} == {"de02"}


def test_delete_queues_all_and_removes_group(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    c.post("/groups/family/delete")
    assert db.get_group(conn, "family") is None
    assert len(db.pending_deletes(conn)) == 2 * len(TRANSPORTS)


def test_rotate_and_toggle(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    c.post("/groups/family/rotate")
    c.post("/groups/family/toggle", data={"enabled": "0"})
    c.post("/groups/family/toggle", data={"enabled": "0"})
    g = db.get_group(conn, "family")
    assert g.token != old.token and g.uuid != old.uuid and g.enabled is False


def test_groups_page_shows_link_and_loads_qr_on_demand(web, tmp_path, monkeypatch):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    g = db.get_group(conn, "family")
    assert c.get("/groups/family/qr.png").status_code == 409
    publish_local(tmp_path / "pub", g)
    monkeypatch.setattr("subs.web.app.qr_png", lambda _: pytest.fail("rendered QR on initial page"))
    r = c.get("/")
    assert f"https://subscriptions.example.org/{g.token}" in r.text
    assert "<svg" not in r.text and 'data-qr="/subs/groups/family/qr.png' in r.text


def test_qr_png_download_encodes_group_link(web, tmp_path):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    g = db.get_group(conn, "family")
    publish_local(tmp_path / "pub", g)
    assert 'href="/subs/groups/family/qr.png"' in c.get("/").text
    r = c.get("/groups/family/qr.png")
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert r.headers["content-disposition"] == 'attachment; filename="subs-family.png"'
    assert r.headers["cache-control"] == "no-store"
    # каждый модуль матрицы QR ссылки группы совпадает с пикселем в центре его клетки 10×10
    qr = qrcode.QRCode(box_size=10)
    qr.add_data(f"https://subscriptions.example.org/{g.token}")
    qr.make(fit=True)
    matrix = qr.get_matrix()
    width, height, rows, _ = png.Reader(bytes=r.content).read()
    pixels = [list(row) for row in rows]
    assert width == height == len(matrix) * 10
    assert all((pixels[y * 10 + 5][x * 10 + 5] == 0) == dark
               for y, line in enumerate(matrix) for x, dark in enumerate(line))
    assert c.get("/groups/nope/qr.png").status_code == 404


def test_settings_reject_unsafe_support_url_and_bad_interval(web):
    c, conn, _ = web
    assert c.post("/settings", data={"support_url": 'https://t.me/x"', "interval_hours": "1",
                                     "restart_after_add": "0"}).status_code == 400
    assert c.post("/settings", data={"support_url": "", "interval_hours": "0",
                                     "restart_after_add": "0"}).status_code == 400
    r = c.post("/settings", data={"support_url": "https://t.me/admin", "interval_hours": "2",
                                  "restart_after_add": "1"}, follow_redirects=False)
    assert r.status_code == 303
    assert db.get_setting(conn, "restart_after_add", "0") == "1"


def test_settings_support_url_scheme(web):
    c, conn, _ = web
    data = {"interval_hours": "1", "restart_after_add": "0"}
    r = c.post("/settings", data={**data, "support_url": "expr=%{REMOTE_ADDR}"})
    assert r.status_code == 400 and "tg://" in r.text
    assert db.get_setting(conn, "support_url", "") == ""
    r = c.post("/settings", data={**data, "support_url": "tg://resolve?domain=admin"},
               follow_redirects=False)
    assert r.status_code == 303 and db.get_setting(conn, "support_url", "") == "tg://resolve?domain=admin"


@pytest.mark.parametrize("action", ["rotate", "delete"])
def test_rotate_and_delete_unpublish_old_link_at_once(web, tmp_path, action):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    (tmp_path / "pub").mkdir()
    (tmp_path / "pub" / old.token).write_text("x")
    (tmp_path / "pub" / f"{old.token}.nb").write_text("x")
    (tmp_path / "pub" / "other-group-token-000").write_text("y")
    response = c.post(f"/groups/family/{action}", follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/subs/revocations"
    assert not (tmp_path / "pub" / old.token).exists() and not (tmp_path / "pub" / f"{old.token}.nb").exists()
    assert (tmp_path / "pub" / "other-group-token-000").exists()


def test_revocation_dashboard_separates_link_cleanup_from_panel_confirmation(web, tmp_path):
    c, conn, triggered = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    c.post("/groups/family/delete", follow_redirects=False)
    op, = db.list_revocations(conn)
    db.update_revocation_servers(conn, [(T0, "", op.id, "de02"),
                                        (None, "панель недоступна", op.id, "pl01")])

    page = c.get("/revocations").text
    assert "Ссылка погашена" in page and "Подтверждён отзыв на 1/2 узлах" in page
    assert "панель недоступна" in page and "de02" in page and "pl01" in page
    assert old.token not in page and old.uuid not in page

    pub = tmp_path / "pub"
    pub.mkdir()
    (pub / f"{old.token}.nb").write_text("stale", encoding="utf-8")
    assert "Файлы ссылки ещё на диске" in c.get("/revocations").text
    assert c.get("/revocations", headers={"Authorization": ""}).status_code == 401
    assert c.post("/revocations/retry", headers={"Origin": "https://evil.test"}).status_code == 403
    assert len(triggered) == 2
    r = c.post("/revocations/retry", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/subs/revocations?retry=1"
    assert len(triggered) == 3


def test_server_check_saves_snapshot(web):
    c, conn, _ = web
    r = c.post("/servers/pl01/check", follow_redirects=False)
    assert r.status_code == 303 and db.get_server(conn, "pl01").snapshot


def test_add_server(web):
    c, conn, _ = web
    r = c.post("/servers/new", data={"name": "fi01", "panel_url": "https://10.9.9.1:1/p",
                                     "api_token": "T", "domain": "fi01.nodes.example.org", "country": "fi"},
               follow_redirects=False)
    assert r.status_code == 303
    s = db.get_server(conn, "fi01")
    assert (s.country, s.enabled, s.position) == ("FI", True, 2)


def test_servers_page_shows_last_sync_and_problems(web):
    c, conn, _ = web
    line = "pl01: незнакомый клиент cl_g-x_VLESS-ws (не удаляется)"
    db.set_setting(conn, "last_sync_at", T0)
    db.set_setting(conn, "last_sync_problems", json.dumps([line], ensure_ascii=False))
    r = c.get("/servers")
    assert T0 in r.text and line in r.text


def test_servers_page_without_sync_and_bad_json(web):
    c, conn, _ = web
    assert "ещё не было" in c.get("/servers").text
    db.set_setting(conn, "last_sync_problems", "{not json")
    assert c.get("/servers").status_code == 200


def test_group_edit_clear_labels_and_rollback_on_failure(web, tmp_path, monkeypatch):
    from subs import file_batch

    client, conn, _ = web
    client.post("/groups/new", data={**FORM, "labels": "home"})
    client.post("/groups/family", data=FORM)
    assert db.get_group(conn, "family").labels == "home"
    client.post("/groups/family", data={**FORM, "labels": ""})
    g = db.get_group(conn, "family")
    assert not g.labels
    pub = tmp_path / "pub"
    pub.mkdir()
    files = [pub / g.token, pub / (g.token + ".nb")]
    for path in files:
        path.write_text("before")
    conn.executescript("""CREATE TRIGGER reject_pause BEFORE UPDATE OF enabled ON groups
                          BEGIN SELECT RAISE(ABORT, 'pause'); END;""")
    assert client.post("/groups/family/toggle", data={"enabled": "0"}).status_code == 500
    assert db.get_group(conn, "family").enabled and all(p.read_text() == "before" for p in files)
    unlink = file_batch.Path.unlink

    def fail_variant(self, *args, **kwargs):
        if self == files[1]:
            raise OSError("locked")
        return unlink(self, *args, **kwargs)

    monkeypatch.setattr(file_batch.Path, "unlink", fail_variant)
    assert client.post("/groups/family", data={**FORM, "servers": ["pl01"]}).status_code == 500
    assert db.get_group(conn, "family") == g and all(p.read_text() == "before" for p in files)


def test_settings_work_with_unreadable_checks_database(web, tmp_path):
    client, _, _ = web
    (tmp_path / "c.sqlite").write_bytes(b"corrupt")
    for path in ("/settings", "/settings?preview_mail=1"):
        response = client.get(path)
        assert response.status_code == 200 and "Мониторинг недоступен" in response.text


def test_revocation_retry_error_does_not_claim_success(tmp_path, web_auth):
    def fail():
        raise OSError("not started")

    client = TestClient(create_app(make_cfg(tmp_path, web_auth[0]), trigger_sync=fail), headers=web_auth[1])
    response = client.post("/revocations/retry", follow_redirects=False)
    assert "retry=1" not in response.headers["location"] and "sync_error=" in response.headers["location"]


def test_csrf_foreign_origin_rejected(web):
    c, conn, _ = web
    r = c.post("/groups/new", data=FORM, headers={"Origin": "https://evil.example"},
               follow_redirects=False)
    assert r.status_code == 403 and db.get_group(conn, "family") is None
    r = c.post("/groups/new", data=FORM, headers={"Origin": "null"}, follow_redirects=False)
    assert r.status_code == 403 and db.get_group(conn, "family") is None


def test_csrf_same_origin_via_forwarded_host_passes(web):
    c, conn, _ = web
    r = c.post("/groups/new", data=FORM, follow_redirects=False,
               headers={"Origin": "https://dashboard.example.org", "X-Forwarded-Host": "dashboard.example.org"})
    assert r.status_code == 303 and db.get_group(conn, "family") is not None


def test_csrf_null_origin_decided_by_fetch_metadata(web):
    # Apache ставит Referrer-Policy: no-referrer — браузер шлёт Origin: null и в свой же POST
    c, conn, _ = web
    r = c.post("/groups/new", data=FORM, follow_redirects=False,
               headers={"Origin": "null", "Sec-Fetch-Site": "cross-site"})
    assert r.status_code == 403 and db.get_group(conn, "family") is None
    r = c.post("/groups/new", data=FORM, follow_redirects=False,
               headers={"Origin": "null", "Sec-Fetch-Site": "same-origin"})
    assert r.status_code == 303 and db.get_group(conn, "family") is not None


def test_edit_keeps_disabled_server_clients(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    s = db.get_server(conn, "de02")
    s.enabled = False
    db.upsert_server(conn, s)
    r = c.post("/groups/family", data={**FORM, "servers": ["pl01"]}, follow_redirects=False)
    assert r.status_code == 303
    assert "de02" in db.get_group(conn, "family").servers
    assert db.pending_deletes(conn) == []


def test_rotate_disabled_group_queues_old_clients(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    c.post("/groups/family/toggle", data={"enabled": "0"})
    c.post("/groups/family/rotate")
    g = db.get_group(conn, "family")
    assert g.token != old.token and g.uuid != old.uuid
    assert len(db.pending_deletes(conn)) == len(old.servers) * len(TRANSPORTS)
