import base64
import json
import re
import sqlite3
from contextlib import closing
from shutil import copyfile
from dataclasses import replace

import png
import pytest
import qrcode
from fastapi.testclient import TestClient

from conftest import basic
from factory import Dashboard, server_inbounds
from subs import db, external
from subs.checks import db as cdb
from subs.config import Config
from subs.export import qr_png
from subs.model import parse_inbounds, snapshot_to_json
from subs.publish import render_body
from subs.transports import TRANSPORTS, client_email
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
    return Config(db=tmp_path / "t.sqlite", pub_dir=tmp_path / "pub", public_base="https://subscriptions.example.edu",
                  root_path="/subs", lock=tmp_path / "l", log=tmp_path / "log",
                  checks_db=tmp_path / "c.sqlite", web_auth=web_auth_path)


@pytest.fixture(scope="module")
def dashboard(cached_dashboard_templates):
    triggered = []
    return Dashboard(trigger_sync=lambda: triggered.append(1), panel_for=lambda s: Panel(), now=lambda: T0), triggered


@pytest.fixture
def web(tmp_path, web_auth, dashboard, sqlite_templates):
    app, triggered = dashboard
    triggered.clear()
    path, headers = web_auth
    cfg = make_cfg(tmp_path, path)
    registry, _ = sqlite_templates
    copyfile(registry, cfg.db)
    with closing(db.connect(cfg.db)) as conn:
        for i, n in enumerate(["pl01", "de02"]):
            db.upsert_server(conn, db.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                             domain=f"{n}.nodes.example.org", country="PL", position=i))
        with app.client(cfg, headers) as client:
            yield client, conn, triggered


@pytest.mark.parametrize("headers", [
    {},
    basic("admin", "wrong"),
    basic("root", "pw"),
    {"Authorization": "Basic !!!"},
    {"Authorization": "Bearer pw"},
], ids=["нет", "пароль", "логин", "мусор", "не-basic"])
def test_dashboard_requires_own_basic_auth(tmp_path, web_auth, headers, dashboard):
    """Сокет открыт всем процессам www-data: пароль проверяет само приложение, не только Apache."""
    app, _ = dashboard
    cfg = make_cfg(tmp_path, web_auth[0])
    with app.client(cfg, {}) as c:
        r = c.get("/", headers=headers)
        assert r.status_code == 401 and r.headers["www-authenticate"] == 'Basic realm="subs"'
        r = c.post("/groups/new", data=FORM, headers=headers, follow_redirects=False)
        assert r.status_code == 401
        with closing(db.connect(cfg.db)) as conn:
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
    for asset, mime in (("onest-latin.woff2", "font/woff2"), ("onest-cyrillic.woff2", "font/woff2"),
                        ("shelves.svg", "image/svg+xml")):
        assert c.get("/static/" + asset).status_code == 401
        response = c.get("/static/" + asset, headers=web_auth[1])
        assert response.status_code == 200 and response.headers["content-type"] == mime
    page = c.get("/", headers=web_auth[1]).text
    assert 'rel="icon" type="image/svg+xml" href="/subs/static/icon.svg"' in page
    assert 'rel="apple-touch-icon" href="/subs/static/apple-touch-icon.png"' in page
    assert "/subs/static/onest-cyrillic.woff2" in page and "/subs/static/shelves.svg" in page


def test_dashboard_without_password_file_fails_closed(tmp_path, web_auth):
    c = TestClient(create_app(make_cfg(tmp_path, tmp_path / "nope"), trigger_sync=lambda: None,
                              now=lambda: T0))
    r = c.get("/", headers=web_auth[1])
    assert r.status_code == 503 and "пароль дашборда не задан" in r.text


def publish_local(path, group, conn):
    from subs.publish import render_body
    with conn:
        db.set_group_status(conn, group.slug, "published 1/1", T0)
    path.mkdir(exist_ok=True)
    for suffix in ("", ".nb"):
        (path / (group.token + suffix)).write_text(render_body(["publication"]))


def test_groups_page_survives_broken_checks_db(web, tmp_path, monkeypatch):
    """Сбой checks.sqlite не должен ронять страницу с QR-кодами (и проверку здоровья deploy.sh)."""
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    publish_local(tmp_path / "pub", db.get_group(conn, "family"), conn)
    with closing(cdb.connect(tmp_path / "c.sqlite")):
        pass

    def broken(_):
        raise sqlite3.DatabaseError("database disk image is malformed")

    monkeypatch.setattr(cdb, "states", broken)
    r = c.get("/")
    assert r.status_code == 200 and db.get_group(conn, "family").token not in r.text and "data-share" in r.text


@pytest.mark.parametrize("warnings", ["{bad-json", "42", '[{"detail": "bad-data"}]'])
def test_groups_page_survives_invalid_release_warnings(web, tmp_path, warnings):
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    publish_local(tmp_path / "pub", db.get_group(conn, "family"), conn)
    with conn:
        conn.execute("INSERT INTO releases VALUES ('family','digest','version',?)", (warnings,))
    response = client.get("/")
    assert response.status_code == 200 and "Семья" in response.text
    assert "bad-data" not in response.text and "bad-json" not in response.text


def test_partial_group_card_shows_its_sync_diagnostic(web, tmp_path):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    g = db.get_group(conn, "family")
    publish_local(tmp_path / "pub", g, conn)
    issue = "pl01 ws: нет такого входа"
    run = db.begin_sync_run(conn, "CLI", T0)
    db.finish_sync_run(conn, run, T0, "частично", {"groups": {g.slug: "published 1/4"},
                                                    "problems": [f"family: {issue}", "other: чужая причина"]})
    page = c.get("/").text
    assert issue in page and "чужая причина" not in page
    assert f"/subs/sync#run-{run}-family" in page


def test_create_group_redirects_and_triggers_sync(web):
    c, conn, triggered = web
    r = c.post("/groups/new", data=FORM, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/subs/?saved=family"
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
        response = c.post("/groups/family/toggle", data={"version": db.get_group(conn, "family").version, "enabled": "0"}, follow_redirects=False)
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
    assert client.post("/groups/other", data={"version": db.get_group(conn, "other").version, "title": "Внешняя VPN"},
                       follow_redirects=False).status_code == 303
    assert db.get_group(conn, "other").source_url == source

    pub = tmp_path / "pub"
    pub.mkdir()
    for suffix in ("", ".nb"):
        (pub / (group.token + suffix)).write_text("previous")
    new_source = "https://new.example/secret-upstream"
    assert client.post("/groups/other", data={"version": db.get_group(conn, "other").version, "title": group.title, "source_url": new_source},
                       follow_redirects=False).status_code == 303
    assert db.get_group(conn, "other").source_url == new_source
    assert list(pub.iterdir()) == []

    (pub / group.token).write_text("previous")
    assert client.post("/groups/other/toggle", data={"version": db.get_group(conn, "other").version, "enabled": "0"}, follow_redirects=False).status_code == 303
    assert not db.get_group(conn, "other").enabled and list(pub.iterdir()) == []
    rotated = client.post("/groups/other/rotate", data=dict(version=db.get_group(conn, "other").version), follow_redirects=False)
    assert rotated.headers["location"] == "/subs/revocations"
    assert db.get_group(conn, "other").token != group.token
    assert db.get_group(conn, "other").source_url == new_source
    deleted = client.post("/groups/other/delete", data=dict(version=db.get_group(conn, "other").version), follow_redirects=False)
    assert deleted.headers["location"] == "/subs/revocations"
    assert db.get_group(conn, "other") is None
    assert conn.execute("SELECT COUNT(*) FROM external_sources").fetchone()[0] == 0
    assert "Доступом к узлам управляет внешний провайдер" in client.get("/revocations").text
    assert triggered == [1] * 6


def test_external_section_displays_imported_addresses_without_credentials(web, tmp_path):
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    source = "https://provider.example/private-token?format=v2ray&value=%2F"
    group = db.create_group(conn, "source", "Внешняя", [], [], "", T0, upstream=source)
    listing = client.get("/external")
    assert listing.status_code == 200
    assert '/subs/external/source' in listing.text and '/subs/groups/source' in listing.text
    assert 'Семья' not in listing.text and 'private-token' not in listing.text
    assert client.get("/external/family").status_code == 404
    assert "Источник ещё не импортирован" in client.get("/external/source").text
    path = "/external/source/source"
    revealed = client.get(path)
    assert revealed.text == source and revealed.headers["Cache-Control"] == "no-store"
    assert client.get(path, headers=basic("admin", "wrong")).status_code == 401
    assert client.get("/external/family/source").status_code == 404

    vmess = base64.b64encode(b'{"add":"vmess.example","port":"8443","id":"other-secret"}').decode()
    links = ["trojan://node-secret@node.example:443#Label", "vmess://" + vmess]
    pub = tmp_path / "pub"
    pub.mkdir()
    (pub / group.token).write_text(render_body(links), encoding="utf-8")
    with conn:
        db.set_group_status(conn, group.slug, "published 2/2", T0)
    legacy = client.get("/external/source")
    assert legacy.headers["Cache-Control"] == "no-store"
    assert all(detail in legacy.text for detail in ("node.example", "TROJAN", "vmess.example", "8443", "VMESS"))
    assert all(secret not in legacy.text for secret in (vmess, "node-secret", "private-token"))

    provider = ("#profile-title: <Профиль>\n#announce: Уведомление\n#support-url: https://provider.example/help\n"
                "#subscription-userinfo: upload=0; download=2147483648; total=0; expire=1798761600\n")
    rows = external.extract_links((provider + "\n".join(links)).encode())
    with conn:
        db.record_external_import(conn, group.slug, external.node_fingerprints(links), T0, rows=rows)
    client.post("/groups/source/toggle", data={"version": group.version, "enabled": "0"})
    detail = client.get("/external/source").text
    assert "vmess.example" in detail and not (pub / group.token).exists()
    assert all(field in detail for field in ("&lt;Профиль&gt;", "Уведомление", "2 ГиБ", "Без лимита", "01.01.2027",
                                             'href="https://provider.example/help"'))
    assert client.get(path).text == source and "private-token" not in detail
    current = db.get_group(conn, group.slug)
    response = client.post("/groups/source", data={"version": current.version, "title": "Новый источник",
                                                  "source_url": "https://next.example/sub"}, follow_redirects=False)
    assert response.headers["location"] == "/subs/external/source?saved=1"
    detail = client.get("/external/source").text
    assert "Новый источник" in detail and "next.example" in detail and "vmess.example" not in detail
    assert "Уведомление" not in detail and client.get(path).text == "https://next.example/sub"


@pytest.mark.parametrize("invalid", [{"expire": "bad-date"}, {"expire": 253402300800},
                                    {"expire": False, "download": "invalid"}])
def test_invalid_provider_values_do_not_hide_valid_usage(web, invalid):
    client, conn, _ = web
    group = db.create_group(conn, "source", "Внешняя", [], [], "", T0, upstream="https://provider.example/source")
    traffic = dict(upload=1024, total=0, **invalid)
    with conn:
        db.record_external_import(conn, group.slug, set(), T0)
        conn.execute("UPDATE external_import_history SET formats=?",
                     (json.dumps({"provider": {"traffic": traffic}}),))
    response = client.get("/external/source")
    assert response.status_code == 200 and "1 КиБ" in response.text and "Без лимита" in response.text
    assert "Срок действия" not in response.text and "Загружено" not in response.text
    assert client.get("/").status_code == 200


def test_external_detail_checks_stored_provider_links(web):
    client, conn, _ = web
    group = db.create_group(conn, "source", "Внешняя", [], [], "", T0, upstream="https://provider.example/source")
    with conn:
        db.record_external_import(conn, group.slug, set(), T0)
        provider = {"profile_url": "javascript:alert(1)", "support_url": "https://127.0.0.1/private"}
        conn.execute("UPDATE external_import_history SET formats=?", (json.dumps({"provider": provider}),))
    body = client.get("/external/source").text
    assert all(value not in body for value in provider.values())


def test_dashboard_at_domain_root_without_prefix(tmp_path, web_auth):
    """Прод с 2026-10-21: дашборд — корень dashboard.example.org (SUBS_ROOT_PATH не задан), ссылки без //."""
    cfg = replace(make_cfg(tmp_path, web_auth[0]), root_path="")
    c = TestClient(create_app(cfg, trigger_sync=lambda: None, now=lambda: T0), headers=web_auth[1])
    with closing(db.connect(cfg.db)) as conn:
        db.upsert_server(conn, db.Server(name="pl01", panel_url="https://h:1/p", api_token="t",
                                         domain="pl01.nodes.example.org", country="PL", position=0))
    r = c.post("/groups/new", data={**FORM, "servers": ["pl01"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/?saved=family"
    with closing(db.connect(cfg.db)) as conn:
        publish_local(cfg.pub_dir, db.get_group(conn, "family"), conn)
    page = c.get("/").text
    assert 'href="/groups/family/qr.png?version=' in page and 'href="/checks"' in page and 'href="//' not in page


def test_invalid_title_shows_error(web):
    c, conn, triggered = web
    r = c.post("/groups/new", data={**FORM, "title": "x" * 26})
    assert r.status_code == 400 and "Название" in r.text
    assert db.get_group(conn, "family") is None and triggered == []


def test_edit_removing_server_queues_its_eight_clients(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    r = c.post("/groups/family", data={**FORM, "version": db.get_group(conn, "family").version, "servers": ["pl01"]}, follow_redirects=False)
    assert r.status_code == 303
    pend = db.pending_deletes(conn)
    assert len(pend) == len(TRANSPORTS) and {s for _, s, _ in pend} == {"de02"}


def test_delete_queues_all_and_removes_group(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    c.post("/groups/family/delete", data=dict(version=db.get_group(conn, "family").version))
    assert db.get_group(conn, "family") is None
    assert len(db.pending_deletes(conn)) == 2 * len(TRANSPORTS)


def test_rotate_and_toggle(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    c.post("/groups/family/rotate", data=dict(version=db.get_group(conn, "family").version))
    c.post("/groups/family/toggle", data={"version": db.get_group(conn, "family").version, "enabled": "0"})
    c.post("/groups/family/toggle", data={"version": db.get_group(conn, "family").version, "enabled": "0"})
    g = db.get_group(conn, "family")
    assert g.token != old.token and g.uuid != old.uuid and g.enabled is False


def test_groups_page_shows_link_and_loads_qr_on_demand(web, tmp_path, monkeypatch):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    g = db.get_group(conn, "family")
    assert c.get("/groups/family/qr.png").status_code == 409
    publish_local(tmp_path / "pub", g, conn)
    monkeypatch.setattr("subs.web.app.qr_png", lambda _: pytest.fail("rendered QR on initial page"))
    r = c.get("/")
    assert g.token not in r.text
    version = re.search('data-version="([a-f0-9]+)"', r.text)[1]
    assert c.get("/groups/family/url", params={"version": version}).text == f"https://subscriptions.example.edu/{g.token}"
    assert "<svg" not in r.text and 'data-qr="/subs/groups/family/qr.png' in r.text


def test_qr_png_download_encodes_group_link(web, tmp_path):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    g = db.get_group(conn, "family")
    publish_local(tmp_path / "pub", g, conn)
    assert 'href="/subs/groups/family/qr.png?version=' in c.get("/").text
    r = c.get("/groups/family/qr.png", params={"version": db.fingerprint("https://subscriptions.example.edu/" + db.fingerprint(g.token))})
    assert r.status_code == 200 and r.headers["content-type"] == "image/png"
    assert r.headers["content-disposition"] == 'attachment; filename="subs-family.png"'
    assert r.headers["cache-control"] == "no-store"
    # каждый модуль матрицы QR ссылки группы совпадает с пикселем в центре его клетки 10×10
    qr = qrcode.QRCode(box_size=10)
    qr.add_data(f"https://subscriptions.example.edu/{g.token}")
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
    assert c.post("/settings", data={"support_url": 'https://support.example.org/x"', "interval_hours": "1",
                                     "restart_after_add": "0"}).status_code == 400
    assert c.post("/settings", data={"support_url": "", "interval_hours": "0",
                                     "restart_after_add": "0"}).status_code == 400
    r = c.post("/settings", data={"support_url": "https://support.example.org/admin", "interval_hours": "2",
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
    response = c.post(f"/groups/family/{action}", data=dict(version=db.get_group(conn, "family").version), follow_redirects=False)
    assert response.status_code == 303 and response.headers["location"] == "/subs/revocations"
    assert not (tmp_path / "pub" / old.token).exists() and not (tmp_path / "pub" / f"{old.token}.nb").exists()
    assert (tmp_path / "pub" / "other-group-token-000").exists()


def test_revocation_dashboard_separates_link_cleanup_from_panel_confirmation(web, tmp_path):
    c, conn, triggered = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    c.post("/groups/family/delete", data=dict(version=db.get_group(conn, "family").version), follow_redirects=False)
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


def test_server_title_is_editable_without_changing_group_membership_or_snapshot(web):
    client, conn, triggered = web
    client.post("/groups/new", data=FORM)
    client.post("/servers/pl01/check")
    server = db.get_server(conn, "pl01")
    triggered.clear()
    form = {"version": server.version, "enabled": "1", "country": server.country, "title": "Варшава <1>"}
    assert client.post("/servers/pl01", data=form, follow_redirects=False).status_code == 303
    renamed = db.get_server(conn, "pl01")
    assert renamed.display_name == "Варшава <1>" and renamed.snapshot == server.snapshot
    assert renamed.revision == server.revision and db.get_group(conn, "family").servers == FORM["servers"]
    assert not triggered and not db.pending_deletes(conn)
    for path in ("/servers", "/groups/family", "/"):
        assert "Варшава &lt;1&gt;" in client.get(path).text
    assert client.post("/servers/pl01", data=form).status_code == 409
    assert client.post("/servers/pl01", data={**form, "version": renamed.version, "title": ""},
                       follow_redirects=False).status_code == 303
    assert db.get_server(conn, "pl01").display_name == "pl01"


def test_server_protocol_qr_encodes_only_the_selected_connection(web):
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    group = db.get_group(conn, "family")
    transports = ("tcp-reality", "ws", "grpc-tls")
    clients = {key: [(client_email(group.slug, key), group.uuid), ("unmanaged", "unmanaged-secret")]
               for key in transports}
    db.save_snapshot(conn, "pl01", snapshot_to_json(parse_inbounds(server_inbounds(clients))), T0)
    panel = client.get("/servers")
    assert panel.headers["Cache-Control"] == "no-store"
    assert all(f"VLESS · {transport.label}" in panel.text for transport in TRANSPORTS)
    assert "unmanaged-secret" not in panel.text and "/protocols/grpc-tls/family/" not in panel.text
    link = (f"vless://{group.uuid}@xr.pl01.nodes.example.org:443/?type=ws&encryption=none&path=%2Fvless-ws-vpn"
            "&security=tls&fp=firefox#%F0%9F%87%B5%F0%9F%87%B1%20pl01%20%C2%B7%20WS")
    version = db.fingerprint(link)
    path = "/servers/pl01/protocols/ws/family/qr.png"
    assert group.uuid not in panel.text and f'{path}?version={version}' in panel.text
    assert client.get(path.replace("/qr.png", "/link"), params={"version": version}).text == link
    response = client.get(path, params={"version": version})
    assert response.content == qr_png(link)
    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["Content-Disposition"] == 'attachment; filename="subs-pl01-ws-family.png"'
    assert client.get(path, params={"version": version}, headers=basic("admin", "wrong")).status_code == 401
    assert client.get(path.replace("/ws/", "/tcp-reality/"), params={"version": version}).status_code == 409
    db.rotate_group(conn, group.slug)
    assert client.get(path, params={"version": version}).status_code == 409


def test_add_server(web):
    c, conn, _ = web
    r = c.post("/servers/new", data={"name": "fi01", "panel_url": "https://192.0.2.10:1/p",
                                     "api_token": "T", "domain": "fi01.nodes.example.org", "country": "fi"},
               follow_redirects=False)
    assert r.status_code == 303
    s = db.get_server(conn, "fi01")
    assert (s.country, s.enabled, s.position) == ("FI", True, 2)
    page = c.get("/servers")
    card = page.text.partition('id="server-fi01"')[2].partition("</article>")[0]
    assert page.status_code == 200 and "Проверьте сервер, чтобы получить список протоколов." in card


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
    client.post("/groups/family", data={**FORM, "version": db.get_group(conn, "family").version})
    assert db.get_group(conn, "family").labels == "home"
    client.post("/groups/family", data={**FORM, "version": db.get_group(conn, "family").version, "labels": ""})
    g = db.get_group(conn, "family")
    assert not g.labels
    pub = tmp_path / "pub"
    pub.mkdir()
    files = [pub / g.token, pub / (g.token + ".nb")]
    for path in files:
        path.write_text("before")
    conn.executescript("""CREATE TRIGGER reject_pause BEFORE UPDATE OF enabled ON groups
                          BEGIN SELECT RAISE(ABORT, 'pause'); END;""")
    assert client.post("/groups/family/toggle", data={"version": db.get_group(conn, "family").version, "enabled": "0"}).status_code == 500
    assert db.get_group(conn, "family").enabled and all(p.read_text() == "before" for p in files)
    unlink = file_batch.Path.unlink

    def fail_variant(self, *args, **kwargs):
        if self == files[1]:
            raise OSError("locked")
        return unlink(self, *args, **kwargs)

    monkeypatch.setattr(file_batch.Path, "unlink", fail_variant)
    assert client.post("/groups/family", data={**FORM, "version": db.get_group(conn, "family").version, "servers": ["pl01"]}).status_code == 500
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
               headers={"Origin": "https://dashboard.example.org", "X-Forwarded-Host": "dashboard.example.org",
                        "X-Forwarded-Proto": "https"})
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
    r = c.post("/groups/family", data={**FORM, "version": db.get_group(conn, "family").version, "servers": ["pl01"]}, follow_redirects=False)
    assert r.status_code == 303
    assert "de02" in db.get_group(conn, "family").servers
    assert db.pending_deletes(conn) == []


def test_rotate_disabled_group_queues_old_clients(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    c.post("/groups/family/toggle", data={"version": db.get_group(conn, "family").version, "enabled": "0"})
    c.post("/groups/family/rotate", data=dict(version=db.get_group(conn, "family").version))
    g = db.get_group(conn, "family")
    assert g.token != old.token and g.uuid != old.uuid
    assert len(db.pending_deletes(conn)) == len(old.servers) * len(TRANSPORTS)


def test_save_conflict_preserves_draft_and_recreated_group(web):
    c, conn, triggered = web
    c.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    draft = dict(FORM, version=old.version, announce="Мой текст", servers=["pl01"])
    db.update_group(conn, old.slug, "Сейчас", old.servers, old.transports, "", labels="work")
    for title in ("Сейчас", "Другая"):
        response = c.post("/groups/family", data=draft)
        assert response.status_code == 409 and title in response.text and "Мой текст" in response.text
        assert db.get_group(conn, old.slug).title == title
        if title == "Сейчас":
            assert not db.pending_deletes(conn)
            db.delete_group(conn, old.slug)
            db.create_group(conn, old.slug, "Другая", old.servers, old.transports, "", T0)
    assert len(triggered) == 1


def test_preview_is_read_only_and_history_warns_about_shrink(web, tmp_path, monkeypatch):
    from subs import external
    c, conn, triggered = web
    group = db.create_group(conn, "other", "Внешняя", [], [], "", T0, upstream="https://first.example/private")
    with conn:
        db.record_external_import(conn, "other", set("abcdefghij"), T0)
        db.record_external_import(conn, "other", {"a"}, T0)
    rows = external.LinkBatch()
    rows.append("vless://00000000-0000-4000-8000-000000000001@new.example:443")
    rows.append("trojan://ignored@127.0.0.1:443")
    rows.reject("unknown")
    monkeypatch.setattr(external, "fetch_links", lambda url: rows)
    response = c.post("/preview-source", data=dict(source_url="https://new.example/secret", slug="other"))
    assert response.status_code == 200 and "принято 1, отклонено 2" in response.text
    assert "vless × 1" in response.text and "Добавится 1" in response.text
    assert "secret" not in response.text and "исчезнет 1" in response.text
    assert not triggered and not (tmp_path / "pub").exists()
    assert db.get_group(conn, "other").source_url == group.source_url
    assert len(db.external_import_history(conn, "other")) == 2
    assert "10 → 1" in c.get("/").text


def test_share_checks_both_clients_and_invalidates_on_partial_file_and_rotation(web, tmp_path, monkeypatch):
    import re
    from subs.publish import publish, GroupOutput, render_body
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    g = db.get_group(conn, "family")
    pub = tmp_path / "pub"
    publish(pub, [GroupOutput(g.token, "AB", "", ["link"], 1)], 1, "")
    with conn:
        db.set_group_status(conn, g.slug, "published 1/1", T0)
    html = c.get("/").text
    version = re.search('data-version="([a-f0-9]+)"', html)[1]
    url = "/groups/family"
    monkeypatch.setattr("subs.web.app._http_get", lambda *args: (503, {}, ""))
    result = c.post(url + "/verify", data=dict(version=version))
    assert not result.json()["ok"] and len(result.json()["rows"]) == 2
    assert "HTTP 503" in c.get("/").text and g.token not in c.get("/").text
    assert c.get(url + "/qr.png", params=dict(version=version)).status_code == 409
    headers = {"profile-title": "base64:QUI=", "profile-update-interval": "1"}
    monkeypatch.setattr("subs.web.app._http_get", lambda *args: (200, headers, render_body(["link"])))
    assert c.post(url + "/verify", data=dict(version=version)).json()["ok"]
    assert c.get(url + "/share", params=dict(version=version)).status_code == 204
    (pub / (g.token + ".nb")).write_bytes(b"")
    assert "Нет корректного файла · NekoBox" in c.get("/").text
    assert c.get(url + "/share", params=dict(version=version)).status_code == 409
    new = db.rotate_group(conn, g.slug)
    publish_local(pub, new, conn)
    assert "HTTP 503" not in c.get("/sync").text
    assert c.get(url + "/qr.png", params=dict(version=version)).status_code == 409


def test_demo_origin_disables_sharing_and_blank_settings_do_not_overwrite(web, tmp_path, web_auth):
    from subs.config import DEFAULT_PUBLIC_BASE
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    group = db.get_group(conn, "family")
    publish_local(tmp_path / "pub", group, conn)
    cfg = replace(make_cfg(tmp_path, web_auth[0]), public_base=DEFAULT_PUBLIC_BASE)
    c = TestClient(create_app(cfg, now=lambda: T0), headers=web_auth[1])
    html = c.get("/").text
    assert "SUBS_PUBLIC_BASE" in html and group.token not in html
    db.set_setting(conn, "interval_hours", "5")
    for interval, url in [("", ""), ("1", "https://"), ("1", "tg://")]:
        response = client.post("/settings", data=dict(interval_hours=interval, support_url=url))
        assert response.status_code == 400
        assert db.get_setting(conn, "interval_hours", "") == "5"


def test_domain_conflict_before_panel_and_missing_token_on_enable(web):
    c, conn, _ = web
    contact = dict(panel_url="https://panel.example.org", domain="de02.nodes.example.org")
    response = c.post("/servers/pl01/check", data=dict(contact, preview=1, api_token="test-token", version=db.get_server(conn, "pl01").version))
    assert response.status_code == 400 and "Домен уже используется" in response.text
    c.post("/servers/new", data=dict(contact, name="new01", domain="new.example.org"))
    response = c.post("/servers/new01", data=dict(enabled="1", version=db.get_server(conn, "new01").version))
    assert response.status_code == 400 and not db.get_server(conn, "new01").enabled


def test_suspended_server_removed_from_one_group_only(web):
    c, conn, _ = web
    c.post("/groups/new", data=FORM)
    c.post("/groups/new", data=dict(FORM, slug="other"))
    db.upsert_server(conn, replace(db.get_server(conn, "de02"), enabled=False))
    version = db.get_group(conn, "family").version
    c.post("/groups/family", data=dict(FORM, version=version, servers=["pl01"], exclude=["de02"]))
    assert db.get_group(conn, "family").servers == ["pl01"]
    assert db.get_group(conn, "other").servers == ["pl01", "de02"]
    assert db.pending_deletes(conn) and "проверить удаление" in c.get("/revocations").text


def test_interrupted_sync_shown_consistently(web):
    client, conn, _ = web
    db.begin_sync_run(conn, "Web", "2026-09-29T11:55:00")
    for path in ("/sync", "/"):
        page = client.get(path).text
        assert "прервано" in page and "ожидает блокировки" not in page


def test_platform_preview_does_not_offer_retry(tmp_path, web_auth, monkeypatch):
    monkeypatch.setattr("subs.web.app.sys.platform", "win32")
    cfg = make_cfg(tmp_path, web_auth[0])
    c = TestClient(create_app(cfg, now=lambda: T0), headers=web_auth[1])
    html = c.get("/?sync_error=Linux").text
    assert "Повторить синхронизацию" not in html and "role=\"alert\">Linux" not in html


def test_outdated_group_actions(web):
    client, conn, triggered = web
    client.post("/groups/new", data=FORM)
    old = db.get_group(conn, "family")
    db.delete_group(conn, old.slug, revoked_at=T0)
    new = db.create_group(conn, old.slug, old.title, old.servers, old.transports, "", T0)
    before = len(triggered)
    for action in ("toggle", "rotate", "delete"):
        client.post(f"/groups/family/{action}", data=dict(version=old.version, enabled="0"), follow_redirects=False)
        assert db.get_group(conn, old.slug) == new
    assert len(triggered) == before


def test_disabled_server_must_be_reviewed_on_enable(web):
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    server = db.get_server(conn, "de02")
    db.upsert_server(conn, replace(server, enabled=False))
    version = db.get_group(conn, "family").version
    db.upsert_server(conn, server)
    r = client.post("/groups/family", data=dict(FORM, version=version, servers=["pl01"], labels="label"))
    assert r.status_code == 409
    assert db.get_group(conn, "family").servers == FORM["servers"] and not db.pending_deletes(conn)


def test_changed_detach_plan_and_stale_server(web):
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    plan = db.detach_version(db.list_groups(conn))
    client.post("/groups/new", data=dict(FORM, slug="bb", servers=["pl01"]))
    client.post("/servers/pl01/detach", data=dict(version=plan))
    assert db.get_group(conn, "bb").enabled and not db.pending_deletes(conn)
    old = db.get_server(conn, "pl01")
    db.upsert_server(conn, replace(old, domain="moved.example.org"))
    assert client.post("/servers/pl01", data=dict(version=old.version, domain=old.domain)).status_code == 409
    assert db.get_server(conn, "pl01").domain == "moved.example.org"


def test_external_replacement_after_validation_error(web):
    client, conn, _ = web
    g = db.create_group(conn, "ab", "A", [], [], "", T0, upstream="https://source.example.org/old")
    new = "https://source.example.org/new"
    r = client.post("/groups/ab", data=dict(version=g.version, title=" ", source_url=new))
    assert r.status_code == 400 and new not in r.text and 'name="replacing"' in r.text
    form = dict(version=g.version, title="B", replacing="1")
    assert client.post("/groups/ab", data=form).status_code == 400
    client.post("/groups/ab", data=dict(form, keep_source="1"))
    assert db.get_group(conn, "ab").title == "B"


def test_memo_uses_published_profile_until_rebuild(web, tmp_path):
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    group = db.get_group(conn, "family")
    publish_local(tmp_path / "pub", group, conn)
    with conn:
        db.record_release(conn, group, "headers", [])
    db.set_setting(conn, "interval_hours", "12")
    db.update_group(conn, group.slug, "Draft", group.servers, group.transports, "")
    memo = client.get("/").text.split('id="memo-family">')[1].split("</textarea>")[0]
    assert "Семья" in memo and "каждые 1 ч" in memo and "Draft" not in memo


def test_external_baseline_reduction_survives_repeat_until_ack(web):
    from subs.external import LinkBatch

    client, conn, _ = web
    g = db.create_group(conn, "ab", "A", [], [], "", T0, upstream="https://source.example.org/old")

    def record(n):
        batch = LinkBatch()
        batch.formats["vless"] = n
        with conn:
            db.record_external_import(conn, "ab", set(range(n)), T0, rows=batch)

    record(100)
    client.post("/groups/ab/imports", data=dict(version=g.version, baseline=1))
    for n in (70, 45, 45):
        record(n)
    assert "Изменились форматы" not in client.get("/").text
    assert "100 → 45" in client.get("/").text
    assert "Просмотрено" in client.get("/groups/ab/imports").text
    client.post("/groups/ab/imports", data=dict(version=g.version, seen=3))
    record(45)
    assert "Резкое сокращение" not in client.get("/").text
    db.update_group(conn, "ab", "A", [], [], "", upstream="https://source.example.org/new")
    assert not db.import_comparison(conn, "ab")


def test_delivery_record_matches_only_current_rotation(web, tmp_path):
    import re
    client, conn, _ = web
    client.post("/groups/new", data=FORM)
    rotated = db.rotate_group(conn, "family", revoked_at=T0 + "Z")
    publish_local(tmp_path / "pub", rotated, conn)
    db.store_serving(conn, rotated, db.release(conn, rotated)["version"], [], T0, "https://subscriptions.example.edu")
    path = "/revocations?status=delivery"
    text = client.get(path).text
    version = re.search('name="version" value="([^"]+)"', text)[1]
    client.post("/revocations/1/delivered", data=dict(version=version))
    assert "Новая ссылка" not in client.get(path).text
    db.rotate_group(conn, "family", revoked_at=T0)
    client.post("/revocations/1/delivered", data=dict(version=version))
    assert client.get(path).text.count("Новая ссылка") == 1
