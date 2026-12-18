from contextlib import closing

import httpx
import pytest
from fastapi.testclient import TestClient

from factory import server_inbounds
from subs import cli, db, external, traffic
from subs.config import from_env
from subs.panel import PanelClient
from subs.sync import run_sync
from subs.transports import client_email
from subs.web.app import create_app
from subs.web.traffic import report

START = "2026-12-15T12:00:00"
SECOND = "2026-12-15T12:01:00"
NEXT = "2026-12-16T00:01:00"


@pytest.fixture
def registry():
    with closing(db.connect(":memory:")) as conn:
        for name in ("pl01", "de02"):
            db.upsert_server(conn, db.Server(name, f"https://{name}.example/panel", "test",
                                            f"{name}.example", ""))
        group = db.create_group(conn, "family", "Семья", ["pl01", "de02"], ["tcp-tls", "ws"], "", START,
                                selection=["pl01:tcp-tls", "de02:ws"])
        yield conn, group


def inbounds(g, up=100, down=200):
    emails = {key: client_email(g.slug, key) for key in ("tcp-tls", "ws")}
    rows = server_inbounds({k: [(e, g.uuid)] for k, e in emails.items()})
    for row, key in [(rows[1], "tcp-tls"), (rows[8], "ws")]:
        row["clientStats"] = [
            dict(email=emails[key], uuid=g.uuid, up=up, down=down, lastOnline=1735680000000, total=9999999),
            dict(email="unmanaged", up=111, down=222),
        ]
    return rows


def panel_factory(respond):
    def factory(server):
        def handle(request):
            route = request.url.path.removeprefix("/panel/panel/api/")
            return httpx.Response(200, json=dict(success=True, obj=respond(server.name, request.method, route)))
        return PanelClient(server.panel_url, server.api_token, transport=httpx.MockTransport(handle))
    return factory


def current(conn):
    return {r["server"]: dict(r) for r in conn.execute("SELECT * FROM traffic_current")}


def test_refresh_includes_unlisted_managed_clients_once_per_server(registry):
    conn, group = registry
    db.create_group(conn, "other", "Другие", ["pl01"], ["ws"], "", START)
    calls = []

    def respond(name, method, route):
        calls.append((name, method, route))
        if route == "clients/onlines":
            return ["unmanaged", client_email("family", "ws"), client_email("other", "ws")]
        rows = inbounds(group)
        rows[8]["settings"]["clients"].append({"email": client_email("other", "ws"), "id": group.uuid})
        rows[8]["clientStats"].append(dict(email=client_email("other", "ws"), up=1000, down=2000))
        return rows

    assert traffic.refresh(conn, panel_factory(respond), START) == 1
    assert sorted(calls) == [(s, m, path) for s in ("de02", "pl01") for m, path in
                             (("GET", "inbounds/list"), ("POST", "clients/onlines"))]
    assert sorted(map(tuple, conn.execute(
        "SELECT slug, server, transport, online, up, down, last_online FROM traffic_current"))) == [
        ("family", "de02", "tcp-tls", 0, 100, 200, 1735680000000),
        ("family", "de02", "ws", 1, 100, 200, 1735680000000),
        ("family", "pl01", "tcp-tls", 0, 100, 200, 1735680000000),
        ("family", "pl01", "ws", 1, 100, 200, 1735680000000),
        ("other", "pl01", "ws", None, None, None, None)]
    assert db.get_server(conn, "pl01").snapshot is None


def test_daily_baseline_reset_missing_samples_and_late_poll(registry):
    conn, g = registry

    def sample(at, up, down, online):
        db.record_traffic(conn, g.slug, "pl01", "tcp-tls", at, up=up, down=down, online=online)

    sample(START, 1000, 2000, True)
    assert tuple(conn.execute("SELECT up,down,online FROM traffic_daily").fetchone()) == (None, None, 1)
    sample(SECOND, 1030, 2070, False)
    sample(START, 1, 1, False)
    sample("2026-12-15T13:00:00", None, None, None)
    assert current(conn)["pl01"]["online"] is None
    assert current(conn)["pl01"]["counted_at"] == SECOND
    sample("2026-12-15T14:00:00", 1040, 2120, False)
    sample(NEXT, 8, 15, False)
    assert list(map(tuple, conn.execute("SELECT day,up,down,online FROM traffic_daily ORDER BY day"))) == [
        ("2026-12-15", 40, 120, 1), ("2026-12-16", 8, 15, 0)]
    db.prune_traffic(conn, "2027-01-14T12:00:00")
    assert [r["day"] for r in conn.execute("SELECT day FROM traffic_daily")] == ["2026-12-16"]


def test_missing_online_and_malformed_stats_are_independent(registry):
    conn, group = registry

    def respond(name, method, route):
        if route == "clients/onlines":
            return None if name == "pl01" else []
        rows = inbounds(group)
        rows[8]["clientStats"][0]["down"] = -1
        return rows

    assert traffic.refresh(conn, panel_factory(respond), START) == 3
    rows = {r["server"]: r for r in conn.execute("SELECT * FROM traffic_current")
            if (r["server"], r["transport"]) in group.pairs}
    assert rows["pl01"]["online"] is None and rows["pl01"]["down"] == 200
    assert rows["de02"]["online"] == 0 and rows["de02"]["up"] is None


def test_sync_reuses_fresh_inbounds_and_isolates_failed_online_call(registry, tmp_path):
    conn, group = registry
    calls = []

    def respond(name, method, route):
        calls.append(route)
        if route == "clients/onlines":
            raise httpx.ReadTimeout("private panel url")
        # У каждой панели только один вход, дополнительное создание клиентов не нужно.
        return [inbounds(group)[1 if name == "pl01" else 8]]

    report = run_sync(conn, panel_factory(respond), tmp_path, lambda: START)
    assert report.groups[group.slug] == "published 2/2" and not report.problems
    assert sorted(calls) == ["clients/onlines"] * 2 + ["inbounds/list"] * 2
    assert all(r["online"] is None and r["up"] == 100 for r in current(conn).values())
    assert "private" not in repr(current(conn))


def test_rotation_server_changes_and_slug_reuse_isolate_counters(registry):
    conn, g = registry
    panels = panel_factory(lambda name, method, route: [] if method == "POST" else inbounds(g))
    traffic.refresh(conn, panels, START)
    server = db.get_server(conn, "pl01")
    server.api_token = "new"
    db.upsert_server(conn, server)
    assert set(current(conn)) == {"de02", "pl01"}
    db.rotate_group(conn, g.slug, revoked_at=SECOND)
    assert current(conn) == {}
    traffic.refresh(conn, panels, NEXT)
    assert all(r["online"] is None and r["up"] is None for r in current(conn).values())
    db.delete_group(conn, g.slug, revoked_at=NEXT)
    db.create_group(conn, g.slug, "Новая", ["de02"], ["ws"], "", NEXT)
    assert not current(conn) and not conn.execute("SELECT * FROM traffic_daily").fetchall()


def test_changes_during_poll_discard_only_obsolete_readings(tmp_path):
    path = tmp_path / "registry.sqlite"
    with closing(db.connect(path)) as conn:
        for name in ("pl01", "de02"):
            db.upsert_server(conn, db.Server(name, "https://panel.example", "t", name + ".example", ""))
        groups = [db.create_group(conn, slug, slug, ["pl01", "de02"], ["tcp-tls"], "", START)
                  for slug in ("first", "second")]
        servers = {s.name: s for s in db.list_servers(conn)}
        rows = [inbounds(g)[1] for g in groups]
        rows[0]["settings"]["clients"].extend(rows[1]["settings"]["clients"])
        rows[0]["clientStats"].extend(rows[1]["clientStats"])

        def read(server):
            if server.name == "pl01":
                with closing(db.connect(path)) as other:
                    changed = db.get_server(other, server.name)
                    changed.panel_url = "https://new.example"
                    db.upsert_server(other, changed)
                    db.rotate_group(other, "first", revoked_at=SECOND)
            return traffic.PanelData.parse(rows[:1]), set()

        traffic.collect(conn, START, servers, groups, read)
        assert list(map(tuple, conn.execute("SELECT server, slug, up FROM traffic_current"))) == [
            ("de02", "second", 100)]


def test_provider_traffic_is_independent_of_quota_and_source_changes(registry):
    conn, _ = registry
    g = db.create_group(conn, "ext", "Внешняя", [], [], "", START, upstream="https://isp.example/sub")
    for at, down in [(START, 50), (SECOND, 130)]:
        rows = external.extract_links((f"#subscription-userinfo: upload=20; download={down}; total=9000\n"
                                       "trojan://fake@node.example:443").encode())
        with conn:
            db.record_external_import(conn, g.slug, set(), at, rows=rows)
    assert tuple(conn.execute("SELECT up,down,online FROM traffic_daily").fetchone()) == (0, 80, None)
    db.update_group(conn, g.slug, g.title, [], [], "", upstream="https://isp.example/new")
    assert not current(conn) and not conn.execute("SELECT * FROM traffic_daily").fetchall()


def test_report_splits_servers_and_protocols_and_preserves_history_on_edit(registry):
    conn, group = registry
    servers = {s.name: s for s in db.list_servers(conn)}
    for name, key in group.pairs:
        volume = 100 if key == "tcp-tls" else 200
        db.record_traffic(conn, group.slug, name, key, START, up=10, down=100, online=True)
        db.record_traffic(conn, group.slug, name, key, SECOND, up=20, down=100 + volume, online=False)
        db.record_traffic(conn, group.slug, name, key, NEXT, up=30, down=150 + volume, online=name == "de02")
    conn.commit()
    view = report(conn, [group], servers, NEXT, "", "", 7)
    assert (view["total"].current.up, view["total"].current.down) == (60, 600)
    assert view["total"].current.online == 1
    assert [r["server"] for r in view["managed"]] == ["de02", "pl01"]
    assert view["daily"]["2026-12-15"].online == 2
    assert view["daily"]["2026-12-16"].online == 1
    assert [(t.key, s.period.down) for t, s in view["by_protocol"]] == [("tcp-tls", 150), ("ws", 250)]
    assert view["by_group"][0][1].period.down == 400
    today = report(conn, [group], servers, NEXT, group.slug, "ws", 1)
    assert (today["total"].period.up, today["total"].period.down) == (10, 50)
    db.update_group(conn, group.slug, group.title, ["de02"], ["ws"], "")
    view = report(conn, db.list_groups(conn), servers, NEXT, group.slug, "", 7)
    assert view["total"].current.down == 350 and view["total"].period.down == 400
    assert list(current(conn)) == ["de02"]


def test_cli_and_dashboard_share_private_samples(tmp_path, web_auth, monkeypatch):
    path, headers = web_auth
    cfg = from_env({"SUBS_HOME": str(tmp_path), "SUBS_WEB_AUTH": str(path), "SUBS_ROOT_PATH": "/subs"})
    cfg.db.parent.mkdir()
    with closing(db.connect(cfg.db)) as conn:
        db.upsert_server(conn, db.Server("pl01", "https://panel.example/panel", "panel-key", "pl.example", "PL"))
        g = db.create_group(conn, "family", "Семья", ["pl01"], ["tcp-tls"], "", START)
        ext = db.create_group(conn, "other", "Внешняя", [], [], "", START, upstream="https://isp.example/private")
        with conn:
            nodes = external.extract_links(b"#subscription-userinfo: upload=1; download=4; total=1000\n"
                                           b"trojan://fake@node.example:443")
            db.record_external_import(conn, ext.slug, set(), START, rows=nodes)
    calls = []

    def respond(name, method, route):
        calls.append(route)
        if method == "POST":
            return [client_email(g.slug, "tcp-tls")]
        return inbounds(g, 1024, 1024 if len(calls) == 1 else 3072)

    factory = panel_factory(respond)
    stamp = SECOND
    with TestClient(create_app(cfg, panel_for=factory, now=lambda: stamp)) as client:
        assert client.get("/traffic").status_code == 401
        assert client.post("/traffic/refresh").status_code == 401
        client.headers.update(headers)
        assert client.get("/traffic?group=missing").status_code == 404
        assert client.get("/traffic?days=90").status_code == 400
        assert client.post("/traffic/refresh", headers={"Origin": "https://unrelated.example"}).status_code == 403
        assert not calls
        monkeypatch.setattr(cli, "from_env", lambda: cfg)
        monkeypatch.setattr(cli, "now_iso", lambda: START)
        monkeypatch.setattr(cli, "PanelClient", lambda url, token: factory(db.Server("pl01", url, token, "", "")))
        assert cli.main(["traffic"]) == 0
        assert not cfg.pub_dir.exists()
        assert "1 онлайн · 4 КиБ" in client.get("/").text
        assert len(calls) == 2
        reply = client.post("/traffic/refresh", data={"group": g.slug, "transport": "tcp-tls", "days": 1},
                            follow_redirects=False)
        assert reply.status_code == 303
        assert reply.headers["Location"] == "/subs/traffic?group=family&transport=tcp-tls&days=1&poll=0"
        view = client.get("/traffic?group=family&days=1")
        assert view.status_code == 200 and view.headers["Cache-Control"] == "no-store"
        assert "4 КиБ" in view.text and "2 КиБ" in view.text and "31.12.2024, 21:20" in view.text
        private_values = [g.token, g.uuid, "panel-key", "panel.example", "unmanaged", ext.source_url]
        assert not any(value in view.text for value in private_values)
        assert "Только онлайн" in view.text
        stamp = NEXT
        stale = client.get("/traffic?group=family").text
        assert "Опрос устарел" in stale and "Только онлайн" not in stale and "4 КиБ" in stale
        upstream = client.get("/traffic?group=other").text
        assert "5 Б" in upstream and "Данные провайдера" in upstream
        assert "Опросить панели" not in upstream and "Клиенты 3x-ui" not in upstream
        assert len(calls) == 4
