import json
import re
from contextlib import closing
from shutil import copyfile

import pytest

from factory import Dashboard, check_channels
from subs import db
from subs.checks import db as cdb
from subs.checks import names
from subs.config import Config
from subs.transports import TRANSPORTS

T0 = "2026-10-07T02:00:00"


def form_plan(client):
    return re.search('name="plan" value="([^"]+)"', client.get("/checks/names").text)[1]


@pytest.fixture(scope="module")
def dashboard(cached_dashboard_templates):
    def txt(q):
        return ['"13238 | 198.51.100.0/24 | RU"'] if "origin" in q else ['"13238 | RU | ripencc | 2004 | YANDEX, RU"']

    lookup = names.Lookup(a=lambda n: ["198.51.100.27"], txt=txt, whitelist=lambda: {"ya.ru"})
    return Dashboard(trigger_sync=lambda: None, now=lambda: T0, name_lookup=lookup)


@pytest.fixture
def web(tmp_path, web_auth, dashboard, sqlite_templates):
    cfg = Config(db=tmp_path / "s.sqlite", pub_dir=tmp_path / "pub", public_base="https://subscriptions.example.org",
                 root_path="/subs", lock=tmp_path / "l", log=tmp_path / "log", checks_db=tmp_path / "c.sqlite",
                 web_auth=web_auth[0])
    registry, checks = sqlite_templates
    copyfile(registry, cfg.db)
    copyfile(checks, cfg.checks_db)
    with closing(db.connect(cfg.db)) as s, closing(cdb.connect(cfg.checks_db)) as c:
        for i, (n, cc) in enumerate([("localnode", "RU"), ("ru01", "RU"), ("es02", "EE")]):
            db.upsert_server(s, db.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                          domain=f"{n}.nodes.example.org", country=cc, position=i))
        db.create_group(s, "my", "_My", ["localnode", "ru01", "es02"], [t.key for t in TRANSPORTS], "", T0)
        cdb.seed_channels(c, check_channels())
        with dashboard.client(cfg, web_auth[1]) as client:
            yield client, s, c


def test_form_shows_group_servers_channels_and_nav(web):
    client, s, c = web
    r = client.get("/checks/names")
    assert r.status_code == 200 and "Имена Reality" in r.text and 'aria-current="page"' in r.text
    assert 'value="localnode" data-ru="1" checked' in r.text and 'value="es02" data-ru="0">' in r.text
    assert "МТС" in r.text and 'data-cells="' in r.text


def test_create_rejects_bad_input_without_creating(web):
    client, s, c = web
    r = client.post("/checks/names", data={"plan": form_plan(client), "names_text": "192.0.2.4", "scope": "ru", "server": ["localnode"]})
    assert r.status_code == 400 and "не имя хоста: 192.0.2.4" in r.text
    r = client.post("/checks/names", data={"plan": form_plan(client), "names_text": "ya.ru", "scope": "ru"})
    assert "отметьте хотя бы один сервер" in r.text
    assert cdb.list_name_tests(c) == []


def test_create_queues_cells_and_info(web, monkeypatch):
    monkeypatch.setattr(names, "is_private", lambda addr: False)
    client, s, c = web
    r = client.post("/checks/names", data={"plan": form_plan(client), "names_text": "https://strm.example.org/\nya.ru", "scope": "ru",
                                           "server": ["localnode", "ru01"]}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/subs/checks/names/1"
    t = cdb.name_test(c, 1)
    assert json.loads(t["names"]) == ["strm.example.org", "ya.ru"] and t["scope"] == "ru"
    enabled = cdb.list_channels(c, enabled_only=True)
    assert len(cdb.name_cells(c, 1)) == 2 * 2 * (len(enabled) + 1)
    info = json.loads(t["info"])["ya.ru"]
    assert (info["asn"], info["whitelist"], info["rule_ok"]) == ("AS13238", "да", True)


def test_custom_scope_label(web):
    client, s, c = web
    client.post("/checks/names", data={"plan": form_plan(client), "names_text": "ya.ru", "scope": "ru", "server": ["ru01"]})
    assert cdb.name_test(c, 1)["scope"] == "custom"


def test_test_page_running_then_verdicts(web, monkeypatch):
    monkeypatch.setattr(names, "is_private", lambda addr: False)
    client, s, c = web
    client.post("/checks/names", data={"plan": form_plan(client), "names_text": "cdn.example.org\nstrm.example.org", "scope": "ru",
                                       "server": ["localnode"]})
    r = client.get("/checks/names/1")
    assert r.status_code == 200 and "… идёт" in r.text and ">Обновить</a>" in r.text
    assert 'http-equiv="refresh"' not in r.text
    for channel in cdb.list_channels(c, True):
        cdb.take_name_cells(c, channel.name)
    for row in cdb.name_cells(c, 1):
        bad = row["name"] == "cdn.example.org" and row["channel"] == "mts" and row["part"] == "dpi"
        cdb.finish_name_cell(c, row["id"], "blocked" if bad else "ok",
                             "рукопожатие не завершилось" if bad else "", {"handshake": 0.2}, T0)
    cdb.close_finished_name_tests(c, T0)
    r = client.get("/checks/names/1")
    assert "✗ не годится" in r.text and "МТС: срезано на рукопожатии (localnode)" in r.text and "✓ годится" in r.text
    assert 'http-equiv="refresh"' not in r.text and "AS13238 YANDEX" in r.text
    assert 'class="c bad"' in r.text and "Цель через сервер" in r.text


def test_used_name_is_marked_in_matrix(web):
    client, s, c = web
    cdb.create_name_test(c, ["ya.ru"], ["localnode"], "custom", {"ya.ru": {"used": ["localnode: tcp-reality"]}},
                         [("dpi", "home", "localnode", "ya.ru")], T0)
    cdb.take_name_cells(c, "home")
    cdb.finish_name_cell(c, cdb.name_cells(c, 1)[0]["id"], "ok", "", {}, T0)
    assert "имя занято на сервере" in client.get("/checks/names/1").text


def test_repeat_and_missing_test(web):
    client, s, c = web
    client.post("/checks/names", data={"plan": form_plan(client), "names_text": "ya.ru", "scope": "ru", "server": ["localnode", "ru01"]})
    r = client.post("/checks/names/1/repeat", follow_redirects=False)
    assert r.headers["location"] == "/subs/checks/names/2"
    assert json.loads(cdb.name_test(c, 2)["servers"]) == ["localnode", "ru01"]
    assert client.get("/checks/names/99", follow_redirects=False).status_code == 303


def test_form_does_not_refresh_away_typed_names(web):
    client, s, c = web
    client.post("/checks/names", data={"plan": form_plan(client), "names_text": "ya.ru", "scope": "ru", "server": ["localnode"]})
    r = client.get("/checks/names")
    assert "в очереди" in r.text and 'http-equiv="refresh"' not in r.text


def test_repeat_and_stale_form_require_new_estimate(web):
    client, _, c = web
    data = {"plan": form_plan(client), "names_text": "ya.ru", "scope": "ru", "server": ["localnode"]}
    client.post("/checks/names", data=data)
    cdb.add_channel(c, cdb.Channel("newmobile", "Дополнительный", "socks", "192.0.2.1:1080",
                                   "asn:AS64496", "mobile"))
    for path in ("/checks/names", "/checks/names/1/repeat"):
        page = client.post(path, data=data)
        assert "обновлённую оценку" in page.text and "Дополнительный" in page.text
    assert len(cdb.list_name_tests(c)) == 1


def test_historical_name_column_keeps_original_channel_title(web):
    client, _, c = web
    original = cdb.get_channel(c, "mts")
    tid = cdb.create_name_test(c, ["test.example.org"], ["localnode"], "custom", {},
                               [("dpi", "mts", "localnode", "test.example.org")], T0)
    [cell] = cdb.take_name_cells(c, "mts")
    cdb.finish_name_cell(c, cell.id, "blocked", "отказ", {}, T0)
    cdb.close_finished_name_tests(c, T0)
    cdb.delete_channel(c, "mts")
    cdb.add_channel(c, cdb.Channel("mts", "Новый канал", "socks", "192.0.2.2:1080", "asn:AS64497", "mobile"))
    page = client.get(f"/checks/names/{tid}").text
    assert original.title in page and "Новый канал" not in page


def test_repeat_only_missing_keeps_original_measurements(web):
    client, s, c = web
    plan = form_plan(client)
    client.post("/checks/names", data=dict(plan=plan, names_text="ya.ru", scope="ru", server=["localnode"]))
    rows = cdb.name_cells(c, 1)
    for channel in cdb.list_channels(c, True):
        cdb.take_name_cells(c, channel.name)
    for i, row in enumerate(rows):
        cdb.finish_name_cell(c, row["id"], "ok" if i else "skipped", "test", {}, T0)
    cdb.close_finished_name_tests(c, T0)
    assert "Пропущено 1" in client.get("/checks/names/1").text
    client.post("/checks/names/1/missing", data=dict(plan=plan))
    [item] = cdb.name_cells(c, 2)
    assert item["revision"] == 0
    cdb.take_name_cells(c, item["channel"])
    cdb.finish_name_cell(c, item["id"], "ok", "test", {}, T0)
    cdb.close_finished_name_tests(c, T0)
    text = client.get("/checks/names/2").text
    assert "пропуск → работает" in text and "✓ годится" in text
    assert cdb.name_cells(c, 1)[0]["status"] == "skipped"


def test_first_direct_channel_checks_exit_and_keeps_draft(web, monkeypatch):
    from types import SimpleNamespace
    from subs.web import checks

    client, _, c = web
    cdb.set_channel(c, "home", enabled=False)
    form = dict(title="Дом", name="first", expect="ip:192.0.2.7", names_text="ya.ru", server=["localnode"])
    for ok in (False, True):
        monkeypatch.setattr(checks.chan, "check_egress", lambda *args: SimpleNamespace(ok=ok, detail="test"))
        response = client.post("/checks/names/direct", data=form, follow_redirects=False)
        if ok:
            assert response.status_code == 303 and "names_text" not in response.headers["location"]
            response = client.get(response.headers["location"].removeprefix("/subs"))
            assert "Проводной канал добавлен" in response.text
        else:
            assert response.status_code == 400
        assert "ya.ru" in response.text and "localnode" in response.text
        assert bool(cdb.get_channel(c, "first")) == ok
    assert cdb.get_channel(c, "first").kind == "direct"
