import json
from types import SimpleNamespace
from urllib.parse import unquote

import pytest
from fastapi.testclient import TestClient

from subs import db
from subs.checks import db as cdb
from subs.checks import jobs, settings
from factory import check_channels
from subs.config import Config
from subs.transports import TRANSPORTS
from subs.web import checks as web_checks
from subs.web.app import create_app
from subs.web.checks import group_badge

T0 = "2026-10-01T12:00:00"


@pytest.fixture
def web(tmp_path, web_auth):
    cfg = Config(db=tmp_path / "s.sqlite", pub_dir=tmp_path / "pub", public_base="https://192.0.2.10",
                 root_path="/subs", lock=tmp_path / "l", log=tmp_path / "log", checks_db=tmp_path / "c.sqlite",
                 web_auth=web_auth[0], status_dir=tmp_path / "status")
    s = db.connect(cfg.db)
    for i, n in enumerate(["pl01", "uk01"]):
        db.upsert_server(s, db.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t", domain=f"{n}.nodes.example.org",
                                      country="PL", position=i))
    db.create_group(s, "my", "_My", ["pl01", "uk01"], [t.key for t in TRANSPORTS], "", T0)
    c = cdb.connect(cfg.checks_db)
    for ch in check_channels():
        cdb.seed_channel(c, ch)
    yield TestClient(create_app(cfg, trigger_sync=lambda: None, now=lambda: T0), headers=web_auth[1]), s, c
    s.close()
    c.close()


def state(c, cell, status, stage="", params=None):
    res = SimpleNamespace(status=status, stage=stage, timings={"reply": 0.4}, detail="журнал",
                          params=params or {"fp": "", "sni": "tcp.example.org"}, core_version="xray-t")
    rid = cdb.save_result(c, None, "schedule", cell, res, T0,
                          observation=dict(group="my", generation=cdb.get_channel(c, cell[0]).generation))
    cdb.put_state(c, cell, status=status, since=T0, last_at=T0, last_result=rid)


def post(client, path, /, **data):     # «/»: поле формы client= не путается с параметром
    """POST без перехода по редиректу: Apache снимает префикс /subs, в приложении его нет."""
    r = client.post(path, data=data, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/subs/checks")
    url = r.headers["location"]
    return unquote(url.partition("msg=")[2] or url.partition("error=")[2])


def test_matrix_page_shows_channels_and_cells(web):
    client, s, c = web
    state(c, ("mts", "happ", "pl01", "tcp-tls"), "fail", "reply")
    state(c, ("home", "happ", "pl01", "tcp-tls"), "ok")
    r = client.get("/checks")
    assert r.status_code == 200 and "МТС" in r.text and "Проводной" in r.text and "backup" not in r.text
    assert "c bad" in r.text and "c ok" in r.text
    assert "Не работает <b>1</b>" in r.text and "Стартовая разметка" in r.text
    assert 'aria-label="Проверить pl01' in r.text and "Проверить показанное" in r.text
    assert "Расписание задаётся вне Subshelf" in r.text


def test_problems_filter_and_collapsed_view(web):
    client, s, c = web
    state(c, ("mts", "happ", "pl01", "tcp-tls"), "fail", "reply")
    r = client.get("/checks?problems=1")
    assert 'data-row="pl01-tcp-tls"' in r.text and 'data-row="pl01-ws"' not in r.text
    r = client.get("/checks?view=servers")
    assert 'data-row="pl01-*"' in r.text and 'data-row="pl01-tcp-tls"' not in r.text


def test_run_button_enqueues_scope(web):
    client, s, c = web
    cells = jobs.cells_for(c, s, T0, channels=["mts"], servers=["pl01"])
    selection = web_checks.slice_id({ch.name: ch.generation for ch in cdb.list_channels(c, True)},
                                    jobs.versions(s), cells, settings.probe(s))
    assert "ячеек 16" in post(client, "/checks/run", channel="mts", server="pl01", selection=selection)   # 8 транспортов × 2 клиента
    assert cdb.channels_with_work(c) == ["mts"]
    assert "уже стоят в очереди" in post(client, "/checks/run", channel="mts", server="pl01", selection=selection)


def test_visible_slice_queues_only_shown_row_and_rejects_empty_filter(web):
    client, _, c = web
    state(c, ("mts", "happ", "pl01", "tcp-tls"), "fail", "reply")
    html = client.get("/checks?problems=1&channel=mts&client=happ").text
    selection = html.split('name="selection" value="')[1].split('"')[0]
    assert "ячеек 1" in post(client, "/checks/run", visible="1", selection=selection, channel="mts", client="happ", problems="1")
    assert "нет ячеек" in post(client, "/checks/run", visible="1", channel="home", client="happ", problems="1")
    assert [row.cell for row in cdb.take_cells(c, "mts")] == [("mts", "happ", "pl01", "tcp-tls")]
    assert not cdb.take_cells(c, "home")


def test_back_to_cannot_leave_dashboard(web):
    client, s, c = web
    r = client.post("/checks/run", data={"channel": "mts", "back_to": "//evil.example/x"}, follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"].startswith("/subs/checks?")


def test_marks_add_list_delete(web):
    client, s, c = web
    assert post(client, "/checks/marks", kind="block", channel="site2", server="uk01",
                comment="провайдер режет IP") == "отметка поставлена"
    assert "провайдер режет IP" in client.get("/checks").text
    [m] = cdb.list_marks(c)
    assert "ставится на канал" in post(client, "/checks/marks", kind="block", server="uk01", comment="x")
    post(client, f"/checks/marks/{m.id}/delete")
    assert cdb.list_marks(c) == []


def test_mark_until_wrong_format_is_a_message(web):
    client, s, c = web
    assert "ГГГГ-ММ-ДД" in post(client, "/checks/marks", kind="mute", channel="mts", server="ru01",
                                comment="авария", until="05.10.2026")
    assert cdb.list_marks(c) == []


def test_startup_report_lists_failures_and_marks_selected_at_once(web):
    client, s, c = web
    state(c, ("mts", "happ", "uk01", "ws"), "fail", "net")           # с МТС TCP не проходит, с «Дома» работает
    state(c, ("home", "happ", "uk01", "ws"), "ok")
    state(c, ("site2", "happ", "pl01", "ws"), "degraded", "volume")     # просто поломка
    for channel in ("mts", "home", "site2"):
        cdb.save_channel_run(c, channel, True, "192.0.2.1", "", "", "", {}, T0)
    r = client.get("/checks").text
    report = r.split("Стартовая разметка")[1].split("</form>")[0]
    assert "uk01" in report and "похоже на блокировку провайдером" in report
    assert "pl01" in report and "Недостаточно сопоставимых свежих данных" in report
    assert 'value="mts|uk01|ws|happ" checked' in report and 'value="site2|pl01">' in report
    text = post(client, "/checks/marks/bulk", pick=["mts|uk01", "site2|pl01"], comment="стартовый отчёт")
    assert text == "отметок «блокирует провайдер»: 2"
    assert {(m.kind, m.channel, m.server) for m in cdb.list_marks(c)} == {("block", "mts", "uk01"),
                                                                          ("block", "site2", "pl01")}
    assert "uk01" not in client.get("/checks").text.split("Стартовая разметка")[1].split("</form>")[0]
    response = client.post("/checks/marks/bulk", data={"comment": "x"})
    assert response.status_code == 400 and "ничего не выбрано" in response.text


def test_invalid_mark_keeps_form_and_uses_error_style(web):
    client, _, c = web
    response = client.post("/checks/marks", data=dict(kind="block", area="server", channel="mts",
                           client="happ", server="pl01", transport="ws", until="2026-10-04", comment="причина"))
    assert response.status_code == 400 and 'role="alert" class="err"' in response.text
    assert 'value="причина"' in response.text and 'value="server" selected' in response.text
    assert not cdb.list_marks(c)


def test_visible_confirmation_expires_when_route_changes(web):
    import re

    client, _, c = web
    cdb.set_channel(c, "mts", enabled=False)
    html = client.get("/checks").text
    selection = re.search('name="selection" value="([a-f0-9]+)"', html)[1]
    cdb.set_channel(c, "mts", enabled=True)
    assert "изменился" in post(client, "/checks/run", visible="1", selection=selection)
    assert not cdb.active_jobs(c)


def test_history_includes_success_before_latest_page(web):
    client, _, c = web
    cell = ("home", "happ", "pl01", "ws")
    state(c, cell, "ok")
    for _ in range(100):
        state(c, cell, "fail")
    url = "/checks/cell?channel=home&client=happ&server=pl01&transport=ws&period=168"
    text = client.get(url).text
    assert f"Последний успех · {T0}" in text and "Предыдущий успех" in text
    assert "Предыдущие измерения" in text and 'id="measurement-1"' in client.get(url + "&offset=100").text


def test_missing_pair_and_control_coverage_use_the_same_scope(web, tmp_path):
    from subs.publish import render_body

    client, s, c = web
    group = db.get_group(s, "my")
    db.update_group(s, "my", group.title, ["pl01"], ["tcp-tls", "ws"], "")
    db.create_group(s, "other", "Other", ["uk01"], ["ws"], "", T0)
    with s:
        db.set_group_status(s, "my", "kept-previous 0/2", T0)
        db.save_publication_scope(s, "my", [("pl01", "tcp-tls")])
    pub = tmp_path / "pub"
    pub.mkdir()
    for suffix in ("", ".nb"):
        (pub / (group.token + suffix)).write_text(render_body(
            [f"vless://{group.uuid}@vtt.pl01.nodes.example.org:443?security=tls"]))
    for ch in cdb.list_channels(c, True):
        for transport in ("tcp-tls", "ws"):
            for key in ("happ", "nekobox"):
                state(c, (ch.name, key, "pl01", transport), "ok")
    html = client.get("/").text
    assert "все каналы: всё работает" not in html and "#pair-pl01-ws" in html
    matrix = client.get("/checks").text
    assert 'id="pair-pl01-ws"' in matrix and "ссылки нет в текущей публикации" in matrix
    coverage = client.get("/settings").text.split('data-coverage="other"')[1].split("</div>")[0]
    assert "uk01 ws" in coverage and "pl01 ws" in coverage and "Нужны измерения" in coverage


def test_mark_area_from_cell_card(web):
    client, s, c = web
    post(client, "/checks/marks", kind="mute", area="server", channel="mts", client="happ", server="ru01",
         transport="ws", comment="авария")
    [m] = cdb.list_marks(c)
    assert (m.channel, m.server, m.transport, m.client) == ("mts", "ru01", "", "")


def test_alerts_on_button(web):
    client, s, c = web
    post(client, "/checks/channels/mts/alerts-on")
    assert cdb.get_channel(c, "mts").alerts_on is True


def test_channel_with_alerts_off_stays_out_of_startup_report(web):
    client, s, c = web
    state(c, ("mts", "happ", "uk01", "ws"), "fail", "reply")
    assert "Получатель не настроен" in client.get("/checks/channels").text.split("<code>mts</code>")[1].split("</article>")[0]
    cdb.set_channel(c, "mts", alerts_off=True)
    start = client.get("/checks").text.split("Стартовая разметка")[1].split("</details>")[0]
    assert "МТС" not in start and "mts|uk01" not in start and "Проводной" in start
    assert "Письма запрещены" in client.get("/checks/channels").text.split("<code>mts</code>")[1].split("</article>")[0]


def test_cell_card_shows_params_from_subscription(web):
    client, s, c = web
    state(c, ("mts", "nekobox", "pl01", "tcp-reality"), "degraded", "parallel",
          {"fp": "", "sni": "tcp.example.org", "pbk": "ABCDEFGH…"})
    r = client.get("/checks/cell", params={"channel": "mts", "client": "nekobox", "server": "pl01",
                                           "transport": "tcp-reality"})
    assert r.status_code == 200 and "tcp.example.org" in r.text and "(нет)" in r.text
    assert "обрыв при параллельных соединениях" in r.text and "журнал" in r.text


def test_cell_card_warns_about_unknown_params(web):
    client, s, c = web
    state(c, ("mts", "nekobox", "pl01", "grpc-reality"), "ok", "",
          {"fp": "", "sni": "python.org", "unknown": "newthing", "ignored": "mode"})
    r = client.get("/checks/cell", params={"channel": "mts", "client": "nekobox", "server": "pl01",
                                           "transport": "grpc-reality"})
    assert "незнакомые параметры ссылки: newthing" in r.text and "ядро проверки не применяет: mode" in r.text


def test_group_badge_and_groups_page(web):
    client, s, c = web
    for t in ("tcp-tls", "ws"):
        for cl in ("happ", "nekobox"):
            state(c, ("mts", cl, "pl01", t), "ok")
    state(c, ("mts", "happ", "uk01", "ws"), "fail", "net")
    cdb.add_mark(c, "block", "mts", "uk01", "", "", "провайдер", T0)
    chans = [cdb.get_channel(c, "mts")]
    badge = group_badge(cdb.states(c), cdb.list_marks(c), chans, ["pl01", "uk01"], ["tcp-tls", "ws"], T0)
    assert badge == "МТС 2/4 (1 — блокирует провайдер, 1 без свежих данных)"
    assert "Контрольная группа:" in client.get("/").text


def test_group_badge_requires_fresh_results_for_each_applicable_client(web):
    _, _, c = web
    chans = [cdb.get_channel(c, "mts")]
    state(c, ("mts", "happ", "pl01", "xhttp-reality"), "ok")

    def badge(now):
        return group_badge(cdb.states(c), [], chans, ["pl01"], ["xhttp-reality"], now)

    assert badge(T0) == "МТС 0/1 (1 без свежих данных)"
    state(c, ("mts", "nekobox", "pl01", "xhttp-reality"), "unsupported")
    assert "нет поддерживаемых подключений" in badge(T0) and "всё работает" not in badge(T0)
    assert badge("2026-10-02T15:00:00") == "МТС 0/1 (1 без свежих данных)"


def test_broken_channel_column_is_grey(web):
    client, s, c = web
    state(c, ("him", "happ", "pl01", "tcp-tls"), "ok")
    cdb.save_channel_run(c, "him", False, "", "", "", "выход 1.2.3.4, ожидался ip:198.51.100.158", {}, T0)
    r = client.get("/checks?channel=him")
    assert "c none" in r.text and "c ok" not in r.text and "· H: канал неисправен" in r.text


class EgressCurl:
    """curl сверки выхода нового канала: ipinfo через socks отвечает заданным выходом."""
    def __init__(self, ip="5.6.7.8", org="AS64496 MTS PJSC"):
        self.ip, self.org, self.calls = ip, org, []

    def __call__(self, args, timeout, stdin=""):
        self.calls.append(args)
        if self.ip and "ipinfo" in args[-1]:
            return 0, json.dumps({"ip": self.ip, "org": self.org}), "", 0.1
        return 7, "", "Failed to connect", 0.1


def add(client, **form):
    data = dict(title="Дача", name="dacha", address="10.0.0.1:1080", klass="wired", expect="")
    data.update(form)
    response = client.post("/checks/channels", data=data, follow_redirects=False)
    if response.status_code == 400:
        return response.text
    assert response.status_code == 303
    return unquote(response.headers["location"].partition("msg=")[2])


def test_channels_page_lists_all_channels(web):
    client, s, c = web
    cdb.save_channel_run(c, "mts", True, "198.51.100.151", "AS64496", "AS64496 MTS PJSC", "", {}, T0)
    r = client.get("/checks/channels")
    assert r.status_code == 200 and "192.0.2.20:43132" in r.text and "asn:AS64496" in r.text
    assert "backup" in r.text and "Выключен" in r.text and "198.51.100.151 · AS64496" in r.text
    assert 'action="/subs/checks/channels/mts/delete"' in r.text
    assert 'action="/subs/checks/channels/home/delete"' not in r.text      # direct не удаляется
    assert 'href="/subs/checks/channels"' in client.get("/checks").text


def test_channel_email_switch_preserves_alert_grace_period(web):
    client, _, c = web
    path = "/checks/channels/mts/alerts"
    cdb.set_channel(c, "mts", first_run_at=T0)
    initial = cdb.get_channel(c, "mts")
    page = client.get("/checks/channels").text
    assert f'action="/subs{path}"' in page and "Выключить письма" in page

    assert "письма по каналу выключены" in post(client, path, state="off")
    assert cdb.get_channel(c, "mts").alerts_off
    assert "Включить письма" in client.get("/checks/channels").text

    assert "запрет на письма по каналу снят" in post(client, path, state="on")
    assert cdb.get_channel(c, "mts") == initial


def test_channel_email_switch_rejects_invalid_requests(web):
    client, _, c = web
    path = "/checks/channels/mts/alerts"
    response = client.post(path, data={"state": "toggle"}, follow_redirects=False)
    assert response.status_code == 422
    assert not cdb.get_channel(c, "mts").alerts_off
    assert "нет канала missing" in post(client, "/checks/channels/missing/alerts", state="off")


def test_add_socks_channel_takes_expect_from_egress(web, monkeypatch):
    client, s, c = web
    curl = EgressCurl()
    monkeypatch.setattr(web_checks, "egress_curl", curl)
    assert "канал «Дача» добавлен: выход ip:5.6.7.8" in add(client)
    assert curl.calls[0][curl.calls[0].index("--proxy") + 1] == "socks5h://10.0.0.1:1080"
    ch = cdb.get_channel(c, "dacha")
    assert (ch.kind, ch.address, ch.expect, ch.klass, ch.enabled, ch.alerts_on) == \
        ("socks", "10.0.0.1:1080", "ip:5.6.7.8", "wired", True, False)
    assert ch.position == max(x.position for x in cdb.list_channels(c))
    assert "dacha" in {cell[0] for cell in jobs.cells_for(c, s, T0, klass="wired")}   # плановый прогон подхватит
    assert "asn:AS64496" in add(client, name="dacha4g", title="Дача 4G", address="10.0.0.2:1080", klass="mobile")


def test_add_channel_with_given_expect_skips_egress(web, monkeypatch):
    client, s, c = web
    curl = EgressCurl()
    monkeypatch.setattr(web_checks, "egress_curl", curl)
    add(client, expect="asn:AS12389", klass="mobile")
    assert curl.calls == [] and cdb.get_channel(c, "dacha").expect == "asn:AS12389"


@pytest.mark.parametrize("form, error", [
    (dict(name="Dacha"), "имя"), (dict(name="a" * 21), "имя"), (dict(name="mts"), "уже есть"),
    (dict(title=" "), "название"), (dict(address="10.0.0.1"), "адрес"), (dict(address="10.0.0.1:0"), "адрес"),
    (dict(address="10.0.0.1:65536"), "адрес"), (dict(address="a b:1080"), "адрес"), (dict(klass="lte"), "класс"),
    (dict(expect="1.2.3.4"), "ожидаемый выход"),
])
def test_add_channel_validation(web, monkeypatch, form, error):
    client, s, c = web
    monkeypatch.setattr(web_checks, "egress_curl", EgressCurl())
    assert error in add(client, **form).lower()
    assert cdb.get_channel(c, "dacha") is None


def test_add_channel_refused_when_egress_unknown(web, monkeypatch):
    client, s, c = web
    monkeypatch.setattr(web_checks, "egress_curl", EgressCurl(ip=""))
    text = add(client)
    assert "выход через 10.0.0.1:1080 определить не удалось" in text and "Failed to connect" in text
    assert cdb.get_channel(c, "dacha") is None
    monkeypatch.setattr(web_checks, "egress_curl", EgressCurl(org=""))       # мобильному нужен AS
    assert "AS" in add(client, klass="mobile") and cdb.get_channel(c, "dacha") is None


def test_delete_channel_from_dashboard(web):
    client, s, c = web
    state(c, ("mts", "happ", "pl01", "ws"), "ok")
    assert "подтвердите" in post(client, "/checks/channels/mts/delete")             # без флажка не удаляет
    assert cdb.get_channel(c, "mts") is not None
    assert post(client, "/checks/channels/mts/delete", confirm="1") == "канал «МТС» удалён"
    assert cdb.get_channel(c, "mts") is None and cdb.states(c) == {}
    assert "только socks" in post(client, "/checks/channels/home/delete", confirm="1")
    cells = jobs.cells_for(c, s, T0, channels=["site2"])
    selection = web_checks.slice_id({"site2": cdb.get_channel(c, "site2").generation},
                                    jobs.versions(s), cells, settings.probe(s))
    post(client, "/checks/run", channel="site2", selection=selection)
    assert "сейчас проверяется" in post(client, "/checks/channels/site2/delete", confirm="1")
    assert cdb.get_channel(c, "site2") is not None


def test_channel_title_with_apostrophe_keeps_traffic_confirm(web):
    # название стояло внутри строки JS в onsubmit: апостроф рвал её, и прогон по SIM уходил без вопроса о трафике
    client, s, c = web
    cdb.set_channel(c, "mts", title="O'Key 4G")
    r = client.get("/checks").text
    assert 'data-confirm="O&#39;Key 4G: около' in r and "confirm('O" not in r


def test_channel_details_live_above_matrix_not_in_its_header(web):
    client, s, c = web
    cdb.save_channel_run(c, "mts", True, "198.51.100.151", "AS64496", "AS64496 MTS PJSC", "", {"happ": "ok"}, T0)
    r = client.get("/checks")
    matrix = r.text.split('<table class="mx">')[1].split("</table>")[0]
    assert "198.51.100.151" not in matrix and "по расписанию" not in matrix   # длинный текст растягивал колонки
    assert "198.51.100.151 · AS64496" in r.text and "Проверить канал МТС" in r.text


def test_reach_button_runs_and_shows_result(web, monkeypatch):
    """Кнопка «Проверить адреса»: быстрый прогон без ядер, итог в сообщении и в колонке канала."""
    from subs.checks import reach

    def probe(kind, address, host, port, timeout=6.0):
        ok = host != "vtt.uk01.nodes.example.org"
        return reach.Stage(ok, 0.1, "" if ok else "ответа на ClientHello нет: адрес не пропускают")

    client, s, c = web
    monkeypatch.setattr(reach, "tls_probe", probe)
    msg = post(client, "/checks/channels/mts/reach")
    assert "адреса прошли 1 из 2" in msg and "не проходят: uk01" in msg
    assert "оба контрольных адреса ответили" in client.get("/checks/channels").text
    assert "нет канала" in post(client, "/checks/channels/dacha/reach")
    db.create_group(s, "other", "Other", ["pl01"], ["ws"], "", T0)
    settings.put(s, "check_group", "other")
    assert "прежней конфигурации" in client.get("/checks/channels").text


def test_reach_column_before_first_run(web):
    assert "Нет корректной сводки проверки адресов" in web[0].get("/checks/channels").text


def test_stale_row_rejects_new_mobile_route(web):
    client, _, c = web
    row = client.get("/checks").text.split('data-row="pl01-ws"')[1].split("</form>")[0]
    selection = row.split('name="selection" value="')[1].split('"')[0]
    cdb.add_channel(c, cdb.Channel("newmobile", "Дополнительный", "socks", "192.0.2.1:1080",
                                   "asn:AS64496", "mobile"))
    assert "изменился" in post(client, "/checks/run", server="pl01", transport="ws", selection=selection)
    assert not cdb.active_jobs(c)


def test_failed_download_is_separate_from_working_connections(web):
    _, _, c = web
    for client in ("happ", "nekobox"):
        state(c, ("mts", client, "pl01", "ws"), "ok")
    cdb.save_channel_run(c, "mts", True, "", "", "", "", {"happ": "ошибка · файл получен напрямую"}, T0)
    badge = group_badge(cdb.states(c), [], [cdb.get_channel(c, "mts")], ["pl01"], ["ws"], T0,
                        runs=cdb.last_channel_runs(c))
    assert "Happ" in badge and "напрямую" in badge and "1/1" in badge and "всё работает" not in badge


def test_curl_failure_keeps_channel_draft(web, monkeypatch):
    client, _, c = web

    def missing(*args):
        raise FileNotFoundError("curl")

    monkeypatch.setattr(web_checks.SubprocessExec, "curl", missing)
    response = client.post("/checks/channels", data=dict(title="Новый", name="other", address="192.0.2.3:1080"))
    assert response.status_code == 400 and "curl" in response.text and 'value="other"' in response.text
    assert not cdb.get_channel(c, "other")


def test_previous_group_is_not_used_as_success_and_history_is_newest_first(web):
    client, s, c = web
    cell = ("home", "happ", "pl01", "ws")
    state(c, cell, "ok")
    db.create_group(s, "other", "Other", ["pl01"], ["ws"], "", T0)
    settings.put(s, "check_group", "other")
    state(c, cell, "fail", "reply")
    latest = cdb.history(c, cell)[0]
    with c:
        c.execute("UPDATE cell_observations SET data=json_set(data,'$.group','other') WHERE result_id=?",
                  (latest["id"],))
    text = client.get("/checks/cell?channel=home&client=happ&server=pl01&transport=ws").text
    assert "Предыдущий успех" not in text and f"Последний успех · {T0}" not in text
    assert text.index('id="measurement-2"') < text.index('id="measurement-1"')


def test_pairs_matrix_and_disabled_control_group(web):
    client, s, c = web
    db.update_group(s, "my", "Family", ["pl01", "uk01"], ["tcp-tls", "ws"], "",
                    selection=["pl01:ws", "uk01:tcp-tls"])
    html = client.get("/checks").text
    assert 'id="pair-pl01-ws"' in html and 'id="pair-pl01-tcp-tls"' not in html
    assert len(jobs.cells_for(c, s, T0, channels=["home"])) == 4
    for srv in db.list_servers(s):
        srv.enabled = False
        db.upsert_server(s, srv)
    with pytest.raises(ValueError, match="pl01"):
        settings.put(s, "check_group", "my")
    assert "Группа не выбрана" in client.get("/settings").text
    assert "Выбрать группу" in client.get("/checks/names").text


def test_partial_recovery_narrows_server_mark(web, tmp_path):
    from subs.publish import publish, GroupOutput
    client, s, c = web
    db.update_group(s, "my", "Family", ["pl01"], ["ws"], "")
    mark = cdb.add_mark(c, "block", "mts", "pl01", "", "", "провайдер", T0)
    first, second = [("mts", key, "pl01", "ws") for key in ("happ", "nekobox")]
    state(c, first, "ok")
    state(c, second, "fail")
    cdb.put_state(c, first, ok_streak=3)
    assert "Сузить отметку" not in client.get("/checks").text
    group = db.get_group(s, "my")
    publish(tmp_path / "pub", [GroupOutput(group.token, group.title, "",
            [f"vless://{group.uuid}@xr.pl01.nodes.example.org:443?security=tls&type=ws&path=/"], 1)], 1, "")
    with s:
        db.set_group_status(s, group.slug, "published 1/1", T0)
    assert "Сузить отметку" in client.get("/checks").text
    post(client, f"/checks/marks/{mark}/narrow")
    [remaining] = cdb.list_marks(c)
    assert cdb.covers(remaining, second) and not cdb.covers(remaining, first)
