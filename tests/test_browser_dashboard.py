"""Локальный прогон Chromium. Выбирается через pytest -m integration."""
from __future__ import annotations

import os
import re
import socket
from contextlib import closing
from threading import Thread

import pytest
import uvicorn

from factory import check_channels
from subs import db, external, webauth
from subs.checks import db as cdb
from subs.checks.runner import CellResult
from subs.config import from_env
from subs.publish import render_body
from subs.model import Endpoint, snapshot_to_json
from subs.transports import TRANSPORTS, client_email
from subs.web.app import create_app

NOW = "2026-12-15T12:00:00"


@pytest.mark.integration
def test_dashboard_chromium(tmp_path, monkeypatch):
    browser_api = pytest.importorskip("playwright.sync_api")
    cfg = from_env({"SUBS_PUBLIC_BASE": "https://192.0.2.10", "SUBS_HOME": str(tmp_path)})
    cfg.db.parent.mkdir()
    monkeypatch.setattr(webauth, "ITERATIONS", 1000)
    webauth.set_password(cfg.web_auth, "admin", "local-browser-test")
    with closing(db.connect(cfg.db)) as conn:
        for name in ("pl01", "de02"):
            db.upsert_server(conn, db.Server(name, "https://panel.example.org", "test-token",
                                             f"{name}.example.org", "PL"))
        group = db.create_group(conn, "my", "Подписка для теста", ["pl01", "de02"],
                                [transport.key for transport in TRANSPORTS], "Объявление", NOW)
        db.set_group_status(conn, group.slug, "published 16/16", NOW)
        for name, key in group.pairs:
            db.record_traffic(conn, group.slug, name, key, "2026-12-14T12:00:00", up=1024, down=2048, online=False)
            db.record_traffic(conn, group.slug, name, key, "2026-12-15T11:59:30", up=2048, down=4096,
                              online=(name, key) == ("pl01", "tcp-tls"))
        conn.commit()
        cfg.pub_dir.mkdir()
        body = render_body([f"vless://{group.uuid}@{transport.host}.{name}.example.org:443"
                            for name in ("pl01", "de02") for transport in TRANSPORTS])
        for suffix in ("", ".nb"):
            (cfg.pub_dir / (group.token + suffix)).write_text(body)
    with closing(cdb.connect(cfg.checks_db)) as conn:
        cdb.seed_channels(conn, check_channels())
        cell = ("mts", "happ", "pl01", "tcp-tls")
        result = cdb.save_result(conn, None, "manual", cell, CellResult("fail", "link"), NOW)
        cdb.put_state(conn, cell, status="fail", since=NOW, last_at=NOW, last_result=result, reason="manual")
        cdb.save_channel_run(conn, "mts", True, "192.0.2.1", "AS64496", "", "", {}, NOW)
        job_id, _ = cdb.create_job(conn, "manual", "фоновая проверка", [("home", "happ", "pl01", "tcp-tls")], NOW)
    class Panel:
        def list_inbounds(self):
            return []

        def close(self):
            pass

    app = create_app(cfg, trigger_sync=lambda: None, now=lambda: NOW, panel_for=lambda s: Panel())
    server = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="off"))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        origin = f"http://127.0.0.1:{sock.getsockname()[1]}"
        server_thread = Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        server_thread.start()
        try:
            with browser_api.sync_playwright() as playwright:
                options = {"executable_path": executable} if (executable := os.environ.get("SUBS_TEST_CHROMIUM")) else {}
                with playwright.chromium.launch(**options) as browser:
                    page = browser.new_page(http_credentials={"username": "admin", "password": "local-browser-test"})
                    page.goto(origin)
                    for width, height in ((320, 844), (390, 844), (1024, 520), (1440, 900)):
                        page.set_viewport_size({"width": width, "height": height})
                        share = page.get_by_role("button", name="Поделиться")
                        assert share.is_visible() and share.bounding_box()["y"] < height
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                        if width <= 390:
                            page.locator(".mobile-nav summary").click()
                        page.get_by_role("link", name="Настройки", exact=True).click()
                        page.locator("[data-preference=theme]").select_option("dark")
                        assert page.locator("html").get_attribute("data-theme") == "dark"
                        assert page.locator("body").evaluate("(body) => getComputedStyle(body).backgroundColor") == "rgb(24, 27, 37)"
                        page.locator("[data-preference=theme]").select_option("light")
                        page.goto(origin)
                    page.locator(".desktop-nav [data-theme-option=dark]").click()
                    page.get_by_role("link", name="Настройки", exact=True).click()
                    assert page.locator("[data-preference=theme]").input_value() == "dark"
                    page.locator(".desktop-nav [data-theme-option=light]").click()
                    assert page.locator("[data-preference=theme]").input_value() == "light"
                    with closing(db.connect(cfg.db)) as conn:
                        db.create_group(conn, "search", "Поиск", ["pl01"], ["ws"], "", NOW)
                        db.store_serving(conn, group, db.release(conn, group)["version"], ["HTTP 503"], NOW, cfg.public_base)
                    monkeypatch.setattr("subs.web.app.served_problems", lambda *args, **kwargs: [])
                    page.goto(origin + "/?saved=search")
                    page.locator("#group-search").fill("de02")
                    assert not page.locator('[data-group="search"]').is_visible()
                    page.locator("[data-reveal]").click()
                    assert page.locator('[data-group="search"]').is_visible()
                    page.get_by_role("button", name="Проверить раздачу", exact=True).click()
                    verify = page.locator("[data-verify]")
                    verify.click()
                    browser_api.expect(page.locator("[data-materials] [download]")).to_be_visible()
                    assert verify.evaluate("el => el === document.activeElement")
                    assert "HTTP 503" not in page.get_by_role("dialog").inner_text()
                    page.keyboard.press("Escape")
                    page.locator("#group-search").fill("")
                    browser_api.expect(page.locator('[data-status="ready"] strong')).to_have_text("1")
                    page.locator('[data-status="ready"]').click()
                    assert page.locator('[data-group="my"]').is_visible()
                    assert not page.locator('[data-group="search"]').is_visible()
                    page.get_by_role("button", name="Список", exact=True).click()
                    page.locator(".filter-menu summary").click()
                    page.locator("#save-view").click()
                    page.goto(origin + "/settings")
                    page.evaluate("sessionStorage.clear()")
                    page.goto(origin)
                    assert page.locator("#group-grid.group-list").is_visible()
                    assert page.locator("#group-status").input_value() == "ready"
                    page.locator('[data-status="off"]').click()
                    page.locator("#clear-filters").click()
                    assert page.locator("[data-group]:visible").count() == 2
                    page.locator(".filter-menu summary").click()
                    page.locator("#reset-view").click()
                    assert page.locator('[data-view="cards"]').get_attribute("aria-pressed") == "true"
                    page.get_by_role("button", name="Поделиться").focus()
                    page.keyboard.press("Enter")
                    dialog = page.get_by_role("dialog")
                    assert dialog.is_visible()
                    assert not dialog.locator("img").get_attribute("src")
                    with page.expect_response(re.compile(r"/qr\.png\?inline=1")) as qr:
                        dialog.get_by_text("Показать QR-код").click()
                    assert qr.value.ok
                    page.keyboard.press("Escape")
                    assert not dialog.is_visible()
                    page.set_viewport_size({"width": 320, "height": 844})
                    for path in ("/sync", "/traffic", "/servers", "/revocations", "/checks/channels", "/checks/names",
                                 "/checks", "/settings", "/checks/plan", "/checks/compare"):
                        assert page.goto(origin + path).ok
                        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth"), path
                    page.goto(origin)
                    page.locator('#card-my a[href*="/traffic"]').click()
                    assert page.locator("select[name=group]").input_value() == "my"
                    assert page.locator(".period-total strong").inner_text() == "48 КиБ"
                    page.get_by_label("Только онлайн").check()
                    assert page.locator(".usage-clients tbody tr:visible").count() == 1
                    assert page.locator(".usage-clients tbody tr:visible").get_by_text("TCP TLS").is_visible()
                    assert page.locator(".usage-data .table-scroll:visible").evaluate_all(
                        "(tables) => tables.every(t => t.scrollWidth <= t.clientWidth)")
                    page.get_by_role("link", name="TCP TLS", exact=True).click()
                    assert page.locator(".period-total strong").inner_text() == "6 КиБ"
                    page.locator("select[name=days]").select_option("30")
                    page.get_by_role("button", name="Показать", exact=True).click()
                    assert page.locator(".usage-bar").count() == 30
                    page.get_by_role("button", name="Опросить панели").click()
                    browser_api.expect(page.locator(".usage-clients")).to_contain_text("Клиент подписки не найден")
                    assert page.locator("select[name=transport]").input_value() == "tcp-tls"
                    page.set_viewport_size({"width": 1440, "height": 900})
                    page.goto(origin + "/servers")
                    page.get_by_role("button", name="Изменить pl01").click()
                    editor = page.locator("#edit-server-pl01")
                    token = editor.locator("[name=api_token]")
                    editor.get_by_label("Название в панели").fill("Варшава")
                    token.fill("replaced-test-value")
                    editor.get_by_text("Проверить введённые данные").click()
                    browser_api.expect(editor.get_by_text("Повторите новый", exact=False)).to_be_visible()
                    assert not token.input_value() and not token.evaluate("el => el.checkValidity()")
                    token.fill("replaced-test-value")
                    editor.get_by_role("button", name="Сохранить", exact=True).click()
                    browser_api.expect(editor).not_to_be_visible()
                    with closing(db.connect(cfg.db)) as conn:
                        saved = db.get_server(conn, "pl01")
                        assert saved.api_token == "replaced-test-value" and saved.display_name == "Варшава"
                        db.upsert_server(conn, db.Server("se02", "https://panel.example.org", "test-token",
                                                         "se02.example.org", "SE"))
                        for i, (name, key) in enumerate(zip(("pl01", "de02", "se02"), ("tcp-tls", "ws", "grpc-tls"))):
                            endpoint = Endpoint(key, i, path="/test", clients={client_email(group.slug, key): group.uuid})
                            db.save_snapshot(conn, name, snapshot_to_json({key: endpoint}), NOW)
                        db.create_group(conn, "provider", "Тест импорта", [], [], "", NOW,
                                        upstream="https://provider.example/secret")
                        links = ["trojan://test-secret@imported.example:443"]
                        with conn:
                            db.record_external_import(conn, "provider", external.node_fingerprints(links), NOW, rows=links)
                    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=origin)
                    page.set_viewport_size({"width": 320, "height": 844})
                    page.goto(origin + "/servers")
                    protocol = page.locator("#server-pl01 .server-protocols")
                    protocol.get_by_text("VLESS · TCP TLS", exact=True).click()
                    protocol.get_by_role("button", name="Копировать ссылку").click()
                    browser_api.expect(page.locator("#toast")).to_have_text("Ссылка скопирована")
                    assert page.evaluate("navigator.clipboard.readText()") == protocol.get_by_role("textbox").input_value()
                    protocol.get_by_role("button", name="Копировать QR", exact=True).click()
                    browser_api.expect(page.locator("#toast")).to_have_text("QR-код скопирован")
                    assert "image/png" in page.evaluate("async () => (await navigator.clipboard.read())[0].types")
                    protocol.get_by_text("Показать QR-код", exact=True).click()
                    browser_api.expect(protocol.get_by_role("img")).to_be_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.locator(".mobile-nav summary").click()
                    page.get_by_role("link", name="Внешние подписки", exact=True).click()
                    page.get_by_role("link", name="Посмотреть серверы").click()
                    assert page.get_by_role("cell", name="imported.example").is_visible()
                    assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
                    page.get_by_role("button", name="Показать исходную ссылку").click()
                    source = page.get_by_label("Исходная ссылка", exact=True)
                    browser_api.expect(source).to_have_value("https://provider.example/secret")
                    page.get_by_role("button", name="Копировать исходную ссылку").click()
                    browser_api.expect(page.locator("#toast")).to_have_text("Ссылка скопирована")
                    assert page.evaluate("navigator.clipboard.readText()") == source.input_value()
                    page.get_by_role("link", name="Изменить", exact=True).click()
                    assert page.locator("[name=title]").input_value() == "Тест импорта"
                    page.set_viewport_size({"width": 1440, "height": 900})
                    page.goto(origin + "/groups/new")
                    for n in ("pl01", "de02", "se02"):
                        page.locator(f'[name=servers][value="{n}"]').check()
                    assessment = page.locator("#group-impact")
                    assert "3 из 9" in assessment.inner_text() and "порог" in assessment.inner_text()
                    page.locator("[name=individual]").check()
                    assert "3 из 3" in assessment.inner_text() and "порог" not in assessment.inner_text()
                    page.goto(origin + "/groups/new?template=my")
                    page.locator("[name=title]").fill("Черновик")
                    page.locator("[name=slug]").fill("draft")
                    page.get_by_text("Также скопировать объявление").click()
                    assert page.locator("[name=title]").input_value() == "Черновик"
                    assert page.locator("[name=announce]").input_value() == "Объявление"
                    page.locator("[name=individual]").check()
                    page.locator('[name=pairs][value="pl01:ws"]').check()
                    page.locator('[name=pairs][value="pl01:tcp-tls"]').uncheck()
                    page.locator('[name=pairs][value="de02:tcp-tls"]').check()
                    page.locator('[name=pairs][value="de02:ws"]').uncheck()
                    assert "Запрошено 2" in page.locator("#group-impact").inner_text()
                    page.goto(origin + "/groups/new")
                    slug = page.locator("[name=slug]")
                    for value, valid in (("bad space", False), ("UP", False), ("a-b", True), ("a", False), ("a" * 20, True)):
                        slug.fill(value)
                        assert slug.evaluate("(input) => input.checkValidity()") == valid
                    page.clock.install()
                    page.goto(origin + "/checks?problems=1&channel=mts&client=happ")
                    assert page.locator("[data-row]").count() == 1
                    page.get_by_text("Стартовая разметка", exact=False).click()
                    comment = page.locator("[name=comment]")
                    comment.fill("Незавершённая разметка")
                    for _ in range(2):
                        with page.expect_response(lambda response: response.request.resource_type == "fetch"):
                            page.clock.run_for(21000)
                    assert comment.input_value() == "Незавершённая разметка"
                    assert comment.evaluate("(field) => field === document.activeElement")
                    with closing(cdb.connect(cfg.checks_db)) as conn:
                        running, = cdb.take_cells(conn, "home")
                        cdb.finish_cell(conn, running.id)
                        cdb.close_finished_jobs(conn, NOW)
                    page.locator("#matrix a").first.focus()
                    page.clock.run_for(21000)
                    browser_api.expect(page.locator("[data-poll-status]")).to_contain_text("Активных заданий нет")
                    assert page.locator("#matrix a").first.evaluate("(el) => el === document.activeElement")
                    assert comment.input_value() == "Незавершённая разметка"
                    prompts = []

                    def decline(prompt):
                        prompts.append(prompt.message)
                        prompt.dismiss()

                    page.once("dialog", decline)
                    page.locator("#matrix button").first.click()
                    assert len(prompts) == 1 and "МБ" in prompts[0]
                    with closing(cdb.connect(cfg.checks_db)) as conn:
                        assert not cdb.active_jobs(conn)
                    page.on("dialog", lambda prompt: prompt.accept())
                    page.get_by_role("button", name="Проверить показанное (1)").click()
                    browser_api.expect(page.get_by_text("ячее", exact=False).first).to_be_visible()
                    with closing(cdb.connect(cfg.checks_db)) as conn:
                        taken = cdb.take_cells(conn, "mts")
                        assert [row.cell for row in taken] == [cell]
                        tid = cdb.create_name_test(conn, ["test.example.org"], ["pl01"], "all", {},
                                                   [("target", "home", "pl01", "test.example.org")], NOW)
                    page.goto(origin + f"/checks/names/{tid}")
                    detail = page.locator("#name-results details")
                    detail.evaluate("el => el.open = true")
                    detail.locator("summary").focus()
                    with closing(cdb.connect(cfg.checks_db)) as conn:
                        item, = cdb.take_name_cells(conn, "home")
                        cdb.finish_name_cell(conn, item.id, "ok", "успешно", {}, NOW)
                        cdb.close_finished_name_tests(conn, NOW)
                    page.clock.run_for(21000)
                    browser_api.expect(page.locator(".page-description")).to_contain_text("1 из 1")
                    browser_api.expect(page.locator("#name-results")).to_contain_text("✓ годится")
                    assert detail.evaluate("el => el.open && el.querySelector('summary') === document.activeElement")
                    with closing(db.connect(cfg.db)) as conn:
                        run_id = db.begin_sync_run(conn, "Web", NOW)
                    page.goto(origin)
                    page.locator("#group-search").fill("pl01")
                    with closing(db.connect(cfg.db)) as conn:
                        db.finish_sync_run(conn, run_id, NOW, "готово", {})
                    with page.expect_navigation():
                        page.clock.run_for(3500)
                    assert page.locator("#group-search").input_value() == "pl01"
                    assert page.locator("[data-sync-active]").count() == 0
                    page.get_by_role("button", name="Поделиться").click()
                    with closing(db.connect(cfg.db)) as conn:
                        db.rotate_group(conn, "my")
                    page.get_by_role("button", name="Копировать ссылку").click()
                    browser_api.expect(page.locator("[data-refresh]")).to_be_visible()
                    assert page.locator("[data-materials]").is_hidden()
                    for path in ("/sync", f"/checks/jobs/{job_id}/report"):
                        page.goto(origin + path)
                        if path == "/sync":
                            page.get_by_text("Обезличенный отчёт").click()
                        report = page.locator("textarea")
                        copy = page.get_by_role("button", name="Копировать отчёт")
                        toast = browser_api.expect(page.locator("#toast"))
                        page.evaluate("""() => {
                            navigator.clipboard.writeText = async text => { window.copied = text; };
                        }""")
                        copy.click()
                        toast.to_have_text("Отчёт скопирован")
                        assert page.evaluate("window.copied") == report.input_value()
                        page.evaluate("""() => {
                            navigator.clipboard.writeText = async () => { throw new DOMException(); };
                        }""")
                        copy.click()
                        toast.to_have_text("Выделенный отчёт готов к копированию")
                        assert report.evaluate("""el => el === document.activeElement &&
                            el.selectionStart === 0 && el.selectionEnd === el.value.length""")
        finally:
            server.should_exit = True
            server_thread.join(10)
