"""Capture the README gallery with Chromium and an isolated dashboard."""
from __future__ import annotations

import argparse
import json
import os
import sys
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from subs import db, external, webauth
from subs.checks import db as checks
from subs.checks import reach
from subs.checks.cores import CLIENTS
from subs.checks.runner import CellResult
from subs.config import from_env
from subs.sync import run_sync
from subs.transports import TRANSPORTS
from subs.web.app import create_app
from test_sync import FakePanel

NOW = "2026-12-16T18:42:00"
SYNC = "2026-12-16T18:36:00"
ORIGIN = "https://dashboard.example.org"
SCREENS = {
    "subscriptions": "/",
    "traffic": "/traffic?group=team",
    "checks": "/checks",
    "group": "/groups/team",
    "servers": "/servers",
    "sync": "/sync?preview=1",
    "external": "/external/nord",
    "channels": "/checks/channels",
    "imports": "/groups/nord/imports",
}


def provider(count):
    schemes = ("trojan", "hysteria2")
    rows = [f"{schemes[i % 2]}://demo@node-{i:02}.example.org:443" for i in range(1, count + 1)]
    return external.extract_links("\n".join(rows).encode(), headers={
        "profile-title": "Nordline Europe",
        "profile-update-interval": "6",
        "subscription-userinfo": f"upload={count * 2**27}; download={count * 2**30}; total={100 * 2**30}",
    })


def traffic(conn, group, weight):
    for i, pair in enumerate(group.pairs):
        up = down = 0
        for day, factor in enumerate((0, 7, 11, 6, 15, 9, 18, 12), 9):
            unit = weight * factor * (i % 5 + 1) * 2**17
            up += unit * (day % 3 + 1)
            down += unit * 9
            db.record_traffic(conn, group.slug, *pair, f"2026-12-{day:02}T18:41:30",
                              up=up, down=down, online=(i + day) % 4 == 0)


def seed(cfg):
    cfg.db.parent.mkdir()
    webauth.set_password(cfg.web_auth, "admin", "demo")
    with closing(db.connect(cfg.db)) as conn:
        servers = [("fi01", "Хельсинки"), ("pl01", "Варшава"), ("at01", "Вена"), ("cz01", "Прага")]
        for i, (name, title) in enumerate(servers):
            db.upsert_server(conn, db.Server(name, f"https://panel-{name}.example.org", "demo",
                                             f"{name}.example.org", name[:2].upper(), position=i, title=title))
        keys = [t.key for t in TRANSPORTS]
        family = db.create_group(conn, "family", "Семья", ["fi01", "pl01"], keys[:2] + ["ws-tls"],
                                 "", "2026-10-01", labels="Дом, Телефоны")
        team = db.create_group(conn, "team", "Команда", ["pl01", "at01", "cz01"], keys[:4],
                               "", "2026-10-02", labels="Офис, Ноутбуки")
        control = db.create_group(conn, "monitor", "Мониторинг", ["fi01", "cz01"], keys,
                                  "", "2026-10-03", labels="Проверки")
        db.set_setting(conn, "check_group", control.slug)
        db.create_group(conn, "nord", "Европа", [], [], "", "2026-10-04",
                        upstream="https://provider.example.org/demo", labels="Поездки")
        with conn:
            for day, count in enumerate((6, 8, 10, 9, 8, 12, 10), 9):
                rows = provider(count)
                db.record_external_import(conn, "nord", external.node_fingerprints(rows),
                                          f"2026-12-{day:02}T18:36:00", rows=rows)
            for group, weight in [(family, 3), (team, 7), (control, 1)]:
                traffic(conn, group, weight)
        run = db.begin_sync_run(conn, "CLI", SYNC)
        with patch.object(external, "fetch_links", return_value=provider(14)):
            report = run_sync(conn, lambda server: FakePanel(), cfg.pub_dir, lambda: SYNC,
                              check_served=lambda token: [], public_base=cfg.public_base)
        if report.problems:
            raise RuntimeError(report.problems)
        db.finish_sync_run(conn, run, "2026-12-16T18:36:08", "готово", asdict(report))
        db.create_group(conn, "travel", "В дороге", ["at01", "fi01"], keys[:2], "", "2026-12-16T18:38:00")
        db.create_group(conn, "guest", "Гости", ["cz01"], keys[:2], "", "2026-12-16T18:39:00")
        db.set_group_enabled(conn, "guest", False)
        targets = reach.targets((s.name, reach.published_host(s, keys)) for s in db.list_servers(conn)
                                if s.name in control.servers)
    seed_checks(cfg, control, targets)


def seed_checks(cfg, control, targets):
    cfg.status_dir.mkdir()
    (cfg.status_dir / "worker.stamp").write_text(NOW, encoding="utf-8")
    results = [reach.Reach(target, True, 0.1) for target in targets]
    with closing(checks.connect(cfg.checks_db)) as conn:
        for i, title in enumerate(("Дом", "Офис", "LTE", "5G")):
            name, ip = f"line{i}", f"192.0.2.{10 + i}"
            channel = checks.Channel(name, title, "socks" if i else "direct",
                                     f"198.51.100.{10 + i}:1080" if i else "", f"ip:{ip}",
                                     "mobile" if i >= 2 else "wired", position=i)
            checks.seed_channel(conn, channel)
            checks.save_channel_run(conn, name, True, ip, f"AS{64496 + i}", "", "", {}, NOW)
            reach.save_current_status(conn, cfg.status_dir, checks.get_channel(conn, name),
                                      dict(reach.summary(name, results, NOW), group=control.slug))
            for server, key in control.pairs:
                for client in CLIENTS:
                    cell = name, client.key, server, key
                    result = CellResult("ok")
                    if client.key == "nekobox" and key.startswith("xhttp"):
                        result = CellResult("unsupported")
                    elif i == 2 and key == "tcp-tls":
                        result = CellResult("degraded", "volume")
                    elif i == 3 and key == "grpc-tls":
                        result = CellResult("fail", "reply")
                    rid = checks.save_result(conn, None, "schedule", cell, result, NOW)
                    checks.put_state(conn, cell, status=result.status, since=NOW, last_at=NOW, last_result=rid)


def capture(output):
    output.mkdir(parents=True, exist_ok=True)
    manifest = []
    with TemporaryDirectory() as home, sync_playwright() as pw:
        cfg = from_env({"SUBS_HOME": home, "SUBS_PUBLIC_BASE": "https://subscriptions.example.edu"})
        seed(cfg)
        app = create_app(cfg, trigger_sync=lambda: None, now=lambda: NOW)
        with TestClient(app, base_url=ORIGIN) as client, pw.chromium.launch(
                executable_path=os.environ.get("SUBS_TEST_CHROMIUM") or None,
                args=["--disable-background-networking", "--disable-lcd-text"]) as browser:
            errors = []

            def serve(route):
                # All requests stay in the FastAPI test client, including fonts and icons.
                request = route.request
                if request.method != "GET" or not request.url.startswith(ORIGIN + "/"):
                    errors.append("Unexpected request")
                    return route.abort()
                response = client.get(request.url, auth=("admin", "demo"))
                response.raise_for_status()
                route.fulfill(body=response.content, content_type=response.headers["content-type"])

            for mobile in (False, True):
                page = browser.new_page(locale="ru-RU", has_touch=mobile, is_mobile=mobile, color_scheme="dark")
                page.on("pageerror", lambda exc: errors.append(str(exc)))
                page.route("**/*", serve)
                for name, path in SCREENS.items():
                    if mobile and name not in ("subscriptions", "traffic"):
                        continue
                    width, height = (430, 932) if mobile else (1440, 1100 if name == "subscriptions" else 1000)
                    page.set_viewport_size({"width": width, "height": height})
                    page.goto(ORIGIN + path)
                    page.locator("main h1").wait_for()
                    page.evaluate("document.fonts.ready")
                    if errors or not page.evaluate("""document.documentElement.lang === 'ru' &&
                            matchMedia('(prefers-color-scheme: dark)').matches &&
                            document.documentElement.scrollWidth <= innerWidth &&
                            [...document.images].every(img => !img.src || img.naturalWidth)"""):
                        raise RuntimeError(f"{name}: {errors or 'check language, theme, overflow and images'}")
                    filename = name + ("-mobile" if mobile else "") + ".png"
                    page.screenshot(path=output / filename, animations="disabled")
                    manifest.append(dict(file=filename, viewport=[width, height], theme="dark", language="ru"))
                    print(filename)
                page.close()
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=ROOT / "docs" / "screenshots")
    capture(parser.parse_args().output)
