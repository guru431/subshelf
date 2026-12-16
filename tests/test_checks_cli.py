import json
import os
from contextlib import closing

import pytest

from subs import cli
from subs import db as sdb
from subs.checks import db as cdb
from subs.checks import settings
from subs.config import from_env
from subs.transports import TRANSPORTS

T0 = "2026-10-01T12:00:00"


@pytest.fixture
def seed_args(tmp_path):
    channels = [
        dict(name='home', kind='direct', address='', expect='ip:198.51.100.17', klass='wired', enabled=True),
        dict(name='mts', kind='socks', address='192.0.2.20:43132', expect='asn:AS64496', klass='mobile', enabled=True),
        dict(name='backup', kind='socks', address='192.0.2.23:34032', expect='', klass='mobile', enabled=False),
        dict(name='modem', kind='socks', address='192.0.2.24:34032', expect='asn:AS64496', klass='mobile', enabled=True),
        dict(name='wiredproxy', kind='socks', address='192.0.2.22:43132', expect='asn:AS64497', klass='wired', enabled=True),
        dict(name='him', kind='socks', address='192.0.2.26:43132', expect='ip:198.51.100.158', klass='wired', enabled=True),
        dict(name='site2', kind='socks', address='192.0.2.28:43132', expect='ip:198.51.100.85', klass='wired', enabled=True),
    ]
    for channel in channels:
        channel["title"] = channel["name"]
    path = tmp_path / "channels.json"
    path.write_text(json.dumps(channels), encoding="utf-8")
    return ["check", "channels", "seed", "--inventory", str(path)]


@pytest.fixture
def home(tmp_path, monkeypatch):
    return isolated_home(tmp_path, monkeypatch)


def isolated_home(tmp_path, monkeypatch):
    for key in list(os.environ):
        if key.startswith("SUBS_"):
            monkeypatch.delenv(key)
    monkeypatch.setenv("SUBS_HOME", str(tmp_path))
    cfg = from_env()
    cfg.db.parent.mkdir(parents=True)
    s = sdb.connect(cfg.db)
    sdb.upsert_server(s, sdb.Server(name="pl01", panel_url="https://h:1/p", api_token="t", domain="pl01.nodes.example.org",
                                    country="PL"))
    sdb.create_group(s, "my", "_My", ["pl01"], [t.key for t in TRANSPORTS], "", T0)
    s.close()
    return cfg


def test_seed_is_idempotent_and_keeps_tr_disabled(home, seed_args, capsys):
    assert cli.main(seed_args) == 0
    assert cli.main(seed_args) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        chans = {ch.name: ch for ch in cdb.list_channels(c)}
    assert list(chans) == ["home", "mts", "backup", "modem", "wiredproxy", "him", "site2"]
    assert not chans["backup"].enabled and chans["wiredproxy"].address == "192.0.2.22:43132"
    tr = {n: (chans[n].kind, chans[n].address, chans[n].expect, chans[n].enabled) for n in ("backup", "modem")}
    assert tr == {"backup": ("socks", "192.0.2.23:34032", "", False),
                  "modem": ("socks", "192.0.2.24:34032", "asn:AS64496", True)}
    assert "уже есть" in capsys.readouterr().out


def test_channels_set_enables_with_expectation(home, seed_args):
    cli.main(seed_args)
    assert cli.main(["check", "channels", "set", "backup", "--expect", "asn:AS64498", "--enable"]) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        ch = cdb.get_channel(c, "backup")
    assert ch.enabled and ch.expect == "asn:AS64498"
    assert cli.main(["check", "channels", "set", "nope", "--enable"]) == 1


def test_https_proxy_inventory_does_not_print_credentials(home, tmp_path, capsys):
    inventory = tmp_path / "proxy.json"
    address = "https://operator:secret%40proxy@proxy.example.org:8443"
    inventory.write_text(json.dumps([dict(name="proxy", title="Proxy", kind="https", address=address,
                                          expect="ip:192.0.2.10", klass="wired")]), encoding="utf-8")
    assert cli.main(["check", "channels", "seed", "--inventory", str(inventory)]) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        assert cdb.get_channel(c, "proxy").address == address
    assert cli.main(["check", "channels", "list"]) == 0
    output = capsys.readouterr().out
    assert "proxy.example.org:8443" in output and "operator" not in output and "secret" not in output


def test_channels_set_alerts_off_and_on(home, seed_args, capsys):
    cli.main(seed_args)
    assert cli.main(["check", "channels", "set", "backup", "--alerts", "off"]) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        assert cdb.get_channel(c, "backup").alerts_off is True
    capsys.readouterr()
    cli.main(["check", "channels", "list"])
    lines = {line.split()[0]: line for line in capsys.readouterr().out.splitlines()}
    assert "алерты=выкл" in lines["backup"] and "алерты=нет" in lines["modem"]
    assert cli.main(["check", "channels", "set", "backup", "--alerts", "on", "--note", "вернулся"]) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        ch = cdb.get_channel(c, "backup")
    assert ch.alerts_off is False and ch.note == "вернулся"


def test_run_enqueues_scope(home, seed_args, capsys):
    cli.main(seed_args)
    capsys.readouterr()
    assert cli.main(["check", "run", "--channel", "mts", "--client", "happ"]) == 0
    assert "ячеек 8" in capsys.readouterr().out
    assert cli.main(["check", "run", "--channel", "mts", "--client", "happ"]) == 0
    assert "уже в очереди" in capsys.readouterr().out


def test_schedule_wired_and_settings(home, seed_args, capsys):
    cli.main(seed_args)
    capsys.readouterr()
    assert cli.main(["check", "schedule", "wired"]) == 0
    assert "ячеек 64" in capsys.readouterr().out        # home, wiredproxy, him, site2 × 8 транспортов × 2 клиента
    assert cli.main(["check", "set", "check_parallel_n", "4"]) == 0
    with closing(sdb.connect(home.db)) as s:
        assert settings.get(s, "check_parallel_n") == "4"
    assert cli.main(["check", "set", "check_nonsense", "1"]) == 2



def test_cli_home_isolates_explicit_paths(tmp_path, monkeypatch, seed_args):
    outside = tmp_path / "outside.sqlite"
    with closing(cdb.connect(outside)):
        pass
    before = outside.read_bytes()
    monkeypatch.setenv("SUBS_CHECKS_DB", str(outside))
    monkeypatch.setenv("SUBS_DB", str(outside))
    cfg = isolated_home(tmp_path / "sandbox", monkeypatch)
    assert cli.main(seed_args) == cli.main(["check", "schedule", "wired"]) == 0
    assert cfg.checks_db.is_relative_to(tmp_path / "sandbox")
    assert outside.read_bytes() == before


@pytest.mark.parametrize(("key", "invalid"), [("enabled", 2), ("title", None), ("expect", None)])
def test_invalid_seed_does_not_import_partial_inventory(home, tmp_path, seed_args, capsys, key, invalid):
    path = tmp_path / "channels.json"
    records = json.loads(path.read_text(encoding="utf-8"))
    records[1][key] = invalid
    path.write_text(json.dumps(records), encoding="utf-8")
    assert cli.main(seed_args) == 2
    error = capsys.readouterr().err
    assert "№2" in error and key in error
    with closing(cdb.connect(home.checks_db)) as c:
        assert not cdb.list_channels(c)


def test_schedule_dry_run_and_empty_attempt(home, seed_args, capsys):
    assert cli.main(seed_args) == 0
    args = ["check", "schedule", "mobile", "--with-blocked"]
    before = home.checks_db.read_bytes()
    assert cli.main([*args, "--dry-run"]) == 0
    assert home.checks_db.read_bytes() == before
    assert "новых 16" in capsys.readouterr().out
    assert cli.main(args) == 0
    assert cli.main(args) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        assert c.execute("SELECT COUNT(*) FROM schedules").fetchone()[0] == 2
        assert cdb.last_attempts(c)["mobile"]["reason"] == "уже в очереди"
        assert len(cdb.active_jobs(c)) == 1


def test_invalid_group_and_empty_reach_preserve_settings_and_status(home, seed_args):
    assert cli.main(seed_args) == 0
    with closing(sdb.connect(home.db)) as s:
        sdb.create_group(s, "other", "Other", ["pl01"], ["ws"], "", T0)
        sdb.set_group_enabled(s, "other", False)
        for slug in ("other", "absent"):
            assert cli.main(["check", "set", "check_group", slug]) == 2
        assert settings.get(s, "check_group") == "my"
        sdb.set_group_enabled(s, "my", False)
    home.status_dir.mkdir()
    path = home.status_dir / "reach-home.json"
    path.write_text("before")
    assert cli.main(["check", "reach", "--channel", "home"]) == 1
    assert path.read_text() == "before"


def test_partial_filter_does_not_queue_and_failed_schedule_is_not_healthy(home, seed_args, capsys, monkeypatch):
    from subs.doctor import readiness
    monkeypatch.setattr(cli, "now_iso", lambda: T0)
    assert cli.main(seed_args) == 0
    assert cli.main(["check", "run", "--server", "pl01", "--server", "missing"]) == 2
    assert "missing" in capsys.readouterr().err
    with closing(cdb.connect(home.checks_db)) as c:
        assert not cdb.active_jobs(c)
    with closing(sdb.connect(home.db)) as s:
        settings.put(s, "check_schedule_wired_hours", "2")
        sdb.set_group_enabled(s, "my", False)
        assert cli.main(["check", "schedule", "wired"]) == 2
        sdb.set_group_enabled(s, "my", True)
        result = {k: (ok, text) for k, ok, text in readiness(home, s, T0)}
        ok, text = result["Планировщик wired"]
        assert not ok and "выключена" in text


def test_reach_unknown_across_multiple_channels(home, seed_args, monkeypatch):
    from subs.checks import reach
    assert cli.main(seed_args) == 0
    monkeypatch.setattr(reach, "tls_probe", lambda kind, *args: reach.Stage(
        kind == "direct", 0.1, "", "" if kind == "direct" else "dns"))
    assert cli.main(["check", "reach", "--channel", "home", "--channel", "mts"]) == 3


def test_core_choice_must_be_installed(home, capsys):
    home.cores_dir.mkdir()
    (home.cores_dir / "xray-local").write_bytes(b"test")
    (home.cores_dir / "xray-local").chmod(0o755)
    (home.cores_dir / "xray-empty").touch()
    assert cli.main(["check", "set", "check_core_xray", "empty"]) == 2
    assert cli.main(["check", "set", "check_core_xray", "local"]) == 0
    assert cli.main(["check", "set", "check_core_xray", "missing"]) == 2
    assert "xray-local" in capsys.readouterr().err
    with closing(sdb.connect(home.db)) as s:
        assert settings.core_versions(s)["xray"] == "local"


def test_bad_checks_registry_names_its_own_setting(home, capsys):
    home.checks_db.write_bytes(b"invalid")
    assert cli.main(["check", "channels", "list"]) == 2
    assert "SUBS_CHECKS_DB" in capsys.readouterr().err


def test_reach_invalid_scope_and_port_before_io(home, seed_args, monkeypatch, capsys):
    from subs.checks import reach
    assert cli.main(seed_args) == 0
    monkeypatch.setattr(reach, "probe_all", lambda *args: pytest.fail("unexpected probe"))
    for extra in (["--channel", "missing"], ["--port", "-1"], ["--port", "65536"]):
        assert cli.main(["check", "reach", "--channel", "home", *extra]) == 2
    assert "missing" in capsys.readouterr().err
    assert not (home.status_dir / "reach-home.json").exists()
