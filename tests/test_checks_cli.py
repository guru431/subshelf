import json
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
        dict(name='backup', kind='socks', address='192.0.2.23:34032', expect='asn:', klass='mobile', enabled=False),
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
    assert tr == {"backup": ("socks", "192.0.2.23:34032", "asn:", False),       # Dante на самом модеме
                  "modem": ("socks", "192.0.2.24:34032", "asn:AS64496", True)}
    assert "уже есть" in capsys.readouterr().out


def test_channels_set_enables_with_expectation(home, seed_args):
    cli.main(seed_args)
    assert cli.main(["check", "channels", "set", "backup", "--expect", "asn:AS64498", "--enable"]) == 0
    with closing(cdb.connect(home.checks_db)) as c:
        ch = cdb.get_channel(c, "backup")
    assert ch.enabled and ch.expect == "asn:AS64498"
    assert cli.main(["check", "channels", "set", "nope", "--enable"]) == 1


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
