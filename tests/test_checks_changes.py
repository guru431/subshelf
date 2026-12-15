from contextlib import closing

import pytest

from subs import db as sdb
from subs.checks import changes
from subs.checks import db as cdb
from subs.config import Config
from subs.links import build_link, remark
from subs.model import Endpoint

T0 = "2026-10-01T12:00:00"
U = "0b9e7c1e-1111-4222-8333-944455556666"
DOMAINS = {"ru01.nodes.example.org": "ru01", "pl01.nodes.example.org": "pl01"}


def link(server, transport, **kw):
    return build_link(f"{server}.nodes.example.org", Endpoint(transport, 1, **kw), U, remark(server, "RU", transport))


def test_diff_reports_param_change_and_new_link_ignores_name():
    old = [link("ru01", "xhttp-reality", sni="xhttp.example.org", sid="1", pbk="P", path="/x"), link("pl01", "ws", path="/w")]
    new = [link("ru01", "xhttp-reality", sni="yastatic.net", sid="1", pbk="P", path="/x"),
           link("pl01", "ws", path="/w").split("#")[0] + "#новое имя", link("pl01", "tcp-tls")]
    assert changes.diff_links(old, new, DOMAINS) == [
        ("ru01", "xhttp-reality", "sni xhttp.example.org → yastatic.net"), ("pl01", "tcp-tls", "новая ссылка")]


@pytest.fixture
def env(tmp_path):
    cfg = Config(db=tmp_path / "s.sqlite", pub_dir=tmp_path / "pub", public_base="https://subscriptions.example.org",
                 root_path="/subs", lock=tmp_path / "l", log=tmp_path / "log", checks_db=tmp_path / "c.sqlite")
    s = sdb.connect(cfg.db)
    for i, n in enumerate(["ru01", "pl01"]):
        sdb.upsert_server(s, sdb.Server(name=n, panel_url=f"https://h{i}:1/p", api_token="t",
                                        domain=f"{n}.nodes.example.org", country="RU", position=i))
    sdb.create_group(s, "my", "_My", ["ru01", "pl01"], ["xhttp-reality", "ws", "tcp-tls"], "", T0)
    c = cdb.connect(cfg.checks_db)
    cdb.upsert_channel(c, cdb.Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired"))
    cdb.upsert_channel(c, cdb.Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile",
                                      position=1))
    c.close()
    yield cfg, s
    s.close()


def test_after_sync_enqueues_changed_links_on_all_channels(env):
    cfg, s = env
    v1 = [link("ru01", "xhttp-reality", sni="xhttp.example.org", sid="1", pbk="P", path="/x"), link("pl01", "ws", path="/w")]
    v2 = [link("ru01", "xhttp-reality", sni="yastatic.net", sid="1", pbk="P", path="/x"), link("pl01", "ws", path="/w")]
    assert changes.after_sync(cfg, s, {"my": (v1, "published")}, T0) is None     # первый раз — только запомнить
    assert changes.after_sync(cfg, s, {"my": (v1, "published")}, T0) is None     # без изменений
    msg = changes.after_sync(cfg, s, {"my": (v2, "published")}, T0)
    assert "ru01 xhttp-reality: sni xhttp.example.org → yastatic.net" in msg
    with closing(cdb.connect(cfg.checks_db)) as c:
        [job] = cdb.active_jobs(c)
        assert job["total"] == 4                      # 2 канала × 2 клиента × 1 ссылка
        assert cdb.take_cells(c, "home")[0].reason == "change"


def test_failed_enqueue_keeps_change_for_next_sync(env, monkeypatch):
    cfg, s = env
    v1 = [link("pl01", "ws", path="/w")]
    v2 = [link("pl01", "ws", path="/w2")]
    changes.after_sync(cfg, s, {"my": (v1, "published")}, T0)

    def busy(*a, **kw):
        raise RuntimeError("database is locked")
    monkeypatch.setattr(changes.jobs, "enqueue", busy)
    with pytest.raises(RuntimeError):
        changes.after_sync(cfg, s, {"my": (v2, "published")}, T0)
    monkeypatch.undo()
    assert "path /w → /w2" in changes.after_sync(cfg, s, {"my": (v2, "published")}, T0)   # изменение не потеряно


def test_after_sync_ignores_unpublished_and_other_groups(env):
    cfg, s = env
    v = [link("pl01", "ws", path="/w")]
    assert changes.after_sync(cfg, s, {"my": (v, "kept-previous")}, T0) is None
    assert changes.after_sync(cfg, s, {"other": (v, "published")}, T0) is None
    assert sdb.get_setting(s, "check_prev_links", "") == ""


def test_no_channels_preserves_change_and_group_switch_sets_baseline(env):
    cfg, s = env
    first = [link("pl01", "ws", path="/old")]
    second = [link("pl01", "ws", path="/new")]
    changes.after_sync(cfg, s, {"my": (first, "published")}, T0)
    with closing(cdb.connect(cfg.checks_db)) as c:
        for channel in cdb.list_channels(c):
            cdb.set_channel(c, channel.name, enabled=False)
        assert "отложена" in changes.after_sync(cfg, s, {"my": (second, "published")}, T0)
        cdb.set_channel(c, "home", enabled=True)
        assert "ячеек 2" in changes.after_sync(cfg, s, {"my": (second, "published")}, T0)
    sdb.create_group(s, "other", "Other", ["pl01"], ["ws"], "", T0)
    sdb.set_setting(s, "check_group", "other")
    assert changes.after_sync(cfg, s, {"other": (first, "published")}, T0) is None


def test_automatic_channel_selection_is_bound_to_route(env):
    import json
    cfg, s = env
    with closing(cdb.connect(cfg.checks_db)) as c:
        home = cdb.get_channel(c, "home")
        sdb.set_setting(s, "check_auto_channels", json.dumps({"home": home.generation}))
        for path in ("/one", "/two"):
            changes.after_sync(cfg, s, {"my": ([link("pl01", "ws", path=path)], "published")}, T0)
        assert cdb.channels_with_work(c) == ["home"]
        cdb.set_channel(c, "home", klass="mobile")
        assert not changes.automatic_channels(s, cdb.list_channels(c, True))
