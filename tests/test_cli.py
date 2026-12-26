import io
import os
import re
import stat
from contextlib import closing
from pathlib import Path

import pytest

from subs import db, webauth
from subs.cli import import_servers, main, parse_creds
from subs.config import DEFAULT_HOME, Config, from_env
from subs.panel import PanelError

T0 = "2026-09-29T12:00:00"
SERVERS = [
    {"name": "pl01", "host": "192.0.2.10", "domain": "pl01.nodes.example.org", "country": "PL"},
    {"name": "de02", "host": "192.0.2.11", "domain": "de02.nodes.example.org", "country": "DE"},
    {"name": "local", "host": "127.0.0.1", "domain": "local.nodes.example.org", "country": "RU",
     "credentials_dir": "local-install"},
]


@pytest.mark.parametrize("errors", ["strict", "surrogateescape"])
def test_help_on_cp1252_stdout(monkeypatch, errors):
    with io.BytesIO() as output, io.TextIOWrapper(output, encoding="cp1252", errors=errors) as stream:
        with monkeypatch.context() as patch:
            patch.setattr("sys.stdout", stream)
            with pytest.raises(SystemExit) as result:
                main(["--help"])
        stream.flush()
        assert result.value.code == 0
        assert b"--help" in output.getvalue()
        assert b"\\u" in output.getvalue()


@pytest.mark.parametrize("encoding", [None, "missing-codec"])
def test_help_when_stdout_encoding_is_unavailable(monkeypatch, encoding):
    class Redirected(io.TextIOWrapper):
        @property
        def encoding(self):
            return encoding

    with Redirected(io.BytesIO(), encoding="utf-8") as stream, monkeypatch.context() as patch:
        patch.setattr("sys.stdout", stream)
        with pytest.raises(SystemExit) as result:
            main(["--help"])
        assert result.value.code == 0


def test_main_keeps_data_dir_private(tmp_path, monkeypatch):
    """Каталог базы (токены панелей) создаётся 0700; на debian это ссылка на /var/lib/subs."""
    for k in ("SUBS_DB", "SUBS_LOCK", "SUBS_LOG", "SUBS_PUB_DIR"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SUBS_HOME", str(tmp_path / "a"))
    assert main(["set-token", "nope"]) == 1  # сервера нет: сеть не нужна
    assert (tmp_path / "a" / "data" / "subs.sqlite").is_file()
    if os.name == "posix":
        assert stat.S_IMODE((tmp_path / "a" / "data").stat().st_mode) == 0o700
        (tmp_path / "lib").mkdir(mode=0o700)
        (tmp_path / "b").mkdir()
        (tmp_path / "b" / "data").symlink_to(tmp_path / "lib")
        monkeypatch.setenv("SUBS_HOME", str(tmp_path / "b"))
        assert main(["set-token", "nope"]) == 1
        assert (tmp_path / "lib" / "subs.sqlite").is_file()


@pytest.fixture
def auth_file(tmp_path, monkeypatch):
    for k in ("SUBS_DB", "SUBS_WEB_AUTH"):
        monkeypatch.delenv(k, raising=False)
    monkeypatch.setenv("SUBS_HOME", str(tmp_path / "home"))
    return tmp_path / "home" / "data" / "web-auth"   # рядом с базой: на debian data → /var/lib/subs


def test_set_web_password_reads_stdin_and_writes_private_file(auth_file, monkeypatch):
    monkeypatch.setattr(webauth, "ITERATIONS", 1000)
    monkeypatch.setattr("sys.stdin", io.StringIO("s3cret:x-long\n"))
    assert main(["set-web-password"]) == 0
    line = auth_file.read_text(encoding="utf-8")
    assert re.fullmatch(r"admin:pbkdf2_sha256\$1000\$[A-Za-z0-9+/=]+\$[A-Za-z0-9+/=]+\n", line)
    assert "s3cret" not in line
    users = webauth.read_users(auth_file)
    assert webauth.verify(users["admin"], "s3cret:x-long") and not webauth.verify(users["admin"], "s3cret")
    if os.name == "posix":
        assert stat.S_IMODE(auth_file.stat().st_mode) == 0o600
    # второй пользователь не стирает первого, повтор — меняет пароль
    monkeypatch.setattr("sys.stdin", io.StringIO("other-example\n"))
    assert main(["set-web-password", "--user", "ops"]) == 0
    monkeypatch.setattr("sys.stdin", io.StringIO("new-password\n"))
    assert main(["set-web-password"]) == 0
    users = webauth.read_users(auth_file)
    assert sorted(users) == ["admin", "ops"] and webauth.verify(users["admin"], "new-password")
    assert not (auth_file.parent / "subs.sqlite").exists()  # базу не открывает


@pytest.mark.parametrize("argv,stdin", [(["set-web-password"], "\n"),
                                        (["set-web-password", "--user", "a:b"], "pw\n")])
def test_set_web_password_rejects_empty_password_and_bad_user(auth_file, monkeypatch, argv, stdin):
    monkeypatch.setattr("sys.stdin", io.StringIO(stdin))
    assert main(argv) == 1
    assert not auth_file.exists()


def test_hash_default_is_strong():
    enc = webauth.hash_password("x", iterations=None)
    assert int(enc.split("$")[1]) >= 200_000


def test_parse_creds_takes_first_colon_only():
    assert parse_creds("server: https://127.0.0.1:34060/AbC123\nuser: u1\npass: p:2\n") == \
        (34060, "AbC123", "u1", "p:2")


def test_parse_creds_incomplete():
    with pytest.raises(ValueError):
        parse_creds("server: x\n")


def test_import_rejects_duplicate_names_before_reading_credentials(conn, tmp_path):
    with pytest.raises(ValueError, match="повтор"):
        import_servers(conn, tmp_path, [SERVERS[0], SERVERS[0]])
    assert db.list_servers(conn) == []


def test_import_validates_entire_inventory_before_issuing_tokens(conn, tmp_path):
    cdir = creds(tmp_path, "pl01")
    invalid = dict(SERVERS[1], name="new")
    with pytest.raises(ValueError, match="занято"):
        import_servers(conn, cdir, [SERVERS[0], invalid],
                       make_token=lambda *_: pytest.fail("token requested before validating inventory"))
    assert db.list_servers(conn) == []


def creds(tmp_path, name, text="server: https://127.0.0.1:43160/sec\nuser: u\npass: p\n"):
    d = tmp_path / "creds" / name / "proxy"
    d.mkdir(parents=True)
    (d / "_3x-ui.txt").write_text(text)
    return tmp_path / "creds"


@pytest.fixture
def conn(tmp_path):
    with closing(db.connect(tmp_path / "t.sqlite")) as c:
        yield c


def test_import_builds_internal_url_and_reports_missing(tmp_path, conn):
    cdir = creds(tmp_path, "pl01")
    made = []
    msgs = import_servers(conn, cdir, SERVERS, only=["pl01", "de02"],
                          make_token=lambda url, u, p, name: made.append((url, name)) or "TOK",
                          now=lambda: T0)
    s = db.get_server(conn, "pl01")
    assert (s.panel_url, s.api_token, s.enabled, s.domain) == \
        ("https://192.0.2.10:43160/sec", "TOK", True, "pl01.nodes.example.org")
    assert made == [("https://192.0.2.10:43160/sec", "subshelf-2026-09-29T120000")]
    assert db.get_server(conn, "de02") is None and any(m.startswith("de02") for m in msgs)
    import_servers(conn, cdir, SERVERS, only=["pl01"],
                   make_token=lambda *a: pytest.fail("второй токен не нужен"), now=lambda: T0)


def test_import_reads_creds_under_install_name(tmp_path, conn):
    cdir = creds(tmp_path, "local-install")
    import_servers(conn, cdir, SERVERS, only=["local"], make_token=lambda *a: "TOK", now=lambda: T0)
    s = db.get_server(conn, "local")
    assert (s.panel_url, s.domain, s.position) == ("https://127.0.0.1:43160/sec", "local.nodes.example.org", 2)
    assert db.get_server(conn, "local-install") is None


def test_token_failure_stores_disabled_server(tmp_path, conn):
    cdir = creds(tmp_path, "pl01")

    def fail(*a):
        raise PanelError("Invalid username or password")

    msgs = import_servers(conn, cdir, SERVERS, only=["pl01"], make_token=fail, now=lambda: T0)
    s = db.get_server(conn, "pl01")
    assert (s.api_token, s.enabled) == ("", False)
    assert any("Invalid username" in m for m in msgs)


def test_import_plan_and_invalid_inputs_preserve_registry(tmp_path, conn, monkeypatch, capsys):
    import json

    from subs import cli

    inventory = tmp_path / "servers.json"
    inventory.write_text(json.dumps(SERVERS))
    cdir = creds(tmp_path, "pl01")
    cfg = from_env({"SUBS_HOME": str(tmp_path / "clean")})
    monkeypatch.setattr(cli, "from_env", lambda: cfg)
    assert main(["import-servers", "--inventory", str(inventory), "--creds-dir", str(cdir),
                 "--only", "pl01", "--dry-run"]) == 0
    output = capsys.readouterr().out
    assert "запрос токена" in output and "de02" not in output and not cfg.db.exists()
    import_servers(conn, cdir, SERVERS[:1], make_token=lambda *a: "TOK", now=lambda: T0)
    original = db.get_server(conn, "pl01")
    creds_path = cdir / "pl01" / "proxy" / "_3x-ui.txt"
    creds_path.write_text("server: https://127.0.0.1:99999/sec\nuser: u\npass: p\n")
    messages = import_servers(conn, cdir, SERVERS[:1])
    assert "позиция 1" in messages[0] and db.get_server(conn, "pl01") == original
    with pytest.raises(ValueError, match="DNS"):
        import_servers(conn, cdir, [dict(SERVERS[0], domain="https://node.example.org")])
    assert db.get_server(conn, "pl01") == original


def test_diagnostics_detect_old_schema_empty_cores_and_missing_publications(tmp_path, conn):
    import sqlite3
    from subs.checks import db as checks_db
    from subs.checks import settings
    from subs.doctor import readiness

    cfg = from_env({"SUBS_HOME": str(tmp_path)})
    cfg.cores_dir.mkdir(parents=True)
    for name, version in settings.core_versions(conn).items():
        (cfg.cores_dir / f"{name}-{version}").touch()
    db.upsert_server(conn, db.Server("pl01", "https://panel.example.org", "t", "node.example.org", "PL"))
    db.create_group(conn, "my", "My", ["pl01"], ["ws"], "", T0)
    with closing(sqlite3.connect(cfg.checks_db)) as c:
        c.executescript(checks_db.SCHEMA.replace("    alerts_off INTEGER NOT NULL DEFAULT 0,\n", ""))
    before = cfg.checks_db.read_bytes()
    failures = {name for name, good, detail in readiness(cfg, conn, T0) if not good}
    assert {"Реестр проверок", "xray", "sing-box", "Публикация Happ", "Публикация NekoBox"} <= failures
    assert before == cfg.checks_db.read_bytes()
    with closing(checks_db.connect(cfg.checks_db)) as c:
        checks_db.upsert_channel(c, checks_db.Channel("home", "Home", "direct", "", "ip:192.0.2.1", "wired"))
        with c:
            c.execute("INSERT INTO schedules VALUES (1, ?, 'mobile', 0, 0, 'empty', 1)", (T0,))
        assert ("Планировщик wired", False) in [(k, ok) for k, ok, _ in readiness(cfg, conn, T0)]
        with c:
            c.execute("INSERT INTO schedules VALUES (2, ?, 'wired', 0, 0, 'empty', 1)", (T0,))
        settings.put(conn, "check_schedule_wired_hours", "1")
        assert ("Планировщик wired", True) in [(k, ok) for k, ok, _ in readiness(cfg, conn, T0)]
        assert ("Планировщик wired", False) in [(k, ok) for k, ok, _ in readiness(cfg, conn, "2026-10-10")]


def test_config_from_env_defaults_and_overrides():
    c = from_env({})
    assert c.db == DEFAULT_HOME / "data" / "subs.sqlite"
    assert c.public_base == "https://subscriptions.example.org" and c.root_path == ""
    assert c.web_auth == DEFAULT_HOME / "data" / "web-auth"
    assert c.web_auth == Config(c.db, c.pub_dir, c.public_base, c.root_path, c.lock, c.log).web_auth
    assert from_env({"SUBS_HOME": "/srv/subs"}).web_auth == Path("/srv/subs/data/web-auth")
    c = from_env({"SUBS_PUBLIC_BASE": "https://x/", "SUBS_ROOT_PATH": "/subs/"})
    assert c.public_base == "https://x" and c.root_path == "/subs"


def test_corrupt_registry_readonly_commands(tmp_path, monkeypatch, capsys):
    path = tmp_path / "corrupt.sqlite"
    path.write_bytes(b"invalid database")
    monkeypatch.setenv("SUBS_DB", str(path))
    for args in (["doctor"], ["doctor", "--publication"], ["sync", "--dry-run"]):
        assert main(args) == 2
        assert str(path) in capsys.readouterr().err
        assert path.read_bytes() == b"invalid database"


def test_set_token_requires_explicit_enable(tmp_path, monkeypatch):
    path = tmp_path / "t.sqlite"
    monkeypatch.setenv("SUBS_DB", str(path))
    monkeypatch.setattr("sys.stdin", io.StringIO("updated\nnew\n"))
    with closing(db.connect(path)) as c:
        db.upsert_server(c, db.Server("pl01", "https://panel.example.org", "old", "pl.example.org", "", False))
        assert main(["set-token", "pl01"]) == 0
        assert not db.get_server(c, "pl01").enabled
        assert main(["set-token", "pl01", "--enable"]) == 0
        assert db.get_server(c, "pl01").enabled
