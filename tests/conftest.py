import base64
import os
import sqlite3
import tempfile
from contextlib import closing
from pathlib import Path

import pytest

from subs import webauth

# На Windows системный TEMP часто находится на небольшом системном диске.
if os.name == "nt":
    scratch = Path(__file__).resolve().parents[1] / ".tmp" / "pytest"
    scratch.mkdir(parents=True, exist_ok=True)
    tempfile.tempdir = os.environ["TEMP"] = os.environ["TMP"] = str(scratch)

_sqlite_connect = sqlite3.connect


def _connect_without_fsync(*args, **kwargs):
    """Тесты создают сотни баз, и каждый коммит на Windows — fsync в 3–20 мс (под нагрузкой на диск набор
    шёл 116 с при бюджете 60). Видимое тестам поведение synchronous=OFF не меняет: только стойкость к сбою ОС."""
    conn = _sqlite_connect(*args, **kwargs)
    try:
        conn.execute("PRAGMA synchronous=OFF")
    except sqlite3.DatabaseError:
        pass            # битый файл: ошибку, как и без подмены, получит сам код на своём первом запросе
    return conn


@pytest.fixture(autouse=True, scope="session")
def _sqlite_without_fsync():
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(sqlite3, "connect", _connect_without_fsync)
        yield


@pytest.fixture(scope="session")
def sqlite_templates(tmp_path_factory, _sqlite_without_fsync):
    """Копируем закрытые базы для тестов, которым нужна уже созданная схема."""
    from subs import db
    from subs.checks import db as checks_db

    with tempfile.TemporaryDirectory(dir=tmp_path_factory.getbasetemp()) as directory:
        registry = Path(directory) / "registry.sqlite"
        checks = Path(directory) / "checks.sqlite"
        with closing(db.connect(registry)), closing(checks_db.connect(checks)):
            pass
        yield registry, checks


@pytest.fixture(scope="session")
def cached_dashboard_templates():
    from subs.web.app import TEMPLATES

    # Шаблоны в тестовом наборе неизменны. Повторный stat на каждом запросе
    # задерживает параллельные прогоны, особенно на Windows.
    with pytest.MonkeyPatch.context() as mp:
        mp.setattr(TEMPLATES.env, "auto_reload", False)
        yield


def basic(user: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture
def documentation_egress(monkeypatch):
    """Treat the stub providers' TEST-NET addresses as simulated public exits."""
    from subs.checks import channels
    from subs.config import public_host

    def stub(ip):
        return ip.startswith(("192.0.2.", "198.51.100.", "203.0.113.")) or public_host(ip)

    monkeypatch.setattr(channels, "public_host", stub)


@pytest.fixture
def web_auth(tmp_path):
    """Файл пароля дашборда (дешёвый хэш — тесты быстрые) и заголовок, с которым пускает приложение."""
    path = tmp_path / "web-auth"
    webauth.set_password(path, "admin", "pw", iterations=1000)
    return path, {**basic("admin", "pw"), "Origin": "http://testserver"}
