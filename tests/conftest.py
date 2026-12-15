import base64
import sqlite3

import pytest

from subs import webauth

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


def basic(user: str, password: str) -> dict[str, str]:
    return {"Authorization": "Basic " + base64.b64encode(f"{user}:{password}".encode()).decode()}


@pytest.fixture
def web_auth(tmp_path):
    """Файл пароля дашборда (дешёвый хэш — тесты быстрые) и заголовок, с которым пускает приложение."""
    path = tmp_path / "web-auth"
    webauth.set_password(path, "admin", "pw", iterations=1000)
    return path, basic("admin", "pw")
