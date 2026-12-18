"""Пароли дашборда в $SUBS_HOME/data/web-auth, управляются subshelf set-web-password."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import threading
from pathlib import Path

from .storage import private_parent

WEB_USER_RE = re.compile(r"^[A-Za-z0-9_.-]{1,32}\Z")
_CACHE_LOCK = threading.Lock()
SCHEME = "pbkdf2_sha256"
ITERATIONS = 600_000  # ~0.2 с; проверенный заголовок запоминается, на каждый запрос не считается


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode()


def hash_password(password: str, iterations: int | None = None, salt: bytes | None = None) -> str:
    iterations = iterations or ITERATIONS
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, iterations)
    return f"{SCHEME}${iterations}${_b64(salt)}${_b64(dk)}"


def verify(encoded: str, password: str) -> bool:
    try:
        scheme, iterations, salt, dk = encoded.split("$")
        if scheme != SCHEME or not 1_000 <= int(iterations) <= 2_000_000:
            return False
        got = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(iterations))
        return hmac.compare_digest(got, base64.b64decode(dk))
    except (ValueError, OverflowError):  # испорченная строка файла: не пускать
        return False


def read_users(path: Path) -> dict[str, str]:
    users = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        user, sep, encoded = line.strip().partition(":")
        if sep:
            users[user] = encoded
    return users


def parse_basic(header: str) -> tuple[str, str] | None:
    scheme, _, value = header.partition(" ")
    if scheme.lower() != "basic":
        return None
    try:
        raw = base64.b64decode(value.strip(), validate=True).decode("utf-8")
    except ValueError:
        return None
    user, sep, password = raw.partition(":")
    return (user, password) if sep else None


def check(users: dict[str, str], header: str, seen: set[bytes]) -> bool:
    creds = parse_basic(header)
    if creds is None:
        return False
    user, password = creds
    stored = users.get(user)
    if not stored:
        hashlib.pbkdf2_hmac("sha256", password.encode(), bytes(16), ITERATIONS)
        return False
    mark = hashlib.sha256(f"{stored}\0{user}\0{password}".encode()).digest()
    with _CACHE_LOCK:
        if mark in seen:
            return True
    if not verify(stored, password):
        return False
    with _CACHE_LOCK:
        if len(seen) >= 64:
            seen.clear()
        seen.add(mark)
    return True


def set_password(path: Path, user: str, password: str, iterations: int | None = None) -> None:
    if not WEB_USER_RE.fullmatch(user) or not password:
        raise ValueError("Недопустимый логин или пустой пароль")
    private_parent(path)
    users = read_users(path) if path.exists() else {}
    users[user] = hash_password(password, iterations)
    tmp = path.with_name(f".{path.name}.tmp")
    tmp.unlink(missing_ok=True)  # остаток прерванного запуска мог быть с другим режимом
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
        f.write("".join(f"{u}:{e}\n" for u, e in users.items()))
    os.replace(tmp, path)
