"""SQLite на локальном диске: реестр серверов, группы, настройки и очередь удалений."""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import uuid as uuidlib
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path

from .external import source_url
from .transports import BY_KEY, GROUP_PREFIX, TRANSPORTS, client_email

SCHEMA = """
CREATE TABLE IF NOT EXISTS servers (
    name TEXT PRIMARY KEY,
    panel_url TEXT NOT NULL,
    api_token TEXT NOT NULL DEFAULT '',
    domain TEXT NOT NULL,
    country TEXT NOT NULL DEFAULT '',
    enabled INTEGER NOT NULL DEFAULT 1,
    position INTEGER NOT NULL DEFAULT 0,
    snapshot TEXT,
    snapshot_at TEXT,
    last_error TEXT,
    last_try_at TEXT
);
CREATE TABLE IF NOT EXISTS groups (
    slug TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    servers TEXT NOT NULL,
    transports TEXT NOT NULL,
    announce TEXT NOT NULL DEFAULT '',
    uuid TEXT NOT NULL,
    token TEXT NOT NULL UNIQUE,
    enabled INTEGER NOT NULL DEFAULT 1,
    status TEXT NOT NULL DEFAULT '',
    published_at TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS external_sources (
    slug TEXT PRIMARY KEY NOT NULL REFERENCES groups(slug) ON DELETE CASCADE,
    url TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS external_imports (
    slug TEXT PRIMARY KEY NOT NULL REFERENCES external_sources(slug) ON DELETE CASCADE,
    fingerprints TEXT NOT NULL,
    imported_at TEXT NOT NULL,
    added INTEGER NOT NULL,
    removed INTEGER NOT NULL,
    retained INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending_deletes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    server TEXT NOT NULL,
    email TEXT NOT NULL,
    UNIQUE (server, email)
);
CREATE TABLE IF NOT EXISTS revocations (
    id INTEGER PRIMARY KEY,
    slug TEXT NOT NULL,
    title TEXT NOT NULL,
    action TEXT NOT NULL,
    created_at TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    uuid_hash TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS revocation_servers (
    revocation_id INTEGER NOT NULL REFERENCES revocations(id),
    server TEXT NOT NULL,
    confirmed_at TEXT,
    detail TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (revocation_id, server)
);
"""

SLUG_RE = re.compile(r"^[a-z0-9-]{2,20}\Z")
SERVER_NAME_RE = SLUG_RE
RESERVED_NAMES = {"new"}  # заняты маршрутами дашборда /groups/new и /servers/new
TITLE_MAX = 25       # лимит Happ на profile-title
ANNOUNCE_MAX = 200   # лимит Happ на announce
TRANSPORT_ORDER = {t.key: i for i, t in enumerate(TRANSPORTS)}
GROUP_SELECT = ("SELECT g.*, e.url AS source_url, i.imported_at, i.added, i.removed, i.retained "
                "FROM groups AS g LEFT JOIN external_sources AS e USING (slug) "
                "LEFT JOIN external_imports AS i USING (slug)")


@dataclass
class Server:
    name: str
    panel_url: str
    api_token: str
    domain: str
    country: str
    enabled: bool = True
    position: int = 0
    snapshot: str | None = None
    snapshot_at: str | None = None
    last_error: str | None = None
    last_try_at: str | None = None


@dataclass
class Group:
    slug: str
    title: str
    servers: list[str]
    transports: list[str]
    announce: str
    uuid: str
    token: str
    enabled: bool = True
    status: str = ""
    published_at: str | None = None
    created_at: str = ""
    source_url: str | None = field(default=None, repr=False)
    imported_at: str | None = None
    added: int | None = None
    removed: int | None = None
    retained: int | None = None


@dataclass
class Revocation:
    id: int
    slug: str
    title: str
    action: str
    created_at: str
    token_hash: str
    servers: dict[str, tuple[str | None, str]]


def connect(path: Path | str) -> sqlite3.Connection:
    conn = sqlite3.connect(str(path), timeout=30)
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)
    except BaseException:
        conn.close()            # битый файл: соединение не висит до сборщика мусора
        raise
    return conn


@contextmanager
def write_transaction(conn):
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        yield


def _server(row: sqlite3.Row) -> Server:
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    return Server(**d)


def _ordered(items: list[str], order: dict[str, int]) -> list[str]:
    return sorted(items, key=lambda x: order.get(x, len(order)))  # незнакомые — в конец, как были


def _server_order(conn) -> dict[str, int]:
    return {r["name"]: i for i, r in enumerate(conn.execute("SELECT name FROM servers ORDER BY position, name"))}


def _group(row: sqlite3.Row, server_order: dict[str, int]) -> Group:
    # Порядок группы — общий: серверы по реестру (position), протоколы по TRANSPORTS. В нём идут подписка,
    # карточки дашборда и матрица проверок; порядок отметки галочек в форме не важен.
    d = dict(row)
    d["servers"] = _ordered(json.loads(d["servers"]), server_order)
    d["transports"] = _ordered(json.loads(d["transports"]), TRANSPORT_ORDER)
    d["enabled"] = bool(d["enabled"])
    return Group(**d)


# --- серверы ---------------------------------------------------------------

def list_servers(conn) -> list[Server]:
    return [_server(r) for r in conn.execute("SELECT * FROM servers ORDER BY position, name")]


def get_server(conn, name: str) -> Server | None:
    row = conn.execute("SELECT * FROM servers WHERE name=?", (name,)).fetchone()
    return _server(row) if row else None


def upsert_server(conn, s: Server) -> None:
    if not SERVER_NAME_RE.match(s.name):
        raise ValueError("Имя сервера: латиница, цифры и дефис, 2–20 символов")
    if s.name in RESERVED_NAMES:
        raise ValueError(f"Имя сервера «{s.name}» занято дашбордом")
    with conn:
        conn.execute(
            """INSERT INTO servers (name, panel_url, api_token, domain, country, enabled, position)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(name) DO UPDATE SET panel_url=excluded.panel_url,
                 api_token=excluded.api_token, domain=excluded.domain, country=excluded.country,
                 enabled=excluded.enabled, position=excluded.position""",
            (s.name, s.panel_url, s.api_token, s.domain, s.country, int(s.enabled), s.position))


def save_snapshot(conn, name: str, snapshot_json: str, at: str) -> None:
    with conn:
        conn.execute("UPDATE servers SET snapshot=?, snapshot_at=?, last_error=NULL, last_try_at=? "
                     "WHERE name=?", (snapshot_json, at, at, name))


def save_error(conn, name: str, error: str, at: str) -> None:
    with conn:
        conn.execute("UPDATE servers SET last_error=?, last_try_at=? WHERE name=?", (error, at, name))


# --- группы ----------------------------------------------------------------

def _validate(conn, title: str, servers: list[str], transports: list[str], announce: str,
              upstream: str | None) -> None:
    if not 1 <= len(title.strip()) <= TITLE_MAX:
        raise ValueError(f"Название: от 1 до {TITLE_MAX} символов")
    if len(announce) > ANNOUNCE_MAX:
        raise ValueError(f"Объявление: не длиннее {ANNOUNCE_MAX} символов")
    if upstream is not None:
        source_url(upstream)
        if servers or transports:
            raise ValueError("Для внешней подписки укажите только внешний источник")
        return
    if not servers:
        raise ValueError("Выберите хотя бы один сервер")
    known = {s.name for s in list_servers(conn)}
    unknown = [s for s in servers if s not in known]
    if unknown:
        raise ValueError("Неизвестные серверы: " + ", ".join(unknown))
    if not transports:
        raise ValueError("Выберите хотя бы один протокол")
    bad = [t for t in transports if t not in BY_KEY]
    if bad:
        raise ValueError("Неизвестные протоколы: " + ", ".join(bad))


def create_group(conn, slug: str, title: str, servers: list[str], transports: list[str],
                 announce: str, now: str, *, upstream: str | None = None) -> Group:
    if not SLUG_RE.match(slug):
        raise ValueError("Идентификатор: латиница, цифры и дефис, 2–20 символов")
    if slug in RESERVED_NAMES:
        raise ValueError(f"Идентификатор «{slug}» занят дашбордом")
    servers = _ordered(list(dict.fromkeys(servers)), _server_order(conn))
    transports = _ordered(list(dict.fromkeys(transports)), TRANSPORT_ORDER)
    _validate(conn, title, servers, transports, announce, upstream)
    g = Group(slug=slug, title=title.strip(), servers=servers, transports=transports,
              announce=announce, uuid=str(uuidlib.uuid4()), token=secrets.token_urlsafe(24),
              created_at=now, source_url=upstream)
    try:
        with conn:
            conn.execute(
                "INSERT INTO groups (slug, title, servers, transports, announce, uuid, token, "
                "enabled, status, published_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, '', NULL, ?)",
                (g.slug, g.title, json.dumps(g.servers), json.dumps(g.transports), g.announce,
                 g.uuid, g.token, g.created_at))
            if upstream is not None:
                conn.execute("INSERT INTO external_sources (slug, url) VALUES (?, ?)", (slug, upstream))
    except sqlite3.IntegrityError as e:
        raise ValueError("Группа с таким идентификатором уже есть") from e
    return g


def get_group(conn, slug: str) -> Group | None:
    row = conn.execute(GROUP_SELECT + " WHERE g.slug=?", (slug,)).fetchone()
    return _group(row, _server_order(conn)) if row else None


def list_groups(conn, enabled_only: bool = False) -> list[Group]:
    sql = GROUP_SELECT + (" WHERE g.enabled=1" if enabled_only else "") + " ORDER BY g.created_at, g.slug"
    order = _server_order(conn)
    return [_group(r, order) for r in conn.execute(sql)]


def update_group(conn, slug: str, title: str, servers: list[str], transports: list[str],
                 announce: str, *, unpublish=None, upstream: str | None = None) -> list[str]:
    servers = list(dict.fromkeys(servers))
    transports = list(dict.fromkeys(transports))
    with write_transaction(conn):
        old = get_group(conn, slug)
        if old is None:
            raise ValueError("Группа не найдена")
        if upstream is not None and old.source_url is None:
            raise ValueError("Создайте отдельную группу для внешней подписки")
        current_source = old.source_url if upstream is None else upstream
        _validate(conn, title, servers, transports, announce, current_source)
        removed = [s for s in old.servers if s not in servers]
        conn.execute("UPDATE groups SET title=?, servers=?, transports=?, announce=? WHERE slug=?",
                     (title.strip(), json.dumps(servers), json.dumps(transports),
                      announce, slug))
        if current_source != old.source_url:
            conn.execute("UPDATE external_sources SET url=? WHERE slug=?", (current_source, slug))
            conn.execute("DELETE FROM external_imports WHERE slug=?", (slug,))
            if unpublish is not None:
                unpublish(old.token)
        if removed:
            _queue_group_deletes(conn, slug, removed)
        if removed or current_source != old.source_url:
            conn.execute("UPDATE groups SET status='', published_at=NULL WHERE slug=?", (slug,))
    if removed and unpublish is not None:
        # Если sync уже успел выпустить обновлённый набор, его файл оставляем.
        with write_transaction(conn):
            current = get_group(conn, slug)
            if current is None or current.token != old.token or current.published_at is None:
                unpublish(old.token)
    return removed


def set_group_enabled(conn, slug: str, enabled: bool, *, unpublish=None) -> None:
    with write_transaction(conn):
        group = get_group(conn, slug)
        if group is not None and not enabled and unpublish is not None:
            unpublish(group.token)
        conn.execute("UPDATE groups SET enabled=? WHERE slug=?", (int(enabled), slug))
        if not enabled:
            conn.execute("UPDATE groups SET status='', published_at=NULL WHERE slug=?", (slug,))


def rotate_group(conn, slug: str, *, unpublish=None, revoked_at: str | None = None) -> Group:
    with write_transaction(conn):
        old = get_group(conn, slug)
        if old is None:
            raise ValueError("Группа не найдена")
        conn.execute("UPDATE groups SET uuid=?, token=?, status='', published_at=NULL WHERE slug=?",
                     (str(uuidlib.uuid4()), secrets.token_urlsafe(24), slug))
        _queue_group_deletes(conn, slug, old.servers)
        _record_revocation(conn, old, "rotate", revoked_at)
        g = get_group(conn, slug)
    if unpublish is not None:
        unpublish(old.token)
    return g


def delete_group(conn, slug: str, *, unpublish=None, revoked_at: str | None = None) -> list[str]:
    with write_transaction(conn):
        g = get_group(conn, slug)
        if g is None:
            return []
        conn.execute("DELETE FROM groups WHERE slug=?", (slug,))
        _queue_group_deletes(conn, slug, g.servers)
        _record_revocation(conn, g, "delete", revoked_at)
    if unpublish is not None:
        unpublish(g.token)
    return g.servers


def set_group_status(conn, slug: str, status: str, published_at: str | None) -> None:
    """Записывает результат внутри транзакции публикации."""
    conn.execute("UPDATE groups SET status=?, published_at=COALESCE(?, published_at) WHERE slug=?",
                 (status, published_at, slug))


def record_external_import(conn, slug: str, links: set[str], timestamp: str) -> None:
    row = conn.execute("SELECT fingerprints FROM external_imports WHERE slug=?", (slug,)).fetchone()
    previous = set(json.loads(row["fingerprints"])) if row else set()
    conn.execute(
        "INSERT INTO external_imports (slug, fingerprints, imported_at, added, removed, retained) "
        "VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT(slug) DO UPDATE SET "
        "fingerprints=excluded.fingerprints, imported_at=excluded.imported_at, added=excluded.added, "
        "removed=excluded.removed, retained=excluded.retained",
        (slug, json.dumps(sorted(links)), timestamp,
         len(links - previous), len(previous - links), len(links & previous)),
    )


# --- настройки и очередь удалений -----------------------------------------------

def get_setting(conn, key: str, default: str) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn, key: str, value: str) -> None:
    with conn:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def queue_delete(conn, server: str, email: str) -> None:
    if not email.startswith(GROUP_PREFIX):
        raise ValueError(f"в очередь удаления попадают только клиенты {GROUP_PREFIX}*")
    with conn:
        conn.execute("INSERT OR IGNORE INTO pending_deletes (server, email) VALUES (?, ?)", (server, email))


def _queue_group_deletes(conn, slug: str, servers: list[str]) -> None:
    conn.executemany("INSERT OR IGNORE INTO pending_deletes (server, email) VALUES (?, ?)",
                     ((server, client_email(slug, t.key)) for server in servers for t in TRANSPORTS))


def pending_deletes(conn) -> list[tuple[int, str, str]]:
    return [(r["id"], r["server"], r["email"])
            for r in conn.execute("SELECT id, server, email FROM pending_deletes ORDER BY id")]


def done_delete(conn, item_id: int) -> None:
    with conn:
        conn.execute("DELETE FROM pending_deletes WHERE id=?", (item_id,))


def fingerprint(secret: str) -> str:
    return sha256(secret.encode()).hexdigest()


def _record_revocation(conn, group: Group, action: str, revoked_at: str | None) -> None:
    operation = conn.execute(
        "INSERT INTO revocations (slug, title, action, created_at, token_hash, uuid_hash) "
        "VALUES (?, ?, ?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')), ?, ?)",
        (group.slug, group.title, action, revoked_at, fingerprint(group.token), fingerprint(group.uuid.lower())),
    )
    conn.executemany("INSERT INTO revocation_servers (revocation_id, server) VALUES (?, ?)",
                     ((operation.lastrowid, server) for server in group.servers))


def list_revocations(conn) -> list[Revocation]:
    rows = conn.execute(
        "SELECT r.id, r.slug, r.title, r.action, r.created_at, r.token_hash, "
        "s.server, s.confirmed_at, s.detail FROM revocations r "
        "LEFT JOIN revocation_servers s ON r.id=s.revocation_id ORDER BY r.id DESC, s.server"
    )
    operations: dict[int, Revocation] = {}
    for row in rows:
        op = operations.get(row["id"])
        if op is None:
            op = Revocation(row["id"], row["slug"], row["title"], row["action"], row["created_at"],
                            row["token_hash"], {})
            operations[op.id] = op
        if row["server"] is not None:
            op.servers[row["server"]] = (row["confirmed_at"], row["detail"])
    return list(operations.values())


def pending_revocations(conn) -> list[sqlite3.Row]:
    return conn.execute(
        "SELECT r.id, r.slug, r.uuid_hash, s.server FROM revocation_servers s "
        "JOIN revocations r ON r.id=s.revocation_id WHERE s.confirmed_at IS NULL"
    ).fetchall()


def update_revocation_servers(conn, results: list[tuple[str | None, str, int, str]]) -> None:
    with conn:
        conn.executemany("UPDATE revocation_servers SET confirmed_at=?, detail=? "
                         "WHERE revocation_id=? AND server=? AND confirmed_at IS NULL", results)
