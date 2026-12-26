"""SQLite на локальном диске: реестр серверов, группы, настройки и очередь удалений."""
from __future__ import annotations

import json
import re
import secrets
import sqlite3
import uuid as uuidlib
from contextlib import contextmanager
from datetime import datetime
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

from .external import node_addresses, source_url, valid_provider_url, valid_traffic_field
from .model import client_id
from .storage import local_day, open_database
from .transports import BY_KEY, GROUP_PREFIX, MANAGED, TRANSPORTS, client_email

from .schema import MIGRATIONS, SCHEMA

SLUG_RE = re.compile(r"^[a-z0-9-]{2,20}\Z")
SERVER_NAME_RE = SLUG_RE
RESERVED_NAMES = {"new"}  # заняты маршрутами дашборда /groups/new и /servers/new
TITLE_MAX = 25       # лимит Happ на profile-title
ANNOUNCE_MAX = 200   # лимит Happ на announce
TRANSPORT_ORDER = {t.key: i for i, t in enumerate(TRANSPORTS)}
GROUP_SELECT = ("SELECT g.*, (SELECT json_group_object(server||':'||transport,uuid) FROM group_client_uuids "
                "WHERE slug=g.slug) AS client_uuids, identity.instance, e.url AS source_url, i.imported_at, i.added, i.removed, i.retained, "
                "COALESCE(l.labels, '') AS labels, COALESCE(p.pairs, '[]') AS live_scope, q.selection, COALESCE(h.series, 1) AS series, "
                "(SELECT json_group_array(name) FROM servers WHERE enabled=0 AND name IN "
                "(SELECT value FROM json_each(g.servers))) AS disabled "
                "FROM groups AS g JOIN group_instances AS identity USING(slug) LEFT JOIN external_sources AS e USING (slug) "
                "LEFT JOIN external_imports AS i USING (slug) LEFT JOIN group_labels AS l USING (slug) "
                "LEFT JOIN publication_scopes AS p USING (slug) LEFT JOIN group_pairs AS q USING (slug) "
                "LEFT JOIN source_series AS h USING (slug)")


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
    revision: int = 0
    title: str | None = None

    @property
    def display_name(self) -> str:
        return self.title or self.name

    @property
    def version(self):
        return fingerprint(json.dumps([self.name, self.panel_url, self.revision, fingerprint(self.api_token), self.domain,
                                       self.country, self.enabled, self.position, self.title]))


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
    labels: str = ""
    live_scope: list[list[str]] = field(default_factory=list)
    selection: list[str] | None = None
    series: int = 1
    disabled: str = "[]"
    instance: str = ""
    paused: bool = False
    strict_pairs: bool = False
    isolated: bool = False
    userinfo: bool = False
    client_uuids: dict[str, str] = field(default_factory=dict, repr=False)

    def client_uuid(self, server, transport):
        return self.client_uuids.get(f"{server}:{transport}", self.uuid)

    @property
    def pairs(self):
        chosen = set(self.selection) if self.selection is not None else None
        return [(s, t) for s in self.servers for t in self.transports
                if chosen is None or f"{s}:{t}" in chosen]

    @property
    def version(self):
        return fingerprint(json.dumps([self.token, self.title, self.servers, self.transports, self.selection,
                                       self.announce, self.labels, self.enabled, self.source_url, self.series, self.disabled,
                                       self.paused, self.strict_pairs, self.isolated, self.userinfo]))


class EditConflict(ValueError):
    pass


@dataclass
class Revocation:
    id: int
    slug: str
    title: str
    action: str
    created_at: str
    token_hash: str
    servers: dict[str, tuple[str | None, str]]
    external: bool


def connect(path: Path | str) -> sqlite3.Connection:
    return open_database(path, SCHEMA, migrations=MIGRATIONS)


def read_copy(path: Path) -> sqlite3.Connection:
    return open_database(path, SCHEMA, migrations=MIGRATIONS, read_copy=True)


def begin_sync_run(conn, origin: str, now: str, retry_of=None, *, coalesce=False) -> int | None:
    with write_transaction(conn):
        reap_sync_runs(conn, now)
        if retry_of is not None and not conn.execute("SELECT 1 FROM sync_runs WHERE id=?", (retry_of,)).fetchone():
            raise ValueError("Запуск не найден")
        if coalesce and conn.execute(
            """SELECT 1 FROM sync_runs WHERE status='waiting' OR
               (status='running' AND (julianday(?) - julianday(started_at)) * 86400 < 20) LIMIT 1""",
            (now,)).fetchone():
            return None
        return conn.execute(
            "INSERT INTO sync_runs (origin, started_at, status, retry_of) VALUES (?, ?, 'waiting', ?)",
            (origin, now, retry_of)).lastrowid


def _process_start(pid):
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
        return fields[19] if fields[0] != "Z" else None
    except (OSError, IndexError):
        return None


def wait_for_sync_lock(conn, run_id, pid):
    with conn:
        conn.execute("UPDATE sync_runs SET detail=? WHERE id=? AND status='waiting'",
                     (json.dumps({"pid": pid, "start": _process_start(pid)}), run_id))


def reap_sync_runs(conn, now, *, preview=False):
    interrupted = set()
    """Linux workers advertise their PID before waiting for flock."""
    for row in conn.execute("SELECT id, detail, status, (julianday(?) - julianday(started_at))*86400 AS age "
                            "FROM sync_runs WHERE finished_at IS NULL", (now,)).fetchall():
        info = json.loads(row["detail"])
        pid = info.get("pid")
        if pid:
            start = _process_start(pid)
            if not Path("/proc").is_dir() or start and start == info.get("start", start):
                continue
        elif row["status"] != "waiting" or (row["age"] or 0) < 60:
            continue
        interrupted.add(row["id"])
        if preview:
            continue
        conn.execute("UPDATE sync_runs SET status='прервано', finished_at=? WHERE id=? AND finished_at IS NULL AND status=? AND detail=?",
                     (now, row["id"], row["status"], row["detail"]))
    return interrupted


def claim_sync_run(conn, run_id, now):
    # Владелец flock единственный, кто может выполнять синхронизацию.
    with write_transaction(conn):
        reap_sync_runs(conn, now)
        conn.execute("UPDATE sync_runs SET status='прервано', finished_at=? WHERE status='running'", (now,))
        conn.execute("UPDATE sync_runs SET status='running',finished_at=NULL WHERE id=?", (run_id,))


def finish_sync_run(conn, run_id: int, now: str, status: str, detail: dict) -> None:
    with conn:
        conn.execute("UPDATE sync_runs SET finished_at=?, status=?, detail=? WHERE id=?",
                     (now, status, json.dumps(detail, ensure_ascii=False), run_id))
        reap_sync_runs(conn, now)
        conn.execute("DELETE FROM sync_runs WHERE finished_at IS NOT NULL AND id NOT IN "
                     "(SELECT id FROM sync_runs ORDER BY id DESC LIMIT 50)")


def sync_runs(conn) -> list[dict]:
    runs = [dict(row) for row in conn.execute("SELECT * FROM sync_runs ORDER BY id DESC LIMIT 50")]
    for row in runs:
        row["detail"] = json.loads(row["detail"])
    return runs


@contextmanager
def write_transaction(conn):
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        yield


def _server(row: sqlite3.Row) -> Server:
    d = dict(row)
    d["enabled"] = bool(d["enabled"])
    d["domain"] = normalize_domain(d["domain"])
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
    d["selection"] = json.loads(d["selection"]) if d["selection"] else None
    d["client_uuids"] = json.loads(d["client_uuids"])
    d["live_scope"] = json.loads(d["live_scope"])
    d["enabled"] = bool(d["enabled"])
    return Group(**d)


# --- серверы ---------------------------------------------------------------

SERVER_SELECT = ("SELECT s.*, COALESCE(r.revision, 0) AS revision, t.title FROM servers AS s "
                 "LEFT JOIN server_connection_revisions AS r USING (name) "
                 "LEFT JOIN server_titles AS t USING (name)")


def normalize_domain(domain: str) -> str:
    return domain.strip().rstrip(".").lower()


def validate_domain(value: str) -> str:
    domain = normalize_domain(value)
    if (len(domain) > 249 or value.strip().endswith("..") or any(
            not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
            for label in domain.split("."))):
        raise ValueError("Укажите базовое DNS-имя без схемы, порта и пути")
    return domain


def validate_panel_url(value: str) -> None:
    try:
        url = urlsplit(value)
        if (url.scheme != "https" or not url.hostname or url.username is not None
                or url.fragment or url.query or url.port == 0 or url.netloc.endswith(":")
                or any(c.isspace() or c == "\\" for c in value)):
            raise ValueError
    except ValueError:
        raise ValueError("Укажите адрес панели HTTPS с корректным хостом и портом") from None


def list_servers(conn) -> list[Server]:
    return [_server(r) for r in conn.execute(SERVER_SELECT + " ORDER BY position, name")]


def get_server(conn, name: str) -> Server | None:
    row = conn.execute(SERVER_SELECT + " WHERE s.name=?", (name,)).fetchone()
    return _server(row) if row else None


def validate_server_name(name: str) -> None:
    if not SERVER_NAME_RE.fullmatch(name):
        raise ValueError("Имя сервера: латиница, цифры и дефис, 2–20 символов")
    if name in RESERVED_NAMES:
        raise ValueError(f"Имя сервера «{name}» занято дашбордом")


def check_domain(conn, name, value):
    domain = validate_domain(value)
    conflict = conn.execute("SELECT name FROM servers WHERE name!=? AND lower(rtrim(domain, '.'))=?",
                            (name, domain)).fetchone()
    if domain and conflict:
        raise ValueError(f"Домен уже используется сервером {conflict['name']}")
    return domain


def require_version(expected, current):
    if expected is not None and expected != current:
        raise EditConflict("Данные изменились. Сверьте текущие значения и повторите действие.")


def detach_version(groups):
    return fingerprint(json.dumps(sorted((g.slug, g.version) for g in groups)))


def upsert_server(conn, s: Server, *, version=None) -> None:
    validate_server_name(s.name)
    title = s.title.strip() if s.title is not None else None
    if title and (len(title) > 80 or any(ord(c) < 32 for c in title)):
        raise ValueError("Название сервера должно занимать не более 80 символов и помещаться в одну строку")
    with write_transaction(conn):
        domain = check_domain(conn, s.name, s.domain)
        current = get_server(conn, s.name)
        require_version(version, current.version if current else "")
        if current and current.domain != domain:
            for g in list_groups(conn):
                if s.name in g.servers and g.published_at:
                    conn.execute("INSERT OR IGNORE INTO settings VALUES (?,?)",
                                 (f"last-domain:{g.slug}:{s.name}", current.domain))
                    conn.execute("UPDATE groups SET status='pending' WHERE slug=?", (g.slug,))
        conn.execute(
            """INSERT INTO servers (name, panel_url, api_token, domain, country, enabled, position)
               VALUES (?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT(name) DO UPDATE SET panel_url=excluded.panel_url,
                 api_token=excluded.api_token, domain=excluded.domain, country=excluded.country,
                 enabled=excluded.enabled, position=excluded.position""",
            (s.name, s.panel_url, s.api_token, domain, s.country,
             int(s.enabled), s.position))
        if title:
            conn.execute("INSERT INTO server_titles VALUES (?,?) ON CONFLICT(name) DO UPDATE SET title=excluded.title",
                         (s.name, title))
        elif title == "":
            conn.execute("DELETE FROM server_titles WHERE name=?", (s.name,))


def save_snapshot(conn, name: str, snapshot_json: str, at: str, *, revision: int | None = None) -> bool:
    with conn:
        return bool(conn.execute(
            "UPDATE servers SET snapshot=?, snapshot_at=?, last_error=NULL, last_try_at=? "
            "WHERE name=? AND (? IS NULL OR (enabled AND ? = COALESCE("
            "(SELECT revision FROM server_connection_revisions WHERE name=?), 0)))",
            (snapshot_json, at, at, name, revision, revision, name)).rowcount)


def save_error(conn, name: str, error: str, at: str, *, revision: int | None = None) -> None:
    with conn:
        conn.execute("UPDATE servers SET last_error=?, last_try_at=? WHERE name=? AND "
                     "(? IS NULL OR ? = COALESCE((SELECT revision FROM server_connection_revisions "
                     "WHERE name=?), 0))", (error, at, name, revision, revision, name))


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


def _set_pairs(conn, slug, servers, transports, selection):
    conn.execute("DELETE FROM group_pairs WHERE slug=?", (slug,))
    if selection is None:
        return
    allowed = {f"{s}:{t}" for s in servers for t in transports}
    if not selection or not set(selection) <= allowed or any(
            not any(pair.startswith(s + ":") for pair in selection) for s in servers):
        raise ValueError("Выберите протокол для каждого выбранного сервера")
    conn.execute("INSERT INTO group_pairs VALUES (?,?)", (slug, json.dumps(sorted(set(selection)))))


def create_group(conn, slug: str, title: str, servers: list[str], transports: list[str],
                 announce: str, now: str, *, upstream: str | None = None, labels: str = "",
                 selection=None, token=None, uuid=None) -> Group:
    if token is not None and not re.fullmatch(r"[a-zA-Z0-9_-]{16,64}", token):
        raise ValueError("Неверный формат токена")
    if uuid is not None:
        uuid = str(uuidlib.UUID(uuid))
    if not SLUG_RE.match(slug):
        raise ValueError("Идентификатор: латиница, цифры и дефис, 2–20 символов")
    if slug in RESERVED_NAMES:
        raise ValueError(f"Идентификатор «{slug}» занят дашбордом")
    servers = _ordered(list(dict.fromkeys(servers)), _server_order(conn))
    transports = _ordered(list(dict.fromkeys(transports)), TRANSPORT_ORDER)
    _validate(conn, title, servers, transports, announce, upstream)
    g = Group(slug=slug, title=title.strip(), servers=servers, transports=transports,
              announce=announce, uuid=uuid or str(uuidlib.uuid4()), token=token or secrets.token_urlsafe(24),
              created_at=now, source_url=upstream, labels=labels.strip())
    try:
        with conn:
            conn.execute(
                "INSERT INTO groups (slug, title, servers, transports, announce, uuid, token, "
                "enabled, status, published_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, 1, '', NULL, ?)",
                (g.slug, g.title, json.dumps(g.servers), json.dumps(g.transports), g.announce,
                 g.uuid, g.token, g.created_at))
            if upstream is not None:
                conn.execute("INSERT INTO external_sources (slug, url) VALUES (?, ?)", (slug, upstream))
            _set_pairs(conn, slug, servers, transports, selection)
            if g.labels:
                _set_group_labels(conn, slug, g.labels)
    except sqlite3.IntegrityError as e:
        raise ValueError("Группа с таким идентификатором уже есть") from e
    return get_group(conn, slug)


def get_group(conn, slug: str) -> Group | None:
    row = conn.execute(GROUP_SELECT + " WHERE g.slug=?", (slug,)).fetchone()
    return _group(row, _server_order(conn)) if row else None


def list_groups(conn, enabled_only: bool = False) -> list[Group]:
    sql = GROUP_SELECT + (" WHERE g.enabled=1" if enabled_only else "") + " ORDER BY g.created_at, g.slug"
    order = _server_order(conn)
    return [_group(r, order) for r in conn.execute(sql)]


def _set_group_labels(conn, slug: str, labels: str) -> None:
    labels = ", ".join(dict.fromkeys(part.strip() for part in labels.split(",") if part.strip()))
    if len(labels) > 160:
        raise ValueError("Метки группы: не более 160 символов")
    conn.execute("INSERT INTO group_labels (slug, labels) VALUES (?, ?) "
                 "ON CONFLICT(slug) DO UPDATE SET labels=excluded.labels", (slug, labels))


def update_group(conn, slug: str, title: str, servers: list[str], transports: list[str],
                 announce: str, *, unpublish=None, upstream: str | None = None,
                 labels: str | None = None, version=None, selection=None) -> list[str]:
    servers = list(dict.fromkeys(servers))
    transports = list(dict.fromkeys(transports))
    with write_transaction(conn):
        old = get_group(conn, slug)
        if old is None:
            raise ValueError("Группа не найдена")
        if version is not None and version != old.version:
            raise EditConflict("Группа изменилась в другой вкладке. Сверьте черновик с текущими значениями.")
        if upstream is not None and old.source_url is None:
            raise ValueError("Создайте отдельную группу для внешней подписки")
        current_source = old.source_url if upstream is None else upstream
        _validate(conn, title, servers, transports, announce, current_source)
        if labels is not None:
            _set_group_labels(conn, slug, labels)
        removed = [s for s in old.servers if s not in servers]
        _set_pairs(conn, slug, servers, transports, selection)
        requested = set(selection if selection is not None else [f"{s}:{t}" for s in servers for t in transports])
        previous = {f"{s}:{t}" for s, t in old.pairs}
        conn.executemany("DELETE FROM traffic_current WHERE slug=? AND server=?", [(slug, s) for s in removed])
        conn.execute("UPDATE groups SET title=?, servers=?, transports=?, announce=? WHERE slug=?",
                     (title.strip(), json.dumps(servers), json.dumps(transports),
                      announce, slug))
        if current_source != old.source_url:
            conn.execute("DELETE FROM traffic_current WHERE slug=?", (slug,))
            conn.execute("DELETE FROM traffic_daily WHERE slug=?", (slug,))
            conn.execute("UPDATE external_sources SET url=? WHERE slug=?", (current_source, slug))
            conn.execute("DELETE FROM source_health WHERE slug=?", (slug,))
            conn.execute("DELETE FROM published_headers WHERE slug=?", (slug,))
            conn.execute("DELETE FROM import_comparison WHERE slug=?", (slug,))
            conn.execute("DELETE FROM external_imports WHERE slug=?", (slug,))
            conn.execute("INSERT OR REPLACE INTO source_series VALUES (?,?)", (slug, old.series + 1))
        if removed:
            _detach(conn, old, removed)
        if old.isolated or old.strict_pairs:
            _prepare_clients(conn, get_group(conn, slug))
        if removed or previous - requested or current_source != old.source_url:
            if unpublish is not None:
                unpublish(old.token)
            conn.execute("UPDATE groups SET status='pending', published_at=NULL WHERE slug=?", (slug,))
        elif requested != previous or title.strip() != old.title or announce != old.announce:
            conn.execute("UPDATE groups SET status='pending' WHERE slug=?", (slug,))
    return removed


def _prepare_clients(conn, group):
    pairs = set(group.pairs)
    for name in group.servers:
        for t in TRANSPORTS:
            if group.strict_pairs and (name, t.key) not in pairs:
                conn.execute("INSERT OR IGNORE INTO pending_deletes(server,email) VALUES (?,?)",
                             (name, client_email(group.slug, t.key)))
            elif group.isolated and f"{name}:{t.key}" not in group.client_uuids:
                conn.execute("INSERT INTO group_client_uuids VALUES (?,?,?,?)",
                             (group.slug, name, t.key, str(uuidlib.uuid4())))


def set_policy(conn, slug, version, *, paused, strict, isolated, userinfo, unpublish):
    with write_transaction(conn):
        g = get_group(conn, slug)
        if not g:
            raise ValueError("Группа не найдена")
        require_version(version, g.version)
        if g.source_url and (paused or strict or isolated):
            raise ValueError("Политика клиентов доступна только для управляемых групп")
        changed = (g.strict_pairs, g.isolated) != (strict, isolated)
        if changed and (paused or g.paused):
            raise ValueError("Возобновите доступ перед изменением ключей")
        if g.isolated and not isolated:
            raise ValueError("Для возврата к общему ключу создайте новую группу")
        if paused or changed:
            unpublish(g.token)
            conn.execute("UPDATE groups SET published_at=NULL,status='pending' WHERE slug=?", (slug,))
        conn.execute("UPDATE groups SET paused=?,strict_pairs=?,isolated=?,userinfo=?,"
                     "enabled=CASE WHEN ? THEN 0 ELSE enabled END WHERE slug=?",
                     (paused, strict, isolated, userinfo, paused, slug))
        if changed:
            if isolated and not g.isolated:
                _record_revocation(conn, g, "isolate", None)
                _queue_group_deletes(conn, slug, g.servers)
            _prepare_clients(conn, get_group(conn, slug))


def set_group_enabled(conn, slug: str, enabled: bool, *, version=None, unpublish=None) -> None:
    with write_transaction(conn):
        group = get_group(conn, slug)
        require_version(version, group.version if group else "")
        if group and enabled and group.paused:
            raise ValueError("Сначала возобновите доступ в 3x-ui")
        if group is not None and enabled and group.source_url is None and not group.servers:
            raise ValueError("Добавьте сервер в группу перед возобновлением раздачи")
        if group is not None and not enabled and unpublish is not None:
            unpublish(group.token)
        conn.execute("UPDATE groups SET enabled=? WHERE slug=?", (int(enabled), slug))
        if not enabled:
            conn.execute("UPDATE groups SET status='', published_at=NULL WHERE slug=?", (slug,))


def _detach(conn, group, removed):
    _queue_group_deletes(conn, group.slug, removed)
    _record_revocation(conn, group, "detach", None, removed)
    for table in ("group_client_uuids", "paused_clients"):
        conn.executemany(f"DELETE FROM {table} WHERE slug=? AND server=?", [(group.slug, s) for s in removed])
    conn.executemany("DELETE FROM settings WHERE key=?", [(f"last-domain:{group.slug}:{n}",) for n in removed])


def detach_server(conn, name: str, *, version=None, unpublish=None) -> list[tuple[str, str]]:
    """Убирает сервер из групп, оставляя его доступным для отзыва клиентов."""
    affected = []
    with write_transaction(conn):
        if get_server(conn, name) is None:
            raise ValueError("Сервер не найден")
        groups = [g for g in list_groups(conn) if name in g.servers]
        require_version(version, detach_version(groups))
        for group in groups:
            remaining = [server for server in group.servers if server != name]
            conn.execute("DELETE FROM traffic_current WHERE slug=? AND server=?", (group.slug, name))
            conn.execute("UPDATE groups SET servers=?, enabled=?, status='pending', published_at=NULL WHERE slug=?",
                         (json.dumps(remaining), int(bool(remaining) and group.enabled), group.slug))
            if group.selection:
                chosen = [pair for pair in group.selection if not pair.startswith(name + ":")]
                _set_pairs(conn, group.slug, remaining, group.transports, chosen or None)
                used = {p.split(":")[1] for p in chosen}
                conn.execute("UPDATE groups SET transports=? WHERE slug=?",
                             (json.dumps([t for t in group.transports if t in used]), group.slug))
            _detach(conn, group, [name])
            affected.append((group.slug, group.token))
        if unpublish and affected:
            unpublish([token for _, token in affected])
    return affected


def rotate_group(conn, slug: str, *, version=None, unpublish=None, revoked_at: str | None = None) -> Group:
    with write_transaction(conn):
        old = get_group(conn, slug)
        if old is None:
            raise ValueError("Группа не найдена")
        require_version(version, old.version)
        conn.execute("UPDATE groups SET uuid=?, token=?, status='', published_at=NULL WHERE slug=?",
                     (str(uuidlib.uuid4()), secrets.token_urlsafe(24), slug))
        _queue_group_deletes(conn, slug, old.servers)
        operation = _record_revocation(conn, old, "rotate", revoked_at)
        conn.execute("DELETE FROM group_client_uuids WHERE slug=?", (slug,))
        conn.execute("DELETE FROM paused_clients WHERE slug=?", (slug,))
        if old.isolated:
            _prepare_clients(conn, get_group(conn, slug))
        g = get_group(conn, slug)
        conn.execute("INSERT INTO replacements(id, replacement_hash) VALUES (?,?)",
                     (operation, fingerprint(g.token)))
    if unpublish is not None:
        unpublish(old.token)
    return g


def delete_group(conn, slug: str, *, version=None, unpublish=None, revoked_at: str | None = None) -> list[str]:
    with write_transaction(conn):
        g = get_group(conn, slug)
        if g is None:
            return []
        require_version(version, g.version)
        conn.execute("DELETE FROM groups WHERE slug=?", (slug,))
        conn.execute("DELETE FROM settings WHERE key LIKE ?", (f"last-domain:{slug}:%",))
        conn.executemany("DELETE FROM settings WHERE key=?", [(f"served:{slug}",), (f"body:{slug}:",), (f"body:{slug}:.nb",),
                                                             (f"check_prev_links:{slug}",)])
        _queue_group_deletes(conn, slug, g.servers)
        _record_revocation(conn, g, "delete", revoked_at)
    if unpublish is not None:
        unpublish(g.token)
    return g.servers


def set_group_status(conn, slug: str, status: str, published_at: str | None) -> None:
    """Записывает результат внутри транзакции публикации."""
    conn.execute("UPDATE groups SET status=?, published_at=CASE WHEN ? LIKE 'not-published%' "
                 "THEN NULL ELSE COALESCE(?, published_at) END WHERE slug=?",
                 (status, status, published_at, slug))


def save_publication_scope(conn, slug: str, pairs) -> None:
    conn.execute("INSERT INTO publication_scopes (slug, pairs) VALUES (?, ?) "
                 "ON CONFLICT(slug) DO UPDATE SET pairs=excluded.pairs", (slug, json.dumps(sorted(pairs))))


def set_publication_revision(conn, revision: str) -> None:
    conn.execute("INSERT INTO settings (key, value) VALUES ('publication_revision', ?) "
                 "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (revision,))


def record_traffic(conn, slug, server, transport, at, *, up=None, down=None, online=None,
                   last_online=None, issue="") -> None:
    """Внутри транзакции опроса. Пропуск сохраняет базу счётчиков, но не прежний статус онлайн."""
    key = (slug, server, transport)
    old = conn.execute("SELECT * FROM traffic_current WHERE slug=? AND server=? AND transport=?", key).fetchone()
    if old and datetime.fromisoformat(old["checked_at"]).timestamp() >= datetime.fromisoformat(at).timestamp():
        return
    sent = received = None
    counted = None
    if up is not None and down is not None:
        counted = at
        if old and old["counted_at"]:
            # После сброса учитываем только байты, уже видимые на новом счётчике.
            sent = up - old["up"] if up >= old["up"] else up
            received = down - old["down"] if down >= old["down"] else down
    elif old:
        counted, up, down = old["counted_at"], old["up"], old["down"]
    else:
        up = down = None
    if old and not last_online:
        last_online = old["last_online"]
    conn.execute("INSERT OR REPLACE INTO traffic_current VALUES (?,?,?,?,?,?,?,?,?,?)",
                 (*key, at, counted, up, down, online, last_online, issue))
    if sent is not None or online is not None:
        conn.execute(
            """INSERT INTO traffic_daily VALUES (?,?,?,?,?,?,?)
               ON CONFLICT(slug, server, transport, day) DO UPDATE SET
               up=COALESCE(up+excluded.up, up, excluded.up),
               down=COALESCE(down+excluded.down, down, excluded.down),
               online=CASE WHEN excluded.online=1 THEN 1 ELSE COALESCE(online, excluded.online) END""",
            (*key, local_day(at), sent, received, online))


def prune_traffic(conn, at):
    conn.execute("DELETE FROM traffic_daily WHERE day < date(?, '-29 days')", (local_day(at),))


def record_external_import(conn, slug: str, links: set[str], timestamp: str, *, rows=None) -> None:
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
    if rows is not None:
        conn.execute("INSERT INTO external_import_nodes VALUES (?,?) "
                     "ON CONFLICT(slug) DO UPDATE SET nodes=excluded.nodes",
                     (slug, json.dumps(node_addresses(rows))))
        # У провайдера один счётчик на всю подписку. total — лимит.
        usage = getattr(rows, "provider", {}).get("traffic", {})
        record_traffic(conn, slug, "", "", timestamp, up=usage.get("upload"), down=usage.get("download"),
                       issue="" if {"upload", "download"} <= usage.keys() else "Нет полных счётчиков у провайдера")
    latest = conn.execute(
        """INSERT INTO external_import_history
           (slug, imported_at, unique_count, lines, rejected, formats, added, removed, retained)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
        (slug, timestamp, len(links), len(rows) if rows is not None else len(links),
         getattr(rows, "rejected", 0), json.dumps(dict(series=get_group(conn, slug).series,
                                                       accepted=getattr(rows, "formats", {}),
                                                       rejected=getattr(rows, "reasons", {}),
                                                       provider=getattr(rows, "provider", {}))),
         len(links - previous), len(previous - links), len(links & previous))).lastrowid
    comparison = import_comparison(conn, slug)
    reference = max(len(previous), comparison.get("baseline_count") or 0)
    if len(links) * 2 < reference and (len(links) < len(previous) or not previous):
        conn.execute("INSERT INTO import_comparison(slug,alert_id,previous_count,reduced_count) VALUES (?,?,?,?) "
                     "ON CONFLICT(slug) DO UPDATE SET alert_id=excluded.alert_id,previous_count=excluded.previous_count,"
                     "reduced_count=excluded.reduced_count", (slug, latest, reference, len(links)))
    conn.execute("DELETE FROM external_import_history WHERE slug=? AND id NOT IN "
                 "(SELECT id FROM external_import_history WHERE slug=? ORDER BY id DESC LIMIT 20)", (slug, slug))


def import_comparison(conn, slug):
    row = conn.execute("SELECT * FROM import_comparison WHERE slug=?", (slug,)).fetchone()
    return dict(row) if row else {}


def external_import_nodes(conn, slug):
    row = conn.execute("SELECT nodes FROM external_import_nodes WHERE slug=?", (slug,)).fetchone()
    return json.loads(row["nodes"]) if row else None


def _import_formats(value):
    try:
        formats = json.loads(value)
    except (TypeError, ValueError):
        return {}
    return formats if isinstance(formats, dict) else {}


def external_provider_info(conn, group: Group) -> dict:
    row = conn.execute("SELECT formats FROM external_import_history WHERE slug=? ORDER BY id DESC LIMIT 1",
                       (group.slug,)).fetchone()
    formats = _import_formats(row["formats"]) if row else {}
    provider = formats.get("provider")
    if formats.get("series", 1) != group.series or not isinstance(provider, dict):
        return {}
    for name in ("profile_url", "support_url"):
        if name in provider and not valid_provider_url(name, provider[name]):
            del provider[name]
    traffic = provider.pop("traffic", None)
    if isinstance(traffic, dict):
        values = {k: v for k, v in traffic.items() if valid_traffic_field(k, v)}
        if values:
            provider["traffic"] = values
    return provider


def external_import_history(conn, slug: str) -> list[dict]:
    rows = [dict(row) for row in conn.execute(
        "SELECT * FROM external_import_history WHERE slug=? ORDER BY id DESC", (slug,))]
    for row in rows:
        formats = _import_formats(row["formats"])
        row["series"] = formats.get("series", 1)
        row["formats"] = formats.get("accepted", formats)
        row["rejections"] = formats.get("rejected", {})
    return rows


# --- настройки и очередь удалений -----------------------------------------------

def get_setting(conn, key: str, default: str) -> str:
    row = conn.execute("SELECT value FROM settings WHERE key=?", (key,)).fetchone()
    return row["value"] if row else default


def set_setting(conn, key: str, value: str) -> None:
    with conn:
        conn.execute("INSERT INTO settings (key, value) VALUES (?, ?) "
                     "ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))


def queue_delete(conn, server: str, email: str) -> None:
    if not MANAGED.fullmatch(email):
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


def panel_work(conn):
    return {r["server"]: r for r in conn.execute(
        """SELECT * FROM panel_work WHERE restart OR server IN
           (SELECT server FROM pending_deletes UNION SELECT server FROM revocation_servers WHERE confirmed_at IS NULL)""")}


def finish_panel_work(conn):
    with conn:
        conn.execute("""DELETE FROM panel_work WHERE NOT restart AND server NOT IN
                     (SELECT server FROM pending_deletes UNION SELECT server FROM revocation_servers
                      WHERE confirmed_at IS NULL)""")


def confirm_panel_move(conn, name):
    with write_transaction(conn):
        if not conn.execute("UPDATE panel_work SET panel_url=(SELECT panel_url FROM servers WHERE name=?) "
                            "WHERE server=?", (name, name)).rowcount:
            raise ValueError("Нет ожидающих действий на панели")


def _record_revocation(conn, group: Group, action: str, revoked_at: str | None, removed=None) -> int:
    operation = conn.execute(
        "INSERT INTO revocations (slug, title, action, created_at, token_hash, uuid_hash) "
        "VALUES (?, ?, ?, COALESCE(?, strftime('%Y-%m-%dT%H:%M:%SZ', 'now')), ?, ?)",
        (group.slug, group.title, action, revoked_at, fingerprint(group.token), fingerprint(client_id(group.uuid))),
    )
    if group.source_url:
        conn.execute("INSERT INTO external_revocations VALUES (?)", (operation.lastrowid,))
        return operation.lastrowid
    for pair, value in group.client_uuids.items():
        name = pair.split(":")[0]
        if not removed or name in removed:
            conn.execute("INSERT OR IGNORE INTO revoked_keys VALUES (?,?,?)",
                         (operation.lastrowid, name, fingerprint(client_id(value))))
    emails = {client_email(group.slug, t.key) for t in TRANSPORTS}
    servers = set(group.servers) | {s for _, s, email in pending_deletes(conn) if email in emails}
    conn.executemany("INSERT INTO revocation_servers (revocation_id, server, panel_url) VALUES (?, ?, (SELECT panel_url FROM servers WHERE name=?))",
                     ((operation.lastrowid, server, server) for server in (removed or servers)))
    return operation.lastrowid


RESTARTABLE = """SELECT rs.revocation_id, rs.server, s.panel_url FROM revocation_servers rs
                JOIN servers s ON s.name=rs.server
                WHERE rs.confirmed_at IS NOT NULL AND rs.detail='' AND rs.restarted_at IS NULL
                AND NOT rs.restart_requested AND s.enabled AND rs.panel_url=s.panel_url"""


def request_restart(conn, operation):
    with write_transaction(conn):
        rows = conn.execute(RESTARTABLE + " AND rs.revocation_id=?", (operation,)).fetchall()
        if not rows:
            raise ValueError("Нет подтверждённых узлов для перезапуска")
        for _, server, url in rows:
            conn.execute("INSERT INTO panel_work VALUES (?,?,1) ON CONFLICT(server) DO UPDATE SET restart=1",
                         (server, url))
            conn.execute("UPDATE revocation_servers SET restart_requested=1 WHERE revocation_id=? AND server=?",
                         (operation, server))


def list_revocations(conn) -> list[Revocation]:
    rows = conn.execute(
        "SELECT r.id, r.slug, r.title, r.action, r.created_at, r.token_hash, "
        "s.server, s.confirmed_at, s.detail, r.id IN (SELECT id FROM external_revocations) AS external "
        "FROM revocations r "
        "LEFT JOIN revocation_servers s ON r.id=s.revocation_id ORDER BY r.id DESC, s.server"
    )
    operations: dict[int, Revocation] = {}
    for row in rows:
        op = operations.get(row["id"])
        if op is None:
            op = Revocation(row["id"], row["slug"], row["title"], row["action"], row["created_at"],
                            row["token_hash"], {}, bool(row["external"]))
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


def release(conn, group):
    row = conn.execute("SELECT * FROM releases WHERE slug=?", (group.slug,)).fetchone()
    return dict(row) if row else dict(version=fingerprint(group.token), digest="", warnings="[]")


def record_release(conn, group, headers, warnings):
    body = [get_setting(conn, f"body:{group.slug}:{suffix}", "") for suffix in ("", ".nb")]
    digest = fingerprint(json.dumps([headers, body]))
    old = release(conn, group)
    version = old["version"]
    if digest != old["digest"]:
        version = secrets.token_hex(16)
        conn.execute("DELETE FROM serving_checks WHERE slug=?", (group.slug,))
    conn.execute("INSERT OR REPLACE INTO releases VALUES (?,?,?,?)",
                 (group.slug, digest, version, json.dumps(warnings)))
    conn.execute("INSERT OR REPLACE INTO release_profiles VALUES (?,?,?)",
                 (group.slug, group.title, get_setting(conn, "interval_hours", "1")))


def store_serving(conn, group, version, issues, at, base=""):
    with write_transaction(conn):
        current = get_group(conn, group.slug)
        if not current or not current.enabled or current.token != group.token or release(conn, current)["version"] != version:
            return False
        for client in ("happ", "nekobox"):
            errors = [p for p in issues if f"({client})" in p or
                      not any(c in p for c in ("(happ)", "(nekobox)"))]
            conn.execute("INSERT OR REPLACE INTO serving_checks VALUES (?,?,?,?)",
                         (group.slug, client, at, "; ".join(errors) or "ok"))
        conn.execute("INSERT OR REPLACE INTO settings VALUES (?,?)", ("served:" + group.slug, fingerprint(base)))
    return True


def serving(conn, group, base):
    origin = get_setting(conn, "served:" + group.slug, "")
    if origin not in (fingerprint(base), fingerprint("")):
        return []
    return list(conn.execute("SELECT * FROM serving_checks WHERE slug=? ORDER BY client", (group.slug,)))


def serving_codes(conn, group, base):
    codes = {}
    for row in serving(conn, group, base):
        value = row["result"]
        code = re.search(r"HTTP [1-5]\d{2}\b", value)
        codes[row["client"]] = "ok" if value == "ok" else code[0] if code else "error"
    return codes


def remove_server(conn, name, reason, now):
    with write_transaction(conn):
        if not get_server(conn, name):
            raise ValueError("Сервер не найден")
        if any(name in g.servers for g in list_groups(conn)):
            raise ValueError("Сначала отсоедините сервер от групп")
        if reason is None and name in panel_work(conn):
            raise ValueError("Дождитесь отзыва или спишите недоступный сервер с указанием причины")
        if reason is not None:
            if not reason.strip():
                raise ValueError("Укажите причину списания")
            conn.execute("UPDATE revocation_servers SET confirmed_at=?,detail=? WHERE server=? AND confirmed_at IS NULL",
                         (now, "decommissioned: " + reason.strip(), name))
            conn.execute("DELETE FROM pending_deletes WHERE server=?", (name,))
        conn.execute("DELETE FROM panel_work WHERE server=?", (name,))
        conn.execute("DELETE FROM server_connection_revisions WHERE name=?", (name,))
        conn.execute("DELETE FROM servers WHERE name=?", (name,))
