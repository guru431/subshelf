"""Общее открытие баз. Блокировка записи нужна только при миграции."""
import os
import sqlite3
from contextlib import closing
from datetime import datetime
from pathlib import Path


def private_parent(path):
    Path(path).parent.mkdir(mode=0o700, parents=True, exist_ok=True)


def local_day(stamp):
    return datetime.fromisoformat(stamp).astimezone().date().isoformat()


def _script(conn, text):
    # executescript would implicitly commit between CREATE and ALTER.
    statement = ""
    for line in text.splitlines(keepends=True):
        statement += line
        if sqlite3.complete_statement(statement):
            conn.execute(statement)
            statement = ""
    if statement.strip():
        raise ValueError("Incomplete migration")


def migrate(conn, schema, columns, triggers):
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        if conn.execute("PRAGMA user_version").fetchone()[0]:
            return
        _script(conn, schema)
        for table, field, decl in columns:
            if field not in {r["name"] for r in conn.execute(f"PRAGMA table_info({table})")}:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {field} {decl}")
                if table == "cell_state" and field == "version":
                    conn.execute("UPDATE cell_state SET version='legacy' WHERE version=''")
        _script(conn, triggers)
        # Old naive timestamps were written in the service's local zone.
        for table, in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"):
            if not table.isidentifier():
                continue
            for field in conn.execute(f"PRAGMA table_info({table})").fetchall():
                name = field["name"]
                if name.isidentifier() and (name.endswith("_at") or name in {"at", "since", "until"}):
                    conn.execute(f"""UPDATE {table} SET {name}=strftime('%Y-%m-%dT%H:%M:%S+00:00',{name},'utc')
                                  WHERE length({name})=19 AND {name} LIKE '____-__-__T__:__:__'
                                  AND julianday({name}) IS NOT NULL""")
        conn.execute("PRAGMA user_version=1")


def open_database(path, schema, *, migrations=(), columns=(), triggers="", read_copy=False):
    if not read_copy and str(path) != ":memory:":
        private_parent(path)
        fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
    conn = sqlite3.connect(":memory:" if read_copy else str(path), timeout=30)
    try:
        if read_copy and Path(path).is_file():
            with closing(sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, timeout=30)) as source:
                source.backup(conn)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA journal_mode=WAL")
        if conn.execute("PRAGMA synchronous").fetchone()[0]:
            conn.execute("PRAGMA synchronous=NORMAL")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version > 1 + len(migrations):
            raise sqlite3.DatabaseError("Требуется более новая версия Subshelf")
        if version == 0:
            migrate(conn, schema, columns, triggers)
        if version < 1 + len(migrations) and migrations:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                current = conn.execute("PRAGMA user_version").fetchone()[0]
                for number, script in enumerate(migrations, 2):
                    if current < number:
                        _script(conn, script)
                        conn.execute(f"PRAGMA user_version={number}")
        return conn
    except BaseException:
        conn.close()
        raise
