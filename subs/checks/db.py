"""checks.sqlite: каналы, задания, результаты, состояние ячеек, отметки, уведомления.

Отдельно от subs.sqlite: ~25 тыс. результатов в сутки не должны мешать записи синхронизации."""
from __future__ import annotations

import hashlib
import json
import re
import sqlite3
from contextlib import nullcontext
from dataclasses import dataclass, field as data_field, replace
from datetime import date
from pathlib import Path

from .proxy import HTTP_KINDS, http_proxy

from ..storage import open_database

from .schema import ADDED_COLUMNS, SCHEMA, TRIGGERS

Cell = tuple[str, str, str, str]  # канал, клиент, сервер, транспорт
PROXY_KINDS = ("socks", *HTTP_KINDS)
KINDS = ("direct", *PROXY_KINDS, "bind")
KLASSES = ("wired", "mobile")
MARK_KINDS = ("block", "mute")
CHANNEL_FIELDS = {"title", "kind", "address", "expect", "klass", "note", "enabled", "position",
                  "alerts_on", "alerts_off", "first_run_at", "broken", "mass"}
STATE_FIELDS = {"version", "status", "since", "last_at", "last_result", "reason", "fail_streak", "ok_streak",
                "alerted", "suggested_block", "suggested_unblock"}
_WHERE_CELL = "channel=? AND client=? AND server=? AND transport=?"


@dataclass
class Channel:
    name: str
    title: str
    kind: str       # direct | socks | http | https | bind
    address: str = data_field(repr=False)   # SOCKS: хост:порт, HTTP(S): URL, bind: IP, direct: ""
    expect: str     # ip:<адрес> | asn:AS<номер>
    klass: str      # wired | mobile
    note: str = ""
    enabled: bool = True
    position: int = 0
    alerts_on: bool = False
    first_run_at: str | None = None
    broken: bool = False
    mass: bool = False
    alerts_off: bool = False
    generation: str = ""

    @property
    def version(self):
        return hashlib.sha256(json.dumps([self.generation, _ch_values(self)]).encode()).hexdigest()

    @property
    def display_address(self) -> str:
        if self.kind in HTTP_KINDS:
            return http_proxy(self.kind, self.address).endpoint
        return self.address

    @property
    def proxy_auth(self) -> bool:
        return self.kind in HTTP_KINDS and bool(http_proxy(self.kind, self.address).username)


@dataclass
class Mark:
    id: int
    kind: str       # block | mute
    channel: str    # "" — все каналы (только для mute)
    server: str
    transport: str
    client: str
    comment: str
    created_at: str
    until: str | None = None
    obsolete: bool = False


@dataclass
class TakenCell:
    id: int
    job_id: int
    reason: str
    description: str
    cell: Cell
    version: str = ""
    generation: str = ""
    payload: int | None = None


@dataclass
class Note:
    id: int
    at: str
    kind: str       # channel | mass | cell | regress | suggest_block | unblock
    channel: str
    client: str
    server: str
    transport: str
    text: str
    version: str = ""


@dataclass
class NameCell:
    id: int
    test_id: int
    part: str       # target | dpi
    channel: str
    server: str
    name: str
    generation: str = ""
    revision: int | None = None
    attempt: int = 0


def connect(path: Path | str, *, read_copy=False) -> sqlite3.Connection:
    return open_database(path, SCHEMA, read_copy=read_copy, columns=ADDED_COLUMNS, triggers=TRIGGERS)



# --- каналы -------------------------------------------------------------------

def _channel(row) -> Channel:
    d = dict(row)
    for k in ("enabled", "alerts_on", "alerts_off", "broken", "mass"):
        d[k] = bool(d[k])
    return Channel(**d)


def validate_channel(ch: Channel) -> Channel:
    for field in ("name", "title", "kind", "address", "expect", "klass", "note"):
        if not isinstance(getattr(ch, field), str):
            raise ValueError(f"{field}: ожидается строка")
    if type(ch.enabled) is not bool:
        raise ValueError("enabled: ожидается true или false")
    if ch.kind not in KINDS:
        raise ValueError(f"вид канала: {', '.join(KINDS)}")
    if ch.klass not in KLASSES:
        raise ValueError(f"класс канала: {', '.join(KLASSES)}")
    from .channels import normalize_address, normalize_expect
    if not re.fullmatch(r"[a-z0-9_-]{1,20}", ch.name) or not ch.title.strip():
        raise ValueError("Укажите название и идентификатор канала (строчные буквы, цифры, _ или -)")
    return replace(ch, address=normalize_address(ch.kind, ch.address),
                   expect=normalize_expect(ch.expect, required=ch.enabled))


_CH_INSERT = ("INSERT {verb} INTO channels (name, title, kind, address, expect, klass, note, enabled, position, generation) "
              "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, lower(hex(randomblob(16))))")


def _ch_values(ch: Channel) -> tuple:
    return (ch.name, ch.title, ch.kind, ch.address, ch.expect, ch.klass, ch.note, int(ch.enabled), ch.position)


def upsert_channel(conn, ch: Channel, *, version=None) -> None:
    """Параметры канала; служебные флаги (alerts_on, first_run_at, broken, mass) не трогает."""
    ch = validate_channel(ch)
    with conn:
        if version is not None:
            conn.execute("BEGIN IMMEDIATE")
            current = get_channel(conn, ch.name)
            if not current or current.version != version:
                raise ValueError("Канал изменился. Сверьте текущие настройки перед сохранением.")
        conn.execute(_CH_INSERT.format(verb="") + """
            ON CONFLICT(name) DO UPDATE SET title=excluded.title, kind=excluded.kind, address=excluded.address,
              expect=excluded.expect, klass=excluded.klass, note=excluded.note, enabled=excluded.enabled,
              position=excluded.position""", _ch_values(ch))


def seed_channel(conn, ch: Channel) -> bool:
    return seed_channels(conn, [ch])[0]


def seed_channels(conn, channels: list[Channel]) -> list[bool]:
    channels = [validate_channel(ch) for ch in channels]
    with conn:
        return [conn.execute(_CH_INSERT.format(verb="OR IGNORE"), _ch_values(ch)).rowcount == 1
                for ch in channels]


def add_channel(conn, ch: Channel) -> None:
    """Новый канал в конец списка (дашборд). Имя занято — ошибка: seed молча пропустил бы, upsert переписал бы."""
    ch = validate_channel(ch)
    with conn:
        pos = conn.execute("SELECT COALESCE(MAX(position), -1) + 1 FROM channels").fetchone()[0]
        try:
            conn.execute(_CH_INSERT.format(verb=""), _ch_values(replace(ch, position=pos)))
        except sqlite3.IntegrityError:
            raise ValueError(f"канал с именем «{ch.name}» уже есть") from None


def delete_channel(conn, name: str, *, clear_status=None) -> None:
    """Удалить прокси-канал со всем, что к нему относится; отправленные письма остаются историей.
    Канал с ячейками в очереди или в работе не удаляется: исполнитель записал бы результаты в никуда."""
    with conn:
        conn.execute("BEGIN IMMEDIATE")          # проверка и удаление — без окна для take_cells исполнителя
        ch = get_channel(conn, name)
        if ch is None:
            raise ValueError(f"нет канала {name}")
        if ch.kind not in PROXY_KINDS:
            raise ValueError("из дашборда удаляются только прокси-каналы")
        for table in ("job_cells", "name_cells"):
            if conn.execute(f"SELECT 1 FROM {table} WHERE channel=? AND state IN ('queued', 'running') LIMIT 1",
                            (name,)).fetchone():
                raise ValueError("канал сейчас проверяется — удалите после прогона")
        if conn.execute("SELECT 1 FROM job_cells a JOIN job_cells b USING(job_id) "
                        "WHERE a.channel=? AND b.state!='done' LIMIT 1", (name,)).fetchone():
            raise ValueError("Дождитесь завершения задания на других каналах")
        _save_totals(conn)
        if clear_status is not None:
            clear_status(name)
        conn.execute("DELETE FROM job_outcomes WHERE cell_id IN (SELECT id FROM job_cells WHERE channel=?)", (name,))
        conn.execute("DELETE FROM cell_observations WHERE result_id IN (SELECT id FROM results WHERE channel=?)", (name,))
        for table in ("mass_scope", "job_cells", "cell_state", "results", "transitions", "channel_runs", "marks",
                      "pauses", "worker_errors"):
            conn.execute(f"DELETE FROM {table} WHERE channel=?", (name,))
        conn.execute("DELETE FROM notes WHERE channel=? AND sent_at IS NULL", (name,))
        conn.execute("DELETE FROM channels WHERE name=?", (name,))


def list_channels(conn, enabled_only: bool = False) -> list[Channel]:
    sql = "SELECT * FROM channels" + (" WHERE enabled=1" if enabled_only else "") + " ORDER BY position, name"
    return [_channel(r) for r in conn.execute(sql)]


def get_channel(conn, name: str) -> Channel | None:
    row = conn.execute("SELECT * FROM channels WHERE name=?", (name,)).fetchone()
    return _channel(row) if row else None


def set_channel(conn, name: str, /, **fields) -> bool:
    bad = set(fields) - CHANNEL_FIELDS
    if bad:
        raise ValueError(f"неизвестные поля канала: {', '.join(sorted(bad))}")
    if not fields:
        return False
    with nullcontext() if conn.in_transaction else conn:
        if fields.get("enabled") or fields.keys() & {"title", "kind", "address", "expect", "klass", "note"}:
            if not conn.in_transaction:
                conn.execute("BEGIN IMMEDIATE")
            channel = get_channel(conn, name)
            if channel is not None:
                if "enabled" in fields and fields["enabled"] in (0, 1):
                    fields["enabled"] = bool(fields["enabled"])
                updated = validate_channel(replace(channel, **fields))
                fields = {key: getattr(updated, key) for key in fields}
        values = [int(v) if isinstance(v, bool) else v for v in fields.values()]
        result = conn.execute(f"UPDATE channels SET {', '.join(f'{k}=?' for k in fields)} WHERE name=?",
                              (*values, name))
        if fields.get("alerts_off"):
            conn.execute("""UPDATE cell_state SET alerted=0, suggested_block=0, suggested_unblock=0
                            WHERE channel=? AND NOT EXISTS (
                              SELECT 1 FROM notes n WHERE n.channel=cell_state.channel AND
                              n.client=cell_state.client AND n.server=cell_state.server AND
                              n.transport=cell_state.transport AND n.sent_at >= cell_state.since)""", (name,))
            conn.execute("""UPDATE channels SET
                              broken=CASE WHEN EXISTS (SELECT 1 FROM notes WHERE channel=? AND kind='channel'
                                   AND sent_at IS NULL) THEN 0 ELSE broken END,
                              mass=CASE WHEN EXISTS (SELECT 1 FROM notes WHERE channel=? AND kind='mass'
                                   AND sent_at IS NULL) THEN 0 ELSE mass END
                            WHERE name=?""", (name, name, name))
            conn.execute("DELETE FROM notes WHERE channel=? AND sent_at IS NULL", (name,))
    return result.rowcount == 1


# --- очередь ------------------------------------------------------------------

def queued_cells(conn):
    return {(r["channel"], r["client"], r["server"], r["transport"], r["version"], r["generation"]): r["id"]
            for r in conn.execute("SELECT * FROM job_cells WHERE state='queued'")}


def create_job(conn, reason: str, description: str, cells: list[Cell], now: str, *, versions=None, expected_routes=None, payload=None) -> tuple[int | None, int]:
    """Новое задание. Ячейка, уже стоящая в очереди, второй раз не ставится; выполняющаяся —
    ставится: проверка после изменения должна пройти по новой ссылке. Задание «после изменения»
    забирает стоящие ячейки себе: иначе они пройдут с причиной расписания и регресс не даст письма сразу."""
    wanted = list(dict.fromkeys(cells))
    with nullcontext() if conn.in_transaction else conn:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        routes = {ch.name: ch.generation for ch in list_channels(conn)}
        if expected_routes is not None and expected_routes != {ch.name: ch.generation for ch in list_channels(conn, True)}:
            raise ValueError("Состав каналов изменился. Подтвердите новый расчёт.")
        wanted = [(*c, (versions or {}).get(c[2:], ""), routes.get(c[0], "")) for c in wanted]
        queued = queued_cells(conn)
        fresh = [c for c in wanted if c not in queued]
        moved = [queued[c] for c in wanted if c in queued] if reason == "change" else []
        if not fresh and not moved:
            return None, 0
        job = conn.execute("INSERT INTO jobs (reason, description, created_at) VALUES (?, ?, ?)",
                           (reason, description, now)).lastrowid
        conn.executemany("INSERT INTO job_cells (job_id, channel, client, server, transport, version, generation, payload) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         [(job, *c, payload) for c in fresh])
        conn.executemany("INSERT INTO transfers SELECT job_id, ?, 1 FROM job_cells WHERE id=? "
                         "ON CONFLICT(source,destination) DO UPDATE SET amount=amount+1",
                         [(job, i) for i in moved])
        conn.executemany("UPDATE job_cells SET job_id=? WHERE id=? AND state='queued'", [(job, i) for i in moved])
    return job, len(fresh) + len(moved)


def _ready(now: str | None, tbl: str) -> tuple[str, tuple]:
    """Пара «канал + сервер» на паузе после заморозки — её ячейки не берём. now=None — без учёта пауз."""
    if now is None:
        return "1", ()
    return (f"NOT EXISTS (SELECT 1 FROM pauses p WHERE p.channel = {tbl}.channel AND p.server = {tbl}.server "
            "AND p.until > ?)", (now,))


def take_cells(conn, channel: str, now: str | None = None, *, claim: bool = True) -> list[TakenCell]:
    ready, args = _ready(now, "jc")
    with conn:
        conn.execute("BEGIN IMMEDIATE")          # выборка и перевод в running — без окна для create_job
        rows = conn.execute(
            f"""SELECT jc.id, jc.job_id, j.reason, j.description, jc.channel, jc.client, jc.server, jc.transport,
                      jc.version, jc.generation, jc.payload
               FROM job_cells jc JOIN jobs j ON j.id = jc.job_id
               WHERE jc.channel=? AND jc.state='queued' AND {ready} ORDER BY (j.reason='schedule'), (j.reason='manual'), jc.id""", (channel, *args)).fetchall()
        if claim:
            conn.executemany("UPDATE job_cells SET state='running' WHERE id=?", [(r["id"],) for r in rows])
    return [TakenCell(r["id"], r["job_id"], r["reason"], r["description"],
                      (r["channel"], r["client"], r["server"], r["transport"]), r["version"], r["generation"], r["payload"]) for r in rows]


def start_cell(conn, item: TakenCell) -> bool:
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        channel = get_channel(conn, item.cell[0])
        if channel and (not channel.enabled or item.generation != channel.generation):
            if conn.execute("UPDATE job_cells SET state='done' WHERE id=? AND job_id=? AND state='queued'",
                            (item.id, item.job_id)).rowcount:
                conn.execute("INSERT OR REPLACE INTO job_outcomes VALUES (?,?)",
                             (item.id, "маршрут изменился" if channel.enabled else "канал выключен"))
            return False
        return bool(conn.execute("UPDATE job_cells SET state='running' "
                                 "WHERE id=? AND job_id=? AND state='queued'", (item.id, item.job_id)).rowcount)


def _pause(conn, channel: str, server: str, until: str) -> None:
    conn.execute("""INSERT INTO pauses (channel, server, until) VALUES (?, ?, ?)
                    ON CONFLICT(channel, server) DO UPDATE SET until=MAX(until, excluded.until)""",
                 (channel, server, until))


def defer_server(conn, channel: str, server: str, cell_ids: list[int], until: str) -> None:
    """Заморозка: пара «канал + сервер» на паузе до until, остаток пакета — обратно в очередь. Пауза держит и
    ячейки, поставленные позже: иначе следующее задание мерило бы сервер внутри блока ТСПУ."""
    with conn:
        conn.executemany("UPDATE job_cells SET state='queued' WHERE id=?", [(i,) for i in cell_ids])
        _merge_queued(conn, channel, server)
        _pause(conn, channel, server, until)


def finish_cell(conn, cell_id: int, *, skipped=False, reason="skipped") -> None:
    with nullcontext() if conn.in_transaction else conn:
        conn.execute("UPDATE job_cells SET state='done' WHERE id=?", (cell_id,))
        if skipped:
            conn.execute("INSERT OR REPLACE INTO job_outcomes VALUES (?, ?)", (cell_id, reason))


def recover_inactive(conn, active):
    channels = {row[0] for row in conn.execute(
        "SELECT channel FROM job_cells WHERE state='running' UNION "
        "SELECT channel FROM name_cells WHERE state='running'")} - set(active)
    if channels:
        with conn:
            for table in ("job_cells", "name_cells"):
                conn.executemany(f"UPDATE {table} SET state='queued' WHERE channel=? AND state='running'",
                                 [(name,) for name in channels])
            _merge_queued(conn)


def requeue_running(conn) -> None:
    with conn:
        conn.execute("UPDATE job_cells SET state='queued' WHERE state='running'")
        _merge_queued(conn)
        conn.execute("UPDATE name_cells SET state='queued' WHERE state='running'")


def _merge_queued(conn, channel=None, server=None) -> None:
    scope = "AND jc.channel=? AND jc.server=?" if channel is not None else ""
    args = (channel, server) if channel is not None else ()
    rows = conn.execute(
        f"""
            SELECT id FROM (
                SELECT jc.id, row_number() OVER (
                    PARTITION BY jc.channel, jc.client, jc.server, jc.transport, jc.version, jc.generation
                    ORDER BY (j.reason='change') DESC, jc.id DESC
                ) AS rank
                FROM job_cells jc JOIN jobs j ON j.id=jc.job_id
                WHERE jc.state='queued' {scope}
            ) WHERE rank > 1
        """, args,
    ).fetchall()
    for row in rows:
        finish_cell(conn, row[0], skipped=True, reason="дубликат объединён с активной проверкой")


def abandon(conn, channel: str) -> None:
    """Выключенный канал снимается с очереди."""
    with conn:
        conn.execute("INSERT OR REPLACE INTO job_outcomes SELECT id, 'канал выключен' FROM job_cells "
                     "WHERE channel=? AND state IN ('queued', 'running')", (channel,))
        conn.execute("UPDATE job_cells SET state='done' WHERE channel=? AND state IN ('queued', 'running')",
                     (channel,))
        conn.execute("""UPDATE name_cells SET state='done', status='skipped',
                               detail='канал выключен'
                        WHERE channel=? AND state IN ('queued', 'running')""", (channel,))


def requeue_failed_channel(conn, channel: str, now: str, detail: str) -> None:
    with conn:
        conn.execute("INSERT INTO worker_errors (channel, at, detail) VALUES (?, ?, ?) "
                     "ON CONFLICT(channel) DO UPDATE SET at=excluded.at, detail=excluded.detail, failures=failures+1",
                     (channel, now, detail))
        conn.execute("UPDATE job_cells SET state='queued' WHERE channel=? AND state='running'", (channel,))
        conn.execute("UPDATE name_cells SET state='queued' WHERE channel=? AND state='running'", (channel,))
        _merge_queued(conn)


def worker_errors(conn) -> dict:
    return {row["channel"]: dict(row) for row in conn.execute("SELECT * FROM worker_errors")}


def clear_worker_error(conn, channel: str) -> None:
    with conn:
        conn.execute("DELETE FROM worker_errors WHERE channel=?", (channel,))


def channels_with_work(conn, now: str | None = None) -> list[str]:
    """В порядке постановки: при 5 слотах на 7 каналов алфавит держал бы tr01/tr02 последними.
    Канал, у которого в очереди только ячейки на паузе после заморозки, работы не имеет.
    Каналы с одними ячейками имён — после каналов с обычными: тест имён не задерживает расписание."""
    ready, args = _ready(now, "jc")
    chans = [r[0] for r in conn.execute(
        f"SELECT channel FROM job_cells jc WHERE state='queued' AND {ready} GROUP BY channel ORDER BY MIN(id)", args)]
    ready, args = _ready(now, "nc")
    for r in conn.execute(f"SELECT channel FROM name_cells nc WHERE state='queued' AND {ready} "
                          "GROUP BY channel ORDER BY MIN(id)", args):
        if r[0] not in chans:
            chans.append(r[0])
    return chans


def _save_totals(conn):
    conn.execute("""UPDATE jobs SET totals=(
        SELECT json_object('total', COUNT(*), 'done', COUNT(*),
                           'skipped', COUNT(CASE WHEN o.reason!='cancelled' THEN 1 END),
                           'cancelled', COUNT(CASE WHEN o.reason='cancelled' THEN 1 END))
        FROM job_cells c LEFT JOIN job_outcomes o ON c.id=o.cell_id WHERE c.job_id=jobs.id)
        WHERE totals IS NULL AND EXISTS (SELECT 1 FROM job_cells WHERE job_id=jobs.id)
        AND NOT EXISTS (SELECT 1 FROM job_cells WHERE job_id=jobs.id AND state!='done')""")


def close_finished_jobs(conn, now: str) -> None:
    if not conn.execute("SELECT 1 FROM jobs WHERE finished_at IS NULL LIMIT 1").fetchone():
        return
    with conn:
        _save_totals(conn)
        conn.execute("""UPDATE jobs SET finished_at=? WHERE finished_at IS NULL AND NOT EXISTS
                        (SELECT 1 FROM job_cells WHERE job_id=jobs.id AND state != 'done')""", (now,))


def active_jobs(conn) -> list[dict]:
    rows = conn.execute("""SELECT j.id, j.reason, j.description, j.created_at,
                                  SUM(c.state = 'done') AS done, COUNT(c.id) AS total
                           FROM jobs j JOIN job_cells c ON c.job_id = j.id
                           WHERE j.finished_at IS NULL GROUP BY j.id ORDER BY j.id""")
    return [dict(r) for r in rows]


def job_details(conn, now: str, limit: int = 20) -> list[dict]:
    jobs = [dict(row) for row in conn.execute(
        "SELECT * FROM jobs ORDER BY (finished_at IS NULL) DESC, id DESC LIMIT ?", (limit,))]
    errors = worker_errors(conn)
    for job in jobs:
        rows = list(conn.execute(
            """SELECT jc.*, p.until, o.reason AS outcome FROM job_cells AS jc
               LEFT JOIN pauses AS p USING (channel, server)
               LEFT JOIN job_outcomes AS o ON o.cell_id=jc.id WHERE jc.job_id=?""", (job["id"],)))
        job.update(total=len(rows), done=sum(r["state"] == "done" for r in rows),
                   running=sum(r["state"] == "running" for r in rows),
                   cancelled=sum(r["outcome"] == "cancelled" for r in rows),
                   skipped=sum(r["outcome"] not in (None, "cancelled") for r in rows),
                   reasons=sorted({r["outcome"] for r in rows if r["outcome"] not in (None, "skipped", "cancelled")}))
        totals = json.loads(job["totals"] or "{}")
        job["transfers"] = list(conn.execute("SELECT * FROM transfers WHERE source=?", (job["id"],)))
        job["expired"] = bool(job["finished_at"] and (not rows and not job["transfers"]
                                                     or len(rows) < totals.get("total", 0)))
        if job["expired"]:
            job.update(totals)
        queued = [r for r in rows if r["state"] == "queued"]
        waits = {(r["channel"], r["until"]) for r in queued if r["until"] and r["until"] > now}
        job["deferred"] = sorted(waits)
        job["queued"] = len(queued)
        job["errors"] = [errors[ch] for ch in sorted({r["channel"] for r in queued} & errors.keys())]
    return jobs


def cancel_job(conn, job_id: int, now=None) -> int:
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        n = conn.execute("INSERT OR REPLACE INTO job_outcomes SELECT id, 'cancelled' FROM job_cells "
                         "WHERE job_id=? AND state='queued'", (job_id,)).rowcount
        conn.execute("UPDATE job_cells SET state='done' WHERE job_id=? AND state='queued'", (job_id,))
        _save_totals(conn)
        conn.execute("UPDATE jobs SET finished_at=COALESCE(?,created_at) WHERE id=? AND finished_at IS NULL "
                     "AND NOT EXISTS (SELECT 1 FROM job_cells WHERE job_id=? AND state!='done')", (now, job_id, job_id))
        return n


def retryable_cells(conn, job_id: int) -> set[Cell]:
    return {tuple(row) for row in conn.execute(
        """SELECT channel, client, server, transport FROM job_cells AS j
           JOIN job_outcomes AS o ON o.cell_id=j.id WHERE j.job_id=? AND o.reason!='cancelled'""", (job_id,))}


def retry_plan(conn, job_id, versions, routes):
    rows = conn.execute("""SELECT j.* FROM job_cells j JOIN job_outcomes o ON o.cell_id=j.id
                           WHERE j.job_id=? AND o.reason!='cancelled'""", (job_id,))
    same, changed = [], []
    for row in rows:
        cell = tuple(row[k] for k in ("channel", "client", "server", "transport"))
        if cell[0] in routes and cell[2:] in versions:
            target = same if (row["generation"], row["version"]) == (routes[cell[0]], versions[cell[2:]]) else changed
            target.append(cell)
    return same, changed


def last_attempts(conn):
    return {r["klass"]: dict(r) for r in conn.execute(
        "SELECT * FROM schedules WHERE id IN (SELECT MAX(id) FROM schedules GROUP BY klass)")}


def last_schedule(conn) -> dict[str, str]:
    rows = conn.execute("SELECT description, MAX(created_at) FROM jobs WHERE reason='schedule' GROUP BY description")
    return {description.rsplit(": ", 1)[-1]: stamp for description, stamp in rows}


# --- проверка имён для Reality (spec 2026-10-07) -----------------------------

NAME_TESTS_KEEP = 50


def create_name_test(conn, names: list[str], servers: list[str], scope: str, info: dict,
                     cells: list[tuple[str, str, str, str]], now: str, *, selection="", routes=None, revisions=None, baseline=None) -> int:
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        channels = {ch.name: ch for ch in list_channels(conn, True)}
        if routes is not None and routes != {n: ch.generation for n, ch in channels.items()}:
            raise ValueError("Каналы изменились. Проверьте обновлённый расчёт.")
        tid = conn.execute("INSERT INTO name_tests (created_at, names, servers, scope, info) VALUES (?, ?, ?, ?, ?)",
                           (now, json.dumps(names), json.dumps(servers), scope,
                            json.dumps(info, ensure_ascii=False))).lastrowid
        conn.execute("UPDATE name_tests SET selection=?,baseline=? WHERE id=?",
                     (selection, json.dumps(baseline) if baseline else None, tid))
        conn.executemany("INSERT INTO name_cells (test_id, part, channel, server, name, generation, channel_title, revision) "
                         "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                         [(tid, *c, channels[c[1]].generation if c[1] in channels else "",
                           channels[c[1]].title if c[1] in channels else c[1], (revisions or {}).get(c[2])) for c in cells])
    return tid


def take_name_cells(conn, channel: str, now: str | None = None) -> list[NameCell]:
    """Пакет — ячейки одного сервера (первого в очереди): обычные проверки канала ждут не дольше одного сервера."""
    ready, args = _ready(now, "nc")
    with conn:
        conn.execute("BEGIN IMMEDIATE")          # как в take_cells
        first = conn.execute(f"SELECT server FROM name_cells nc WHERE channel=? AND state='queued' AND {ready} "
                             "ORDER BY id LIMIT 1", (channel, *args)).fetchone()
        if first is None:
            return []
        rows = conn.execute("SELECT * FROM name_cells WHERE channel=? AND server=? AND state='queued' ORDER BY id",
                            (channel, first["server"])).fetchall()
        conn.executemany("UPDATE name_cells SET state='running', attempt=attempt+1 WHERE id=?", [(r["id"],) for r in rows])
    return [NameCell(r["id"], r["test_id"], r["part"], r["channel"], r["server"], r["name"], r["generation"], r["revision"], r["attempt"] + 1) for r in rows]


def cancel_name_test(conn, test_id, now):
    with conn:
        changed = conn.execute("UPDATE name_cells SET status='skipped',state='done',detail='отменено',at=? "
                               "WHERE test_id=? AND state IN ('queued','running')", (now, test_id)).rowcount
        conn.execute("UPDATE name_tests SET finished_at=? WHERE id=? AND finished_at IS NULL", (now, test_id))
        return changed


def finish_name_cell(conn, cell_id, status, detail, timings, now, *, attempt=None):
    with conn:
        conn.execute("UPDATE name_cells SET state='done', status=?, detail=?, timings=?, at=? "
                     "WHERE id=? AND state='running' AND (attempt=? OR ? IS NULL)",
                     (status, detail[:2000], json.dumps(timings), now, cell_id, attempt, attempt))


def defer_name_cells(conn, channel: str, server: str, cell_ids: list[int], until: str) -> None:
    """Заморозка на имени: пауза пары «канал + сервер» (общая с обычными ячейками), остаток — в очередь."""
    with conn:
        conn.executemany("UPDATE name_cells SET state='queued' WHERE id=? AND state='running'", [(i,) for i in cell_ids])
        _pause(conn, channel, server, until)


def close_finished_name_tests(conn, now: str) -> None:
    if not conn.execute("SELECT 1 FROM name_tests WHERE finished_at IS NULL LIMIT 1").fetchone():
        return
    with conn:
        conn.execute("""UPDATE name_tests SET finished_at=? WHERE finished_at IS NULL AND NOT EXISTS
                        (SELECT 1 FROM name_cells WHERE test_id=name_tests.id AND state != 'done')""", (now,))


def name_test(conn, test_id: int):
    return conn.execute("SELECT * FROM name_tests WHERE id=?", (test_id,)).fetchone()


def name_cells(conn, test_id: int) -> list:
    return conn.execute("SELECT * FROM name_cells WHERE test_id=? ORDER BY id", (test_id,)).fetchall()


def list_name_tests(conn, limit: int = 20) -> list:
    return conn.execute("""SELECT t.*, COALESCE(SUM(c.state = 'done'), 0) AS done, COUNT(c.id) AS total
                           FROM name_tests t LEFT JOIN name_cells c ON c.test_id = t.id
                           GROUP BY t.id ORDER BY t.id DESC LIMIT ?""", (limit,)).fetchall()


def purge_name_tests(conn, keep: int = NAME_TESTS_KEEP) -> None:
    """Законченные тесты сверх последних keep — вместе с ячейками; идущие не трогаются."""
    old = ("SELECT id FROM name_tests WHERE finished_at IS NOT NULL "
           "AND id NOT IN (SELECT id FROM name_tests ORDER BY id DESC LIMIT ?)")
    with conn:
        conn.execute(f"DELETE FROM name_cells WHERE test_id IN ({old})", (keep,))
        conn.execute(f"DELETE FROM name_tests WHERE id IN ({old})", (keep,))


# --- результаты и состояние ---------------------------------------------------

def save_result(conn, job_id: int | None, reason: str, cell: Cell, res, now: str, *, observation=None) -> int:
    with nullcontext() if conn.in_transaction else conn:
        result_id = conn.execute(
            """INSERT INTO results (at, job_id, reason, channel, client, server, transport, status, stage,
                                    timings, detail, params, core_version)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (now, job_id, reason, *cell, res.status, res.stage, json.dumps(res.timings), res.detail[:4000],
             json.dumps(res.params, ensure_ascii=False), res.core_version)).lastrowid
        if observation is not None:
            conn.execute("INSERT INTO cell_observations VALUES (?, ?)",
                         (result_id, json.dumps(observation, ensure_ascii=False)))
        return result_id


def observation(conn, result_id: int) -> dict:
    row = conn.execute("SELECT data FROM cell_observations WHERE result_id=?", (result_id,)).fetchone()
    return json.loads(row["data"]) if row else {}


def get_result(conn, result_id: int):
    return conn.execute("SELECT * FROM results WHERE id=?", (result_id,)).fetchone()


def history(conn, cell: Cell, limit: int = 48, *, since="", offset=0) -> list:
    return conn.execute(f"SELECT * FROM results WHERE {_WHERE_CELL} AND at>=? ORDER BY id DESC LIMIT ? OFFSET ?",
                        (*cell, since, limit, offset)).fetchall()


def last_success(conn, cell, group, generation, instance, before=None):
    if not instance:
        return None
    return conn.execute(f"""SELECT r.* FROM results r JOIN cell_observations o ON o.result_id=r.id
        WHERE {_WHERE_CELL} AND r.status='ok' AND (? IS NULL OR r.id<?)
        AND json_extract(o.data,'$.group')=? AND json_extract(o.data,'$.generation')=?
        AND json_extract(o.data,'$.instance')=? ORDER BY r.id DESC LIMIT 1""",
                        (*cell, before, before, group, generation, instance)).fetchone()


def get_state(conn, cell: Cell):
    return conn.execute(f"SELECT * FROM cell_state WHERE {_WHERE_CELL}", cell).fetchone()


def put_state(conn, cell: Cell, **fields) -> None:
    bad = set(fields) - STATE_FIELDS
    if bad:
        raise ValueError(f"неизвестные поля состояния: {', '.join(sorted(bad))}")
    if not fields:
        return
    with nullcontext() if conn.in_transaction else conn:
        cur = conn.execute(f"UPDATE cell_state SET {', '.join(f'{k}=?' for k in fields)} WHERE {_WHERE_CELL}",
                           (*fields.values(), *cell))
        if cur.rowcount == 0:
            cols = ["channel", "client", "server", "transport", *fields]
            conn.execute(f"INSERT INTO cell_state ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
                         (*cell, *fields.values()))


def states(conn, versions=None) -> dict:
    return {(r["channel"], r["client"], r["server"], r["transport"]): r
            for r in conn.execute("SELECT * FROM cell_state")
            if versions is None or not r["version"] or r["version"] == versions.get((r["server"], r["transport"]))}


def add_transition(conn, cell: Cell, old: str, new: str, reason: str, description: str, now: str) -> None:
    with nullcontext() if conn.in_transaction else conn:
        conn.execute("""INSERT INTO transitions (at, channel, client, server, transport, old, new, reason, description)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""", (now, *cell, old, new, reason, description))


def transitions(conn, cell: Cell, limit: int = 10) -> list:
    return conn.execute(f"SELECT * FROM transitions WHERE {_WHERE_CELL} ORDER BY id DESC LIMIT ?",
                        (*cell, limit)).fetchall()


def works_elsewhere(conn, cell: Cell, now: str | None = None) -> bool:
    channel, client, server, transport = cell
    if now is not None:
        return conn.execute(
            """SELECT 1 FROM cell_state s JOIN channels c ON c.name=s.channel
               JOIN channel_runs r ON r.channel=c.name
               WHERE s.server=? AND s.channel!=? AND s.client=? AND s.transport=? AND s.status='ok'
                 AND s.version=COALESCE((SELECT version FROM cell_state
                                        WHERE channel=? AND client=? AND server=? AND transport=?), '')
                 AND c.enabled AND r.id=(SELECT MAX(id) FROM channel_runs WHERE channel=c.name AND generation=c.generation)
                 AND r.egress_ok
                 AND julianday(?) - julianday(r.at) <= (CASE c.klass WHEN 'mobile' THEN 26 ELSE 2 END) / 24.0
                 AND julianday(?) - julianday(s.last_at) <= (CASE c.klass WHEN 'mobile' THEN 26 ELSE 2 END) / 24.0
               LIMIT 1""", (server, channel, client, transport, *cell, now, now)).fetchone() is not None
    return conn.execute("SELECT 1 FROM cell_state WHERE server=? AND channel!=? AND status='ok' LIMIT 1",
                        (server, channel)).fetchone() is not None


def servers_down(conn, versions=None) -> set[str]:
    enabled = {ch.name for ch in list_channels(conn, enabled_only=True)}
    channels, available = {}, set()
    for (channel, _, server, key), state in states(conn, versions).items():
        if channel not in enabled or versions is not None and (server, key) not in versions:
            continue
        if state["status"] == "ok":
            available.add(server)
        elif state["status"] in {"fail", "degraded"}:
            channels.setdefault(server, set()).add(channel)
    return {s for s, names in channels.items() if len(names) >= 2} - available


def block_candidates(conn) -> list[tuple[str, str, int]]:
    """(канал, сервер, ячеек): сеть до сервера с канала не проходит, а с других каналов сервер работает."""
    rows = conn.execute(
        """SELECT cs.channel, cs.server, COUNT(*) AS n FROM cell_state cs JOIN results r ON r.id = cs.last_result
           WHERE cs.status = 'fail' AND r.stage = 'net' AND EXISTS (SELECT 1 FROM cell_state o
                 WHERE o.server = cs.server AND o.channel != cs.channel AND o.status = 'ok')
           GROUP BY cs.channel, cs.server ORDER BY cs.channel, cs.server""")
    return [(r["channel"], r["server"], r["n"]) for r in rows]


def bad_cells(conn) -> list:
    """Неработающие ячейки со стадией отказа последней проверки — для стартового отчёта."""
    return conn.execute(
        """SELECT cs.channel, cs.client, cs.server, cs.transport, cs.status, COALESCE(r.stage, '') AS stage
           FROM cell_state cs LEFT JOIN results r ON r.id = cs.last_result
           WHERE cs.status IN ('fail', 'degraded') ORDER BY cs.channel, cs.server, cs.transport, cs.client""").fetchall()


# --- прогоны каналов ----------------------------------------------------------

def save_channel_run(conn, channel: str, ok: bool, ip: str, asn: str, org: str, detail: str, subs: dict,
                     now: str, *, generation=None, release="") -> int:
    with conn:
        if generation is None:
            ch = get_channel(conn, channel)
            generation = ch.generation if ch else ""
        return conn.execute(
            """INSERT INTO channel_runs (channel, at, egress_ok, ip, asn, org, detail, subs, generation, release)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
            (channel, now, int(ok), ip, asn, org, detail, json.dumps(subs, ensure_ascii=False), generation, release)).lastrowid


def last_channel_runs(conn) -> dict:
    return {r["channel"]: r for r in conn.execute(
        "SELECT * FROM channel_runs WHERE id IN (SELECT MAX(r.id) FROM channel_runs r "
        "JOIN channels c ON c.name=r.channel AND c.generation=r.generation GROUP BY r.channel)")}


# --- отметки ------------------------------------------------------------------

def mark_expired(until: str | None, now: str) -> bool:
    # Срок в форме — дата включительно. В старых записях может отсутствовать время.
    return bool(until and until[:10] < now[:10])


def add_mark(conn, kind: str, channel: str, server: str, transport: str, client: str, comment: str, now: str,
             until: str | None = None, *, generation=None) -> int:
    if kind not in MARK_KINDS:
        raise ValueError("вид отметки: block (блокирует провайдер) или mute (заглушить)")
    if kind == "block" and not channel:
        raise ValueError("«блокирует провайдер» ставится на канал")
    if kind == "block" and until:
        raise ValueError("у отметки «блокирует провайдер» нет срока — снимается вручную")
    if not comment.strip():
        raise ValueError("нужен комментарий: почему")
    if until:
        try:
            day = date.fromisoformat(until.strip())
        except ValueError:
            raise ValueError("срок — дата в виде ГГГГ-ММ-ДД, например 2026-10-05") from None
        until = f"{day.isoformat()}T23:59:59"     # «до 5 октября» — включая весь этот день
        if mark_expired(until, now):
            raise ValueError("Срок заглушения уже истёк")
    with nullcontext() if conn.in_transaction else conn:
        if not conn.in_transaction:
            conn.execute("BEGIN IMMEDIATE")
        if channel and generation is not None:
            ch = get_channel(conn, channel)
            if not ch or generation != ch.generation:
                raise ValueError("Маршрут изменился. Перепроверьте канал перед отметкой.")
        applied = Mark(0, kind, channel, server, transport, client, comment, now)
        for note in pending_notes(conn):
            cell = (note.channel, note.client, note.server, note.transport)
            if note.client and covers(applied, cell):
                conn.execute("DELETE FROM notes WHERE id=?", (note.id,))
                conn.execute(f"UPDATE cell_state SET alerted=0, suggested_block=0, suggested_unblock=0 WHERE {_WHERE_CELL}", cell)
        if kind == "block":
            conn.execute("""UPDATE cell_state SET ok_streak=0, suggested_unblock=0 WHERE channel=?
                            AND (?='' OR server=?) AND (?='' OR transport=?) AND (?='' OR client=?)""",
                         (channel, server, server, transport, transport, client, client))
        return conn.execute(
            """INSERT INTO marks (kind, channel, server, transport, client, comment, created_at, until)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (kind, channel, server, transport, client, comment.strip(), now, until)).lastrowid


def delete_mark(conn, mark_id: int) -> None:
    with conn:
        conn.execute("DELETE FROM marks WHERE id=?", (mark_id,))


def list_marks(conn, *, obsolete=False) -> list[Mark]:
    return [Mark(**dict(r)) for r in conn.execute("SELECT * FROM marks WHERE obsolete=? ORDER BY id", (obsolete,))]


def covers(m: Mark, cell: Cell) -> bool:
    channel, client, server, transport = cell
    return all(not want or want == have for want, have in
               ((m.channel, channel), (m.client, client), (m.server, server), (m.transport, transport)))


def active_mark(marks: list[Mark], cell: Cell, kind: str, now: str) -> Mark | None:
    return next((m for m in marks if m.kind == kind and covers(m, cell) and not mark_expired(m.until, now)), None)


# --- уведомления и чистка -----------------------------------------------------

def add_note(conn, kind: str, channel: str, text: str, now: str, client: str = "", server: str = "",
             transport: str = "") -> None:
    with nullcontext() if conn.in_transaction else conn:
        conn.execute("DELETE FROM notes WHERE kind=? AND channel=? AND client=? AND server=? AND transport=? "
                     "AND text=? AND sent_at IS NULL AND batch_id IS NULL", (kind, channel, client, server, transport, text))
        state = get_state(conn, (channel, client, server, transport)) if client else None
        probe = observation(conn, state["last_result"]).get("probe") if state and state["last_result"] else None
        conn.execute(
            """INSERT INTO notes (at, kind, channel, client, server, transport, text, version, generation, failure_at, probe)
               SELECT ?, ?, ?, ?, ?, ?, ?, ?, generation, ?, ? FROM channels WHERE name=? AND alerts_off=0""",
            (now, kind, channel, client, server, transport, text, state["version"] if state else "",
             state["since"] if state else None, probe, channel),
        )


def operation_note(conn, event, message, at):
    from ..diagnostics import redact
    with nullcontext() if conn.in_transaction else conn:
        conn.execute("""INSERT INTO notes(at,kind,channel,text) SELECT ?, 'operation', ?, ?
                     WHERE NOT EXISTS (SELECT 1 FROM notes WHERE kind='operation' AND channel=? AND
                     (sent_at IS NULL OR julianday(?) - julianday(at) < 1))""",
                     (at, "@" + event, redact(message), "@" + event, at))


def pending_notes(conn) -> list[Note]:
    return [Note(**dict(r)) for r in conn.execute(
        """SELECT n.id, n.at, n.kind, n.channel, n.client, n.server, n.transport, n.text, n.version
           FROM notes n LEFT JOIN channels ch ON ch.name=n.channel
           WHERE n.sent_at IS NULL AND n.batch_id IS NULL AND (ch.alerts_off=0 OR n.kind='operation') ORDER BY n.id""")]


def mark_sent(conn, ids: list[int], now: str) -> None:
    with conn:
        conn.executemany("UPDATE notes SET sent_at=? WHERE id=?", [(now, i) for i in ids])


def expire_pending_notes(conn, before: str) -> None:
    with conn:
        conn.execute("BEGIN IMMEDIATE")
        rows = list(conn.execute("SELECT id, kind, channel, client, server, transport FROM notes "
                                 "WHERE sent_at IS NULL AND batch_id IS NULL AND at < ?", (before,)))
        for row in rows:
            if row["kind"] in {"channel", "mass"}:
                field = "broken" if row["kind"] == "channel" else "mass"
                conn.execute(f"UPDATE channels SET {field}=0 WHERE name=?", (row["channel"],))
            else:
                conn.execute("UPDATE cell_state SET alerted=0, suggested_block=0, suggested_unblock=0 "
                             "WHERE channel=? AND client=? AND server=? AND transport=?",
                             tuple(row[key] for key in ("channel", "client", "server", "transport")))
        if rows:
            conn.execute("UPDATE mail_status SET expired=expired+?", (len(rows),))
        conn.executemany("DELETE FROM notes WHERE id=?", [(r["id"],) for r in rows])


def purge(conn, before: str, cells_before: str | None = None) -> None:
    """cells_before — граница для ячеек закрытых заданий: они нужны только пока задание идёт
    (за 30 дней их набиралось ~700 тыс.); сами задания и результаты живут до before."""
    with conn:
        _save_totals(conn)
    for table, field in (("schedules", "at"), ("results", "at"), ("channel_runs", "at"),
                         ("notes", "sent_at"), ("transitions", "at"), ("job_cells", ""), ("jobs", "")):
        condition = f"{field} < ?"
        if table == "job_cells":
            condition = "state='done' AND job_id IN (SELECT id FROM jobs WHERE finished_at < ?)"
        elif table == "jobs":
            condition = "finished_at < ? AND NOT EXISTS (SELECT 1 FROM job_cells WHERE job_id=jobs.id)"
        cutoff = (cells_before or before) if table == "job_cells" else before
        while True:
            with conn:
                conn.execute("BEGIN IMMEDIATE")
                ids = conn.execute(f"SELECT id FROM {table} WHERE {condition} LIMIT 500", (cutoff,)).fetchall()
                if table == "results":
                    conn.executemany("DELETE FROM cell_observations WHERE result_id=?", ids)
                if table == "job_cells":
                    conn.executemany("DELETE FROM job_outcomes WHERE cell_id=?", ids)
                conn.executemany(f"DELETE FROM {table} WHERE id=?", ids)
            if len(ids) < 500:
                break
    with conn:
        conn.execute("DELETE FROM transfers WHERE source NOT IN (SELECT id FROM jobs) "
                     "OR destination NOT IN (SELECT id FROM jobs)")
    purge_name_tests(conn)
