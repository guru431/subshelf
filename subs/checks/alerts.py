"""Состояние ячеек и правила писем (spec §9, §9а): когда писать, о чём молчать, одной сводкой."""
from __future__ import annotations

import os
import json
import secrets

from ..diagnostics import redact
from ..db import write_transaction
import subprocess
from dataclasses import dataclass
from datetime import datetime, timedelta
from email.message import EmailMessage

from ..transports import BY_KEY
from . import db as cdb
from .cores import BY_CLIENT

STATUS_RU = {"ok": "работает", "degraded": "деградация", "fail": "не работает",
             "unsupported": "клиент не поддерживает", "skipped": "не проверялось", "new": "новая"}
STAGE_RU = {"net": "сеть до сервера", "core": "ядро не запустилось", "reply": "нет ответа",
            "volume": "обрыв на объёме", "parallel": "обрыв при параллельных соединениях",
            "download": "подписка не получена", "parse": "не удалось разобрать подписку",
            "version": "другая версия ссылки",
            "link": "ссылки нет в подписке", "channel": "канал неисправен"}
GRACE_DAYS = 7       # без «разметка закончена» алерты по каналу включаются сами через неделю
MASS_MIN_CELLS = 4   # одна упавшая ячейка из одной проверенной — не «массовый отказ»
MASS_MIN_SERVERS = 3  # пакет по одному-двум серверам (после изменения, ручной) о канале не говорит
MAIL_FROM = '"Subshelf checks" <subshelf@localhost>'


@dataclass
class Done:
    cell: cdb.Cell
    res: object       # runner.CellResult
    reason: str
    description: str
    old: str          # статус до этой проверки; "new" — первая проверка
    observed_at: str = ""


def update_state(conn, cell, res, result_id, reason: str, description: str, now: str, *, version="") -> str | None:
    """Обновить состояние ячейки и вернуть прежний статус. None — ячейку не проверяли (канал неисправен)."""
    if res.status == "skipped":
        return None
    st = cdb.get_state(conn, cell)
    same_group = st and st["version"].partition(":")[0] == version.partition(":")[0]
    if same_group and st["version"] != version and st["last_result"] and result_id:
        previous = cdb.observation(conn, st["last_result"])
        current = cdb.observation(conn, result_id)
        same_group = previous.get("instance") == current.get("instance")
    old = st["status"] if same_group else "new"
    if st and version != st["version"]:
        conn.execute("DELETE FROM cell_state WHERE channel=? AND client=? AND server=? AND transport=?", cell)
        st = None
    fields = {
        "version": version,
        "status": res.status,
        "since": st["since"] if st and old == res.status else now,
        "last_at": now,
        "last_result": result_id,
        "reason": reason,
        "fail_streak": ((st["fail_streak"] if st else 0) + 1) if res.bad else 0,
        "ok_streak": ((st["ok_streak"] if st else 0) + 1) if res.status == "ok" else 0,
    }
    if res.status == "ok":
        fields.update(alerted=0, suggested_block=0)
    else:
        fields["suggested_unblock"] = 0
    cdb.put_state(conn, cell, **fields)
    if old != res.status:
        cdb.add_transition(conn, cell, old, res.status, reason, description, now)
    return old


def _days(since: str, now: str) -> float:
    return (datetime.fromisoformat(now) - datetime.fromisoformat(since)).total_seconds() / 86400


def alerts_active(conn, ch, now: str) -> bool:
    if ch.alerts_off:        # выключены насовсем: ни ячеек, ни «канал неисправен», ни отсчёта льготной недели
        return False
    if ch.alerts_on:
        return True
    if ch.first_run_at is None:
        cdb.set_channel(conn, ch.name, first_run_at=now)
        return False
    if _days(ch.first_run_at, now) >= GRACE_DAYS:
        cdb.set_channel(conn, ch.name, alerts_on=1)
        return True
    return False


def _what(cell) -> str:
    _, client, server, transport = cell
    return f"{server} {BY_KEY[transport].label} ({BY_CLIENT[client].label})"


def evaluate_run(conn, ch, egress_ok: bool, egress_detail: str, done: list[Done], now: str,
                 *, configured: bool = True, initial=False, versions=None, recoveries=False) -> None:
    with write_transaction(conn):
        _evaluate(conn, ch, egress_ok, egress_detail, done, now, configured, initial, versions, recoveries)


def _evaluate(conn, ch, egress_ok, egress_detail, done, now, configured, initial, versions, recoveries):
    generation = ch.generation
    ch = cdb.get_channel(conn, ch.name)
    if ch is None or ch.generation != generation or not alerts_active(conn, ch, now) or not configured:
        return
    if not egress_ok:
        if not ch.broken:
            cdb.add_note(conn, "channel", ch.name, f"канал {ch.title} неисправен: {egress_detail}", now)
            cdb.set_channel(conn, ch.name, broken=1)
        return
    if ch.broken:
        conn.execute("DELETE FROM notes WHERE channel=? AND kind='channel' AND sent_at IS NULL AND batch_id IS NULL",
                     (ch.name,))
        cdb.set_channel(conn, ch.name, broken=0)
    scope = json.dumps(sorted((s, t, v.partition(":")[0]) for (s, t), v in (versions or {}).items()))
    if ch.mass and versions is not None:
        previous = conn.execute("SELECT scope FROM mass_scope WHERE channel=?", (ch.name,)).fetchone()
        if not previous or scope != previous[0]:
            conn.execute("DELETE FROM notes WHERE kind='mass' AND channel=? AND sent_at IS NULL", (ch.name,))
            cdb.set_channel(conn, ch.name, mass=0)
            ch.mass = False
    marks = cdb.list_marks(conn)
    counted = [d for d in done if d.res.status in ("ok", "fail", "degraded")
               and not cdb.active_mark(marks, d.cell, "block", now)
               and not cdb.active_mark(marks, d.cell, "mute", now)]
    bad = [d for d in counted if d.res.bad]
    if initial or len(counted) < MASS_MIN_CELLS or len({d.cell[2] for d in counted}) < MASS_MIN_SERVERS:
        if ch.mass:                  # массовый отказ продолжается; малый пакет его не отменяет
            return
    elif len(bad) * 2 > len(counted) and len({d.cell[2] for d in bad}) >= MASS_MIN_SERVERS:
        if not ch.mass:
            cdb.add_note(conn, "mass", ch.name,
                         f"канал {ch.title}: массовый отказ — {len(bad)} из {len(counted)} ячеек; "
                         "вероятно, сам канал или контрольные URL, а не серверы", now)
            conn.execute("INSERT OR REPLACE INTO mass_scope VALUES (?,?)", (ch.name, scope))
            cdb.set_channel(conn, ch.name, mass=1)
        return
    elif ch.mass:
        conn.execute("DELETE FROM notes WHERE channel=? AND kind='mass' AND sent_at IS NULL AND batch_id IS NULL",
                     (ch.name,))
        cdb.set_channel(conn, ch.name, mass=0)
    for d in done:
        if d.res.status == "ok":
            conn.execute("DELETE FROM notes WHERE channel=? AND client=? AND server=? AND transport=? "
                         "AND kind IN ('cell','regress','suggest_block') AND sent_at IS NULL AND batch_id IS NULL", d.cell)
        if recoveries and d.res.status == "ok" and d.old in ("fail", "degraded"):
            _recovery_note(conn, ch, d.cell, now)
        _cell_note(conn, ch, d, marks, now, versions)


def _recovery_note(conn, ch, cell, now):
    state = cdb.get_state(conn, cell)
    if not state or not state["version"]:
        return
    last = conn.execute(
        """SELECT kind, failure_at, sent_at, probe FROM notes WHERE channel=? AND client=? AND server=? AND transport=?
           AND generation=? AND version=? AND kind IN ('cell','regress','suggest_block','recovered')
           ORDER BY id DESC LIMIT 1""", (*cell, ch.generation, state["version"])).fetchone()
    if not last or last["kind"] == "recovered" or not last["sent_at"] or not last["failure_at"]:
        return
    current = cdb.observation(conn, state["last_result"])
    if not last["probe"] or last["probe"] != current.get("probe"):
        return
    duration = datetime.fromisoformat(now) - datetime.fromisoformat(last["failure_at"])
    cdb.add_note(conn, "recovered", ch.name,
                 f"{ch.title} · {_what(cell)} · восстановлено {now}, сбой с {last['failure_at']} "
                 f"({max(0, int(duration.total_seconds() // 60))} мин)", now, cell[1], cell[2], cell[3])


def recovery(mark, states, versions=None):
    cells = (states.keys() if versions is None else
             [(mark.channel, client, s, t) for s, t in versions for client in BY_CLIENT])
    affected = [states.get(c) for c in cells if cdb.covers(mark, c)]
    supported = [st for st in affected if st is None or st["status"] != "unsupported"]
    return sum(bool(st and st["ok_streak"] >= 3) for st in supported), len(supported)


def _cell_note(conn, ch, d: Done, marks, now: str, versions) -> None:
    st = cdb.get_state(conn, d.cell)
    if st is None:
        return
    _, client, server, transport = d.cell
    blocked = cdb.active_mark(marks, d.cell, "block", now)
    if d.res.status == "ok":
        if blocked and st["ok_streak"] >= 3 and not st["suggested_unblock"]:
            states = cdb.states(conn, versions)
            good, total = recovery(blocked, states, versions)
            if good != total or not total or any(st["suggested_unblock"] for cell, st in states.items()
                                                if cdb.covers(blocked, cell)):
                return
            cdb.add_note(conn, "unblock", ch.name,
                         f"{_what(d.cell)} на канале {ch.title} работает 3 проверки подряд — "
                         "отметку «блокирует провайдер» можно снять", now, client, server, transport)
            cdb.put_state(conn, d.cell, suggested_unblock=1)
        return
    if not d.res.bad or blocked or cdb.active_mark(marks, d.cell, "mute", now) or st["alerted"]:
        return
    regression = d.reason == "change" and d.old == "ok"
    if st["fail_streak"] < (1 if ch.klass == "mobile" or regression else 2):
        return
    text = f"{_what(d.cell)}: {STATUS_RU[d.res.status]} — {STAGE_RU.get(d.res.stage, d.res.stage)}"
    lines = (d.res.detail or "").strip().splitlines()
    if lines:
        text += f" ({lines[0][:200]})"
    if d.observed_at:
        text += f" · впервые замечено {d.observed_at}"
    kind = "cell"
    if regression:
        kind, text = "regress", f"регресс после изменения [{d.description}]: {text}"
    elif d.res.stage == "net" and cdb.works_elsewhere(conn, d.cell, now):
        if st["suggested_block"]:
            return
        kind = "suggest_block"
        cdb.put_state(conn, d.cell, suggested_block=1)
    cdb.add_note(conn, kind, ch.name, text, now, client, server, transport)
    cdb.put_state(conn, d.cell, alerted=1)


def render_digest(notes: list[cdb.Note], down: set[str], titles: dict[str, str]) -> tuple[str, str]:
    lines: list[str] = []
    for kind in ("operation", "channel", "mass"):
        lines += [f"• {n.text}" for n in notes if n.kind == kind]
    cells = [n for n in notes if n.kind in ("cell", "regress", "suggest_block")]
    for server in sorted({n.server for n in cells if n.server in down}):
        lines.append(f"• {server}: не работает ни с одного канала")
    blocks: dict[tuple[str, str], int] = {}
    for n in cells:
        if n.kind == "suggest_block" and n.server not in down:
            blocks[(n.channel, n.server)] = blocks.get((n.channel, n.server), 0) + 1
    for (channel, server), k in sorted(blocks.items()):
        lines.append(f"• похоже на блокировку провайдером: {server} на канале {titles.get(channel, channel)} — "
                     f"сеть до сервера не проходит, с других каналов работает ({k} яч.)")
    groups: dict[tuple[str, str], list[str]] = {}
    for n in cells:
        if n.kind != "suggest_block" and n.server not in down:
            groups.setdefault((n.channel, n.client), []).append(n.text)
    for (channel, client), texts in sorted(groups.items()):
        label = BY_CLIENT[client].label if client in BY_CLIENT else client
        lines.append(f"{titles.get(channel, channel)}, {label}:")
        lines += [f"  – {t}" for t in texts]
    lines += [f"• {n.text}" for n in notes if n.kind in ("unblock", "recovered")]
    return f"subs: проверки — {len(notes)} событий", "\n".join(lines)


def pending_digest(conn, now: str, versions=None) -> tuple[list[cdb.Note], str, str]:
    deadline = (datetime.fromisoformat(now) - timedelta(days=2)).isoformat()
    marks = cdb.list_marks(conn)
    notes = []
    for note in cdb.pending_notes(conn):
        cell = (note.channel, note.client, note.server, note.transport)
        if note.at < deadline or note.client and cdb.active_mark(marks, cell, "mute", now):
            continue
        if note.client:
            if versions is not None and note.version and note.version != versions.get(cell[2:]):
                continue
            block = cdb.active_mark(marks, cell, "block", now)
            if note.kind == "unblock":
                if not block:
                    continue
                good, total = recovery(block, cdb.states(conn, versions), versions)
                if not total or good != total:
                    continue
            elif block:
                continue
        notes.append(note)
    titles = {ch.name: ch.title for ch in cdb.list_channels(conn)}
    subject, body = render_digest(notes, cdb.servers_down(conn, versions), titles)
    body = redact(body)
    if notes:
        body += "\n\nПериод событий: " + min(n.at for n in notes) + " — " + max(n.at for n in notes)
    return notes, subject, body


def flush(conn, send, mail_to: str, dashboard_url: str, now: str, versions=None) -> int:
    deadline = (datetime.fromisoformat(now) - timedelta(days=2)).isoformat()
    cdb.expire_pending_notes(conn, deadline if mail_to.strip() else now)
    if not mail_to.strip():
        return 0
    batch = secrets.token_hex(16)
    with write_transaction(conn):
        conn.execute("UPDATE notes SET batch_id=NULL,sending_at=NULL WHERE batch_id IS NOT NULL "
                     "AND julianday(?) - julianday(sending_at) > 5.0/1440", (now,))
        notes, subject, body = pending_digest(conn, now, versions)
        if not notes:
            conn.execute("UPDATE mail_status SET retry_at=NULL WHERE retry_at IS NOT NULL")
            return 0
        conn.executemany("UPDATE notes SET batch_id=?,sending_at=? WHERE id=?", [(batch, now, n.id) for n in notes])
    if dashboard_url:
        body += f"\n\nДашборд: {dashboard_url}\n"
    try:
        send(subject, body, mail_to)
    except BaseException:
        with conn:
            conn.execute("UPDATE notes SET batch_id=NULL,sending_at=NULL WHERE batch_id=?", (batch,))
        raise
    with conn:
        conn.execute("UPDATE mail_status SET failed_at=NULL, reason=NULL, retry_at=NULL")
        conn.execute("UPDATE notes SET sent_at=?,batch_id=NULL,sending_at=NULL WHERE batch_id=?", (now, batch))
    return len(notes)


def send_mail(subject: str, body: str, to: str) -> None:
    """Отправка через локальный sendmail-совместимый MTA."""
    if os.getenv("SUBS_NOTIFY_TRANSPORT", "sendmail") != "sendmail":
        from .notify import send_digest
        send_digest(subject, body)
        return
    msg = EmailMessage()
    msg["Subject"], msg["From"], msg["To"] = subject, os.environ.get("SUBS_CHECK_MAIL_FROM", MAIL_FROM), to
    msg.set_content(body)
    subprocess.run(["/usr/sbin/sendmail", "-t", "-oi"], input=msg.as_bytes(), check=True, timeout=60,
                   env={"PATH": "/usr/bin:/bin"})
