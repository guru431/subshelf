"""Локальная диагностика конфигурации без подключения к панелям и почте."""
from __future__ import annotations

import os
import shutil

from .config import public_base_error
import sqlite3
import sys
from hashlib import sha256
from contextlib import closing
from datetime import datetime

from . import db
from .checks import db as checks_db
from .checks import jobs, settings
from .export import INDEX, _read_previous, qr_png
from .ownership import RegistryMismatch, check_directories
from .publish import GroupOutput, NB_SUFFIX, TOKEN_RE, _previous_complete, render_htaccess


def worker_status(cfg, now):
    try:
        heartbeat = (cfg.status_dir / "worker.stamp").read_text(encoding="utf-8").strip()
        if 0 <= (datetime.fromisoformat(now) - datetime.fromisoformat(heartbeat)).total_seconds() <= 120:
            return True, "Последний отклик " + heartbeat
        reason = "Нет отклика с " + heartbeat
    except (OSError, ValueError, TypeError):
        reason = "Ожидается первый отклик"
    return False, reason + ". Запустите subshelf-checks.service: systemctl start subshelf-checks.service"


def readiness(cfg, conn, now: str) -> list[tuple[str, bool, str]]:
    group = db.get_group(conn, settings.get(conn, "check_group"))
    group_ok = bool(group and group.source_url is None and jobs.enabled_servers(conn, group))
    out = [("Контрольная группа", group_ok, group.slug if group_ok else
            "Выберите включённую управляемую группу с активным сервером.")]
    error = public_base_error(cfg.public_base)
    out.append(("Публичный адрес", not error, error or "HTTPS-адрес задан"))
    out.append(("curl", bool(shutil.which("curl")), "Нужен для проверки каналов и загрузки подписки"))
    out.append(("dig", bool(shutil.which("dig")), "Нужен для проверки имён"))
    for suffix, client in (("", "Happ"), (NB_SUFFIX, "NekoBox")):
        path = cfg.pub_dir / (group.token + suffix) if group_ok else None
        published = bool(path and path.is_file() and path.stat().st_size)
        out.append((f"Публикация {client}", published, "Файл доступен" if published else "Нет файла или он пуст"))
    for core, version in settings.core_versions(conn).items():
        path = cfg.cores_dir / f"{core}-{version}"
        reason = ("нет файла" if not path.is_file() else "файл пуст" if not path.stat().st_size else
                  "для запуска нужен Linux" if not sys.platform.startswith("linux") else
                  "нет права на запуск" if not os.access(path, os.X_OK) else "")
        out.append((core, not reason, f"{path.name} · {reason or 'доступен для запуска'}"))
    chans, schedule, attempts = [], {}, {}
    if cfg.checks_db.is_file():
        uri = cfg.checks_db.resolve().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as c:
                c.row_factory = sqlite3.Row
                if any(column not in {r["name"] for r in c.execute(f"PRAGMA table_info({table})")}
                       for table, column, _ in checks_db.ADDED_COLUMNS):
                    raise sqlite3.DatabaseError("migration")
                chans = checks_db.list_channels(c, enabled_only=True)
                schedule = checks_db.last_schedule(c)
                attempts = checks_db.last_attempts(c)
                schedule.update(dict(c.execute("SELECT klass, MAX(at) FROM schedules WHERE success=1 GROUP BY klass")))
        except sqlite3.DatabaseError:
            out.append(("Реестр проверок", False, "Не удалось прочитать базу проверок. Проверьте целостность и миграции при запуске исполнителя."))
    if chans:
        try:
            for channel in chans:
                checks_db.validate_channel(channel)
            channel_info = (True, ", ".join(ch.title for ch in chans))
        except ValueError as error:
            channel_info = (False, str(error))
    else:
        channel_info = (False, "Добавьте канал в дашборде или через check channels seed.")
    out.append(("Каналы", *channel_info))
    try:
        settings.probe(conn)
    except ValueError as error:
        out.append(("Измерения", False, str(error)))
    else:
        out.append(("Измерения", True, "Параметры измерений корректны."))
    out.append(("Исполнитель", *worker_status(cfg, now)))
    for klass in sorted({ch.klass for ch in chans}):
        stamp = schedule.get(klass)
        interval = settings.get(conn, f"check_schedule_{klass}_hours")
        good = False
        detail = "Нет вызовов для включённых каналов"
        if stamp:
            try:
                hours = (datetime.fromisoformat(now) - datetime.fromisoformat(stamp)).total_seconds() / 3600
                good = bool(interval) and 0 <= hours <= int(interval)
                detail = f"{stamp} · {hours:.1f} ч назад · " + (
                    f"интервал {interval} ч" if interval else "интервал не задан, регулярность не подтверждена")
            except (ValueError, TypeError):
                detail = "Проверьте время вызова и интервал расписания"
        attempt = attempts.get(klass)
        if attempt:
            if not attempt["success"]:
                good = False
                detail = f"Ошибка {attempt['at']}: {attempt['reason']}. Последний успех: {stamp or 'нет'}"
            else:
                detail += " · " + attempt["reason"]
        out.append((f"Планировщик {klass}", good, detail))
    return out



def publication_issues(cfg, conn):
    """Report only group identifiers and file roles, including for unexpected files."""
    pub, export = cfg.pub_dir, cfg.export_dir
    issues = list(filter(None, [public_base_error(cfg.public_base)]))
    try:
        check_directories(conn, pub, export)
    except RegistryMismatch as error:
        issues.append(str(error))
    for directory, label in ((pub, "публикация"), (export, "экспорт")):
        if db.get_setting(conn, "registry_id", "") and not (directory / ".subs-owner").is_file():
            issues.append(f"{label}: восстановите .subs-owner из резервной копии этого реестра")
        if any(p.is_dir() for p in directory.glob(".subs-*")):
            issues.append(f"{label}: незавершённая замена")
    index = _read_previous(export / INDEX)
    if index is None:
        issues.append("Индекс экспорта отсутствует или повреждён")
        index = {}
    headers = pub / ".htaccess"
    actual = headers.read_bytes() if headers.is_file() else b""
    live, expected_files, expected_export = [], set(), set()
    interval = int(db.get_setting(conn, "interval_hours", "1"))
    support = db.get_setting(conn, "support_url", "")
    for g in db.list_groups(conn):
        if not g.enabled:
            if any((pub / (g.token + suffix)).exists() for suffix in ("", NB_SUFFIX)):
                issues.append(f"{g.slug}: файлы отключённой группы остались в публикации")
            continue
        if not g.published_at or g.status.startswith("not-published"):
            issues.append(f"{g.slug}: нет действующей публикации")
            continue
        row = GroupOutput(g.token, g.title, g.announce, [], 0, preserve_fingerprint=bool(g.source_url))
        live.append(row)
        for suffix, client in (("", "Happ"), (NB_SUFFIX, "NekoBox")):
            path = pub / (g.token + suffix)
            expected_files.add(path.name)
            checksum = db.get_setting(conn, f"body:{g.slug}:{suffix}", "")
            if not path.is_file():
                issues.append(f"{g.slug}: нет файла {client}")
            elif checksum and sha256(path.read_bytes()).hexdigest() != checksum:
                issues.append(f"{g.slug}: изменён файл {client}")
        if not _previous_complete(pub, row, actual.decode(errors="replace")):
            issues.append(f"{g.slug}: нарушено соответствие файлов и заголовков")
        block = render_htaccess([row], interval, support).partition("<FilesMatch ")[2]
        if block.encode() not in actual:
            issues.append(f"{g.slug}: заголовки отсутствуют или изменены")
        title = " ".join(g.title.splitlines()).replace("\t", " ")
        url = f"{cfg.public_base}/{g.token}"
        png = qr_png(url)
        if index.get(g.slug) != (title, url, sha256(png).hexdigest()):
            issues.append(f"{g.slug}: несовпадение индекса")
        for ext, body in (("png", png), ("txt", f"{title}\n{url}\n".encode())):
            path = export / f"{g.slug}.{ext}"
            expected_export.add(path.name)
            if not path.is_file() or path.read_bytes() != body:
                issues.append(f"{g.slug}: {'изменён' if path.is_file() else 'отсутствует'} {ext}")
    expected = render_htaccess(live, interval, support)
    if expected.encode() != actual:
        issues.append("Заголовки .htaccess отсутствуют или изменены")
    extra = sum(p.name not in expected_files and bool(TOKEN_RE.fullmatch(p.name.removesuffix(NB_SUFFIX)))
                for p in pub.glob("*") if p.is_file())
    if extra:
        issues.append(f"Лишние файлы публикации: {extra}")
    for p in export.glob("*"):
        if p.suffix in (".png", ".txt") and p.name not in expected_export:
            issues.append(f"Лишний файл экспорта: {p.suffix}")
    for slug in index.keys() - {p.split(".")[0] for p in expected_export}:
        issues.append(f"{slug}: лишняя запись индекса")
    return issues
