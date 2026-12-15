"""Локальная диагностика конфигурации без подключения к панелям и почте."""
from __future__ import annotations

import sqlite3
from contextlib import closing
from datetime import datetime

from . import db
from .checks import db as checks_db
from .checks import jobs, settings


def readiness(cfg, conn, now: str) -> list[tuple[str, bool, str]]:
    group = db.get_group(conn, settings.get(conn, "check_group"))
    group_ok = bool(group and group.source_url is None and jobs.enabled_servers(conn, group))
    out = [("Контрольная группа", group_ok, group.slug if group_ok else
            "Выберите включённую управляемую группу с активным сервером.")]
    for core, version in settings.core_versions(conn).items():
        path = cfg.cores_dir / f"{core}-{version}"
        out.append((core, path.is_file(), f"Выбрана {version}. Файл: {path.name}. Изменения применяются после перезапуска."))
    chans, schedule = [], {}
    if cfg.checks_db.is_file():
        uri = cfg.checks_db.resolve().as_uri() + "?mode=ro"
        try:
            with closing(sqlite3.connect(uri, uri=True)) as c:
                c.row_factory = sqlite3.Row
                chans = checks_db.list_channels(c, enabled_only=True)
                schedule = checks_db.last_schedule(c)
        except sqlite3.DatabaseError:
            out.append(("Реестр проверок", False, "Не удалось прочитать базу проверок."))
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
    try:
        heartbeat = (cfg.status_dir / "worker.stamp").read_text(encoding="utf-8").strip()
    except OSError:
        heartbeat = ""
    try:
        responsive = 0 <= (datetime.fromisoformat(now) - datetime.fromisoformat(heartbeat)).total_seconds() <= 120
    except ValueError:
        responsive = False
    out.extend([("Исполнитель", responsive, f"Последний отклик {heartbeat}" if heartbeat
                 else "Запустите subshelf-checks.service."),
                ("Планировщик", bool(schedule), ", ".join(f"{key} {value}" for key, value in schedule.items())
                 or "Плановых заданий ещё не было. Настройте расписание на Linux.")])
    return out
