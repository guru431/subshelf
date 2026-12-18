"""Настройки проверок: значения по умолчанию; переопределяются в таблице settings базы subs."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass
from string import Formatter
from urllib.parse import urlsplit

from .. import db as sdb
from ..config import public_host
from .install import normalized_version

DEFAULTS: dict[str, str] = {
    "check_group": "my",                    # выберите управляемую группу своей установки
    "check_core_xray": "26.7.28",           # историческая калибровка для Happ 4.12.0
    "check_core_sing-box": "1.12.19",       # как в NekoBox 1.4.2
    "check_ua_happ": "Happ/4.12.0/Android",
    "check_ua_nekobox": "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)",
    "check_reply_url": "https://cp.cloudflare.com/generate_204",
    "check_download_url": "https://speed.cloudflare.com/__down?bytes={n}",
    "check_volume_bytes": "131072",         # заморозка ТСПУ — после первых 16–20 КБ
    "check_parallel_bytes": "32768",
    "check_parallel_n": "6",                # заморозка по отпечатку — после >3 параллельных TLS
    "check_mail_to": "",
    "check_recoveries": "0",
    "check_dashboard_url": "",
    "check_calibration": "",
    "check_schedule_wired_hours": "",
    "check_schedule_mobile_hours": "",
}
ENV_DEFAULTS = {"check_mail_to": "SUBS_CHECK_MAIL_TO", "check_dashboard_url": "SUBS_CHECK_DASHBOARD_URL"}
PROBE_LIMITS = {"check_volume_bytes": 4 * 1024 * 1024, "check_parallel_bytes": 1024 * 1024,
                "check_parallel_n": 32}


@dataclass(frozen=True)
class Probe:
    reply_url: str
    volume_url: str
    volume_bytes: int
    parallel_url: str
    parallel_bytes: int
    parallel_n: int
    reply_retry_delay: float = 30.0


def get(conn, key: str) -> str:
    default = DEFAULTS[key]
    if key in ENV_DEFAULTS:
        default = os.environ.get(ENV_DEFAULTS[key], default)
    return sdb.get_setting(conn, key, default)


def put(conn, key: str, value: str) -> None:
    if key not in DEFAULTS:
        raise ValueError(f"нет такой настройки проверок: {key} (есть: {', '.join(sorted(DEFAULTS))})")
    if key == "check_group":
        group = sdb.get_group(conn, value)
        from .jobs import enabled_servers
        if not group or not group.enabled or group.source_url:
            raise ValueError("Выберите включённую управляемую группу")
        if not enabled_servers(conn, group):
            raise ValueError("Включите сервер контрольной группы: " + (", ".join(group.servers) or "состав пуст"))
    sdb.set_setting(conn, key, validate(key, value))


def validate(key: str, value: str) -> str:
    if any(ord(c) < 32 or ord(c) == 127 for c in value):
        raise ValueError("Управляющие символы не допускаются")
    if key in {"check_core_xray", "check_core_sing-box"}:
        return normalized_version(value)
    if key == "check_recoveries" and value not in ("0", "1"):
        raise ValueError("Укажите 0 или 1")
    if key in ("check_schedule_wired_hours", "check_schedule_mobile_hours"):
        if value and not re.fullmatch(r"[1-9][0-9]{0,3}", value):
            raise ValueError(f"{key}: ожидается интервал в часах")
    if key in PROBE_LIMITS:
        limit = PROBE_LIMITS[key]
        if not re.fullmatch(r"[0-9]{1,8}", value) or not 1 <= int(value) <= limit:
            raise ValueError(f"{key}: целое число от 1 до {limit}")
        return str(int(value))
    if key in {"check_download_url", "check_reply_url"}:
        try:
            if key == "check_download_url":
                fields = [(name, spec, conv) for _, name, spec, conv in Formatter().parse(value)
                          if name is not None]
                if fields != [("n", "", None)]:
                    raise ValueError
                url = value.format(n=1)
            else:
                url = value
            parts = urlsplit(url)
            if parts.scheme not in {"https", "http"} or not parts.hostname or parts.port == 0 or parts.username is not None or parts.password is not None:
                raise ValueError
            if os.getenv("SUBS_ALLOW_PRIVATE_CHECKS") != "1" and (parts.scheme != "https" or not public_host(parts.hostname)):
                raise ValueError
            if any(c.isspace() or c in "\\{}" for c in url):
                raise ValueError
        except ValueError:
            raise ValueError(f"{key}: укажите HTTP(S)-адрес"
                             + (" с параметром {n}" if key == "check_download_url" else "")) from None
    return value


def probe(conn) -> Probe:
    values = {key: validate(key, get(conn, key))
              for key in (*PROBE_LIMITS, "check_download_url", "check_reply_url")}
    url = values["check_download_url"]
    volume, parallel = int(values["check_volume_bytes"]), int(values["check_parallel_bytes"])
    return Probe(values["check_reply_url"], url.format(n=volume), volume, url.format(n=parallel), parallel,
                 int(values["check_parallel_n"]))


def core_versions(conn) -> dict[str, str]:
    return {"xray": get(conn, "check_core_xray"), "sing-box": get(conn, "check_core_sing-box")}
