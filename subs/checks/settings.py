"""Настройки проверок: значения по умолчанию; переопределяются в таблице settings базы subs."""
from __future__ import annotations

import os
from dataclasses import dataclass

from .. import db as sdb

DEFAULTS: dict[str, str] = {
    "check_group": "my",                    # группа, ссылки которой проверяются (_My — самая полная)
    "check_core_xray": "26.7.28",           # как в Happ 4.12.0; калибровка 2026-10-02 (README, «Калибровка»)
    "check_core_sing-box": "1.12.19",       # как в NekoBox 1.4.2
    "check_ua_happ": "Happ/4.12.0/Android",
    "check_ua_nekobox": "NekoBox/Android/1.4.2 (Prefer ClashMeta Format)",
    "check_reply_url": "https://cp.cloudflare.com/generate_204",
    "check_download_url": "https://speed.cloudflare.com/__down?bytes={n}",
    "check_volume_bytes": "131072",         # заморозка ТСПУ — после первых 16–20 КБ
    "check_parallel_bytes": "32768",
    "check_parallel_n": "6",                # заморозка по отпечатку — после >3 параллельных TLS
    "check_mail_to": "",
    "check_dashboard_url": "",
    "check_calibration": "",
}
ENV_DEFAULTS = {"check_mail_to": "SUBS_CHECK_MAIL_TO", "check_dashboard_url": "SUBS_CHECK_DASHBOARD_URL"}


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
    sdb.set_setting(conn, key, value)


def probe(conn) -> Probe:
    url = get(conn, "check_download_url")
    volume, parallel = int(get(conn, "check_volume_bytes")), int(get(conn, "check_parallel_bytes"))
    return Probe(get(conn, "check_reply_url"), url.format(n=volume), volume, url.format(n=parallel), parallel,
                 int(get(conn, "check_parallel_n")))


def core_versions(conn) -> dict[str, str]:
    return {"xray": get(conn, "check_core_xray"), "sing-box": get(conn, "check_core_sing-box")}
