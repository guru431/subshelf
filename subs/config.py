from __future__ import annotations

import json
import ipaddress
import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

DEFAULT_HOME = Path.home() / ".subshelf"
DEFAULT_PUBLIC_BASE = "https://subscriptions.example.org"


@dataclass(frozen=True)
class Config:
    db: Path
    pub_dir: Path
    public_base: str
    root_path: str    # префикс дашборда за обратным прокси
    lock: Path
    log: Path
    checks_db: Path = DEFAULT_HOME / "data" / "checks.sqlite"
    status_dir: Path = DEFAULT_HOME / "status"
    cores_dir: Path = DEFAULT_HOME / "data" / "cores"
    web_auth: Path = DEFAULT_HOME / "data" / "web-auth"
    export_dir: Path = DEFAULT_HOME / "data" / "export"
    web_sessions: bool = False


def from_env(env=None) -> Config:
    env = os.environ if env is None else env
    home = Path(env.get("SUBS_HOME", DEFAULT_HOME))
    return Config(
        db=Path(env.get("SUBS_DB", home / "data" / "subs.sqlite")),
        pub_dir=Path(env.get("SUBS_PUB_DIR", home / "pub")),
        public_base=env.get("SUBS_PUBLIC_BASE", DEFAULT_PUBLIC_BASE).rstrip("/"),
        root_path=("/" + env.get("SUBS_ROOT_PATH", "").strip("/")).rstrip("/"),
        web_sessions=env.get("SUBS_WEB_SESSIONS", "0") == "1",
        lock=Path(env.get("SUBS_LOCK", home / "data" / "sync.lock")),
        log=Path(env.get("SUBS_LOG", home / "data" / "sync.log")),
        checks_db=Path(env.get("SUBS_CHECKS_DB", home / "data" / "checks.sqlite")),
        status_dir=Path(env.get("SUBS_STATUS_DIR", home / "status")),
        cores_dir=Path(env.get("SUBS_CORES_DIR", home / "data" / "cores")),
        web_auth=Path(env.get("SUBS_WEB_AUTH", home / "data" / "web-auth")),
        export_dir=Path(env.get("SUBS_EXPORT_DIR", home / "data" / "export")),
    )


def read_inventory(path: Path) -> list[dict]:
    items = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(items, list) or any(not isinstance(item, dict) for item in items):
        raise ValueError("инвентарь должен содержать массив объектов JSON")
    return items


def public_host(host):
    host = host.rstrip(".").lower()
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return bool(host and "." in host and not host.endswith((".localhost", ".local", ".internal"))
                    and not re.fullmatch(r"[0-9.]+", host))
    check = getattr(ip, "ipv4_mapped", None) or ip
    return check.is_global and not check.is_multicast and not check.is_reserved and not getattr(check, "is_site_local", False)


def public_base_error(value: str) -> str:
    try:
        url = urlsplit(value)
        host = (url.hostname or "").rstrip(".")
        if (url.scheme == "https" and public_host(host) and url.port != 0
                and url.username is None and not re.search(r'[\s\\?#]', value)
                and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                        for label in host.split("."))
                and not re.search(r"(^|\.)(example(\.(org|com|net))?|invalid|localhost|test)$", host)):
            return ""
    except ValueError:
        pass
    return "Укажите в SUBS_PUBLIC_BASE действующий HTTPS-адрес раздачи вместо демонстрационного."
