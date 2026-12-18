"""Online SQLite snapshots and offline restore into a fresh service home."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import sqlite3
import tempfile
import zipfile
from contextlib import ExitStack, closing
from pathlib import Path, PurePosixPath

from . import db, doctor
from .config import from_env
from .export import _read_previous
from .model import parse_inbounds
from .transports import client_email


def _digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def _snapshot(cfg, root):
    data = root / "data"
    data.mkdir(mode=0o700)
    # Reserve both writers in application order. The backup API reads from
    # separate connections so it never waits on its own write transaction.
    with ExitStack() as stack:
        sources = [(cfg.db, data / "subs.sqlite")]
        if cfg.checks_db.exists():
            sources.append((cfg.checks_db, data / "checks.sqlite"))
        for path, target in sources:
            if not path.is_file() or path.is_symlink():
                raise ValueError("Нет обычного файла реестра")
            source = stack.enter_context(closing(sqlite3.connect(path.resolve().as_uri() + "?mode=rw",
                                                                  uri=True, timeout=30)))
            source.execute("BEGIN IMMEDIATE")
        for path, target in sources:
            with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=30)) as source, \
                    closing(sqlite3.connect(target)) as dest:
                source.backup(dest)
                if dest.execute("PRAGMA quick_check").fetchone()[0] != "ok":
                    raise ValueError("Проверьте целостность SQLite")
        if cfg.web_auth.is_symlink():
            raise ValueError("Ссылка вместо web-auth")
        if cfg.web_auth.exists():
            shutil.copyfile(cfg.web_auth, data / "web-auth")
        for directory, output in ((cfg.pub_dir, root / "pub"), (cfg.export_dir, data / "export")):
            if directory.is_symlink():
                raise ValueError("Каталог не должен быть ссылкой")
            output.mkdir(mode=0o700)
            for path in directory.rglob("*"):
                if path.is_symlink() or not (path.is_dir() or path.is_file()):
                    raise ValueError("Недопустимый объект в каталоге")
                if path.is_dir() and path.name.startswith(".subs-"):
                    raise ValueError("Завершите прерванную публикацию перед копированием")
                target = output / path.relative_to(directory)
                if path.is_file():
                    target.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copyfile(path, target)


def backup(cfg, output):
    output = output.absolute()
    if any(output.resolve().is_relative_to(d.resolve()) for d in (cfg.pub_dir, cfg.export_dir)):
        raise ValueError("Выберите отдельное закрытое хранилище")
    output.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        root = Path(tmp)
        _snapshot(cfg, root)
        with tempfile.NamedTemporaryFile(dir=tmp) as archive:
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
                hashes = {}
                for p in root.rglob("*"):
                    if p.is_file() and p != Path(archive.name):
                        key = p.relative_to(root).as_posix()
                        hashes[key] = _digest(p)
                        z.write(p, key)
                z.writestr("manifest.json", json.dumps({"version": 1, "files": hashes}))
            archive.seek(0)
            with os.fdopen(os.open(output, os.O_CREAT | os.O_EXCL | os.O_WRONLY | getattr(os, "O_BINARY", 0),
                                   0o600), "wb") as stream:
                try:
                    shutil.copyfileobj(archive, stream)
                    stream.flush()
                    os.fsync(stream.fileno())
                except BaseException:
                    stream.close()
                    output.unlink(missing_ok=True)
                    raise


def _unpack(archive, root):
    with zipfile.ZipFile(archive) as z:
        names = z.namelist()
        if len(set(names)) != len(names) or "manifest.json" not in names or z.getinfo("manifest.json").file_size > 16 << 20:
            raise ValueError("Некорректный архив")
        manifest = json.loads(z.read("manifest.json"))
        if not isinstance(manifest, dict) or manifest.get("version") != 1:
            raise ValueError("Неизвестный формат")
        files = manifest.get("files")
        if not isinstance(files, dict) or set(files) != set(names) - {"manifest.json"} or "data/subs.sqlite" not in files:
            raise ValueError("Неполная копия")
        for name, digest in files.items():
            path = PurePosixPath(name)
            if (path.is_absolute() or path.as_posix() != name or ".." in path.parts or "\\" in name or ":" in name
                    or not (name in {"data/subs.sqlite", "data/checks.sqlite", "data/web-auth"}
                            or name.startswith(("pub/", "data/export/")))):
                raise ValueError("Недопустимое имя файла")
            target = root / path
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            with z.open(name) as source, target.open("xb") as dest:
                shutil.copyfileobj(source, dest)
            if _digest(target) != digest:
                raise ValueError("Не совпадает SHA-256")
            target.chmod(0o644 if name.startswith("pub/") and not path.name.startswith(".subs-") else 0o600)


def restore(archive, destination, cfg):
    if destination.exists() or destination.is_symlink():
        raise ValueError("Для восстановления нужен новый каталог")
    destination.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        home = Path(tmp) / "home"
        home.mkdir(mode=0o750)
        try:
            _unpack(archive, home)
        except (zipfile.BadZipFile, RuntimeError) as exc:
            raise ValueError("Архив повреждён") from exc
        for relative, mode in (("data", 0o700), ("data/export", 0o700), ("status", 0o700), ("pub", 0o750)):
            directory = home / relative
            directory.mkdir(exist_ok=True)
            directory.chmod(mode)
        home.chmod(0o750)
        local = from_env({"SUBS_HOME": str(home), "SUBS_PUBLIC_BASE": cfg.public_base})
        for path in (local.db, local.checks_db):
            if path.exists():
                with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro&immutable=1", uri=True)) as conn:
                    table = "groups" if path == local.db else "channels"
                    conn.execute(f"SELECT * FROM {table} LIMIT 1")
                    if conn.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
                        raise ValueError("Ошибка целостности SQLite")
        with closing(db.read_copy(local.db)) as registry:
            db.list_servers(registry)
            db.list_groups(registry)
            doctor.check_directories(registry, local.pub_dir, local.export_dir)
        checks = doctor.restore_checks(home, cfg)
        home.rename(destination)
        return checks


def recover(conn, index, at, panel_for, pub):
    rows = _read_previous(index)
    if not rows:
        raise ValueError("Нет читаемого индекса")
    clients = {slug: {} for slug in rows}
    for server in db.list_servers(conn):
        if not server.enabled or not server.api_token:
            print(f"{server.name}: нет доступа, восстановление остановлено")
            return 2
        try:
            with closing(panel_for(server)) as panel:
                endpoints = parse_inbounds(panel.list_inbounds())
        except Exception as exc:
            print(f"{server.name}: панель недоступна ({type(exc).__name__})")
            return 2
        for key, ep in endpoints.items():
            for slug in clients:
                email = client_email(slug, key)
                if email in ep.clients:
                    clients[slug][(server.name, key)] = ep.clients[email]
    skipped = 0
    for slug, (title, url, _) in rows.items():
        pairs = clients[slug]
        ids = set(pairs.values())
        if db.get_group(conn, slug):
            print(f"{slug}: уже есть в реестре")
            continue
        if len(ids) != 1:
            print(f"{slug}: " + ("расхождение UUID на входах, пропущено" if ids else "нет клиентов, пропущено"))
            skipped += 1
            continue
        db.create_group(conn, slug, title, [s for s, _ in pairs], [t for _, t in pairs], "", at,
                        uuid=ids.pop(), token=url.rsplit("/", 1)[1], selection=[f"{s}:{t}" for s, t in pairs])
        # Do not publish a wider set of transports on the first unattended sync.
        db.set_group_enabled(conn, slug, False)
        print(f"{slug}: найдено входов {len(pairs)}, раздача выключена до проверки состава")
    marker = index.parent / ".subs-owner"
    if not skipped and not db.get_setting(conn, "registry_id", "") and marker.is_file() and not marker.is_symlink():
        value = marker.read_text(encoding="ascii")
        peer = pub / ".subs-owner"
        if re.fullmatch("[a-f0-9]{32}", value) and (not peer.exists() or peer.read_text(encoding="ascii") == value):
            db.set_setting(conn, "registry_id", value)
    return int(bool(skipped))
