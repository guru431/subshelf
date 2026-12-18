"""Prepare file replacements before touching a published set."""
from __future__ import annotations

import json
import os
from hashlib import sha256
import re
from contextlib import contextmanager
from pathlib import Path
from shutil import copy2, rmtree
from tempfile import mkdtemp


EXPORT_PREFIX = ".subs-export-"
PUBLICATION_PREFIX = ".subs-publication-"
MANIFEST = "files.json"


def _sync(path):
    if os.name == "nt" and path.is_dir():
        return
    fd = os.open(path, os.O_RDONLY if os.name != "nt" else os.O_RDWR)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _discard(stage):
    (stage / MANIFEST).unlink(missing_ok=True)
    if stage.name.startswith((PUBLICATION_PREFIX, EXPORT_PREFIX)):
        _sync(stage)
    rmtree(stage)


def _restore(directory: Path, stage: Path, names: list[str]) -> None:
    errors = []
    for name in reversed(names):
        path, backup = directory / name, stage / "previous" / name
        try:
            if backup.is_file():
                restore = stage / "incoming" / name
                restore.unlink(missing_ok=True)
                try:
                    os.link(backup, restore)
                except OSError:
                    copy2(backup, restore)
                os.replace(restore, path)
            else:
                path.unlink(missing_ok=True)
        except OSError as error:
            errors.append(error)
    if not errors and stage.name.startswith((PUBLICATION_PREFIX, EXPORT_PREFIX)):
        try:
            _sync(directory)
        except OSError as error:
            errors.append(error)
    if errors:
        raise ExceptionGroup(f"Сбой отката, предыдущие файлы сохранены в {stage}", errors)


def recover_publication(directory: Path, committed_revision: str) -> None:
    for stage in directory.glob(f"{PUBLICATION_PREFIX}*"):
        manifest = stage / MANIFEST
        if stage.is_symlink() or not stage.is_dir():
            continue
        if not manifest.is_file():
            _discard(stage)
            continue
        if stage.name != committed_revision:
            names = json.loads(manifest.read_text(encoding="utf-8"))
            if not isinstance(names, list) or any(
                    not isinstance(name, str) or name in {".", ".."} or
                    not re.fullmatch(r"[A-Za-z0-9._-]+", name) for name in names):
                raise ValueError(f"Недопустимый манифест публикации: {stage.name}")
            _restore(directory, stage, names)
        _discard(stage)


def digest(path: Path):
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f"Недопустимый тип файла: {path.name}")
    return sha256(path.read_bytes()).hexdigest() if path.exists() else None


def recover_export(directory: Path) -> None:
    for stage in directory.glob(EXPORT_PREFIX + "*"):
        if stage.is_symlink() or not stage.is_dir():
            continue
        manifest = stage / MANIFEST
        if not manifest.is_file():
            _discard(stage)
            continue
        if not (stage / "committed").exists():
            checks = json.loads(manifest.read_text(encoding="utf-8"))
            restore = []
            for name, (old, new) in checks.items():
                if not re.fullmatch(r"[a-z0-9-]+\.(?:png|txt)|groups-index\.tsv|\.subs-owner", name):
                    raise ValueError("Недопустимый манифест экспорта")
                current = digest(directory / name)
                if current == old:
                    continue
                if current != new or digest(stage / "previous" / name) != old:
                    raise ValueError(f"Конфликт восстановления экспорта: {name}")
                restore.append(name)
            _restore(directory, stage, restore)
        _discard(stage)


@contextmanager
def file_batch(directory: Path, changes: dict[str, bytes | None], mode: int, *, publication=False, export=False):
    directory.mkdir(mode=0o700 if mode == 0o600 else 0o750, parents=True, exist_ok=True)
    stage = Path(mkdtemp(prefix=PUBLICATION_PREFIX if publication else EXPORT_PREFIX if export else ".subs-", dir=directory))
    recovery_needed = False
    try:
        incoming, previous = stage / "incoming", stage / "previous"
        incoming.mkdir()
        previous.mkdir()
        for name, body in changes.items():
            path = directory / name
            if path.is_symlink() or (path.exists() and not path.is_file()):
                raise ValueError(f"Недопустимый тип файла: {path.name}")
            if path.exists():
                copy2(path, previous / name)
                if publication or export:
                    _sync(previous / name)
            if body is not None:
                pending = incoming / name
                pending.write_bytes(body)
                pending.chmod(0o600 if name.startswith(".subs-") else mode)
                if publication or export:
                    _sync(pending)
        if publication or export:
            manifest = ({name: [digest(previous / name), digest(incoming / name)]
                         for name in changes} if export else list(changes))
            pending_manifest = stage / "pending.json"
            pending_manifest.write_text(json.dumps(manifest), encoding="utf-8")
            for path in (incoming, previous, pending_manifest):
                _sync(path)
            os.replace(pending_manifest, stage / MANIFEST)
            _sync(stage)
            _sync(directory)
        applied = []
        try:
            for name, body in changes.items():
                path = directory / name
                if body is None:
                    path.unlink(missing_ok=True)
                else:
                    os.replace(incoming / name, path)
                applied.append(name)
            if publication or export:
                _sync(directory)
            yield stage.name
            if export:
                (stage / "committed").touch()
                _sync(stage)
        except BaseException as error:
            try:
                _restore(directory, stage, applied)
            except ExceptionGroup as rollback:
                recovery_needed = True
                raise BaseExceptionGroup("Сбой записи и отката", [error, rollback]) from None
            raise
    finally:
        if not recovery_needed:
            _discard(stage)


def replace_files(directory: Path, changes: dict[str, bytes | None], mode: int) -> None:
    with file_batch(directory, changes, mode):
        pass
