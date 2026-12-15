"""Prepare file replacements before touching a published set."""
from __future__ import annotations

import json
import os
import re
from contextlib import contextmanager
from pathlib import Path
from shutil import copy2, rmtree
from tempfile import mkdtemp


PUBLICATION_PREFIX = ".subs-publication-"
MANIFEST = "files.json"


def _restore(directory: Path, stage: Path, names: list[str]) -> None:
    errors = []
    for name in reversed(names):
        path, backup = directory / name, stage / "previous" / name
        try:
            if backup.is_file():
                restore = stage / "incoming" / name
                copy2(backup, restore)
                os.replace(restore, path)
            else:
                path.unlink(missing_ok=True)
        except OSError as error:
            errors.append(error)
    if errors:
        raise ExceptionGroup(f"Сбой отката, предыдущие файлы сохранены в {stage}", errors)


def recover_publication(directory: Path, committed_revision: str) -> None:
    for stage in directory.glob(f"{PUBLICATION_PREFIX}*"):
        manifest = stage / MANIFEST
        if stage.is_symlink() or not manifest.is_file():
            continue
        if stage.name != committed_revision:
            names = json.loads(manifest.read_text(encoding="utf-8"))
            if not isinstance(names, list) or any(
                    not isinstance(name, str) or name in {".", ".."} or
                    not re.fullmatch(r"[A-Za-z0-9._-]+", name) for name in names):
                raise ValueError(f"Недопустимый манифест публикации: {stage.name}")
            _restore(directory, stage, names)
        rmtree(stage)


@contextmanager
def file_batch(directory: Path, changes: dict[str, bytes | None], mode: int, *, publication=False):
    directory.mkdir(mode=0o700 if mode == 0o600 else 0o755, parents=True, exist_ok=True)
    stage = Path(mkdtemp(prefix=PUBLICATION_PREFIX if publication else ".subs-", dir=directory))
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
            if body is not None:
                pending = incoming / name
                pending.write_bytes(body)
                pending.chmod(mode)
        if publication:
            pending_manifest = stage / "pending.json"
            pending_manifest.write_text(json.dumps(list(changes)), encoding="utf-8")
            os.replace(pending_manifest, stage / MANIFEST)
        applied = []
        try:
            for name, body in changes.items():
                path = directory / name
                if body is None:
                    path.unlink(missing_ok=True)
                else:
                    os.replace(incoming / name, path)
                applied.append(name)
            yield stage.name
        except BaseException as error:
            try:
                _restore(directory, stage, applied)
            except ExceptionGroup as rollback:
                recovery_needed = True
                raise BaseExceptionGroup("Сбой записи и отката", [error, rollback]) from None
            raise
    finally:
        if not recovery_needed:
            rmtree(stage)


def replace_files(directory: Path, changes: dict[str, bytes | None], mode: int) -> None:
    with file_batch(directory, changes, mode):
        pass
