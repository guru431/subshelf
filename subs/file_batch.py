"""Prepare file replacements before touching a published set."""
from __future__ import annotations

import os
from pathlib import Path
from shutil import copy2, rmtree
from tempfile import mkdtemp


def replace_files(directory: Path, changes: dict[str, bytes | None], mode: int) -> None:
    directory.mkdir(mode=0o700 if mode == 0o600 else 0o755, parents=True, exist_ok=True)
    stage = Path(mkdtemp(prefix=".subs-", dir=directory))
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
        applied = []
        try:
            for name, body in changes.items():
                path = directory / name
                if body is None:
                    path.unlink(missing_ok=True)
                else:
                    os.replace(incoming / name, path)
                applied.append(name)
        except OSError as error:
            failed = []
            for name in reversed(applied):
                path, backup = directory / name, previous / name
                try:
                    if backup.exists():
                        os.replace(backup, path)
                    else:
                        path.unlink(missing_ok=True)
                except OSError as rollback_error:
                    failed.append(rollback_error)
            if failed:
                recovery_needed = True
                raise ExceptionGroup(f"Сбой записи и отката, предыдущие файлы сохранены в {stage}",
                                     [error, *failed]) from None
            raise
    finally:
        if not recovery_needed:
            rmtree(stage)
