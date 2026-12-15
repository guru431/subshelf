"""Приватный экспорт адресов подписок в виде TXT, QR и общего индекса."""
from __future__ import annotations

import io
import re
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

import qrcode
import qrcode.image.pure

from .db import SLUG_RE
from .file_batch import file_batch, recover_export
from .publish import TOKEN_RE

INDEX = "groups-index.tsv"
LEGACY_INDEX = "index.txt"


def export_path(cfg) -> Path:
    out = cfg.export_dir.resolve()
    files = (cfg.db, cfg.checks_db, cfg.lock, cfg.log, cfg.web_auth)
    trees = (cfg.pub_dir, cfg.status_dir, cfg.cores_dir)
    protected = [p.resolve() for p in (*files, *trees)]
    if (cfg.export_dir.is_symlink() or out == Path.cwd()
            or any(p.is_relative_to(out) or out.is_relative_to(p) for p in protected)):
        raise ValueError("Каталог экспорта пересекается с рабочими данными subs")
    return out


def _read_previous(path: Path) -> dict[str, tuple[str, str, str | None]] | None:
    if path.is_symlink() or not path.is_file():
        return None
    result = {}
    try:
        for row in path.read_text(encoding="utf-8").splitlines():
            if not row:
                continue
            slug, sep, rest = row.partition("\t")
            digest = None
            if path.name == INDEX:
                rest, digest_sep, digest = rest.rpartition("\t")
                if not digest_sep or not re.fullmatch(r"[a-fA-F0-9]{64}", digest):
                    return None
            title, last_sep, url = rest.rpartition("\t")
            if (not sep or not last_sep or not SLUG_RE.fullmatch(slug) or slug in result
                    or not TOKEN_RE.fullmatch(urlsplit(url).path.rsplit("/", 1)[-1])):
                return None
            result[slug] = title, url, digest.lower() if digest else None
    except (UnicodeError, ValueError):
        return None
    return result


def qr_png(data: str) -> bytes:
    buf = io.BytesIO()
    qrcode.make(data, image_factory=qrcode.image.pure.PyPNGImage, box_size=10).save(buf)
    return buf.getvalue()


def export_groups(out: Path, groups: list[tuple[str, str, str]], public_base: str, *, owner="") -> None:
    """groups — (slug, название, токен) раздаваемых групп."""
    recover_export(out)
    files: dict[str, bytes | None] = {}
    index = []
    for slug, title, token in groups:
        if not SLUG_RE.fullmatch(slug) or f"{slug}.txt" in files:
            raise ValueError("Недопустимый или повторный идентификатор группы при экспорте")
        title = " ".join(title.splitlines()).replace("\t", " ")
        url = f"{public_base}/{token}"
        png = qr_png(url)
        files[f"{slug}.png"] = png
        files[f"{slug}.txt"] = f"{title}\n{url}\n".encode()
        index.append(f"{slug}\t{title}\t{url}\t{sha256(png).hexdigest()}")
    current_index = out / INDEX
    legacy = (_read_previous(out / LEGACY_INDEX)
              if not (current_index.exists() or current_index.is_symlink()) else None)
    previous = _read_previous(current_index) if legacy is None else legacy
    owned = set()
    if legacy is not None:
        owned.add(LEGACY_INDEX)
    if previous is not None and legacy is None:
        owned.add(INDEX)
    conflicts = []
    for slug, (title, url, digest) in (previous or {}).items():
        expected = {f"{slug}.txt": sha256(f"{title}\n{url}\n".encode()).hexdigest(),
                    f"{slug}.png": digest or sha256(qr_png(url)).hexdigest()}
        for name, checksum in expected.items():
            if legacy is not None and name == LEGACY_INDEX:
                continue
            path = out / name
            if not (path.exists() or path.is_symlink()):
                continue
            if path.is_symlink() or not path.is_file() or sha256(path.read_bytes()).hexdigest() != checksum:
                conflicts.append(name)
                continue
            owned.add(name)
            files.setdefault(name, None)
    for name in (*files, INDEX):
        path = out / name
        if (path.exists() or path.is_symlink()) and name not in owned and name not in conflicts:
            conflicts.append(name)
    if conflicts:
        raise ValueError("Конфликт экспорта, сохранены все файлы: " + ", ".join(sorted(conflicts)))
    if legacy is not None and LEGACY_INDEX not in files:
        files[LEGACY_INDEX] = None
    files[INDEX] = ("\n".join(index) + "\n").encode()
    if owner:
        files[".subs-owner"] = owner.encode()
    with file_batch(out, files, 0o600, export=True):
        pass
