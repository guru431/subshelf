"""Папка подписок: на каждую раздаваемую группу — QR (PNG) и текст с адресом, плюс общий список.

Пересобирается каждым `subs sync`; лежит в каталоге данных (0700) — в адресах токены. В проект на work-ai
её копирует `sync_client_configs.sh --subs` (в `_client_config_vpn_proxy/_subs/`)."""
from __future__ import annotations

import io
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

import qrcode
import qrcode.image.pure

from .db import SLUG_RE
from .file_batch import replace_files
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


def _read_previous(path: Path) -> dict[str, tuple[str, str]] | None:
    if path.is_symlink() or not path.is_file():
        return None
    result = {}
    try:
        for row in path.read_text(encoding="utf-8").splitlines():
            if not row:
                continue
            slug, sep, rest = row.partition("\t")
            if path.name == INDEX:
                rest, digest_sep, digest = rest.rpartition("\t")
                if not digest_sep or len(digest) != 64:
                    return None
            title, last_sep, url = rest.rpartition("\t")
            if (not sep or not last_sep or not SLUG_RE.fullmatch(slug) or slug in result
                    or not TOKEN_RE.fullmatch(urlsplit(url).path.rsplit("/", 1)[-1])):
                return None
            result[slug] = title, url
    except (UnicodeError, ValueError):
        return None
    return result


def _qr_png(data: str) -> bytes:
    buf = io.BytesIO()
    qrcode.make(data, image_factory=qrcode.image.pure.PyPNGImage, box_size=10).save(buf)
    return buf.getvalue()


def export_groups(out: Path, groups: list[tuple[str, str, str]], public_base: str) -> None:
    """groups — (slug, название, токен) раздаваемых групп."""
    files: dict[str, bytes | None] = {}
    index = []
    for slug, title, token in groups:
        if not SLUG_RE.fullmatch(slug) or f"{slug}.txt" in files:
            raise ValueError("Недопустимый или повторный идентификатор группы при экспорте")
        title = " ".join(title.splitlines()).replace("\t", " ")
        url = f"{public_base}/{token}"
        png = _qr_png(url)
        files[f"{slug}.png"] = png
        files[f"{slug}.txt"] = f"{title}\n{url}\n".encode()
        index.append(f"{slug}\t{title}\t{url}\t{sha256(png).hexdigest()}")
    legacy = _read_previous(out / LEGACY_INDEX) if not (out / INDEX).exists() else None
    previous = _read_previous(out / INDEX) if legacy is None else legacy
    owned = {f"{slug}.{suffix}" for slug in (previous or {})
             for suffix in ("txt", "png")}
    if legacy is not None:
        owned.add(LEGACY_INDEX)
    if previous is not None:
        owned.add(INDEX)
    for name in (*files, INDEX):
        if (out / name).exists() and name not in owned:
            raise ValueError(f"Файл не принадлежит предыдущему экспорту: {name}")
    for slug, (title, url) in (previous or {}).items():
        txt, png = out / f"{slug}.txt", out / f"{slug}.png"
        if txt.name in files or txt.is_symlink() or png.is_symlink():
            continue
        if slug == "index" and legacy is not None:
            # У старого экспорта сводка перезаписывала персональный TXT.
            if png.is_file():
                files[png.name] = None
        elif txt.is_file() and txt.read_bytes() == f"{title}\n{url}\n".encode():
            files[txt.name] = None
            if png.is_file():
                files[png.name] = None
    if legacy is not None and LEGACY_INDEX not in files:
        files[LEGACY_INDEX] = None
    files[INDEX] = ("\n".join(index) + "\n").encode()
    replace_files(out, files, 0o600)
