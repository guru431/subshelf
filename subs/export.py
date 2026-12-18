"""Приватный экспорт адресов подписок в виде TXT, QR и общего индекса."""
from __future__ import annotations

import io
import shutil
import re
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlsplit

import qrcode
import qrcode.image.pure

from . import db
from .config import public_base_error
from .db import SLUG_RE
from .file_batch import file_batch, recover_export
from .publish import TOKEN_RE, invalid_variants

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


def export_groups(out: Path, groups: list[tuple[str, str, str]], public_base: str, *, owner="", images=None) -> None:
    """groups — (slug, название, токен) раздаваемых групп."""
    recover_export(out)
    files: dict[str, bytes | None] = {}
    index = []
    for slug, title, token in groups:
        if not SLUG_RE.fullmatch(slug) or f"{slug}.txt" in files:
            raise ValueError("Недопустимый или повторный идентификатор группы при экспорте")
        title = " ".join(title.splitlines()).replace("\t", " ")
        url = f"{public_base}/{token}"
        png = images[slug] if images is not None else qr_png(url)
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


def delivery_status(cfg, conn, group):
    checks = {r["client"]: r for r in db.serving(conn, group, cfg.public_base)}
    variants = []
    for client in ("happ", "nekobox"):
        row = checks.get(client)
        variants.append(("OK" if row["result"] == "ok" else "ошибка") + " " + row["checked_at"]
                        if row else "нет проверки")
    if not group.enabled or not group.published_at or invalid_variants(cfg, conn, group) or public_base_error(cfg.public_base):
        state = "нет выдачи"
    elif any(r["result"] != "ok" for r in checks.values()):
        state = "ошибка"
    elif not {"happ", "nekobox"} <= checks.keys():
        state = "не проверено"
    else:
        state = "готово"
    return state, *variants


def delivery_batch(cfg, conn, batch):
    report = ["Группа\tВыпуск\tСостояние\tHapp\tNekoBox"]
    ready = []
    for g in db.list_groups(conn, enabled_only=True):
        state, happ, nb = delivery_status(cfg, conn, g)
        report.append("\t".join((g.slug, db.release(conn, g)["version"], state, happ, nb)))
        if state == "готово":
            profile = conn.execute("SELECT title FROM release_profiles WHERE slug=?", (g.slug,)).fetchone()
            ready.append((g.slug, profile[0] if profile else g.title, g.token))
    if batch is not None:
        if public_base_error(cfg.public_base):
            raise ValueError(public_base_error(cfg.public_base))
        if not SLUG_RE.fullmatch(batch):
            raise ValueError("Укажите новое имя пакета из 2–20 строчных латинских букв, цифр или дефисов")
        dest = export_path(cfg) / batch
        dest.mkdir(mode=0o700, parents=True, exist_ok=False)
        try:
            export_groups(dest, ready, cfg.public_base)
        except BaseException:
            shutil.rmtree(dest)
            raise
    return "\n".join(report)
