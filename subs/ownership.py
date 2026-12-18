"""Сверка каталогов до восстановления, сетевых вызовов и очистки."""
import secrets
from urllib.parse import urlsplit

from . import db
from .export import INDEX, LEGACY_INDEX, _read_previous
from .publish import NB_SUFFIX, TOKEN_RE, PUBLIC_FILES, managed_tokens


class RegistryMismatch(ValueError):
    pass


def check_directories(conn, pub, export=None, *, targeted=False):
    owner = db.get_setting(conn, "registry_id", "")
    known = {db.fingerprint(g.token) for g in db.list_groups(conn)}
    known.update(r[0] for r in conn.execute("SELECT token_hash FROM revocations"))
    for directory in (pub, export):
        if directory is None or not directory.exists():
            continue
        marker = directory / ".subs-owner"
        if marker.is_symlink() or marker.exists() and (
                not owner or not marker.is_file() or marker.read_bytes() != owner.encode()):
            raise RegistryMismatch(f"{directory}: каталог принадлежит другому реестру, проверьте реестр SUBS_DB")
        if not owner and not known and any(p.is_dir() for p in directory.glob(".subs-*")):
            raise RegistryMismatch(f"{directory}: пустой реестр не может восстановить незавершённую замену")
        if targeted and not any(directory.glob(".subs-publication-*")):
            continue
        if directory == pub:
            headers = pub / ".htaccess"
            if not marker.exists() and headers.exists() and (
                    headers.is_symlink() or not headers.read_bytes().startswith("# сгенерировано subs,".encode())):
                raise RegistryMismatch("Чужой .htaccess в каталоге публикации")
            tokens = managed_tokens(pub) if (pub / PUBLIC_FILES).exists() else [p.name.removesuffix(NB_SUFFIX) for p in directory.iterdir()
                      if p.is_file() and TOKEN_RE.fullmatch(p.name.removesuffix(NB_SUFFIX))]
        else:
            index = directory / INDEX
            if not index.exists():
                index = directory / LEGACY_INDEX
            rows = _read_previous(index)
            if index.exists() and rows is None:
                raise RegistryMismatch(f"{directory}: индекс экспорта повреждён")
            tokens = [urlsplit(url).path.split("/")[-1] for _, url, _ in (rows or {}).values()]
        if any(db.fingerprint(token) not in known for token in tokens):
            raise RegistryMismatch(f"{directory}: реестр SUBS_DB не соответствует файлам подписок")


def ensure_owner(conn, pub, export=None):
    check_directories(conn, pub, export)
    owner = db.get_setting(conn, "registry_id", "")
    if not owner:
        owner = secrets.token_hex(16)
        db.set_setting(conn, "registry_id", owner)
    return owner
