"""Process locks next to the private databases."""
import os
from contextlib import contextmanager
from pathlib import Path

from .storage import private_parent


@contextmanager
def exclusive(path, *, wait=False):
    private_parent(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(fd, msvcrt.LK_LOCK if wait else msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except OSError as exc:
            if wait or exc.errno not in (11, 13, 35):
                raise
            yield False
        else:
            yield True
    finally:
        os.close(fd)


@contextmanager
def traffic_lock(conn, *, wait=False):
    file = conn.execute("PRAGMA database_list").fetchone()[2]
    if not file:
        yield True
        return
    with exclusive(Path(file).with_name("traffic.lock"), wait=wait) as acquired:
        yield acquired
