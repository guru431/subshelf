"""Process locks next to the private databases."""
import errno
import os
import time
from contextlib import contextmanager
from pathlib import Path

from .storage import private_parent


def _acquire(fd, wait):
    while True:
        try:
            if os.name == "nt":
                import msvcrt
                # LK_LOCK stops after ten attempts, even for an unbounded wait.
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
            return True
        except OSError as exc:
            if exc.errno not in (errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK):
                raise
            if not wait:
                return False
            if os.name != "nt":
                raise
            time.sleep(0.1)


@contextmanager
def exclusive(path, *, wait=False):
    private_parent(path)
    fd = os.open(path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        yield _acquire(fd, wait)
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
