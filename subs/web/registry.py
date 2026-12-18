"""Shared web connections and SQLite parameter limits."""
from contextlib import closing, contextmanager
from typing import Annotated

from fastapi import Path

from .. import db
from ..checks import db as checks

RegistryId = Annotated[int, Path(ge=1, le=2**63 - 1)]


def connections(cfg):
    def registry():
        return closing(db.connect(cfg.db))

    def queue():
        return closing(checks.connect(cfg.checks_db))

    return registry, queue


@contextmanager
def read_snapshot(conn):
    with conn:
        conn.execute("BEGIN DEFERRED")
        yield
