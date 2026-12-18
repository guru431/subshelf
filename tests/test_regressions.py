from contextlib import closing
import sqlite3

import httpx
import pytest

from subs import db, panel
from subs.checks import db as checks


@pytest.mark.parametrize("module", [db, checks])
def test_opening_migrated_database_does_not_take_writer_lock(tmp_path, module, monkeypatch):
    file = tmp_path / "nested" / "registry"
    file.parent.mkdir()
    with closing(module.connect(file)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        connect = sqlite3.connect
        monkeypatch.setattr(sqlite3, "connect", lambda *a, **kw: connect(*a, **dict(kw, timeout=0)))
        with closing(module.connect(file)) as reader:
            assert reader.execute("PRAGMA user_version").fetchone()[0] > 0


def test_panel_untrusted_response_and_bad_managed_name():
    with pytest.raises(ValueError):
        db.validate_panel_url("http://node.example.org/path")
    with closing(db.connect(":memory:")) as conn:
        with pytest.raises(ValueError):
            db.queue_delete(conn, "node", "cl_g-bad")
    for body in ([], {"success": False, "msg": "secret-text"}):
        transport = httpx.MockTransport(lambda req: httpx.Response(200, json=body))
        with closing(panel.PanelClient("https://node.example.org/private", "key", transport=transport)) as p:
            with pytest.raises(panel.PanelError) as error:
                p.list_inbounds()
            assert "secret-text" not in str(error.value)
