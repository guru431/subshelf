from contextlib import closing
import gzip
import logging
import sqlite3
import sys

import httpx
import pytest

from subs import db, panel
from subs.checks import db as checks
from subs.diagnostics import RedactFilter
from subs.http import request


def test_http_length_and_limit_apply_to_decoded_body():
    body = b"response" * 100
    compressed = gzip.compress(body, mtime=0)

    def serve(req):
        return httpx.Response(200, stream=httpx.ByteStream(compressed),
                              headers={"Content-Encoding": "gzip", "Content-Length": str(len(compressed)),
                                       "X-Example": "kept"})

    with httpx.Client(transport=httpx.MockTransport(serve)) as client:
        response = request(client, "GET", "https://node.example.org/", limit=len(body))
        assert response.content == body and "content-encoding" not in response.headers
        assert response.headers["content-length"] == str(len(body)) and response.headers["x-example"] == "kept"
        with pytest.raises(httpx.DecodingError):
            request(client, "GET", "https://node.example.org/", limit=len(body) - 1)


def test_redacted_traceback_keeps_frames_without_retaining_credentials():
    def fetch():
        raise OSError("offline https://node.example.org/private-path")

    try:
        fetch()
    except OSError:
        record = logging.LogRecord("checks", logging.ERROR, __file__, 1, "failed: %s", ("Bearer private-key",),
                                   sys.exc_info())
    RedactFilter().filter(record)
    text = logging.Formatter().format(record)
    assert "in fetch" in text and "OSError" in text and "Traceback" in text
    assert "private-path" not in text and "private-key" not in text and record.exc_info is None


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
