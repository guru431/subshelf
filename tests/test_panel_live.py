"""Живая панель: SUBS_LIVE_PANEL_URL и SUBS_LIVE_PANEL_TOKEN. Только чтение."""
import os

import pytest

from subs.model import parse_inbounds
from subs.panel import PanelClient
from subs.transports import TRANSPORTS

pytestmark = pytest.mark.integration


@pytest.mark.skipif(not os.environ.get("SUBS_LIVE_PANEL_URL"), reason="нет SUBS_LIVE_PANEL_URL")
def test_live_panel_has_all_eight_transports_with_reality_keys():
    c = PanelClient(os.environ["SUBS_LIVE_PANEL_URL"], os.environ["SUBS_LIVE_PANEL_TOKEN"])
    try:
        snap = parse_inbounds(c.list_inbounds())
    finally:
        c.close()
    assert set(snap) == {t.key for t in TRANSPORTS}
    for key in ("tcp-reality", "xhttp-reality", "grpc-reality"):
        assert snap[key].pbk and snap[key].sni and snap[key].sid
