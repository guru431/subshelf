"""Живая панель: SUBS_LIVE_PANEL_URL и SUBS_LIVE_PANEL_TOKEN. Только чтение."""
import os

import pytest

from subs.model import parse_inbounds
from subs.panel import PanelClient
from subs.transports import GROUP_PREFIX, TRANSPORTS

pytestmark = pytest.mark.integration


@pytest.mark.skipif(not all(os.environ.get(key) for key in ("SUBS_LIVE_PANEL_URL", "SUBS_LIVE_PANEL_TOKEN")),
                    reason="требуются SUBS_LIVE_PANEL_URL и SUBS_LIVE_PANEL_TOKEN")
def test_live_panel_managed_transports_have_valid_parameters():
    c = PanelClient(os.environ["SUBS_LIVE_PANEL_URL"], os.environ["SUBS_LIVE_PANEL_TOKEN"])
    try:
        snap = parse_inbounds(c.list_inbounds())
        assert all(email.startswith(GROUP_PREFIX) for email in c.online_clients())
    finally:
        c.close()
    assert snap
    expected = os.environ.get("SUBS_LIVE_PANEL_TRANSPORTS")
    if expected:
        assert set(snap) == {key.strip() for key in expected.split(",")}
    assert set(snap) <= {t.key for t in TRANSPORTS}
    for key in snap.keys() & {"tcp-reality", "xhttp-reality", "grpc-reality"}:
        assert snap[key].pbk and snap[key].sni and snap[key].sid
