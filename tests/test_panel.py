import json

import httpx
import pytest

from subs.panel import PanelClient, PanelError, create_api_token

BASE = "https://192.0.2.25:43160/secret"


def client_with(handler):
    return PanelClient(BASE, "TOK", transport=httpx.MockTransport(handler))


def ok(obj=None):
    return httpx.Response(200, json={"success": True, "msg": "", "obj": obj})


def test_list_inbounds_uses_bearer_and_base_path():
    seen = {}

    def h(req):
        seen["url"], seen["auth"] = str(req.url), req.headers.get("authorization")
        return ok([{"id": 1}])

    assert client_with(h).list_inbounds() == [{"id": 1}]
    assert seen == {"url": f"{BASE}/panel/api/inbounds/list", "auth": "Bearer TOK"}


def test_list_inbounds_distinguishes_empty_inventory_from_invalid_response():
    assert client_with(lambda _: ok([])).list_inbounds() == []
    for obj in (None, {}):
        with pytest.raises(PanelError, match="список входов"):
            client_with(lambda _: ok(obj)).list_inbounds()


def test_add_client_sends_uuid_in_id_field():
    body = {}

    def h(req):
        assert req.url.path == "/secret/panel/api/clients/add"
        body.update(json.loads(req.content))
        return ok()

    client_with(h).add_client("cl_g-fam_VLESS-tcp-reality", "U", 2, "xtls-rprx-vision")
    assert body == {"client": {"email": "cl_g-fam_VLESS-tcp-reality", "id": "U",
                               "flow": "xtls-rprx-vision", "enable": True}, "inboundIds": [2]}


def test_del_client_path():
    seen = {}

    def h(req):
        seen["path"] = req.url.raw_path.decode()
        return ok()

    client_with(h).del_client("cl_g-fam_VLESS-ws")
    assert seen["path"] == "/secret/panel/api/clients/del/cl_g-fam_VLESS-ws"


@pytest.mark.parametrize("email", ["cl_old_VLESS-ws", "cl_first_VLESS-tcp-tls",
                                   "cl_vps_VLESS-xhttp-reality", "cl_second_VLESS-ws", ""])
def test_foreign_clients_are_never_touched(email):  # необратимая операция
    def h(req):
        raise AssertionError("запрос не должен уйти в панель")

    c = client_with(h)
    with pytest.raises(ValueError):
        c.del_client(email)
    with pytest.raises(ValueError):
        c.add_client(email, "U", 1)


def test_success_false_http_error_and_network_error_raise_panel_error():
    with pytest.raises(PanelError, match="Duplicate email"):
        client_with(lambda r: httpx.Response(200, json={"success": False, "msg": "Duplicate email"})
                    ).add_client("cl_g-aa_VLESS-ws", "U", 1)
    with pytest.raises(PanelError, match="403"):
        client_with(lambda r: httpx.Response(403, text="")).list_inbounds()

    def down(req):
        raise httpx.ConnectError("connection refused")

    with pytest.raises(PanelError, match="connection refused"):
        client_with(down).list_inbounds()


def test_restart_xray_endpoint():
    seen = []
    client_with(lambda r: seen.append(r.url.path) or ok()).restart_xray()
    assert seen == ["/secret/panel/api/server/restartXrayService"]


def test_create_api_token_logs_in_with_csrf():
    calls = []

    def h(req):
        calls.append((req.method, req.url.path, req.headers.get("x-csrf-token")))
        if req.url.path == "/secret/":
            return httpx.Response(200, text='<meta name="csrf-token" content="CSRF1">')
        if req.url.path == "/secret/login":
            return ok()
        if req.url.path == "/secret/panel/api/setting/apiTokens/create":
            assert json.loads(req.content) == {"name": "subs-debian-x"}
            return ok({"id": 3, "name": "subs-debian-x", "token": "NEWTOKEN"})
        return httpx.Response(404)

    assert create_api_token(BASE, "u", "p", "subs-debian-x", transport=httpx.MockTransport(h)) == "NEWTOKEN"
    assert calls[1] == ("POST", "/secret/login", "CSRF1")
    assert calls[2][2] == "CSRF1"


def test_create_api_token_without_csrf_meta_fails():
    with pytest.raises(PanelError, match="csrf"):
        create_api_token(BASE, "u", "p", "n", transport=httpx.MockTransport(lambda r: httpx.Response(200, text="")))
