"""Подставные данные 3x-ui 3.6.0. Ключи Reality — тестовые векторы RFC 7748 §6.1."""
from __future__ import annotations

import base64
from contextlib import contextmanager
from types import SimpleNamespace

from subs.checks.db import Channel
from subs.checks.names import Lookup

RFC_PRIV_HEX = "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
RFC_PUB_HEX = "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"


def b64url(hexstr: str) -> str:
    return base64.urlsafe_b64encode(bytes.fromhex(hexstr)).rstrip(b"=").decode()


PRIV = b64url(RFC_PRIV_HEX)
PUB = b64url(RFC_PUB_HEX)


class Dashboard:
    """Маршруты создаются раз на модуль, файлы и HTTP-клиент — заново для каждого теста."""

    def __init__(self, *, now, trigger_sync, panel_for=None, name_lookup=None):
        self._cfg = SimpleNamespace()
        self._options = dict(now=now, trigger_sync=trigger_sync, panel_for=panel_for,
                             name_lookup=name_lookup or Lookup(a=lambda _: [], txt=lambda _: [], whitelist=set))
        self._app = None

    @contextmanager
    def client(self, cfg, headers):
        from fastapi.testclient import TestClient

        from subs.web.app import create_app

        vars(self._cfg).update(vars(cfg))
        try:
            if self._app is None:
                self._app = create_app(self._cfg, **self._options)
            with TestClient(self._app, headers=headers) as client:
                yield client
        finally:
            vars(self._cfg).clear()


def check_channels():
    return [
        Channel("home", "Дом", "direct", "", "ip:198.51.100.17", "wired"),
        Channel("mts", "МТС", "socks", "192.0.2.20:43132", "asn:AS64496", "mobile", position=1),
        Channel("backup", "Резерв", "socks", "192.0.2.23:34032", "", "mobile", enabled=False, position=2),
        Channel("modem", "Модем", "socks", "192.0.2.24:34032", "asn:AS64496", "mobile", position=3),
        Channel("wiredproxy", "Проводной", "socks", "192.0.2.22:43132", "asn:AS64497", "wired", position=4),
        Channel("him", "Канал 1", "socks", "192.0.2.26:43132", "ip:198.51.100.158", "wired", position=5),
        Channel("site2", "Канал 2", "socks", "192.0.2.28:43132", "ip:198.51.100.85", "wired", position=6),
    ]


def inbound(id_, port, network, security, *, listen="", clients=(), sni="", sid="", path=""):
    ss = {"network": network, "security": security}
    if security == "reality":
        ss["realitySettings"] = {"serverNames": [sni], "shortIds": [sid],
                                 "privateKey": PRIV, "target": f"{sni}:443"}
    if network == "xhttp":
        ss["xhttpSettings"] = {"path": path, "mode": "auto"}
    elif network == "grpc":
        ss["grpcSettings"] = {"serviceName": path, "mode": "auto"}
    elif network == "ws":
        ss["wsSettings"] = {"path": path}
    return {"id": id_, "port": port, "listen": listen, "protocol": "vless", "enable": True,
            "settings": {"clients": [{"email": e, "id": u} for e, u in clients], "decryption": "none"},
            "streamSettings": ss, "tag": f"inbound-{port}"}


def server_inbounds(clients_by_key=None):
    """Служебный api-вход + восемь VLESS-входов, id 1..8 в порядке _vps-install.sh."""
    c = clients_by_key or {}
    return [
        {"id": 0, "port": 62789, "listen": "127.0.0.1", "protocol": "tunnel", "enable": True,
         "settings": {}, "streamSettings": {}},
        inbound(1, 43156, "tcp", "tls", clients=c.get("tcp-tls", ())),
        inbound(2, 43157, "tcp", "reality", clients=c.get("tcp-reality", ()),
                sni="tcp.example.org", sid="19411945"),
        inbound(3, 43158, "xhttp", "tls", clients=c.get("xhttp-tls", ()), path="/vless-xhttp-vpn"),
        inbound(4, 43159, "xhttp", "reality", clients=c.get("xhttp-reality", ()),
                sni="xhttp.example.org", sid="19411945", path="/vless-xhttp-vpn"),
        inbound(5, 43161, "grpc", "tls", clients=c.get("grpc-tls", ()), path="vless-grpc-vpn"),
        inbound(6, 43162, "grpc", "reality", clients=c.get("grpc-reality", ()),
                sni="grpc.example.org", sid="19411945", path="vless-grpc-vpn"),
        inbound(7, 43163, "ws", "tls", clients=c.get("ws-tls", ()), path="/vless-ws-vpn"),
        inbound(8, 0, "ws", "none", listen="@vless-ws", clients=c.get("ws", ()), path="/vless-ws-vpn"),
    ]
