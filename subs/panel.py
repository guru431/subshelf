"""Клиент API 3x-ui 3.6.x. Авторизация — постоянный API-токен (Bearer), CSRF ему не нужен."""
from __future__ import annotations

import os
import re
from urllib.parse import quote

import httpx

from .http import request
from .transports import GROUP_PREFIX, MANAGED

CSRF_RE = re.compile(r'name="csrf-token" content="([^"]+)"')


class PanelError(Exception):
    pass


def _guard(email: str) -> None:
    if not MANAGED.fullmatch(email):
        raise ValueError(f"subs управляет только клиентами {GROUP_PREFIX}*, отказ для {email!r}")


def _verify_tls() -> bool:
    return os.environ.get("SUBS_PANEL_VERIFY_TLS", "true").lower() != "false"


def _call(http: httpx.Client, method: str, path: str, **kw):
    try:
        resp = request(http, method, path, **kw)
    except httpx.HTTPError as e:
        raise PanelError("connection refused" if str(e) == "connection refused" else type(e).__name__) from None
    if resp.status_code != 200:
        raise PanelError(f"HTTP {resp.status_code}")
    try:
        data = resp.json()
    except ValueError as e:
        raise PanelError("ответ не JSON") from e
    if not isinstance(data, dict):
        raise PanelError("неверный формат ответа панели")
    if data.get("success") is not True:
        raise PanelError("Duplicate email" if data.get("msg") == "Duplicate email" else "success=false")
    return data.get("obj")


class PanelClient:
    def __init__(self, panel_url: str, token: str, *, timeout: float = 15.0,
                 transport: httpx.BaseTransport | None = None):
        from .db import validate_panel_url
        validate_panel_url(panel_url)
        self._http = httpx.Client(base_url=panel_url.rstrip("/") + "/",
                                  headers={"Authorization": f"Bearer {token}"},
                                  trust_env=False, verify=_verify_tls(), timeout=timeout, transport=transport)

    def list_inbounds(self) -> list[dict]:
        inbounds = _call(self._http, "GET", "panel/api/inbounds/list")
        if not isinstance(inbounds, list):
            raise PanelError("список входов отсутствует или имеет неверный формат")
        return inbounds

    def online_clients(self) -> set[str]:
        emails = _call(self._http, "POST", "panel/api/clients/onlines", timeout=5.0)
        if not isinstance(emails, list) or not all(isinstance(email, str) for email in emails):
            raise PanelError("панель не вернула список клиентов онлайн")
        return {email for email in emails if email.startswith(GROUP_PREFIX)}

    def add_client(self, email: str, uuid: str, inbound_id: int, flow: str = "") -> None:
        _guard(email)
        # UUID — полем "id": с "uuid" панель молча генерирует свой (ранбук §5.12)
        body = {"client": {"email": email, "id": uuid, "flow": flow, "enable": True},
                "inboundIds": [inbound_id]}
        _call(self._http, "POST", "panel/api/clients/add", json=body)

    def del_client(self, email: str) -> None:
        _guard(email)
        _call(self._http, "POST", f"panel/api/clients/del/{quote(email, safe='')}")

    def enable_client(self, email: str, enabled: bool) -> None:
        _guard(email)
        action = "bulkEnable" if enabled else "bulkDisable"
        result = _call(self._http, "POST", f"panel/api/clients/{action}", json={"emails": [email]})
        if not isinstance(result, dict) or result.get("changed") != 1:
            raise PanelError("Панель не подтвердила изменение доступа")

    def restart_xray(self) -> None:
        _call(self._http, "POST", "panel/api/server/restartXrayService")

    def close(self) -> None:
        self._http.close()


def create_api_token(panel_url: str, username: str, password: str, name: str, *,
                     transport: httpx.BaseTransport | None = None) -> str:
    """Разовый вход по логину (cookie + CSRF) и выпуск постоянного API-токена."""
    from .db import validate_panel_url
    validate_panel_url(panel_url)
    with httpx.Client(base_url=panel_url.rstrip("/") + "/", trust_env=False, verify=_verify_tls(), timeout=15.0,
                      transport=transport) as http:
        try:
            page = request(http, "GET", "", limit=2 << 20)
        except httpx.HTTPError as e:
            raise PanelError("connection refused" if str(e) == "connection refused" else type(e).__name__) from None
        m = CSRF_RE.search(page.text)
        if not m:
            raise PanelError("на странице панели нет csrf-token")
        hdr = {"X-CSRF-Token": m.group(1)}
        _call(http, "POST", "login", json={"username": username, "password": password}, headers=hdr)
        obj = _call(http, "POST", "panel/api/setting/apiTokens/create", json={"name": name}, headers=hdr)
    token = obj.get("token") if isinstance(obj, dict) else None
    if not isinstance(token, str) or not token.strip():
        raise PanelError("панель не вернула токен")
    return token
