"""Снимок сервера из ответа inbounds/list: параметры ссылок по каждому транспорту."""
from __future__ import annotations

import base64
import json
from uuid import UUID
from dataclasses import asdict, dataclass, field

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from .transports import BY_KEY, GROUP_PREFIX, classify


class AmbiguousInbounds(ValueError):
    pass


@dataclass(frozen=True)
class Endpoint:
    transport: str
    inbound_id: int
    sni: str = ""
    sid: str = ""
    pbk: str = ""
    path: str = ""  # xhttp/ws path или gRPC serviceName
    clients: dict[str, str] = field(default_factory=dict)  # email -> uuid
    disabled_clients: list[str] = field(default_factory=list)
    flows: dict[str, str] = field(default_factory=dict)
    unsupported: list[str] = field(default_factory=list)


def _b64d(text: str) -> bytes:
    text = text.strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def x25519_public(private_key: str) -> str:
    """Публичный ключ Reality из приватного — тот, которым сервер реально работает."""
    raw = _b64d(private_key)
    if len(raw) != 32:
        raise ValueError("приватный ключ X25519 должен быть 32 байта")
    pub = X25519PrivateKey.from_private_bytes(raw).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return _b64e(pub)


def _obj(value) -> dict:
    # 3.6.0 отдаёт объекты, старые версии — строки JSON
    if isinstance(value, str):
        return json.loads(value) if value.strip() else {}
    return value or {}


def _path(ss: dict) -> str:
    network = ss.get("network")
    if network == "grpc":
        return (ss.get("grpcSettings") or {}).get("serviceName", "")
    if network in ("xhttp", "splithttp"):
        return (ss.get("xhttpSettings") or ss.get("splithttpSettings") or {}).get("path", "")
    if network == "ws":
        return (ss.get("wsSettings") or {}).get("path", "")
    return ""


def client_id(value: str) -> str:
    try:
        return str(UUID(value))
    except ValueError:
        return value


def valid_endpoint(ep: Endpoint) -> bool:
    return (ep.transport in BY_KEY and type(ep.inbound_id) is int
            and all(isinstance(v, str) for v in (ep.path, ep.sni, ep.sid, ep.pbk))
            and all(isinstance(d, dict) and all(isinstance(k, str) and isinstance(v, str)
                    for k, v in d.items()) for d in (ep.clients, ep.flows))
            and all(isinstance(values, list) and all(isinstance(v, str) for v in values)
                    for values in (ep.disabled_clients, ep.unsupported)))


def parse_inbounds(inbounds: list[dict], invalid=None) -> dict[str, Endpoint]:
    out: dict[str, Endpoint] = {}
    duplicates: dict[str, set[int]] = {}
    for raw in inbounds:
        if not isinstance(raw, dict) or not raw.get("enable", True):
            continue
        try:
            ib = {**raw, "settings": _obj(raw.get("settings")), "streamSettings": _obj(raw.get("streamSettings"))}
            if not isinstance(ib["streamSettings"], dict) or not isinstance(ib["settings"], dict):
                raise ValueError
            key = classify(ib)
            if key and type(ib.get("id")) is not int:
                raise ValueError
        except (ValueError, TypeError):
            if invalid is not None:
                invalid.append("streamSettings / id")
            continue
        if key is None:
            continue
        if key in out:
            duplicates.setdefault(key, {out[key].inbound_id}).add(int(ib["id"]))
            continue
        ss = ib["streamSettings"]
        sni = sid = pbk = ""
        if ss.get("security") == "reality":
            rs = ss.get("realitySettings") or {}
            malformed = [field for field in ("serverNames", "shortIds")
                         if not isinstance(rs, dict) or not isinstance(rs.get(field, []), list)
                         or any(not isinstance(value, str) for value in rs.get(field, []))]
            if isinstance(rs, dict) and not isinstance(rs.get("privateKey", ""), str):
                malformed.append("privateKey")
            if malformed:
                if invalid is not None:
                    invalid.append(f"{key} ({', '.join(malformed)})")
                continue
            sni = next((n for n in rs.get("serverNames") or [] if n), "")
            sid = next((s for s in rs.get("shortIds") or [] if s), "")
            try:
                pbk = x25519_public(rs.get("privateKey") or "")
            except ValueError:
                pbk = ""
        managed = [c for c in ib["settings"].get("clients") or []
                   if isinstance(c, dict) and isinstance(c.get("email"), str)
                   and c["email"].startswith(GROUP_PREFIX)]
        clients = {c["email"]: client_id(c["id"]) for c in managed if isinstance(c.get("id"), str)}
        disabled = [c["email"] for c in managed if not c.get("enable", True)]
        flows = {c["email"]: c["flow"] for c in managed if "flow" in c}
        unsupported = []
        if ib["settings"].get("decryption") not in (None, "", "none"):
            unsupported.append("decryption")
        # Серверный список ALPN не заменяет выбор протокола клиентом.
        for section, fields in (("xhttpSettings", ("host", "extra")), ("wsSettings", ("host", "headers")),
                                ("grpcSettings", ("authority", "multiMode"))):
            obj = ss.get(section)
            if isinstance(obj, dict):
                unsupported.extend(f"{section}.{field}" for field in fields if obj.get(field))
        try:
            path = _path(ss)
        except AttributeError:
            path = None
        endpoint = Endpoint(key, int(ib["id"]), sni, sid, pbk, path, clients, disabled, flows, unsupported)
        if valid_endpoint(endpoint):
            out[key] = endpoint
        elif invalid is not None:
            invalid.append(key)
    if duplicates:
        details = [f"{key} ({', '.join(map(str, sorted(ids)))})"
                   for key, ids in sorted(duplicates.items())]
        raise AmbiguousInbounds("Несколько входов для одного транспорта: " + "; ".join(details))
    return out


def parse_panel_snapshot(inbounds: list[dict], invalid=None) -> tuple[dict[str, Endpoint], set[str]]:
    emails = client_emails(inbounds)
    return parse_inbounds(inbounds, invalid), emails


def _panel_clients(inbounds: list[dict]):
    if not isinstance(inbounds, list):
        raise ValueError("панель не вернула список входов")
    for raw in inbounds:
        if not isinstance(raw, dict) or not isinstance(raw.get("protocol"), str) or not raw["protocol"]:
            raise ValueError("в списке входов панели есть запись без протокола")
        settings = _obj(raw.get("settings"))
        clients = settings.get("clients") if isinstance(settings, dict) else None
        if clients is None and raw["protocol"] != "vless" and isinstance(settings, dict):
            continue
        if not isinstance(clients, list):
            raise ValueError("в списке входов панели отсутствует список клиентов")
        for client in clients:
            if not isinstance(client, dict) or not isinstance(client.get("email", ""), str):
                raise ValueError("в списке клиентов панели есть запись неверного формата")
            if raw["protocol"] == "vless" and not (
                isinstance(client.get("id"), str) and client["id"].strip()
            ):
                raise ValueError("в списке клиентов VLESS есть запись без идентификатора")
            yield raw["protocol"], client


def client_emails(inbounds: list[dict]) -> set[str]:
    """Все email клиентов всех входов сырого ответа — без учёта enable, протокола и классификации."""
    return {c["email"] for _, c in _panel_clients(inbounds) if c.get("email")}


def vless_client_ids(inbounds: list[dict]) -> set[str]:
    """Учётные данные VLESS, включая отключённые клиенты и входы неизвестных транспортов."""
    return {client_id(c["id"]) for protocol, c in _panel_clients(inbounds) if protocol == "vless"}


def snapshot_to_json(snap: dict[str, Endpoint]) -> str:
    return json.dumps({k: asdict(v) for k, v in snap.items()}, sort_keys=True, ensure_ascii=False)


def snapshot_from_json(text: str) -> dict[str, Endpoint]:
    out = {}
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        return out
    for key, row in data.items() if isinstance(data, dict) else ():
        try:
            ep = Endpoint(**row)
            if key == ep.transport and valid_endpoint(ep):
                ep.clients.update({email: client_id(value) for email, value in ep.clients.items()})
                ep.unsupported[:] = [field for field in ep.unsupported if field != "tlsSettings.alpn"]
                out[key] = ep
        except TypeError:
            continue
    return out
