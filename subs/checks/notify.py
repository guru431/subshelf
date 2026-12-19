"""Queue operational events alongside health checks. Never include a subscription URL."""
from contextlib import closing
from datetime import datetime
from email.message import EmailMessage
import os
import subprocess

import httpx

from . import db, settings
from .. import db as registry
from ..config import public_host
from ..diagnostics import redact

MAIL_FROM = '"Subshelf checks" <subshelf@localhost>'


def notification_transport():
    return os.getenv("SUBS_NOTIFY_TRANSPORT", "sendmail")


def destination(conn):
    transport = notification_transport()
    return settings.get(conn, "check_mail_to").strip() if transport == "sendmail" else transport


def send_digest(title, body, to=None):
    transport = notification_transport()
    if transport == "sendmail":
        if to is None:
            # The queue already redacts the digest before appending the private dashboard link.
            to = os.getenv("SUBS_CHECK_MAIL_TO", "").strip()
            body = redact(body)
        if not to:
            raise OSError("Укажите получателя уведомлений")
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = title, os.getenv("SUBS_CHECK_MAIL_FROM", MAIL_FROM), to
        msg.set_content(body)
        subprocess.run(["/usr/sbin/sendmail", "-t", "-oi"], input=msg.as_bytes(), check=True, timeout=60,
                       env={"PATH": "/usr/bin:/bin"})
        return
    body = redact(body)
    if transport == "telegram":
        token = os.environ.get("SUBS_TELEGRAM_TOKEN", "")
        chat = os.environ.get("SUBS_TELEGRAM_CHAT", "")
        if not token or not chat:
            raise ValueError("Настройте Telegram")
        url = f"https://api.telegram.org/bot{token}/sendMessage"
        options = dict(json={"chat_id": chat, "text": (title + "\n" + body)[:4000]})
    elif transport in ("webhook", "ntfy"):
        url = os.getenv("SUBS_NOTIFY_URL", "")
        options = (dict(json={"event_type": "subshelf.digest", "title": title, "text": body})
                   if transport == "webhook" else dict(content=(title + "\n" + body).encode()[:4000]))
    else:
        raise ValueError("Неизвестный SUBS_NOTIFY_TRANSPORT")
    try:
        target = httpx.URL(url)
        if target.scheme != "https" or not public_host(target.host) or target.userinfo:
            raise OSError("Проверьте HTTPS-адрес уведомлений")
        with httpx.Client(timeout=10, trust_env=False) as http, http.stream("POST", target, **options) as response:
            if not response.is_success:
                raise OSError(f"HTTP {response.status_code}")
    except (httpx.InvalidURL, ValueError):
        raise OSError("Проверьте HTTPS-адрес уведомлений") from None
    except httpx.HTTPError:
        raise OSError("Не удалось доставить уведомление") from None


def sync_events(cfg, conn, problems, groups, stamp):
    if not destination(conn):
        return
    events = {}
    if problems or any(not v.startswith("published ") for v in groups.values()):
        events["sync"] = f"Синхронизация неполна. Замечаний: {len(problems)}. Проверьте журнал."
    if registry.pending_revocations(conn):
        events["revocations"] = "Остались неподтверждённые отзывы доступа"
    for group in registry.list_groups(conn, enabled_only=True):
        if not group.source_url:
            continue
        if registry.import_comparison(conn, group.slug).get("alert_id") or "Карантин" in group.status:
            events["drop-" + group.slug] = f"{group.slug}: резко сократилось число узлов"
        expiry = registry.external_provider_info(conn, group).get("traffic", {}).get("expire")
        if expiry and expiry - datetime.fromisoformat(stamp).timestamp() < 7 * 86400:
            events["expiry-" + group.slug] = f"{group.slug}: проверьте срок действия у провайдера"
    if events:
        with closing(db.connect(cfg.checks_db)) as queue:
            for event, message in events.items():
                db.operation_note(queue, event, message, stamp)
