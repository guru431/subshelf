"""Безопасное представление внешних ошибок для журналов и уведомлений."""
import logging
import re
from urllib.parse import quote, unquote

_PRIVATE = re.compile(
    r"(?i)(?:[a-z][a-z0-9+.-]*://[^\s'\"]+|(?:bearer|basic)\s+\S+|"
    r"\b[\da-f]{8}-(?:[\da-f]{4}-){3}[\da-f]{12}\b|(?<!\w)[\w-]{32,}(?!\w))")


def redact(error, *secrets):
    text = str(error)
    for value in secrets:
        if value:
            raw = unquote(str(value))
            for variant in (str(value), raw, quote(raw, safe="")):
                if variant:
                    text = text.replace(variant, "[скрыто]")
    return _PRIVATE.sub("[скрыто]", re.sub(r"(?i)%3a%2f%2f", "://", text))


class RedactFilter(logging.Filter):
    def filter(self, record):
        record.msg, record.args = redact(record.getMessage()), ()
        if record.exc_info:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
            record.exc_info = None
        if record.exc_text:
            record.exc_text = redact(record.exc_text)
        if record.stack_info:
            record.stack_info = redact(record.stack_info)
        return True
