"""Log redaction for Living Intel. No log line may carry an API key, token, or password.

The filter sits on every root handler, so it also covers lines from child loggers and
third party libraries. It masks two things.

* Values of environment variables whose name marks them as secret, wherever they appear.
* Common secret shapes such as Authorization headers, key=value pairs, and passwords in URLs.
"""
import logging
import os
import re

REDACTED = "[REDACTED]"
_SECRET_NAME = re.compile(r"(KEY|TOKEN|SECRET|PASSWORD|PASSWD|PASS|AUTH|CREDENTIAL)", re.I)
_PATTERNS = [
    (re.compile(r"(?i)(x-api-key|auth-key|apikey|api[_-]?key|authorization|token|password|secret)([\"']?\s*[:=]\s*[\"']?)(Bearer\s+|Token\s+|Basic\s+)?[^\s\"',;&}]+"),
     r"\1\2\3" + REDACTED),
    # Secret looking query parameters in URLs, such as ?key=, ?license_key=, ?access_token=, ?sig=
    (re.compile(r"(?i)([?&;][\w.-]*(?:key|token|secret|passw(?:or)?d|auth|sig(?:nature)?|credential|session)[\w.-]*=)[^&\s\"'<>]*"),
     r"\1" + REDACTED),
    (re.compile(r"(?i)\b(Bearer|Token|Basic)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 " + REDACTED),
    (re.compile(r"(?i)([a-z][a-z0-9+.-]*://)[^\s/@:]+:[^\s/@]+@"), r"\1" + REDACTED + "@"),
]


def _secret_values():
    values = []
    for name, value in os.environ.items():
        value = (value or "").strip()
        if len(value) >= 6 and _SECRET_NAME.search(name):
            values.append(value)
    # Longest first, so a value that contains another is masked whole
    return sorted(set(values), key=len, reverse=True)


def redact_exception(exc: BaseException, limit: int = 300) -> str:
    """One line, redacted, length limited text for an exception. Use it wherever an exception is logged
    or stored, because aiohttp and asyncpg errors often carry the full URL or DSN."""
    text = f"{type(exc).__name__}: {exc}"
    return " ".join(redact_text(text).split())[:limit]


def redact_text(text: str, secrets=None) -> str:
    for value in secrets if secrets is not None else _secret_values():
        text = text.replace(value, REDACTED)
    for pattern, repl in _PATTERNS:
        text = pattern.sub(repl, text)
    return text


class RedactFilter(logging.Filter):
    """Rewrite each record with secrets masked. It never drops a record."""

    def __init__(self):
        super().__init__()
        self._secrets = _secret_values()

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = redact_text(message, self._secrets)
        if record.exc_info and not record.exc_text:
            record.exc_text = logging.Formatter().formatException(record.exc_info)
        if record.exc_text:
            record.exc_text = redact_text(record.exc_text, self._secrets)
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


def install(handlers) -> None:
    """Attach one RedactFilter to each handler. Safe to call twice."""
    for handler in handlers:
        if not any(isinstance(f, RedactFilter) for f in handler.filters):
            handler.addFilter(RedactFilter())
