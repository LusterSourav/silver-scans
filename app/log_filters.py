"""Logging filters that keep polling endpoints out of the access log."""
import logging

QUIET_PATHS = ("/health", "/api/dashboard")


class QuietAccessFilter(logging.Filter):
    """Drop uvicorn access lines for health checks and dashboard polling."""

    def filter(self, record: logging.LogRecord) -> bool:
        args = record.args
        # The uvicorn access args are client, method, path, http_version and status
        if isinstance(args, tuple) and len(args) >= 3 and isinstance(args[2], str):
            path = args[2].split("?", 1)[0]
            return not any(path == p or path.startswith(p + "/") for p in QUIET_PATHS)
        return True


def install_access_filter() -> None:
    """Attach the filter once to the uvicorn access logger."""
    access = logging.getLogger("uvicorn.access")
    if not any(isinstance(f, QuietAccessFilter) for f in access.filters):
        access.addFilter(QuietAccessFilter())


# Privacy redaction. Logs must never carry API keys or client file names.
import re  # noqa: E402

import structlog  # noqa: E402

REDACTED = "[REDACTED]"
_SECRET_KEY_NAMES = re.compile(r"(api[_-]?key|token|secret|password|passwd|authorization|credential)", re.I)
_FILENAME_KEY_NAMES = {"filename", "file_name", "original_name", "upload_name", "orig_filename"}
_CONTROL_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f]|\r|\n")
_TEXT_PATTERNS = [
    (re.compile(r"(?i)(x-api-key|authorization|api[_-]?key|token|password|secret)([\"']?\s*[:=]\s*[\"']?)(Bearer\s+)?[^\s\"',;&]+"),
     r"\1\2" + REDACTED),
    (re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{8,}"), "Bearer " + REDACTED),
    (re.compile(r"(?i)(mongodb(?:\+srv)?|redis|postgres(?:ql)?)://[^\s/@]+:[^\s/@]+@"), r"\1://" + REDACTED + "@"),
    (re.compile(r"\b[A-Fa-f0-9]{40,}\b"), REDACTED),
]


def mask_filename(name) -> str:
    """Keep only the first two characters and the extension, for example ab***.apk."""
    text = str(name)
    base = text.replace("\\", "/").rsplit("/", 1)[-1]
    stem, dot, ext = base.rpartition(".")
    if not dot:
        stem, ext = base, ""
    return stem[:2] + "***" + ("." + ext[:8] if ext else "")


def redact_text(text: str) -> str:
    for pattern, repl in _TEXT_PATTERNS:
        text = pattern.sub(repl, text)
    return text


def escape_controls(text: str) -> str:
    """Client supplied text must not forge extra log lines."""
    return _CONTROL_CHARS.sub(lambda m: m.group(0).encode("unicode_escape").decode(), text)


def redact_event(_logger, _method, event_dict):
    """structlog processor that masks secrets and file names."""
    for key, value in list(event_dict.items()):
        if key in _FILENAME_KEY_NAMES:
            event_dict[key] = mask_filename(value)
        elif key != "event" and _SECRET_KEY_NAMES.search(key):
            event_dict[key] = REDACTED
        elif isinstance(value, str):
            event_dict[key] = escape_controls(redact_text(value))
    if isinstance(event_dict.get("event"), str):
        event_dict["event"] = redact_text(event_dict["event"])
    return event_dict


class RedactFilter(logging.Filter):
    """Standard library logging filter applying the same text redaction."""

    def filter(self, record: logging.LogRecord) -> bool:
        try:
            message = record.getMessage()
        except Exception:
            return True
        cleaned = redact_text(message)
        if cleaned != message:
            record.msg = cleaned
            record.args = ()
        return True


def configure_logging() -> None:
    """Set up structlog with redaction and attach the stdlib filter. Safe to call twice."""
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            redact_event,
            structlog.dev.ConsoleRenderer(colors=False),
        ]
    )
    for name in ("", "uvicorn", "uvicorn.access", "uvicorn.error", "celery"):
        target = logging.getLogger(name)
        if not any(isinstance(f, RedactFilter) for f in target.filters):
            target.addFilter(RedactFilter())
        for handler in target.handlers:
            if not any(isinstance(f, RedactFilter) for f in handler.filters):
                handler.addFilter(RedactFilter())
