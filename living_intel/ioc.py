"""IOC normalization and validation.

Every indicator that enters the platform, from a batch feed, a live feed, a hunt or the API, goes
through normalize_ioc(). Junk, control characters, oversized values and wrong types are rejected,
so downstream systems (CSV, STIX and MISP exports, SIEM rules) never see them.
"""
import hashlib
import ipaddress
import json
import re
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlsplit

MAX_VALUE_LEN = 2048
MAX_TAGS = 50
MAX_TAG_LEN = 64
MAX_CONTEXT_BYTES = 64 * 1024
VALID_TLP = {"WHITE", "CLEAR", "GREEN", "AMBER", "AMBER+STRICT", "RED"}
VALID_SEVERITY = {"UNKNOWN", "INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL"}

HASH_LENGTHS = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_HEX = re.compile(r"^[0-9a-fA-F]+$")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")
_TLD = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9-]{1,59})$")
_EMAIL = re.compile(r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]{1,64}@[A-Za-z0-9.-]{1,253}$")
_CVE = re.compile(r"^CVE-\d{4}-\d{4,19}$")
_GHSA = re.compile(r"^GHSA(?:-[23456789cfghjmpqrvwx]{4}){3}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_PLAIN_TYPES = {"registry", "registry_value", "mutex", "file_path", "stix_pattern"}

KNOWN_TYPES = ({"ipv4", "ipv6", "ip", "domain", "hostname", "url", "hash", "email", "cidr", "cve", "advisory"}
               | set(HASH_LENGTHS.values()) | _PLAIN_TYPES)


def has_control_chars(value: str) -> bool:
    return bool(_CTRL.search(value))


def _valid_domain(value: str) -> bool:
    if not value or len(value) > 253:
        return False
    labels = value.split(".")
    if len(labels) < 2 or not _TLD.match(labels[-1]):
        return False
    return all(_LABEL.match(label) for label in labels)


def _valid_ipv4(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv4Address)
    except ValueError:
        return False


def _valid_ipv6(value: str) -> bool:
    try:
        return isinstance(ipaddress.ip_address(value), ipaddress.IPv6Address)
    except ValueError:
        return False


def guess_type(value: Any) -> str:
    """Best guess at the IOC type of a string, or 'unknown'."""
    if not isinstance(value, str):
        return "unknown"
    v = value.strip()
    if _valid_ipv4(v):
        return "ipv4"
    if _valid_ipv6(v):
        return "ipv6"
    if len(v) in HASH_LENGTHS and _HEX.match(v):
        return HASH_LENGTHS[len(v)]
    if re.match(r"^https?://", v, re.I):
        return "url"
    if _CVE.match(v.upper()):
        return "cve"
    if _valid_domain(v.lower().rstrip(".")):
        return "domain"
    return "unknown"


def normalize_ioc(ioc_type: Any, value: Any) -> Optional[Tuple[str, str]]:
    """Return (type, value) in canonical form, or None when the indicator is not acceptable.

    Canonical form: lower case domains and hashes, upper case CVE ids, compact IPv6, no trailing dot.
    A generic type ("ip", "hash") is narrowed to the concrete one.
    """
    if not isinstance(ioc_type, str) or not isinstance(value, (str, int)) or isinstance(value, bool):
        return None
    t = ioc_type.strip().lower()
    v = str(value).strip()
    if t not in KNOWN_TYPES or not v or len(v) > MAX_VALUE_LEN or has_control_chars(v):
        return None

    if t == "ip":
        t = "ipv6" if ":" in v else "ipv4"
    if t == "ipv4":
        return ("ipv4", str(ipaddress.ip_address(v))) if _valid_ipv4(v) else None
    if t == "ipv6":
        return ("ipv6", str(ipaddress.ip_address(v))) if _valid_ipv6(v) else None
    if t == "cidr":
        try:
            net = ipaddress.ip_network(v, strict=False)
        except ValueError:
            return None
        return ("cidr", str(net))
    if t in ("domain", "hostname"):
        d = v.lower().rstrip(".")
        try:
            if not d.isascii():
                d = d.encode("idna").decode("ascii")
        except UnicodeError:
            return None
        return ("domain", d) if _valid_domain(d) else None
    if t == "hash":
        t = HASH_LENGTHS.get(len(v), "")
    if t in HASH_LENGTHS.values():
        want = [n for n, name in HASH_LENGTHS.items() if name == t][0]
        return (t, v.lower()) if len(v) == want and _HEX.match(v) else None
    if t == "url":
        try:
            parts = urlsplit(v)
            parts.port
        except ValueError:
            return None
        if parts.scheme.lower() not in ("http", "https") or not parts.hostname or "\\" in v or " " in v:
            return None
        return ("url", v)
    if t == "email":
        e = v.lower()
        return ("email", e) if _EMAIL.match(e) and _valid_domain(e.rsplit("@", 1)[1]) else None
    if t == "cve":
        c = v.upper()
        return ("cve", c) if _CVE.match(c) else None
    if t == "advisory":
        if v.upper().startswith("GHSA-"):
            g = "GHSA" + v[4:].lower()
            return ("advisory", g) if _GHSA.match(g) else None
        return ("advisory", v.upper()) if _CVE.match(v.upper()) else None
    if t in _PLAIN_TYPES:
        return (t, v)
    return None


def validate_ioc(ioc_type: Any, value: Any) -> bool:
    return normalize_ioc(ioc_type, value) is not None


def stable_id(source: str, ioc_type: str, value: str) -> str:
    """Deterministic id so the same indicator from the same source is stored once."""
    return hashlib.sha256(f"{source}\x1f{ioc_type}\x1f{value}".encode("utf-8", "replace")).hexdigest()[:32]


def parse_timestamp(value: Any) -> Optional[datetime]:
    """Parse the timestamp formats feeds use. Returns naive UTC, or None when it cannot be read.

    Accepts ISO 8601 (with or without Z/offset), 'YYYY-MM-DD HH:MM:SS [UTC]', plain dates,
    and epoch seconds or milliseconds (int, float or digit string). Nonsense dates are rejected.
    """
    if value is None or isinstance(value, bool):
        return None
    dt: Optional[datetime] = None
    try:
        if isinstance(value, (int, float)) or (isinstance(value, str) and re.fullmatch(r"\d{9,13}(\.\d+)?", value.strip())):
            num = float(value)
            if num > 1e11:
                num /= 1000.0
            dt = datetime.fromtimestamp(num, tz=timezone.utc)
        elif isinstance(value, datetime):
            dt = value
        elif isinstance(value, str):
            text = value.strip()
            if not text or len(text) > 64:
                return None
            text = re.sub(r"\s*(UTC|GMT)$", "", text, flags=re.I).replace("Z", "+00:00").replace("z", "+00:00")
            dt = datetime.fromisoformat(text)
    except (ValueError, OverflowError, OSError, TypeError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    if dt.year < 1990 or dt > datetime.now(timezone.utc).replace(tzinfo=None) + timedelta(days=2):
        return None
    return dt


def to_naive_utc(dt: Any, default: Optional[datetime] = None) -> datetime:
    """Convert any datetime to naive UTC, for the TIMESTAMP columns. Bad values become `default` or now."""
    fallback = default or datetime.now()
    if not isinstance(dt, datetime):
        return fallback
    if dt.tzinfo is not None:
        dt = dt.astimezone(timezone.utc).replace(tzinfo=None)
    if dt.year < 1990 or dt > datetime.now() + timedelta(days=2):
        return fallback
    return dt


def clean_tags(tags: Any) -> List[str]:
    if not isinstance(tags, (list, tuple, set)):
        return []
    out: List[str] = []
    for tag in tags:
        if isinstance(tag, str):
            tag = _CTRL.sub("", tag).strip()[:MAX_TAG_LEN]
            if tag and tag not in out:
                out.append(tag)
        if len(out) >= MAX_TAGS:
            break
    return out


def clean_context(context: Any) -> Dict:
    """Keep context a JSON object under MAX_CONTEXT_BYTES. Oversized or non serialisable context is replaced."""
    if not isinstance(context, dict):
        return {}
    try:
        text = json.dumps(context, default=str)
    except (TypeError, ValueError, RecursionError):
        return {"truncated": True}
    if len(text) > MAX_CONTEXT_BYTES:
        return {"truncated": True, "original_bytes": len(text)}
    return context


def sanitize_item(item) -> bool:
    """Normalize a ThreatIntelItem in place. Returns False when it must be dropped."""
    normalized = normalize_ioc(getattr(item, "type", None), getattr(item, "value", None))
    if normalized is None:
        return False
    item.type, item.value = normalized
    if not isinstance(item.id, str) or not item.id or len(item.id) > 256 or has_control_chars(item.id):
        item.id = stable_id(str(item.source), item.type, item.value)
    item.source = _CTRL.sub("", str(item.source))[:128]
    item.tags = clean_tags(item.tags)
    item.context = clean_context(item.context)
    try:
        item.confidence = max(0.0, min(1.0, float(item.confidence)))
    except (TypeError, ValueError):
        item.confidence = 0.5
    sev = str(item.severity or "UNKNOWN").upper()
    item.severity = sev if sev in VALID_SEVERITY else "UNKNOWN"
    tlp = str(item.tlp or "WHITE").upper()
    item.tlp = tlp if tlp in VALID_TLP else "WHITE"
    item.first_seen = to_naive_utc(item.first_seen)
    item.last_seen = to_naive_utc(item.last_seen)
    return True


def csv_safe(value: Any) -> str:
    """Neutralise spreadsheet formula injection in exported cells."""
    text = "" if value is None else str(value)
    text = _CTRL.sub(" ", text)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text
