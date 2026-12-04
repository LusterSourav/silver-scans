"""API key authentication and per owner authorization, shared by all routers.

API_KEYS is a comma separated list. Each entry is one of

    key          an unbound key. Full admin access to every owner's data.
    key=owner    a key bound to one owner (the user_id used at upload). It can only
                 list, read, export and delete that owner's scans and uploads, and
                 uploads made with it always belong to that owner.

The owner is whatever follows the LAST "=" and must look like a user id (letters, digits
and . _ @ -). An entry such as "abc==" (base64 padding, nothing after the last "=") is an
unbound key. An entry whose tail is not a valid owner is ignored and logged, so a typo
never turns a bound key into an admin key.

Wrong and missing keys get the same 401 body. Access to another owner's data gets a 404,
so the API never confirms that the data exists.
"""
import functools
import hashlib
import hmac
from dataclasses import dataclass
from typing import List, Optional, Tuple

import structlog
from fastapi import Depends, Header, HTTPException, Request

from app.config import settings
from app.retention import valid_user_id

logger = structlog.get_logger()

MIN_KEY_LENGTH = 16


@dataclass(frozen=True)
class Principal:
    """Who is calling. owner None means an administrator that may see every owner."""
    owner: Optional[str]
    key_id: str = "dev"

    @property
    def is_admin(self) -> bool:
        return self.owner is None

    def can_access(self, owner: Optional[str]) -> bool:
        return self.is_admin or owner == self.owner

    def __bool__(self) -> bool:  # keeps "if verify_api_key(...)" style callers working
        return True


def _split_entry(entry: str) -> Optional[Tuple[str, Optional[str]]]:
    """Split one API_KEYS entry into (key, owner). None when the entry is unusable."""
    head, sep, tail = entry.rpartition("=")
    if not sep or not tail:
        return entry, None
    if head and valid_user_id(tail):
        return head, tail
    return None


@functools.lru_cache(maxsize=8)
def _parse_keys(raw: str) -> Tuple[Tuple[bytes, Optional[str], str], ...]:
    """Return (sha256 of key, owner or None, short key id) for every usable entry."""
    parsed: List[Tuple[bytes, Optional[str], str]] = []
    for entry in raw.split(","):
        entry = entry.strip()
        if not entry:
            continue
        split = _split_entry(entry)
        if split is None:
            logger.warning("auth_key_entry_ignored", detail="owner after '=' is not a valid user id")
            continue
        key, owner = split
        digest = hashlib.sha256(key.encode()).digest()
        parsed.append((digest, owner, digest.hex()[:8]))
    return tuple(parsed)


def configured_keys() -> Tuple[Tuple[bytes, Optional[str], str], ...]:
    return _parse_keys(settings.api_keys or "")


def warn_if_open() -> None:
    """Log a startup warning about the authentication mode in effect."""
    if settings.api_keys.strip():
        splits = [_split_entry(k.strip()) for k in settings.api_keys.split(",") if k.strip()]
        short = sum(1 for sp in splits if sp and len(sp[0]) < MIN_KEY_LENGTH)
        if short:
            logger.warning("auth_weak_keys", detail=f"{short} API key(s) shorter than {MIN_KEY_LENGTH} characters")
        if not configured_keys():
            logger.warning("auth_fail_closed", detail="API_KEYS holds no usable entry, every request will be refused")
        return
    if settings.allow_open_dev:
        logger.warning("auth_open_dev_mode", detail="API_KEYS is empty and ALLOW_OPEN_DEV=true, every route is unauthenticated")
    else:
        logger.warning("auth_fail_closed", detail="API_KEYS is empty, protected routes will return 503 until it is set")


def _client(request: Optional[Request]) -> str:
    client = getattr(request, "client", None)
    return client.host if client else "unknown"


def _fail(request: Optional[Request], reason: str) -> HTTPException:
    logger.warning(
        "auth_failed", reason=reason, client=_client(request),
        method=getattr(request, "method", ""), path=getattr(getattr(request, "url", None), "path", "")[:200],
    )
    return HTTPException(status_code=401, detail="Invalid API key", headers={"WWW-Authenticate": "ApiKey"})


def verify_api_key(request: Request, x_api_key: Optional[str] = Header(None)) -> Principal:
    """Check the API key header and return who is calling.

    With no keys configured the API fails closed, unless ALLOW_OPEN_DEV=true is set
    explicitly for local development. Every configured key is compared, with no early
    exit, on fixed length digests, so timing reveals neither a key prefix nor its length.
    """
    if not (settings.api_keys or "").strip():
        if settings.allow_open_dev:
            return Principal(owner=None, key_id="dev")
        raise HTTPException(status_code=503, detail="API authentication is not configured")
    keys = configured_keys()
    if not x_api_key:
        raise _fail(request, "missing")
    candidate = hashlib.sha256(x_api_key.encode("utf-8", "surrogatepass")).digest()
    match: Optional[Tuple[bytes, Optional[str], str]] = None
    for entry in keys:
        if hmac.compare_digest(candidate, entry[0]) and match is None:
            match = entry
    if match is None:
        raise _fail(request, "invalid")
    return Principal(owner=match[1], key_id=match[2])


def not_found(what: str = "Scan") -> HTTPException:
    """The one answer for 'missing' and 'belongs to someone else'."""
    return HTTPException(status_code=404, detail=f"{what} not found")


def require_owner_access(principal: Principal, owner: str) -> None:
    """Raise a 404 unless the caller may touch this owner's data."""
    if not principal.can_access(owner):
        logger.warning("authz_denied", key_id=principal.key_id, bound_owner=principal.owner)
        raise not_found("User data")


CurrentPrincipal = Depends(verify_api_key)
