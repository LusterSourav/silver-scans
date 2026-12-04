"""Shared security helpers for Living Intel.

* SSRF protection. URLs are checked for scheme, userinfo and IP literals. DNS answers are checked
  inside the connector's resolver, so the address that was validated is the address that is used
  (no second lookup, no DNS rebinding window). Redirects are followed by hand and every hop is
  checked again. See OWASP SSRF Prevention Cheat Sheet, "Case 2".
* Bounded reads. Responses are streamed and cut off at a byte limit, and gzip is inflated with a cap.
* One place for environment switches, so risky features default to off.

Hosts that may resolve to private addresses (MISP, OpenCTI, TAXII from their env URLs, plus anything
in LIVING_INTEL_ALLOWED_HOSTS) are matched by exact lower case host name.
"""
import asyncio
import ipaddress
import json
import logging
import os
import re
import socket
import ssl
import zlib
from typing import Any, Dict, Iterable, Optional, Tuple
from urllib.parse import urljoin, urlsplit, SplitResult

import aiohttp
from aiohttp.resolver import ThreadedResolver

logger = logging.getLogger(__name__)

MAX_URL_LENGTH = 2048
DEFAULT_MAX_FEED_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_JSON_BYTES = 8 * 1024 * 1024
REDIRECT_STATUSES = (301, 302, 303, 307, 308)
# Header names a caller may not set on an outgoing feed request
FORBIDDEN_HEADERS = {
    "host", "content-length", "transfer-encoding", "connection", "upgrade", "te", "trailer",
    "proxy-authorization", "proxy-connection", "keep-alive", "expect", "x-forwarded-for",
    "x-forwarded-host", "x-real-ip", "forwarded",
}
_HEADER_NAME = re.compile(r"^[A-Za-z0-9!#$%&'*+.^_`|~-]{1,64}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")


class UnsafeURLError(ValueError):
    """A URL or host failed the outbound request policy."""


class ResponseTooLarge(ValueError):
    """A response body went over its byte limit."""


# ---------------------------------------------------------------- environment switches

def env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None or not raw.strip():
        return default
    return raw.strip().lower() in ("1", "true", "yes", "on")


def env_int(name: str, default: int, low: int, high: int) -> int:
    try:
        value = int(os.getenv(name, "").strip() or default)
    except ValueError:
        value = default
    return max(low, min(high, value))


def valid_name(value: Any) -> bool:
    """Feed, plugin and component names: short, no path or control characters."""
    return isinstance(value, str) and bool(_NAME.match(value))


# ---------------------------------------------------------------- SSRF policy

def allowed_hosts() -> frozenset:
    """Hosts allowed to resolve to private addresses. Read on each call so tests and reloads work."""
    hosts = {h.strip().lower().rstrip(".") for h in os.getenv("LIVING_INTEL_ALLOWED_HOSTS", "").split(",") if h.strip()}
    for var in ("MISP_URL", "OPENCTI_URL", "TAXII_URL"):
        raw = (os.getenv(var) or "").strip()
        if raw:
            try:
                host = urlsplit(raw).hostname
            except ValueError:
                host = None
            if host:
                hosts.add(host.lower().rstrip("."))
    return frozenset(hosts)


def is_blocked_ip(value: str) -> bool:
    """True for anything that is not a public unicast address.

    Covers loopback, RFC 1918, link local (including 169.254.169.254), CGNAT, multicast, reserved,
    unspecified, IPv6 unique local, and IPv4 addresses hidden in IPv4 mapped, 6to4 and NAT64 forms.
    """
    try:
        ip = ipaddress.ip_address(str(value).split("%", 1)[0])
    except ValueError:
        return True
    if ip.version == 6:
        if ip.ipv4_mapped:
            ip = ip.ipv4_mapped
        elif ip.sixtofour:
            ip = ip.sixtofour
        elif ip.teredo:
            return True
        elif ip in ipaddress.ip_network("64:ff9b::/96"):
            ip = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return (not ip.is_global) or ip.is_multicast


def parse_url(url: Any, schemes: Iterable[str] = ("http", "https")) -> SplitResult:
    """Parse a URL and reject anything unusual. Does no DNS."""
    if not isinstance(url, str) or not url or len(url) > MAX_URL_LENGTH:
        raise UnsafeURLError("URL is missing or too long")
    if any(ord(c) <= 32 or ord(c) == 127 for c in url) or "\\" in url:
        raise UnsafeURLError("URL contains whitespace, control characters or a backslash")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise UnsafeURLError("URL is malformed")
    if parts.scheme.lower() not in tuple(schemes):
        raise UnsafeURLError("URL scheme must be one of: " + ", ".join(schemes))
    if "@" in parts.netloc or parts.username or parts.password:
        raise UnsafeURLError("URL must not contain credentials")
    host = parts.hostname
    if not host:
        raise UnsafeURLError("URL has no host")
    if port is not None and port == 0:
        raise UnsafeURLError("URL port is invalid")
    return parts


def _check_literal(host: str, allowed: frozenset) -> None:
    h = host.lower().rstrip(".")
    if h in allowed:
        return
    try:
        ipaddress.ip_address(h)
    except ValueError:
        # A name. The resolver checks its addresses at connect time.
        if h in ("localhost", "metadata.google.internal") or h.endswith((".localhost", ".internal", ".local")):
            raise UnsafeURLError("host name is not allowed")
        return
    if is_blocked_ip(h):
        raise UnsafeURLError("address is not a public address")


def check_url_syntax(url: Any, schemes: Iterable[str] = ("http", "https")) -> SplitResult:
    """Scheme, credentials and IP literal checks. No DNS. Used on every request and every redirect hop."""
    parts = parse_url(url, schemes)
    _check_literal(parts.hostname, allowed_hosts())
    return parts


class SafeResolver(ThreadedResolver):
    """Resolver that refuses answers pointing at non public addresses (unless the host is allowed).

    aiohttp connects to exactly the addresses this returns, which closes the DNS rebinding gap.
    """

    async def resolve(self, host, port=0, family=socket.AF_INET):
        results = await super().resolve(host, port, family)
        if host.lower().rstrip(".") in allowed_hosts():
            return results
        for entry in results:
            if is_blocked_ip(entry["host"]):
                raise UnsafeURLError("host resolves to a non public address")
        return results


async def validate_url(url: Any, schemes: Iterable[str] = ("http", "https"), resolve: bool = True) -> SplitResult:
    """Full check for a URL that came from a caller: syntax, then DNS."""
    parts = check_url_syntax(url, schemes)
    host = parts.hostname
    try:
        ipaddress.ip_address(host)
        is_ip = True
    except ValueError:
        is_ip = False
    if resolve and not is_ip:
        try:
            await SafeResolver().resolve(host, parts.port or (443 if parts.scheme in ("https", "wss") else 80), socket.AF_UNSPEC)
        except UnsafeURLError:
            raise
        except OSError:
            raise UnsafeURLError("host does not resolve")
    return parts


# ---------------------------------------------------------------- headers

def validate_headers(headers: Any) -> Dict[str, str]:
    """Check caller supplied request headers. Raises ValueError with a message that is safe to show."""
    if headers in (None, {}):
        return {}
    if not isinstance(headers, dict) or len(headers) > 20:
        raise ValueError("headers must be an object with at most 20 entries")
    clean = {}
    for name, value in headers.items():
        if not isinstance(name, str) or not _HEADER_NAME.match(name) or name.lower() in FORBIDDEN_HEADERS:
            raise ValueError("header name is not allowed")
        if not isinstance(value, str) or len(value) > 1024 or any(ord(c) < 32 or ord(c) == 127 for c in value):
            raise ValueError("header value is invalid")
        clean[name] = value
    return clean


# ---------------------------------------------------------------- TLS

_default_ctx: Optional[ssl.SSLContext] = None


def default_ssl_context() -> ssl.SSLContext:
    """Verifying context with the certifi bundle."""
    global _default_ctx
    if _default_ctx is None:
        try:
            import certifi
            _default_ctx = ssl.create_default_context(cafile=certifi.where())
        except Exception:
            _default_ctx = ssl.create_default_context()
    return _default_ctx


def tls_context(ca_env: str = "", feed_name: str = "", verify: bool = True) -> ssl.SSLContext:
    """Return the TLS context for a request. Verification is on unless the operator opts out explicitly.

    * ca_env names an environment variable that holds a CA bundle path (MISP_CA_CERT). When set, that bundle is trusted.
    * verify=False is honoured only when LIVING_INTEL_ALLOW_INSECURE_TLS is true, and it logs a warning each time.
    """
    ca_cert = os.getenv(ca_env, "").strip() if ca_env else ""
    if ca_cert:
        return ssl.create_default_context(cafile=ca_cert)
    if not verify:
        if env_flag("LIVING_INTEL_ALLOW_INSECURE_TLS"):
            logger.warning("TLS verification is DISABLED for %s (LIVING_INTEL_ALLOW_INSECURE_TLS=true)", feed_name or "a feed")
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            return ctx
        logger.warning("Ignoring verify_ssl=False for %s, set %s to a CA bundle or LIVING_INTEL_ALLOW_INSECURE_TLS=true",
                       feed_name or "a feed", ca_env or "a CA bundle")
    return default_ssl_context()


# ---------------------------------------------------------------- HTTP client

def default_timeout(total: int = 60) -> aiohttp.ClientTimeout:
    return aiohttp.ClientTimeout(total=total, connect=10, sock_connect=10, sock_read=30)


def make_session(headers: Optional[Dict[str, str]] = None, total: int = 60, **kwargs) -> aiohttp.ClientSession:
    """ClientSession for outbound calls: SSRF safe resolver, timeouts, no proxy env, bounded header sizes."""
    connector = aiohttp.TCPConnector(resolver=SafeResolver(), ssl=default_ssl_context(), limit=50, limit_per_host=10)
    kwargs.setdefault("timeout", default_timeout(total))
    return aiohttp.ClientSession(headers=headers, connector=connector, trust_env=False, **kwargs)


def max_feed_bytes() -> int:
    return env_int("LIVING_INTEL_MAX_FEED_BYTES", DEFAULT_MAX_FEED_BYTES, 1024, 1024 * 1024 * 1024)


async def read_limited(response, max_bytes: int, truncate: bool = False) -> bytes:
    """Read a response body, raising ResponseTooLarge past max_bytes. Works with minimal fake responses in tests.

    With truncate=True the body is cut at max_bytes instead. Error pages use this, so a large
    403 page still reports its status code and does not hide it behind a size error.
    """
    declared = getattr(response, "content_length", None)
    if isinstance(declared, int) and declared > max_bytes and not truncate:
        raise ResponseTooLarge(f"response is larger than {max_bytes} bytes")
    content = getattr(response, "content", None)
    if content is not None and hasattr(content, "iter_chunked"):
        buf = bytearray()
        async for chunk in content.iter_chunked(65536):
            buf += chunk
            if len(buf) > max_bytes:
                if truncate:
                    return bytes(buf[:max_bytes])
                raise ResponseTooLarge(f"response is larger than {max_bytes} bytes")
        return bytes(buf)
    data = await response.read()
    if len(data) > max_bytes:
        if truncate:
            return data[:max_bytes]
        raise ResponseTooLarge(f"response is larger than {max_bytes} bytes")
    return data


async def json_limited(response, max_bytes: int = DEFAULT_MAX_JSON_BYTES) -> Any:
    """Parse a JSON response with a size cap. Falls back to response.json() for fake responses."""
    content = getattr(response, "content", None)
    if content is not None and hasattr(content, "iter_chunked"):
        return json.loads((await read_limited(response, max_bytes)).decode("utf-8"))
    return await response.json()


def gunzip_limited(data: bytes, max_out: int) -> bytes:
    """Inflate gzip data, failing when the result would exceed max_out bytes (zip bomb guard)."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = d.decompress(data, max_out + 1)
    except zlib.error as e:
        raise ValueError("data is not valid gzip") from e
    if len(out) > max_out or d.unconsumed_tail:
        raise ResponseTooLarge(f"decompressed data is larger than {max_out} bytes")
    return out


async def request_limited(session, method: str, url: str, *, max_bytes: Optional[int] = None,
                          headers: Optional[Dict[str, str]] = None, ssl_context=None,
                          json_body: Any = None, max_redirects: int = 3) -> Tuple[int, bytes]:
    """Send a request, follow redirects by hand with the URL policy applied to each hop, and
    return (status, body). The body is capped at max_bytes (non 2xx bodies at 4 KiB).

    Custom headers (API keys) are dropped when a redirect leaves the original origin, and a
    redirect from https to http is refused.
    """
    limit = max_bytes or max_feed_bytes()
    current = url
    origin = _origin(check_url_syntax(current))
    hdrs = dict(headers or {})
    body = json_body
    method = method.upper()
    for _ in range(max_redirects + 1):
        kwargs: Dict[str, Any] = {"headers": hdrs, "allow_redirects": False}
        if ssl_context is not None:
            kwargs["ssl"] = ssl_context
        if body is not None:
            kwargs["json"] = body
        async with session.request(method, current, **kwargs) as response:
            status = response.status
            if status in REDIRECT_STATUSES:
                location = None
                try:
                    location = response.headers.get("Location")
                except AttributeError:
                    pass
                if not location:
                    return status, b""
                nxt = urljoin(current, location)
                parts = check_url_syntax(nxt)
                if origin[0] == "https" and parts.scheme.lower() != "https":
                    raise UnsafeURLError("redirect from https to http refused")
                if _origin(parts) != origin:
                    hdrs = {k: v for k, v in hdrs.items() if k.lower() in ("accept", "user-agent")}
                    ssl_context = None
                    origin = _origin(parts)
                if status in (301, 302, 303) and method == "POST":
                    method, body = "GET", None
                current = nxt
                continue
            if status == 204:
                return status, b""
            if 200 <= status < 300:
                return status, await read_limited(response, limit)
            # Keep only the start of an error page, enough for the log, and still report the status
            data = await read_limited(response, min(limit, 4096), truncate=True)
            return status, data
    raise UnsafeURLError("too many redirects")


def _origin(parts: SplitResult) -> Tuple[str, str, int]:
    scheme = parts.scheme.lower()
    return scheme, (parts.hostname or "").lower(), parts.port or (443 if scheme == "https" else 80)


async def run_bounded(coro, seconds: float):
    """await coro with a deadline. Raises asyncio.TimeoutError."""
    return await asyncio.wait_for(coro, timeout=seconds)


def redact_url(url: Any) -> str:
    """URL safe to show to API callers or logs: no userinfo, query string masked."""
    try:
        parts = urlsplit(str(url))
        host = parts.hostname or ""
        if ":" in host:
            host = f"[{host}]"
        netloc = host + (f":{parts.port}" if parts.port else "")
        out = f"{parts.scheme}://{netloc}{parts.path}" if parts.scheme else str(url).split("?", 1)[0]
        return out + ("?[REDACTED]" if parts.query else "")
    except ValueError:
        return "[invalid url]"
