"""Request protection for the API, the web UI and the public demo.

It follows the OWASP API Security Top 10 (2023), mainly API2 broken authentication and
API4 unrestricted resource consumption. An edge service such as Cloudflare can sit in
front, but its free plan allows only one rate limiting rule, so the app enforces its own.

Layers, in the order a request meets them
* Size cap. A request whose declared body is too large is refused before it is read.
* Bot filter. API calls with no User-Agent are refused, and robots.txt asks crawlers to stay out.
* Lockout. A client with too many wrong API keys is blocked for a while, even with a right key.
* Rate limits. One budget per client for all API calls, and a smaller one for uploads.
* Headers. Every response carries security headers, and API responses are never cached.

Counters live in Redis when it is reachable, so every API process shares them, and in
memory otherwise. Client addresses come from the socket unless TRUST_PROXY_HEADERS is on.
"""
import asyncio
import hashlib
import ipaddress
import math
import os
import re
import time
from typing import Dict, Optional, Tuple

import structlog
from starlette.middleware.gzip import GZipMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, PlainTextResponse, Response
from starlette.types import ASGIApp, Receive, Scope, Send

logger = structlog.get_logger()

API_PREFIXES = ("/api/", "/scan", "/privacy")
SWEEP_AT = 50000
HARD_CAP = 200000
MAX_HEADER_IP_LEN = 100
HOST_PATTERN = re.compile(r"(\[[0-9A-Fa-f:.]+\]|[A-Za-z0-9._-]+)(:[0-9]{1,5})?")


def _int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _flag(name: str, default: bool) -> bool:
    return os.getenv(name, str(default)).strip().lower() in ("1", "true", "yes", "on")


class Limits:
    """Read at startup so tests and deployments can tune them through the environment."""

    def __init__(self):
        self.enabled = _flag("RATE_LIMIT_ENABLED", True)
        self.api_per_minute = _int("RATE_LIMIT_PER_MINUTE", 120)
        self.uploads_per_hour = _int("UPLOAD_LIMIT_PER_HOUR", 20)
        self.auth_failures = _int("AUTH_FAIL_LIMIT", 10)
        self.lockout_seconds = _int("AUTH_LOCKOUT_SECONDS", 900)
        self.trust_proxy = _flag("TRUST_PROXY_HEADERS", False)
        self.block_empty_agent = _flag("BLOCK_EMPTY_USER_AGENT", True)
        self.max_upload_bytes = (self._upload_mb() + 1) * 1024 * 1024
        self.max_body_bytes = 1024 * 1024
        self.hops = max(_int("TRUSTED_PROXY_HOPS", 1), 1)
        self.allowed_hosts = [h.strip().lower() for h in os.getenv("ALLOWED_HOSTS", "").split(",") if h.strip()]

    @staticmethod
    def _upload_mb() -> int:
        """MAX_UPLOAD_MB from the environment, else the app setting (which may come from .env)."""
        if os.getenv("MAX_UPLOAD_MB"):
            return _int("MAX_UPLOAD_MB", 200)
        try:
            from app.config import settings
            return int(settings.max_upload_mb)
        except Exception:
            return 200


class Counter:
    """Fixed window counters in Redis, with an in memory fallback."""

    def __init__(self, redis_url: Optional[str]):
        self._memory: Dict[str, Tuple[int, float]] = {}
        self._lock = asyncio.Lock()
        self._redis = None
        self._redis_down_until = 0.0
        self._last_sweep = 0.0
        if redis_url:
            try:
                import redis.asyncio as aioredis
                self._redis = aioredis.from_url(redis_url, socket_timeout=0.3, socket_connect_timeout=0.3)
            except Exception as exc:
                logger.warning("rate_limit_memory_only", error=str(exc))

    async def hit(self, key: str, window: int, amount: int = 1) -> Tuple[int, int]:
        """Add to a counter and return the new count and the seconds left in the window."""
        if self._redis is not None and time.monotonic() >= self._redis_down_until:
            try:
                pipe = self._redis.pipeline()
                pipe.incrby(key, amount)
                pipe.expire(key, window, nx=True)
                pipe.ttl(key)
                count, _, ttl = await pipe.execute()
                return int(count), max(int(ttl), 1)
            except Exception as exc:
                # Use memory for a minute, then try Redis again
                self._redis_down_until = time.monotonic() + 60
                logger.warning("rate_limit_redis_unavailable", error=str(exc))
        return await self._memory_hit(key, window, amount)

    async def peek(self, key: str) -> int:
        if self._redis is not None and time.monotonic() >= self._redis_down_until:
            try:
                value = await self._redis.get(key)
                return int(value or 0)
            except Exception:
                self._redis_down_until = time.monotonic() + 60
        count, reset = self._memory.get(key, (0, 0.0))
        return count if reset > time.monotonic() else 0

    async def _memory_hit(self, key: str, window: int, amount: int) -> Tuple[int, int]:
        async with self._lock:
            now = time.monotonic()
            count, reset = self._memory.get(key, (0, 0.0))
            if reset <= now:
                count, reset = 0, now + window
            count += amount
            self._memory[key] = (count, reset)
            if len(self._memory) > SWEEP_AT and now - self._last_sweep >= 1.0:
                # At most one sweep a second, so a flood cannot make every request walk the table
                self._last_sweep = now
                for k in [k for k, (_, r) in self._memory.items() if r <= now]:
                    self._memory.pop(k, None)
                if len(self._memory) > HARD_CAP:
                    # Still too big with live entries: drop the 10% closest to expiry
                    for k, _ in sorted(self._memory.items(), key=lambda kv: kv[1][1])[: HARD_CAP // 10]:
                        self._memory.pop(k, None)
            return count, max(int(math.ceil(reset - now)), 1)


def normalize_ip(text) -> Optional[str]:
    """Canonical counter key for an address, or None when it is not an IP.

    IPv4 mapped IPv6 (::ffff:1.2.3.4) counts as the IPv4 address. IPv6 is bucketed by its /64,
    because one host usually owns a whole /64 and could otherwise rotate addresses to dodge limits.
    Ports, brackets and zone ids are stripped.
    """
    text = str(text).strip()[:MAX_HEADER_IP_LEN]
    if text.startswith("["):
        end = text.find("]")
        if end == -1:
            return None
        text = text[1:end]
    elif text.count(":") == 1:
        text = text.split(":", 1)[0]
    text = text.split("%", 1)[0]
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return None
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network((ip, 64), strict=False))
    return str(ip)


def client_ip(scope: Scope, trust_proxy: bool) -> str:
    """The client address. Proxy headers count only when the deployment says a proxy sets them.

    A proxy header that is not a valid IP is ignored, so junk values cannot be rotated to get fresh counters.
    """
    client = scope.get("client")
    peer_raw = str(client[0])[:MAX_HEADER_IP_LEN] if client and client[0] else "unknown"
    peer = normalize_ip(peer_raw) or peer_raw
    if not trust_proxy:
        return peer
    headers = {}
    for k, v in scope.get("headers") or []:
        name, value = k.decode("latin-1").lower(), v.decode("latin-1")
        if name == "x-forwarded-for" and name in headers:
            # Repeated headers mean the same as one comma joined header
            headers[name] += "," + value
        else:
            headers.setdefault(name, value)
    for name in ("cf-connecting-ip", "true-client-ip"):
        if headers.get(name):
            ip = normalize_ip(headers[name])
            return ip or peer
    forwarded = headers.get("x-forwarded-for")
    if forwarded:
        # A client can put anything at the start of this header. Each trusted proxy appends the
        # address it saw, so the entry TRUSTED_PROXY_HOPS from the right is the real client.
        parts = [p.strip() for p in forwarded[:4096].split(",") if p.strip()]
        hops = max(_int("TRUSTED_PROXY_HOPS", 1), 1)
        if parts:
            pick = parts[-hops] if len(parts) >= hops else parts[0]
            return normalize_ip(pick) or peer
    return peer


def _key_id(api_key: str) -> str:
    """A short hash, so a counter name never holds the API key itself."""
    return hashlib.sha256(api_key.encode()).hexdigest()[:16]


SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Cross-Origin-Resource-Policy": "same-origin",
    # A private tool, so search engines should not index it
    "X-Robots-Tag": "noindex, nofollow",
}
# JSON responses never need to load anything
API_HEADERS = {"Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'"}


class ProtectionMiddleware:
    def __init__(self, app: ASGIApp, redis_url: Optional[str] = None):
        self.app = app
        self.limits = Limits()
        self.counter = Counter(redis_url)

    async def __call__(self, scope: Scope, receive: Receive, send: Send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        request = Request(scope)
        path = request.url.path
        is_api = path.startswith(API_PREFIXES)
        limits = self.limits
        ip = client_ip(scope, limits.trust_proxy)
        https = request.url.scheme == "https" or (
            limits.trust_proxy and request.headers.get("x-forwarded-proto", "").lower() == "https")

        if path == "/robots.txt":
            await self._finish(PlainTextResponse("User-agent: *\nDisallow: /\n"), scope, receive, send, https, False)
            return

        refusal = await self._check(request, path, is_api, ip)
        if refusal is not None:
            await self._finish(refusal, scope, receive, send, https, is_api)
            return

        status_holder = {}
        # The declared length is only a claim. Count the bytes that really arrive, so a chunked
        # body or a lying Content-Length cannot get past the cap and fill the disk.
        cap = limits.max_upload_bytes if path == "/scan/upload" else limits.max_body_bytes
        body = {"seen": 0, "aborted": False, "started": False}

        async def receive_wrapper():
            if body["aborted"]:
                return {"type": "http.disconnect"}
            message = await receive()
            if message["type"] == "http.request":
                body["seen"] += len(message.get("body") or b"")
                if body["seen"] > cap:
                    body["aborted"] = True
                    if not body["started"]:
                        body["started"] = True
                        await self._finish(JSONResponse({"detail": "Request body is too large"}, status_code=413),
                                           scope, receive, send, https, is_api)
                    return {"type": "http.disconnect"}
            return message

        async def send_wrapper(message):
            if body["aborted"]:
                return  # our 413 already went out
            if message["type"] == "http.response.start":
                body["started"] = True
                status_holder["status"] = message["status"]
                headers = list(message.get("headers") or [])
                present = {k.decode("latin-1").lower() for k, _ in headers}
                for name, value in self._headers(https, is_api).items():
                    if name.lower() not in present:
                        headers.append((name.encode("latin-1"), value.encode("latin-1")))
                message["headers"] = headers
            await send(message)

        try:
            await self.app(scope, receive_wrapper, send_wrapper)
        except Exception:
            if not body["aborted"]:
                raise
            # The app failed on the disconnect we simulated. The client already has its 413.

        # Count wrong API keys after the fact, so the lockout follows real failures only
        if is_api and limits.enabled and status_holder.get("status") == 401:
            count, _ = await self.counter.hit(f"rl:authfail:{ip}", limits.lockout_seconds)
            if count == limits.auth_failures:
                logger.warning("auth_lockout", client=ip, seconds=limits.lockout_seconds)

    async def _check(self, request: Request, path: str, is_api: bool, ip: str) -> Optional[Response]:
        limits = self.limits
        host = request.headers.get("host")
        if host is not None and not self._host_ok(host):
            return JSONResponse({"detail": "Invalid host"}, status_code=400)
        length = request.headers.get("content-length")
        # isdecimal, not isdigit: "²" passes isdigit and then crashes int()
        if length and length.isascii() and length.isdecimal():
            cap = limits.max_upload_bytes if path == "/scan/upload" else limits.max_body_bytes
            if int(length) > cap:
                return JSONResponse({"detail": "Request body is too large"}, status_code=413)

        if not is_api:
            return None
        if limits.block_empty_agent and not request.headers.get("user-agent", "").strip():
            return JSONResponse({"detail": "A User-Agent header is required"}, status_code=403)
        if not limits.enabled:
            return None

        if await self.counter.peek(f"rl:authfail:{ip}") >= limits.auth_failures:
            return self._too_many("Too many wrong API keys, try again later", limits.lockout_seconds)

        count, retry = await self.counter.hit(f"rl:api:{ip}", 60)
        if count > limits.api_per_minute:
            return self._too_many("Too many requests", retry)

        if path == "/scan/upload" and request.method == "POST":
            who = _key_id(request.headers.get("x-api-key", "")) + ":" + ip
            count, retry = await self.counter.hit(f"rl:upload:{who}", 3600)
            if count > limits.uploads_per_hour:
                return self._too_many("Upload limit reached, try again later", retry)
        return None

    def _host_ok(self, host: str) -> bool:
        """The Host header must be a plain host name or address. Optionally it must be on ALLOWED_HOSTS."""
        if len(host) > 255 or not HOST_PATTERN.fullmatch(host):
            return False
        allowed = self.limits.allowed_hosts
        if not allowed:
            return True
        name = host.lower()
        name = name[: name.index("]") + 1] if name.startswith("[") else name.split(":", 1)[0]
        return any(name == a or (a.startswith("*.") and name.endswith(a[1:])) for a in allowed)

    @staticmethod
    def _too_many(detail: str, retry: int) -> Response:
        return JSONResponse({"detail": detail}, status_code=429, headers={"Retry-After": str(retry)})

    @staticmethod
    def _headers(https: bool, is_api: bool) -> Dict[str, str]:
        headers = dict(SECURITY_HEADERS)
        if https:
            headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
        if is_api:
            headers["Cache-Control"] = "no-store"
            headers.update(API_HEADERS)
        return headers

    async def _finish(self, response: Response, scope, receive, send, https: bool, is_api: bool):
        for name, value in self._headers(https, is_api).items():
            response.headers.setdefault(name, value)
        await response(scope, receive, send)


def install(app, redis_url: Optional[str] = None) -> None:
    """Add compression and protection to a FastAPI or Starlette app.

    Compression runs inside protection, so refused requests cost almost nothing and
    large files such as the 3D scene leave the server compressed.
    """
    app.add_middleware(GZipMiddleware, minimum_size=1024, compresslevel=6)
    app.add_middleware(ProtectionMiddleware, redis_url=redis_url)
