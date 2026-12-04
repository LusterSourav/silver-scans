"""
REST API for Living Threat Intelligence Platform
Exposes threat intelligence queries, feed management, and enrichment

Security model
* Every route except GET /api/v1/health needs the X-API-Key header (LIVING_INTEL_API_KEY). The key
  is compared in constant time. Without a configured key the service answers 503 unless
  ALLOW_OPEN_DEV=true.
* Request bodies are capped (LIVING_INTEL_MAX_BODY_BYTES, default 1 MiB). All input is validated
  here before it reaches feeds, plugins or SQL. URLs that callers supply must pass the SSRF policy
  in security.py.
* Error responses never carry exception text from libraries, only messages written in this module.
"""
import hashlib
import hmac
import logging
import os
import time
import uuid
from typing import Any, Dict, Optional
from datetime import datetime
import json
from dataclasses import asdict

from aiohttp import web
import aiohttp_cors

from . import ioc
from .auto_updater import DATA_COMPONENTS, api_updates_enabled
from .log_redact import redact_exception
from .security import (
    UnsafeURLError, env_flag, env_int, redact_url, valid_name, validate_headers, validate_url,
)

logger = logging.getLogger(__name__)


def _dumps(data) -> str:
    """JSON encoder that writes datetimes as ISO strings"""
    return json.dumps(data, default=lambda o: o.isoformat() if hasattr(o, "isoformat") else str(o))


def _json(data, status: int = 200) -> web.Response:
    return web.json_response(data, status=status, dumps=_dumps)


DEFAULT_CORS_ORIGINS = "http://127.0.0.1:8000,http://localhost:8000"
AUTH_EXEMPT_PATHS = {"/api/v1/health"}
DEFAULT_MAX_BODY = 1024 * 1024
MAX_FEEDS = 200
FEED_TYPES = {"json", "json_gz", "csv", "txt", "stix", "misp", "opencti", "taxii", "rss"}
LIVE_PARSERS = {"auto", "json", "csv", "txt", "text", "misp", "opencti"}
EXPORT_MAX = 5000
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Cache-Control": "no-store",
    "Permissions-Policy": "geolocation=(), microphone=(), camera=()",
    "Server": "living-intel",
}


class ApiError(Exception):
    """An error with an HTTP status and a message that is safe to show callers."""

    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def _cors_origins() -> list:
    raw = os.getenv("LIVING_INTEL_CORS_ORIGINS", DEFAULT_CORS_ORIGINS)
    return [o.strip() for o in raw.split(",") if o.strip() and o.strip() != "*"]


def _open_dev() -> bool:
    return os.getenv("ALLOW_OPEN_DEV", "").strip().lower() in ("1", "true", "yes")


def _digest(value: str) -> bytes:
    return hashlib.sha256(value.encode("utf-8", "surrogateescape")).digest()


def _key_matches(request: web.Request) -> bool:
    expected = os.getenv("LIVING_INTEL_API_KEY", "").strip()
    if not expected:
        return False
    supplied = request.headers.get("X-API-Key", "")
    # Compare fixed length digests in constant time, whatever the length or encoding of the input
    return hmac.compare_digest(_digest(supplied), _digest(expected))


def _authenticated(request: web.Request) -> bool:
    if _key_matches(request):
        return True
    return not os.getenv("LIVING_INTEL_API_KEY", "").strip() and _open_dev()


@web.middleware
async def security_headers_middleware(request: web.Request, handler):
    """Add security headers to every response, including errors and 401s."""
    try:
        response = await handler(request)
    except web.HTTPException as exc:
        for name, value in SECURITY_HEADERS.items():
            exc.headers[name] = value
        raise
    for name, value in SECURITY_HEADERS.items():
        response.headers[name] = value
    return response


@web.middleware
async def error_middleware(request: web.Request, handler):
    """Turn failures into JSON. Details go to the (redacted) log, not to the caller."""
    try:
        return await handler(request)
    except web.HTTPException as exc:
        if exc.status == 413:
            return _json({"error": "request body too large"}, 413)
        if exc.status >= 400 and not exc.text:
            return _json({"error": exc.reason or "error"}, exc.status)
        raise
    except ApiError as exc:
        return _json({"error": exc.message}, exc.status)
    except UnsafeURLError as exc:
        return _json({"error": f"URL rejected: {exc}"}, 400)
    except (ValueError, KeyError, TypeError) as exc:
        # Validation helpers raise ValueError with their own text. KeyError and TypeError mean a missing or mistyped field.
        message = str(exc) if isinstance(exc, ValueError) else "missing or invalid field"
        return _json({"error": message[:300]}, 400)
    except Exception as exc:
        # asyncio.CancelledError is a BaseException, so it is not caught here
        logger.error("Unhandled error on %s %s: %s", request.method, request.path, redact_exception(exc))
        return _json({"error": "internal error"}, 500)


@web.middleware
async def api_key_middleware(request: web.Request, handler):
    """Require X-API-Key on every route except health and CORS preflight.

    The key is read from LIVING_INTEL_API_KEY on each request. With no key
    configured the service fails closed unless ALLOW_OPEN_DEV=true.
    """
    if request.method == "OPTIONS" or request.path in AUTH_EXEMPT_PATHS:
        return await handler(request)
    expected = os.getenv("LIVING_INTEL_API_KEY", "").strip()
    if not expected:
        if _open_dev():
            return await handler(request)
        return web.json_response({"error": "API authentication is not configured"}, status=503)
    if not _key_matches(request):
        return web.json_response({"error": "Invalid or missing API key"}, status=401,
                                 headers={"WWW-Authenticate": 'ApiKey realm="living-intel"'})
    return await handler(request)


def create_app(platform) -> web.Application:
    """Create aiohttp application with Living Intel API routes"""
    max_body = env_int("LIVING_INTEL_MAX_BODY_BYTES", DEFAULT_MAX_BODY, 1024, 64 * 1024 * 1024)
    app = web.Application(
        middlewares=[security_headers_middleware, error_middleware, api_key_middleware],
        client_max_size=max_body,
    )
    if not os.getenv("LIVING_INTEL_API_KEY", "").strip():
        logger.warning("LIVING_INTEL_API_KEY is not set, protected routes %s",
                       "are open (ALLOW_OPEN_DEV)" if _open_dev() else "will return 503")

    # CORS limited to configured origins, no wildcard, no credentials
    cors = aiohttp_cors.setup(app, defaults={
        origin: aiohttp_cors.ResourceOptions(
            allow_credentials=False,
            expose_headers=(),
            allow_headers=("Content-Type", "X-API-Key"),
            allow_methods=("GET", "POST", "PUT", "DELETE", "OPTIONS"),
            max_age=600,
        )
        for origin in _cors_origins()
    })

    # Store platform reference
    app["platform"] = platform
    
    # Routes
    routes = [
        web.get("/api/v1/health", health),
        web.get("/api/v1/metrics", metrics),
        
        # Threat Intelligence queries
        web.post("/api/v1/threat-intel/query", query_threat_intel),
        web.get("/api/v1/threat-intel/search/{ioc_type}/{value}", search_iocs),
        web.get("/api/v1/threat-intel/stats", threat_intel_stats),
        
        # Feed management
        web.get("/api/v1/feeds", list_feeds),
        web.get("/api/v1/feeds/{name}", get_feed),
        web.post("/api/v1/feeds", create_feed),
        web.put("/api/v1/feeds/{name}", update_feed),
        web.delete("/api/v1/feeds/{name}", delete_feed),
        web.post("/api/v1/feeds/{name}/enable", enable_feed),
        web.post("/api/v1/feeds/{name}/disable", disable_feed),
        web.post("/api/v1/feeds/{name}/refresh", refresh_feed),
        
        # Live feeds
        web.get("/api/v1/live-feeds", list_live_feeds),
        # The fixed path comes before {name}, or "metrics" would be read as a feed name
        web.get("/api/v1/live-feeds/metrics", live_feed_metrics),
        web.get("/api/v1/live-feeds/{name}", get_live_feed),
        web.post("/api/v1/live-feeds", create_live_feed),
        web.delete("/api/v1/live-feeds/{name}", delete_live_feed),
        
        # Enrichment
        web.post("/api/v1/enrich", enrich_ioc),
        web.get("/api/v1/enrich/plugins", list_enrichment_plugins),
        web.post("/api/v1/enrich/bulk", bulk_enrich),
        
        # Auto updater
        web.get("/api/v1/updates", check_updates),
        web.post("/api/v1/updates/{component}", apply_update),
        web.get("/api/v1/updates/status", update_status),
        
        # Plugins
        web.get("/api/v1/plugins", list_plugins),
        web.get("/api/v1/plugins/{name}", get_plugin),
        web.post("/api/v1/plugins/{name}/enable", enable_plugin),
        web.post("/api/v1/plugins/{name}/disable", disable_plugin),
        web.post("/api/v1/plugins/{name}/reload", reload_plugin),
        
        # Threat hunting
        web.post("/api/v1/hunt", threat_hunt),
        
        # Export
        web.get("/api/v1/export/stix", export_stix),
        web.get("/api/v1/export/misp", export_misp),
        web.get("/api/v1/export/csv", export_csv),
    ]
    
    for route in routes:
        cors.add(app.router.add_route(route.method, route.path, route.handler))
    
    return app


# ---------------------------------------------------------------- request helpers

async def _body(request: web.Request) -> Dict:
    """Parse a JSON object body. The size limit is enforced by the application (client_max_size)."""
    try:
        data = await request.json()
    except (ValueError, RecursionError):
        raise ApiError(400, "body must be valid JSON")
    if not isinstance(data, dict):
        raise ApiError(400, "body must be a JSON object")
    return data


def _name(request: web.Request, key: str = "name") -> str:
    value = request.match_info[key]
    if not valid_name(value):
        raise ApiError(400, "invalid name")
    return value


def _need(platform, attr: str):
    """A component that exists only after startup finished. 503 while it is missing."""
    component = getattr(platform, attr, None)
    if component is None:
        raise ApiError(503, "platform is still starting")
    return component


def _int_query(request: web.Request, name: str, default: int, low: int, high: int) -> int:
    raw = request.query.get(name)
    if raw is None:
        return default
    try:
        return max(low, min(high, int(raw)))
    except ValueError:
        raise ApiError(400, f"{name} must be an integer")


# Health and Metrics
async def health(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    start_time = platform.metrics.get("start_time")
    if isinstance(start_time, float):
        uptime = time.time() - start_time
    else:
        uptime = (datetime.now() - (start_time or datetime.now())).total_seconds()
    
    state = getattr(platform, "startup_state", "ready" if platform.running else "starting")
    if state == "ready" and not platform.running:
        status = "stopped"
    else:
        status = "healthy" if state == "ready" else state
    if not _authenticated(request):
        # Unauthenticated callers (Docker health checks) learn only the state
        body = {"status": status, "timestamp": datetime.now().isoformat()}
        return web.json_response(body, status=503 if state == "failed" else 200)

    live_feed_manager = platform.live_feed_manager
    plugin_manager = platform.plugin_manager
    health_data = {
        "status": status,
        "timestamp": datetime.now().isoformat(),
        "database": "connected" if platform.db_pool else "disconnected",
        "redis": "connected" if platform.redis else "disconnected",
        "feeds": len([f for f in platform.feed_sources.values() if f.enabled]),
        "live_feeds": len([f for f in live_feed_manager.feed_sources.values() if f.enabled]) if live_feed_manager else 0,
        "plugins": len(plugin_manager.plugins) if plugin_manager else 0,
        "uptime_seconds": uptime
    }
    if state == "failed":
        health_data["error"] = platform.startup_error or "Startup failed"
        return web.json_response(health_data, status=503)
    return web.json_response(health_data)


async def metrics(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    return _json(platform.get_metrics())


# Threat Intelligence Queries
async def query_threat_intel(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    query = await _body(request)
    results = await platform.query_threat_intel(query)
    return _json({"results": results, "count": len(results)})


async def search_iocs(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    ioc_type = request.match_info["ioc_type"]
    value = request.match_info["value"]
    results = await platform.search_iocs(ioc_type, value)
    return _json({"results": results, "count": len(results)})


async def threat_intel_stats(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    if not platform.db_pool:
        return web.json_response({"error": "Database not configured"}, status=503)
    
    async with platform.db_pool.acquire() as conn:
        total = await conn.fetchval("SELECT COUNT(*) FROM threat_intel")
        by_type = await conn.fetch("SELECT type, COUNT(*) as count FROM threat_intel GROUP BY type")
        by_source = await conn.fetch("SELECT source, COUNT(*) as count FROM threat_intel GROUP BY source ORDER BY count DESC LIMIT 20")
        by_severity = await conn.fetch("SELECT severity, COUNT(*) as count FROM threat_intel GROUP BY severity")
        recent = await conn.fetchval("SELECT COUNT(*) FROM threat_intel WHERE last_seen > NOW() - INTERVAL '24 hours'")
    
    return _json({
        "total": total,
        "recent_24h": recent,
        "by_type": [dict(row) for row in by_type],
        "by_source": [dict(row) for row in by_source],
        "by_severity": [dict(row) for row in by_severity]
    })


# Feed field validation shared by create and update

def _check_placeholders(label: str, value: Any) -> None:
    """Reject ${VAR} references unless the operator allowed them for API created feeds."""
    text = json.dumps(value) if not isinstance(value, str) else value
    if "${" in text and not env_flag("LIVING_INTEL_ALLOW_API_ENV_AUTH", False):
        raise ApiError(400, f"{label} may not contain ${{VAR}} placeholders")


def _text(value: Any, label: str, max_len: int = 2048) -> str:
    if not isinstance(value, str) or not value.strip() or len(value) > max_len or ioc.has_control_chars(value):
        raise ApiError(400, f"{label} must be a non empty string of at most {max_len} characters")
    return value.strip()


def _clean_auth(auth: Any) -> Dict[str, str]:
    if auth in (None, {}):
        return {}
    if not isinstance(auth, dict) or len(auth) > 10:
        raise ApiError(400, "auth must be an object with at most 10 entries")
    clean = {}
    for key, value in auth.items():
        if not isinstance(key, str) or not valid_name(key) or not isinstance(value, str) or len(value) > 2048 or ioc.has_control_chars(value):
            raise ApiError(400, "auth entries must be short strings")
        _check_placeholders("auth", value)
        clean[key] = value
    return clean


def _clean_filters(filters: Any) -> Dict:
    if filters in (None, {}):
        return {}
    if not isinstance(filters, dict) or len(json.dumps(filters, default=str)) > 8192:
        raise ApiError(400, "filters must be a small JSON object")
    return filters


def _clean_tags(tags: Any) -> list:
    if tags in (None, []):
        return []
    if not isinstance(tags, list) or len(tags) > ioc.MAX_TAGS:
        raise ApiError(400, "tags must be a list of short strings")
    return ioc.clean_tags(tags)


def _clean_interval(value: Any, low: int, high: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or not (low <= value <= high):
        raise ApiError(400, f"interval must be an integer between {low} and {high} seconds")
    return value


def _clean_tlp(value: Any) -> str:
    tlp = str(value or "WHITE").upper()
    if tlp not in ioc.VALID_TLP:
        raise ApiError(400, "invalid tlp")
    return tlp


async def _checked_url(value: Any, schemes=("http", "https")) -> str:
    url = _text(value, "url", 2048)
    _check_placeholders("url", url)
    await validate_url(url, schemes)
    return url


# Feed Management
async def list_feeds(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    return _json(platform.get_feed_status())


async def get_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    feed = platform.feed_sources.get(name)
    if not feed:
        return web.json_response({"error": "Feed not found"}, status=404)
    return _json({
        "name": feed.name,
        "url": redact_url(feed.url),
        "type": feed.type,
        "parser": feed.parser,
        "enabled": feed.enabled,
        "interval": feed.interval,
        "tags": feed.tags,
        "last_update": feed.last_update.isoformat() if feed.last_update else None,
        "error_count": feed.error_count
    })


async def _feed_values(platform, data: Dict, current=None) -> Dict:
    """Validate the editable feed fields. Fields missing from data keep their current value."""
    def pick(key, default):
        if key in data:
            return data[key]
        return getattr(current, key) if current is not None else default

    values: Dict[str, Any] = {}
    values["url"] = await _checked_url(data["url"]) if "url" in data else current.url
    ftype = str(pick("type", "json")).lower()
    if ftype not in FEED_TYPES:
        raise ApiError(400, "type must be one of: " + ", ".join(sorted(FEED_TYPES)))
    values["type"] = ftype
    parser = pick("parser", "auto")
    parsers = getattr(getattr(platform, "feed_manager", None), "parsers", None)
    if not isinstance(parser, str) or (parser != "auto" and parsers is not None and parser not in parsers):
        raise ApiError(400, "unknown parser")
    values["parser"] = parser
    values["auth"] = _clean_auth(pick("auth", {}))
    try:
        values["headers"] = validate_headers(pick("headers", {}))
    except ValueError as e:
        raise ApiError(400, str(e))
    enabled = pick("enabled", True)
    if not isinstance(enabled, bool):
        raise ApiError(400, "enabled must be true or false")
    values["enabled"] = enabled
    values["interval"] = _clean_interval(pick("interval", 3600), 60, 7 * 86400)
    values["tlp"] = _clean_tlp(pick("tlp", "WHITE"))
    values["tags"] = _clean_tags(pick("tags", []))
    values["filters"] = _clean_filters(pick("filters", {}))
    return values


async def _save_feed(platform, feed, insert: bool):
    if not platform.db_pool:
        return
    async with platform.db_pool.acquire() as conn:
        args = (feed.url, feed.type, json.dumps(feed.auth), json.dumps(feed.headers), feed.parser,
                feed.enabled, feed.interval, feed.tlp, feed.tags, json.dumps(feed.filters))
        if insert:
            await conn.execute("""
                INSERT INTO feed_sources (name, url, type, auth, headers, parser, enabled, interval, tlp, tags, filters)
                VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
                ON CONFLICT (name) DO UPDATE SET
                    url = EXCLUDED.url,
                    type = EXCLUDED.type,
                    auth = EXCLUDED.auth,
                    headers = EXCLUDED.headers,
                    parser = EXCLUDED.parser,
                    enabled = EXCLUDED.enabled,
                    interval = EXCLUDED.interval,
                    tlp = EXCLUDED.tlp,
                    tags = EXCLUDED.tags,
                    filters = EXCLUDED.filters,
                    updated_at = NOW()
            """, feed.name, *args)
        else:
            await conn.execute("""
                UPDATE feed_sources SET
                    url = $1, type = $2, auth = $3, headers = $4, parser = $5,
                    enabled = $6, interval = $7, tlp = $8, tags = $9, filters = $10,
                    updated_at = NOW()
                WHERE name = $11
            """, *args, feed.name)


async def create_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    data = await _body(request)
    from .platform import FeedSource
    name = data.get("name")
    if not valid_name(name):
        raise ApiError(400, "name must be 1 to 64 letters, digits, dot, dash or underscore")
    if name not in platform.feed_sources and len(platform.feed_sources) >= MAX_FEEDS:
        raise ApiError(409, f"feed limit reached ({MAX_FEEDS})")
    if "url" not in data:
        raise ApiError(400, "url is required")
    values = await _feed_values(platform, data)
    feed = FeedSource(name=name, **values)
    old = platform.feed_sources.get(name)
    manager = getattr(platform, "feed_manager", None)
    if manager and old is not None:
        manager.stop_feed(name)
    platform.feed_sources[name] = feed
    await _save_feed(platform, feed, insert=True)
    if manager and feed.enabled and platform.running:
        manager.start_feed(name)
    return _json({"status": "created", "feed": feed.name})


async def update_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    feed = platform.feed_sources.get(name)
    if not feed:
        return web.json_response({"error": "Feed not found"}, status=404)
    data = await _body(request)
    allowed = {"url", "type", "parser", "auth", "headers", "enabled", "interval", "tlp", "tags", "filters"}
    unknown = set(data) - allowed
    if unknown:
        raise ApiError(400, "fields cannot be changed: " + ", ".join(sorted(str(k)[:32] for k in unknown)))
    values = await _feed_values(platform, data, current=feed)
    for key, value in values.items():
        setattr(feed, key, value)
    if "auth" in data:
        feed._raw_auth = {}
    if "url" in data or "auth" in data:
        feed.last_hash = ""
    await _save_feed(platform, feed, insert=False)
    manager = getattr(platform, "feed_manager", None)
    if manager:
        if feed.enabled and platform.running:
            manager.start_feed(name)
        elif not feed.enabled:
            manager.stop_feed(name)
    return _json({"status": "updated", "feed": name})


async def delete_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    if name not in platform.feed_sources:
        return web.json_response({"error": "Feed not found"}, status=404)
    
    manager = getattr(platform, "feed_manager", None)
    if manager:
        manager.stop_feed(name)
    del platform.feed_sources[name]
    
    if platform.db_pool:
        async with platform.db_pool.acquire() as conn:
            await conn.execute("DELETE FROM feed_sources WHERE name = $1", name)
    
    return _json({"status": "deleted", "feed": name})


async def enable_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    feed = platform.feed_sources.get(name)
    if not feed:
        return web.json_response({"error": "Feed not found"}, status=404)
    
    feed.enabled = True
    manager = getattr(platform, "feed_manager", None)
    if manager and platform.running:
        manager.start_feed(name)
    return _json({"status": "enabled", "feed": name})


async def disable_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    feed = platform.feed_sources.get(name)
    if not feed:
        return web.json_response({"error": "Feed not found"}, status=404)
    
    feed.enabled = False
    manager = getattr(platform, "feed_manager", None)
    if manager:
        manager.stop_feed(name)
    return _json({"status": "disabled", "feed": name})


async def refresh_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    feed = platform.feed_sources.get(name)
    if not feed:
        return web.json_response({"error": "Feed not found"}, status=404)
    manager = _need(platform, "feed_manager")
    try:
        await manager._process_feed(feed)
    except Exception as e:
        # _process_feed has logged the redacted reason
        logger.error("Refresh of feed %s failed: %s", name, redact_exception(e))
        return _json({"error": "feed refresh failed, see the service log"}, 502)
    return _json({"status": "refreshed", "feed": name})


# Live Feeds
async def list_live_feeds(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    return _json(platform.get_live_feed_status())


async def get_live_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    feed = platform.live_feed_manager.feed_sources.get(name)
    if not feed:
        return web.json_response({"error": "Live feed not found"}, status=404)
    
    return _json({
        "name": feed.name,
        "url": redact_url(feed.url),
        "protocol": feed.protocol.value,
        "enabled": feed.enabled,
        "interval": feed.interval,
        "tags": feed.tags,
        "connection_state": feed.connection_state,
        "last_update": feed.last_update.isoformat() if feed.last_update else None,
        "error_count": feed.error_count,
        "last_event_id": feed.last_event_id
    })


async def live_feed_metrics(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    return _json(platform.get_live_feed_metrics())


async def create_live_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    data = await _body(request)
    from .live_feeds import LiveFeedSource, FeedProtocol
    name = data.get("name")
    if not valid_name(name):
        raise ApiError(400, "name must be 1 to 64 letters, digits, dot, dash or underscore")
    try:
        protocol = FeedProtocol(data.get("protocol", "http_poll"))
    except ValueError:
        raise ApiError(400, "unknown protocol")
    if protocol == FeedProtocol.MQTT:
        raise ApiError(400, "mqtt feeds are not supported")
    schemes = ("ws", "wss") if protocol == FeedProtocol.WEBSOCKET else ("http", "https")
    url = await _checked_url(data.get("url"), schemes)
    parser = data.get("parser", "auto")
    if parser not in LIVE_PARSERS:
        raise ApiError(400, "parser must be one of: " + ", ".join(sorted(LIVE_PARSERS)))
    enabled = data.get("enabled", True)
    if not isinstance(enabled, bool):
        raise ApiError(400, "enabled must be true or false")
    try:
        headers = validate_headers(data.get("headers", {}))
    except ValueError as e:
        raise ApiError(400, str(e))
    feed = LiveFeedSource(
        name=name,
        url=url,
        protocol=protocol,
        auth=_clean_auth(data.get("auth", {})),
        headers=headers,
        parser=parser,
        enabled=enabled,
        interval=_clean_interval(data.get("interval", 60), 15, 86400),
        tlp=_clean_tlp(data.get("tlp", "WHITE")),
        tags=_clean_tags(data.get("tags", [])),
        filters=_clean_filters(data.get("filters", {}))
    )
    await platform.add_live_feed(feed)
    return _json({"status": "created", "feed": feed.name})


async def delete_live_feed(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    await platform.remove_live_feed(name)
    return _json({"status": "deleted", "feed": name})


# Enrichment
def _enrichment_item(prefix: str, ioc_type: str, value: str, tag: str):
    from .platform import ThreatIntelItem
    now = datetime.now()
    return ThreatIntelItem(
        id=f"{prefix}:{ioc_type}:{value}"[:256],
        type=ioc_type,
        value=value,
        confidence=0.5,
        severity="UNKNOWN",
        source="api",
        first_seen=now,
        last_seen=now,
        tags=[tag],
        context={},
        tlp="WHITE"
    )


async def enrich_ioc(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    data = await _body(request)
    normalized = ioc.normalize_ioc(data.get("type"), data.get("value"))
    if normalized is None:
        raise ApiError(400, "type and a well formed value are required")
    item = _enrichment_item("api", *normalized, "api_enrichment")
    item = await _need(platform, "plugin_manager").enrich_item(item)
    return _json({"type": item.type, "value": item.value, "context": item.context})


async def list_enrichment_plugins(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    return _json({"plugins": platform.get_enrichment_plugins()})


async def bulk_enrich(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    data = await _body(request)
    iocs = data.get("iocs", [])
    limit = env_int("LIVING_INTEL_MAX_BULK_ENRICH", 50, 1, 500)
    if not isinstance(iocs, list):
        raise ApiError(400, "iocs must be a list")
    if len(iocs) > limit:
        raise ApiError(413, f"at most {limit} indicators per request")
    manager = _need(platform, "plugin_manager")

    deadline = time.monotonic() + env_int("LIVING_INTEL_BULK_ENRICH_SECONDS", 120, 5, 900)
    results, skipped, truncated = [], 0, False
    for entry in iocs:
        normalized = ioc.normalize_ioc(entry.get("type"), entry.get("value")) if isinstance(entry, dict) else None
        if normalized is None:
            skipped += 1
            continue
        if time.monotonic() > deadline:
            truncated = True
            break
        item = await manager.enrich_item(_enrichment_item("bulk", *normalized, "bulk_enrichment"))
        results.append({"type": item.type, "value": item.value, "context": item.context})
    
    return _json({"results": results, "count": len(results), "skipped": skipped, "truncated": truncated})


# Auto updater
async def check_updates(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    updates = await _need(platform, "auto_updater").check_all_updates()
    return _json({"updates": updates})


async def apply_update(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    component = request.match_info["component"]
    if not valid_name(component):
        raise ApiError(400, "invalid component")
    if not api_updates_enabled():
        raise ApiError(403, "API driven updates are disabled. Set LIVING_INTEL_ALLOW_API_UPDATES=true to allow data updates.")
    if component not in DATA_COMPONENTS:
        raise ApiError(400, "only data components can be updated: " + ", ".join(DATA_COMPONENTS))
    force = request.query.get("force", "false").lower() == "true"
    
    success = await _need(platform, "auto_updater").apply_update(component, force)
    return _json({"component": component, "success": success})


async def update_status(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    return _json(_need(platform, "auto_updater").get_update_status())


# Plugins
async def list_plugins(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    plugins = platform.plugin_manager.list_plugins()
    return web.json_response({"plugins": [asdict(p) for p in plugins]}, dumps=_dumps)


async def get_plugin(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    plugin_info = platform.plugin_manager.get_plugin_info(name)
    if not plugin_info:
        return web.json_response({"error": "Plugin not found"}, status=404)
    return web.json_response(asdict(plugin_info), dumps=_dumps)


async def enable_plugin(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    success = platform.plugin_manager.enable_plugin(name)
    if not success:
        return web.json_response({"error": "Plugin not found"}, status=404)
    return _json({"status": "enabled", "plugin": name})


async def disable_plugin(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    success = platform.plugin_manager.disable_plugin(name)
    if not success:
        return web.json_response({"error": "Plugin not found"}, status=404)
    return _json({"status": "disabled", "plugin": name})


async def reload_plugin(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    name = _name(request)
    success = await platform.plugin_manager.reload_plugin(name)
    if not success:
        return web.json_response({"error": "Plugin not found or reload failed"}, status=404)
    return _json({"status": "reloaded", "plugin": name})


# Threat Hunting
HUNT_KEYS = {"malware", "tags", "since", "pulse"}


def _clean_hunt(query: Dict) -> Dict:
    if len(query) > len(HUNT_KEYS) or not set(query) <= HUNT_KEYS:
        raise ApiError(400, "hunt query may use only: " + ", ".join(sorted(HUNT_KEYS)))
    clean: Dict[str, Any] = {}
    for key in ("malware", "since", "pulse"):
        if key in query:
            clean[key] = _text(query[key], key, 128)
    if "pulse" in clean and not clean["pulse"].isalnum():
        raise ApiError(400, "pulse must be an alphanumeric id")
    if "tags" in query:
        tags = query["tags"]
        if not isinstance(tags, list) or len(tags) > 20 or not all(isinstance(t, str) and 0 < len(t) <= 64 for t in tags):
            raise ApiError(400, "tags must be a list of up to 20 short strings")
        clean["tags"] = tags
    return clean


async def threat_hunt(request: web.Request) -> web.Response:
    platform = request.app["platform"]
    query = _clean_hunt(await _body(request))
    results = await _need(platform, "plugin_manager").run_hunt(query)
    return _json({
        "results": [asdict(r) for r in results],
        "count": len(results)
    })


# Export
async def _export_items(request: web.Request) -> list:
    platform = request.app["platform"]
    query: Dict[str, Any] = {"limit": _int_query(request, "limit", 1000, 1, EXPORT_MAX)}
    since = request.query.get("since")
    if since:
        query["since"] = since
    return await platform.query_threat_intel(query)


def _stix_id(kind: str, key: str) -> str:
    return f"{kind}--{uuid.uuid5(uuid.NAMESPACE_URL, f'living-intel:{kind}:{key}')}"


def _confidence(item: Dict) -> int:
    try:
        return max(0, min(100, int(float(item.get("confidence", 0.5)) * 100)))
    except (TypeError, ValueError):
        return 50


async def export_stix(request: web.Request) -> web.Response:
    items = await _export_items(request)
    
    # Convert to STIX 2.1 bundle
    stix_bundle = {
        "type": "bundle",
        "id": _stix_id("bundle", str(datetime.now().timestamp())),
        "spec_version": "2.1",
        "objects": []
    }
    
    for item in items:
        stix_obj = _item_to_stix(item)
        if stix_obj:
            stix_bundle["objects"].append(stix_obj)
    
    return _json(stix_bundle)


async def export_misp(request: web.Request) -> web.Response:
    items = await _export_items(request)
    return _json({"events": [_item_to_misp(item) for item in items]})


async def export_csv(request: web.Request) -> web.Response:
    items = await _export_items(request)
    
    # Generate CSV. Cells that start with = + - @ are neutralised against spreadsheet formula injection.
    import csv
    import io
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["id", "type", "value", "confidence", "severity", "source", "first_seen", "last_seen", "tags", "tlp"])
    
    for item in items:
        tags = item.get("tags") or []
        writer.writerow([ioc.csv_safe(v) for v in (
            item.get("id", ""),
            item.get("type", ""),
            item.get("value", ""),
            item.get("confidence", ""),
            item.get("severity", ""),
            item.get("source", ""),
            item.get("first_seen", ""),
            item.get("last_seen", ""),
            ";".join(str(t) for t in tags),
            item.get("tlp", "")
        )])
    
    return web.Response(
        text=output.getvalue(),
        content_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=threat_intel_export.csv"}
    )


def _stix_common(item: Dict) -> Dict:
    now = datetime.now().isoformat()
    return {
        "spec_version": "2.1",
        "labels": ["malicious"] if item.get("severity") in ["HIGH", "CRITICAL"] else ["suspicious"],
        "confidence": _confidence(item),
        "created": item.get("first_seen") or now,
        "modified": item.get("last_seen") or now,
    }


def _item_to_stix(item: Dict) -> Optional[Dict]:
    """Convert ThreatIntelItem to STIX 2.1 object"""
    ioc_type = item.get("type", "")
    value = str(item.get("value", ""))
    
    if ioc_type in ["ipv4", "ipv6"]:
        kind = "ipv4-addr" if ioc_type == "ipv4" else "ipv6-addr"
        return {"type": kind, "id": _stix_id(kind, value), "value": value, **_stix_common(item)}
    elif ioc_type == "domain":
        return {"type": "domain-name", "id": _stix_id("domain-name", value), "value": value, **_stix_common(item)}
    elif ioc_type == "url":
        return {"type": "url", "id": _stix_id("url", value), "value": value, **_stix_common(item)}
    elif ioc_type in ["hash", "md5", "sha1", "sha256", "sha512"]:
        hash_type = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}.get(len(value))
        if not hash_type:
            return None
        return {"type": "file", "id": _stix_id("file", value), "hashes": {hash_type: value}, **_stix_common(item)}
    elif ioc_type == "cve":
        tags = item.get("tags") or []
        context = item.get("context") if isinstance(item.get("context"), dict) else {}
        return {
            "type": "vulnerability",
            "id": _stix_id("vulnerability", value),
            "name": value,
            "description": str(context.get("description", "")),
            **_stix_common(item),
            "labels": ["exploited"] if "exploited" in tags else ["vulnerability"],
        }
    return None


def _item_to_misp(item: Dict) -> Dict:
    """Convert ThreatIntelItem to MISP attribute format"""
    type_mapping = {
        "ipv4": "ip-src",
        "ipv6": "ip-src",
        "domain": "domain",
        "url": "url",
        "hash": "sha256",
        "md5": "md5",
        "sha1": "sha1",
        "sha256": "sha256",
        "sha512": "sha512",
        "email": "email-src",
        "cve": "vulnerability"
    }
    
    return {
        "type": type_mapping.get(item.get("type", ""), "text"),
        "value": item.get("value", ""),
        "category": "Network activity" if item.get("type", "") in ["ipv4", "ipv6", "domain", "url"] else "Payload delivery" if item.get("type", "") in ["hash", "md5", "sha1", "sha256", "sha512"] else "Other",
        "to_ids": True,
        "comment": f"Source: {item.get('source', 'unknown')}, Confidence: {item.get('confidence', 0)}",
        "tags": item.get("tags", []),
        "timestamp": item.get("first_seen", ""),
        "last_seen": item.get("last_seen", "")
    }
