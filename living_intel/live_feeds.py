"""
Live Feed Manager
Real time streaming threat intelligence feeds with WebSocket, Server Sent Events, and polling
"""
import asyncio
import os
import logging
import json
import hashlib
from urllib.parse import urlsplit
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
import inspect
import re
import aiohttp
import websockets

from . import ioc
from .log_redact import redact_exception, redact_text
from .platform import substitute_env_vars, is_placeholder
from .security import (
    UnsafeURLError, check_url_syntax, default_ssl_context, default_timeout, env_int, json_limited,
    make_session, max_feed_bytes, request_limited, tls_context, validate_url,
)

logger = logging.getLogger(__name__)


MAX_EVENTS_PER_POLL = 50_000
MAX_QUEUE_SIZE = 20_000
MAX_LIVE_FEEDS = 100
_TAXII_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class FeedProtocol(Enum):
    HTTP_POLL = "http_poll"
    HTTP_LONG_POLL = "http_long_poll"
    SSE = "sse"
    WEBSOCKET = "websocket"
    TAXII = "taxii"
    MQTT = "mqtt"


@dataclass
class LiveFeedSource:
    """Live threat intelligence feed source configuration"""
    name: str
    url: str
    protocol: FeedProtocol
    auth: Dict = field(default_factory=dict)
    headers: Dict = field(default_factory=dict)
    parser: str = "auto"
    enabled: bool = True
    interval: int = 60  # seconds for polling
    tlp: str = "WHITE"
    tags: List[str] = field(default_factory=list)
    filters: Dict = field(default_factory=dict)
    reconnect_delay: int = 5
    max_reconnect_delay: int = 300
    last_event_id: Optional[str] = None
    last_update: Optional[datetime] = None
    error_count: int = 0
    connection_state: str = "disconnected"
    verify_ssl: bool = True
    disabled_reason: Optional[str] = None
    # HTTP method and optional JSON body for HTTP_POLL feeds (default GET, no body)
    method: str = "GET"
    body: Optional[Dict] = None
    # Store raw auth with ${VAR} placeholders for runtime resolution
    _raw_auth: Dict = field(default_factory=dict, repr=False)
    
    def get_resolved_auth(self) -> Dict:
        """Resolve auth dict at runtime, substituting ${VAR} with current env values."""
        resolved = substitute_env_vars(self._raw_auth or self.auth)
        if not isinstance(resolved, dict):
            return resolved
        # Drop values whose variable is unset, so a literal ${VAR} is never sent as a credential
        return {k: v for k, v in resolved.items() if not (isinstance(v, str) and "${" in v)}
    
    def set_raw_auth(self, auth_dict: Dict):
        """Set raw auth with placeholders for runtime resolution."""
        self._raw_auth = auth_dict.copy()
        # Also set current resolved value
        self.auth = substitute_env_vars(auth_dict)


@dataclass
class LiveFeedEvent:
    """Real time feed event"""
    feed_name: str
    event_id: str
    timestamp: datetime
    event_type: str
    data: Dict
    raw: Any = None


from .feeds import OPTIONAL_TOKEN_FEEDS, _warned_token_rejected  # noqa: E402



_AUTH_PATTERNS = ("must be logged in", "unauthorized", "unauthenticated", "invalid token", "bad credentials",
                  "authentication failed", "access denied", "forbidden")


def credentials_rejected(exc: BaseException) -> bool:
    """True when the error means the service refused the key or token, not a network or server fault."""
    text = str(exc).lower()
    if text.startswith(("http 401", "http 403", "taxii http 401", "taxii http 403")):
        return True
    return any(p in text for p in _AUTH_PATTERNS)


def auth_retry_seconds() -> int:
    try:
        return max(60, int(os.getenv("LIVE_FEED_AUTH_RETRY_SECONDS", "3600")))
    except ValueError:
        return 3600

class LiveFeedManager:
    """
    Manages real time streaming threat intelligence feeds
    Supports WebSocket, SSE, HTTP long polling, TAXII, and MQTT
    """
    
    ERROR_LOG_EVERY = 20

    def __init__(self, platform):
        self.platform = platform
        self.running = False
        self.feed_sources: Dict[str, LiveFeedSource] = {}
        self.connections: Dict[str, Any] = {}
        self.feed_tasks: Dict[str, asyncio.Task] = {}
        self._last_error: Dict[str, str] = {}
        self.event_handlers: List[Callable] = []
        # Bounded: when ingestion falls behind, new events are dropped and counted, not buffered forever
        self.event_queue: asyncio.Queue = asyncio.Queue(maxsize=MAX_QUEUE_SIZE)
        # Feeds already warned about rejected credentials, so the warning appears once
        self._auth_warned: set = set()
        self.metrics = {
            "events_received": 0,
            "events_processed": 0,
            "events_dropped": 0,
            "connection_errors": 0,
            "reconnections": 0
        }
        
        # Register builtin live feeds
        self._register_live_feeds()
    
    def _register_live_feeds(self):
        """Register builtin live feed sources"""
        feeds = {
            "alienvault_otx_pulses": LiveFeedSource(
                name="alienvault_otx_pulses",
                url="https://otx.alienvault.com/api/v1/pulses/subscribed",
                protocol=FeedProtocol.HTTP_POLL,
                parser="alienvault_otx",
                interval=300,
                tags=["otx", "pulses", "realtime"]
            ),
            "urlhaus_recent": LiveFeedSource(
                name="urlhaus_recent",
                url="https://urlhaus-api.abuse.ch/v1/urls/recent/",
                protocol=FeedProtocol.HTTP_POLL,
                parser="urlhaus_api",
                interval=300,
                tags=["urlhaus", "malware", "url", "realtime"]
            ),
            "abuse_ch_sslbl_live": LiveFeedSource(
                name="abuse_ch_sslbl_live",
                url="https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
                protocol=FeedProtocol.HTTP_POLL,
                parser="abuse_ch_sslbl",
                interval=600,
                tags=["sslbl", "c2", "malware", "realtime"]
            ),
            "blocklist_de_live": LiveFeedSource(
                name="blocklist_de_live",
                url="https://lists.blocklist.de/lists/all.txt",
                protocol=FeedProtocol.HTTP_POLL,
                parser="blocklist_de",
                interval=600,
                tags=["blocklist", "ssh", "bruteforce", "realtime"]
            ),
            "emerging_threats_live": LiveFeedSource(
                name="emerging_threats_live",
                url="https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                protocol=FeedProtocol.HTTP_POLL,
                parser="emerging_threats",
                interval=600,
                tags=["emerging_threats", "compromised", "realtime"]
            ),
            "tor_exit_nodes_live": LiveFeedSource(
                name="tor_exit_nodes_live",
                url="https://check.torproject.org/torbulkexitlist",
                protocol=FeedProtocol.HTTP_POLL,
                parser="tor_exit_nodes",
                interval=3600,
                tags=["tor", "exit_nodes", "anonymity", "realtime"]
            ),
            "cisa_kev_live": LiveFeedSource(
                name="cisa_kev_live",
                url="https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                protocol=FeedProtocol.HTTP_POLL,
                parser="cisa_kev",
                interval=86400,
                tags=["cisa", "kev", "exploited", "vulnerability", "realtime"]
            ),
            "nvd_recent_live": LiveFeedSource(
                name="nvd_recent_live",
                url="https://services.nvd.nist.gov/rest/json/cves/2.0",
                protocol=FeedProtocol.HTTP_POLL,
                parser="nvd_cve_api",
                interval=3600,
                tags=["nvd", "cve", "vulnerability", "realtime"]
            ),
            "github_advisories_live": LiveFeedSource(
                name="github_advisories_live",
                url="https://api.github.com/advisories",
                protocol=FeedProtocol.HTTP_POLL,
                auth={},
                parser="github_advisories",
                interval=3600,
                enabled=True,
                tags=["github", "advisory", "vulnerability", "realtime"]
            ),
            "misp_live": LiveFeedSource(
                name="misp_live",
                url="${MISP_URL}/events/restSearch",
                protocol=FeedProtocol.HTTP_POLL,
                parser="misp",
                interval=300,
                # Certificates are verified. For a self signed MISP set MISP_CA_CERT to its CA file.
                verify_ssl=True,
                method="POST",
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json"
                },
                body={"returnFormat": "json", "limit": 100, "page": 1, "timestamp": "7d"},
                tags=["misp", "threat_intel", "realtime"]
            ),
            "opencti_live": LiveFeedSource(
                name="opencti_live",
                url="${OPENCTI_URL}/graphql",
                protocol=FeedProtocol.HTTP_POLL,
                parser="opencti",
                interval=300,
                method="POST",
                headers={
                    "Accept": "application/json",
                    "Content-Type": "application/json"
                },
                body={
                    "query": "query GetIndicators($first: Int, $after: ID) { indicators(first: $first, after: $after, orderBy: created, orderMode: desc) { edges { node { id standard_id name description pattern_type pattern valid_from valid_until confidence created modified x_opencti_score x_opencti_main_observable_type objectLabel { id value color } externalReferences { edges { node { source_name external_id url } } } killChainPhases { kill_chain_name phase_name } } } pageInfo { hasNextPage endCursor } } }",
                    "variables": {"first": 100, "after": None}
                },
                tags=["opencti", "threat_intel", "realtime"]
            ),
            "taxii_live": LiveFeedSource(
                name="taxii_live",
                # TAXII_URL is the discovery URL (for Pulsedive https://pulsedive.com/taxii2/)
                url="${TAXII_URL}",
                protocol=FeedProtocol.TAXII,
                parser="taxii",
                interval=300,
                tags=["taxii", "stix", "threat_intel", "realtime"]
            )
        }
        
        # Set raw auth for feeds that need it
        feeds["alienvault_otx_pulses"].set_raw_auth({"api_key": "${OTX_API_KEY}"})
        feeds["urlhaus_recent"].set_raw_auth({"api_key": "${URLHAUS_API_KEY}", "auth_type": "header_auth_key"})
        feeds["nvd_recent_live"].set_raw_auth({"api_key": "${NVD_API_KEY}", "auth_type": "header_api_key"})
        feeds["misp_live"].set_raw_auth({"key": "${MISP_KEY}"})
        feeds["opencti_live"].set_raw_auth({"token": "${OPENCTI_TOKEN}"})
        feeds["taxii_live"].set_raw_auth({"username": "${TAXII_USER}", "password": "${TAXII_PASS}"})
        feeds["github_advisories_live"].set_raw_auth({"token": "${GITHUB_TOKEN}"})
        
        self._disable_unconfigured(feeds)
        self.feed_sources = feeds

    # Environment variables each credentialed feed needs before it can run.
    REQUIRED_ENV = {
        "misp_live": ["MISP_URL", "MISP_KEY"],
        "opencti_live": ["OPENCTI_URL", "OPENCTI_TOKEN"],
        "taxii_live": ["TAXII_URL", "TAXII_USER", "TAXII_PASS"],
    }

    @classmethod
    def _disable_unconfigured(cls, feeds: Dict[str, "LiveFeedSource"]):
        """Disable feeds whose credentials are missing or still template values.

        This stops endless error loops against template hosts from the example file.
        Set real values in the environment and restart to enable them.
        """
        for name, names in cls.REQUIRED_ENV.items():
            feed = feeds.get(name)
            if not feed:
                continue
            missing = [n for n in names if is_placeholder(os.getenv(n))]
            if missing:
                feed.enabled = False
                feed.disabled_reason = "not configured: " + ", ".join(missing)
                logger.info(f"Live feed {name} disabled, {feed.disabled_reason}")

    def add_event_handler(self, handler: Callable):
        """Add event handler for live feed events"""
        self.event_handlers.append(handler)
    
    async def start(self):
        """Start live feed manager. Calling it again while running is a no op."""
        if self.running:
            return
        self.running = True
        logger.info("Starting Live Feed Manager")
        
        # Start event processor
        asyncio.create_task(self._process_event_queue())
        
        # Start all enabled feeds
        for name, feed in self.feed_sources.items():
            if feed.enabled:
                await self._start_feed(feed)
        
        logger.info(f"Live Feed Manager started with {len(self.feed_tasks)} feeds")
    
    async def stop(self):
        """Stop live feed manager"""
        self.running = False
        
        # Stop all feed tasks
        for task in self.feed_tasks.values():
            task.cancel()
        
        await asyncio.gather(*self.feed_tasks.values(), return_exceptions=True)
        
        # Close connections
        for conn in list(self.connections.values()):
            if hasattr(conn, 'close'):
                try:
                    await conn.close()
                except Exception:
                    pass
        
        logger.info("Live Feed Manager stopped")
    
    async def _start_feed(self, feed: LiveFeedSource):
        """Start a live feed based on its protocol"""
        feed.connection_state = "connecting"
        
        if feed.protocol == FeedProtocol.HTTP_POLL:
            self.feed_tasks[feed.name] = asyncio.create_task(self._run_http_poll(feed))
        elif feed.protocol == FeedProtocol.HTTP_LONG_POLL:
            self.feed_tasks[feed.name] = asyncio.create_task(self._run_http_long_poll(feed))
        elif feed.protocol == FeedProtocol.SSE:
            self.feed_tasks[feed.name] = asyncio.create_task(self._run_sse(feed))
        elif feed.protocol == FeedProtocol.WEBSOCKET:
            self.feed_tasks[feed.name] = asyncio.create_task(self._run_websocket(feed))
        elif feed.protocol == FeedProtocol.TAXII:
            self.feed_tasks[feed.name] = asyncio.create_task(self._run_taxii(feed))
        else:
            logger.warning(f"Unknown protocol for feed {feed.name}: {feed.protocol}")
    
    def _log_feed_error(self, label: str, feed, error: Exception):
        """Log a feed failure without repeating the same message every cycle.

        Call before error_count is incremented. The first failure and any
        failure with a new message are logged, repeats only every Nth failure.
        """
        message = redact_exception(error)
        count = feed.error_count + 1
        last = self._last_error.get(feed.name)
        self._last_error[feed.name] = message
        if last != message or count == 1 or count % self.ERROR_LOG_EVERY == 0:
            suffix = f" ({count} consecutive failures)" if count > 1 else ""
            logger.warning(f"{label} error: {message}{suffix}")
        else:
            logger.debug(f"{label} error repeated: {message}")

    def _enqueue(self, event: "LiveFeedEvent") -> bool:
        """Queue an event without blocking. Returns False when the queue is full and the event is dropped."""
        try:
            self.event_queue.put_nowait(event)
        except asyncio.QueueFull:
            self.metrics["events_dropped"] += 1
            return False
        self.metrics["events_received"] += 1
        return True

    @staticmethod
    def _apply_auth(feed: LiveFeedSource, auth: Dict, headers: Dict) -> None:
        """Put credentials in the right header for each provider."""
        if auth.get("api_key"):
            if feed.name == "nvd_recent_live":
                headers["apiKey"] = auth["api_key"]
            elif feed.name == "urlhaus_recent":
                headers["Auth-Key"] = auth["api_key"]
            elif auth.get("auth_type") == "header_auth_key":
                headers["Auth-Key"] = auth["api_key"]
            elif auth.get("auth_type") == "header_api_key":
                headers["apiKey"] = auth["api_key"]
            else:
                headers["Authorization"] = f"Bearer {auth['api_key']}"
        elif auth.get("token"):
            headers["Authorization"] = f"Bearer {auth['token']}"
        elif auth.get("key"):
            headers["Authorization"] = auth["key"]

    async def _run_http_poll(self, feed: LiveFeedSource):
        """Run HTTP polling feed"""
        last_hash = ""
        backoff = feed.reconnect_delay
        
        while self.running and feed.enabled:
            try:
                feed.connection_state = "connected"
                # Resolve auth and URL at runtime for key rotation support
                auth = feed.get_resolved_auth()
                url = substitute_env_vars(feed.url).strip()
                # Safety check that auth is a dict
                if not isinstance(auth, dict):
                    logger.warning("Feed %s: auth is not an object, ignoring it", feed.name)
                    auth = {}
                
                ssl_context = tls_context("MISP_CA_CERT" if feed.name == "misp_live" else "", feed.name, feed.verify_ssl)
                headers = feed.headers.copy() if isinstance(feed.headers, dict) else {}
                self._apply_auth(feed, auth, headers)
                # Log only the method and host. Headers, query strings and bodies can hold API keys.
                logger.debug("Feed %s requests %s %s", feed.name, feed.method.upper(), urlsplit(url).netloc)
                async with make_session(total=90) as session:
                    status, content = await request_limited(
                        session, feed.method, url, headers=headers, ssl_context=ssl_context,
                        json_body=feed.body, max_bytes=max_feed_bytes())
                    if status == 401 and feed.name in OPTIONAL_TOKEN_FEEDS and "Authorization" in headers:
                        if feed.name not in _warned_token_rejected:
                            _warned_token_rejected.add(feed.name)
                            logger.warning("Feed %s: GitHub rejected GITHUB_TOKEN, using anonymous access. "
                                           "Replace the token in .env to get the higher rate limit.", feed.name)
                        headers.pop("Authorization", None)
                        status, content = await request_limited(
                            session, feed.method, url, headers=headers, ssl_context=ssl_context,
                            json_body=feed.body, max_bytes=max_feed_bytes())
                if status != 200:
                    snippet = " ".join(content.decode("utf-8", "replace").split())[:200]
                    raise RuntimeError(f"HTTP {status} {snippet}".strip())

                feed.error_count = 0
                content_hash = hashlib.sha256(content).hexdigest()
                if content_hash != last_hash:
                    # Parse first, remember the hash only after parsing worked, so a bad payload is retried
                    events = await self._parse_feed_content(content, feed)
                    # GraphQL services report a refused login inside an HTTP 200 reply, so the
                    # login only counts as accepted once the reply parses
                    if feed.name in self._auth_warned:
                        self._auth_warned.discard(feed.name)
                        logger.info("Feed %s: credentials accepted again", feed.name)
                    last_hash = content_hash
                    feed.last_hash = content_hash
                    feed.last_update = datetime.now()
                    backoff = feed.reconnect_delay
                    for event in events[:MAX_EVENTS_PER_POLL]:
                        self._enqueue(event)
                else:
                    logger.debug("Feed %s unchanged", feed.name)
                
                await asyncio.sleep(max(15, feed.interval))
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                feed.error_count += 1
                self.metrics["connection_errors"] += 1
                if credentials_rejected(e):
                    # Retrying a rejected login every few seconds only fills the log. Warn once,
                    # then check again every AUTH_RETRY_SECONDS so a fixed key is picked up.
                    feed.connection_state = "auth_rejected"
                    if feed.name not in self._auth_warned:
                        self._auth_warned.add(feed.name)
                        logger.warning("Feed %s: the service rejected its credentials (%s). Fix the key or token in .env, "
                                       "the feed checks again every %s seconds.",
                                       feed.name, redact_exception(e), auth_retry_seconds())
                    else:
                        logger.debug("Feed %s: credentials still rejected", feed.name)
                    await asyncio.sleep(auth_retry_seconds())
                    continue
                self._log_feed_error(f"Feed {feed.name}", feed, e)
                feed.connection_state = "error"
                
                await asyncio.sleep(min(backoff, feed.max_reconnect_delay))
                backoff = min(backoff * 2, feed.max_reconnect_delay)
                self.metrics["reconnections"] += 1
        
        feed.connection_state = "disconnected"
    
    async def _run_http_long_poll(self, feed: LiveFeedSource):
        """Run HTTP long polling feed"""
        # Similar to HTTP poll but with longer timeout
        await self._run_http_poll(feed)
    
    async def _run_sse(self, feed: LiveFeedSource):
        """Run Server Sent Events feed"""
        backoff = feed.reconnect_delay
        last_event_id = feed.last_event_id
        
        while self.running and feed.enabled:
            try:
                feed.connection_state = "connected"
                
                headers = {
                    "Accept": "text/event-stream",
                    "Cache-Control": "no-cache"
                }
                headers.update(feed.headers if isinstance(feed.headers, dict) else {})
                url = substitute_env_vars(feed.url).strip()
                check_url_syntax(url)
                
                # Resolve auth at runtime
                auth = feed.get_resolved_auth()
                if auth.get("api_key"):
                    headers["Authorization"] = f"Bearer {auth['api_key']}"
                elif auth.get("token"):
                    headers["Authorization"] = f"Bearer {auth['token']}"
                
                if last_event_id and not ioc.has_control_chars(last_event_id):
                    headers["Last-Event-ID"] = last_event_id[:256]
                
                # A stream has no total time limit, but a silent connection is dropped after 120 s
                timeout = aiohttp.ClientTimeout(total=None, connect=10, sock_connect=10, sock_read=120)
                async with make_session(timeout=timeout) as session:
                    async with session.get(url, headers=headers, allow_redirects=False,
                                           ssl=tls_context("", feed.name, feed.verify_ssl)) as response:
                        if response.status != 200:
                            raise RuntimeError(f"HTTP {response.status}")
                        
                        feed.error_count = 0
                        backoff = feed.reconnect_delay
                        
                        async for raw_line in response.content:
                            line = raw_line.decode('utf-8', errors='replace').strip()
                            
                            if line.startswith("id: "):
                                candidate = line[4:][:256]
                                if not ioc.has_control_chars(candidate):
                                    last_event_id = candidate
                                    feed.last_event_id = last_event_id
                            elif line.startswith("data: "):
                                data = line[6:]
                                if len(data) > 1_000_000:
                                    continue
                                try:
                                    event_data = json.loads(data)
                                except (ValueError, RecursionError):
                                    continue
                                if not isinstance(event_data, dict):
                                    continue
                                self._enqueue(LiveFeedEvent(
                                    feed_name=feed.name,
                                    event_id=last_event_id or hashlib.sha256(data.encode()).hexdigest()[:16],
                                    timestamp=datetime.now(),
                                    event_type=str(event_data.get("type", "unknown"))[:64],
                                    data=event_data,
                                    raw=data
                                ))
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                self._log_feed_error(f"SSE feed {feed.name}", feed, e)
                feed.error_count += 1
                feed.connection_state = "error"
                self.metrics["connection_errors"] += 1
                
                await asyncio.sleep(min(backoff, feed.max_reconnect_delay))
                backoff = min(backoff * 2, feed.max_reconnect_delay)
                self.metrics["reconnections"] += 1
        
        feed.connection_state = "disconnected"
    
    async def _run_websocket(self, feed: LiveFeedSource):
        """Run WebSocket feed"""
        backoff = feed.reconnect_delay
        
        while self.running and feed.enabled:
            try:
                feed.connection_state = "connected"
                
                headers = feed.headers.copy() if isinstance(feed.headers, dict) else {}
                url = substitute_env_vars(feed.url).strip()
                # Scheme, credentials and DNS checks. The websockets library resolves again when it
                # connects, so a hostile DNS server could still rebind between the two lookups.
                await validate_url(url, ("ws", "wss"))
                # Resolve auth at runtime
                auth = feed.get_resolved_auth()
                if auth.get("api_key"):
                    headers["Authorization"] = f"Bearer {auth['api_key']}"
                elif auth.get("token"):
                    headers["Authorization"] = f"Bearer {auth['token']}"
                
                header_arg = ("additional_headers" if "additional_headers" in inspect.signature(websockets.connect).parameters
                              else "extra_headers")
                connect_kwargs = {
                    header_arg: headers,
                    "ssl": default_ssl_context() if url.lower().startswith("wss://") else None,
                    "ping_interval": 30,
                    "ping_timeout": 10,
                    "max_size": 1024 * 1024,
                    "open_timeout": 15,
                    "close_timeout": 5,
                }
                async with websockets.connect(url, **connect_kwargs) as websocket:
                    self.connections[feed.name] = websocket
                    feed.error_count = 0
                    backoff = feed.reconnect_delay
                    
                    async for message in websocket:
                        if isinstance(message, bytes):
                            message = message.decode("utf-8", errors="replace")
                        try:
                            data = json.loads(message)
                        except (ValueError, RecursionError):
                            continue
                        if not isinstance(data, dict):
                            continue
                        raw_id = data.get("id")
                        self._enqueue(LiveFeedEvent(
                            feed_name=feed.name,
                            event_id=raw_id if isinstance(raw_id, str) and len(raw_id) <= 200
                            else hashlib.sha256(message.encode()).hexdigest()[:16],
                            timestamp=datetime.now(),
                            event_type=str(data.get("type", "unknown"))[:64],
                            data=data,
                            raw=message
                        ))
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                self._log_feed_error(f"WebSocket feed {feed.name}", feed, e)
                feed.error_count += 1
                feed.connection_state = "error"
                self.metrics["connection_errors"] += 1
                
                if feed.name in self.connections:
                    del self.connections[feed.name]
                
                await asyncio.sleep(min(backoff, feed.max_reconnect_delay))
                backoff = min(backoff * 2, feed.max_reconnect_delay)
                self.metrics["reconnections"] += 1
        
        feed.connection_state = "disconnected"
        if feed.name in self.connections:
            del self.connections[feed.name]
    
    @staticmethod
    async def _body_snippet(response, limit: int = 200) -> str:
        """Return a short single line snippet of a response body for error logs."""
        try:
            text = await response.text()
        except Exception:
            return ""
        return redact_text(" ".join(text.split())[:limit])

    @staticmethod
    def _taxii_headers(auth: Dict) -> Dict:
        """Build TAXII 2.1 request headers with HTTP Basic auth when credentials exist."""
        import base64
        headers = {"Accept": "application/taxii+json;version=2.1"}
        if auth.get("username") and auth.get("password"):
            credentials = f"{auth['username']}:{auth['password']}"
            headers["Authorization"] = "Basic " + base64.b64encode(credentials.encode()).decode()
        return headers

    @staticmethod
    def _parse_stix_time(value: str) -> datetime:
        """Parse a STIX timestamp to naive UTC, falling back to now when missing or invalid."""
        return ioc.parse_timestamp(value) or datetime.now()

    async def _taxii_get_json(self, session, url: str, headers: Dict, params: Optional[Dict] = None) -> Dict:
        """GET a TAXII resource and return JSON, raising with a short body snippet on failure.
        Redirects are not followed, and the body is capped."""
        async with session.get(url, headers=headers, params=params, allow_redirects=False) as response:
            if response.status != 200:
                snippet = await self._body_snippet(response)
                raise RuntimeError(f"TAXII HTTP {response.status} {snippet}".strip())
            data = await json_limited(response, max_feed_bytes())
            if not isinstance(data, dict):
                raise ValueError("TAXII response is not a JSON object")
            return data

    async def _taxii_resolve_api_root(self, session, url: str, headers: Dict) -> str:
        """Run TAXII discovery and return the API root URL.

        If the URL is not a discovery document (no api_roots), it is used as the API root.
        The API root must stay on the discovery host (or an allowed host), so a hostile discovery
        document cannot send the credentials to another server.
        """
        info = await self._taxii_get_json(session, url, headers)
        if info.get("api_roots") or info.get("default"):
            roots = info.get("api_roots")
            root = info.get("default") or (roots[0] if isinstance(roots, list) and roots else "")
            if not isinstance(root, str) or not root:
                raise ValueError("TAXII discovery has no usable API root")
            from urllib.parse import urljoin
            root = urljoin(url, root)
            base = check_url_syntax(url)
            target = check_url_syntax(root)
            if (target.scheme, target.hostname, target.port) != (base.scheme, base.hostname, base.port):
                raise UnsafeURLError("TAXII API root is on a different host than the discovery URL")
            return root
        return url

    async def _run_taxii(self, feed: LiveFeedSource):
        """Run a TAXII 2.1 feed. It does discovery, then API root, collections and objects."""
        backoff = feed.reconnect_delay

        while self.running and feed.enabled:
            try:
                feed.connection_state = "connected"

                auth = feed.get_resolved_auth()
                url = substitute_env_vars(feed.url).strip()
                check_url_syntax(url)
                headers = self._taxii_headers(auth)
                wanted = {c.strip() for c in os.getenv("TAXII_COLLECTIONS", "").split(",") if c.strip()}

                async with make_session(total=120) as session:
                    root = (await self._taxii_resolve_api_root(session, url, headers)).rstrip("/")
                    listing = await self._taxii_get_json(session, f"{root}/collections/", headers)

                    collections = listing.get("collections", [])
                    for collection in collections[:200] if isinstance(collections, list) else []:
                        if not isinstance(collection, dict):
                            continue
                        cid = collection.get("id")
                        # The id goes into a URL path, so only plain ids are accepted
                        if not isinstance(cid, str) or not _TAXII_ID.match(cid) or collection.get("can_read") is False:
                            continue
                        if wanted and cid not in wanted:
                            continue
                        params = {"limit": 100}
                        if feed.last_event_id:
                            params["added_after"] = feed.last_event_id
                        try:
                            bundle = await self._taxii_get_json(
                                session, f"{root}/collections/{cid}/objects/", headers, params)
                        except Exception as e:
                            # One unreadable collection (for example plan restricted) must not fail the feed
                            logger.warning("TAXII feed %s collection %s: %s", feed.name, cid, redact_exception(e))
                            continue
                        objects = bundle.get("objects", []) or []
                        if not isinstance(objects, list):
                            continue
                        objects = [o for o in objects[:1000] if isinstance(o, dict)]
                        for obj in objects:
                            raw_id = obj.get("id")
                            self._enqueue(LiveFeedEvent(
                                feed_name=feed.name,
                                event_id=raw_id if isinstance(raw_id, str) and len(raw_id) <= 200 else "",
                                timestamp=self._parse_stix_time(obj.get("created", "")),
                                event_type=str(obj.get("type", "unknown"))[:64],
                                data=obj,
                                raw=obj
                            ))
                        if objects:
                            created = objects[-1].get("created", "")
                            if isinstance(created, str) and ioc.parse_timestamp(created):
                                feed.last_event_id = created

                    feed.error_count = 0
                    feed.last_update = datetime.now()
                    backoff = feed.reconnect_delay

                await asyncio.sleep(max(15, feed.interval))

            except asyncio.CancelledError:
                break
            except Exception as e:
                self._log_feed_error(f"TAXII feed {feed.name}", feed, e)
                feed.error_count += 1
                feed.connection_state = "error"
                self.metrics["connection_errors"] += 1

                await asyncio.sleep(min(backoff, feed.max_reconnect_delay))
                backoff = min(backoff * 2, feed.max_reconnect_delay)
                self.metrics["reconnections"] += 1

        feed.connection_state = "disconnected"

    async def _process_event_queue(self):
        """Process events from the queue"""
        while self.running:
            try:
                event = await asyncio.wait_for(self.event_queue.get(), timeout=1.0)
                
                # Normalize event to ThreatIntelItem
                threat_item = self._normalize_event(event)
                
                if threat_item:
                    # Ingest into platform
                    await self.platform.ingest_threat_item(threat_item)
                    self.metrics["events_processed"] += 1
                    
                    # Call handlers
                    for handler in self.event_handlers:
                        try:
                            if asyncio.iscoroutinefunction(handler):
                                await handler(threat_item)
                            else:
                                handler(threat_item)
                        except Exception as e:
                            logger.error("Event handler error: %s", redact_exception(e))
                
            except asyncio.TimeoutError:
                continue
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.error("Event processing error: %s", redact_exception(e))
    
    def _normalize_event(self, event: LiveFeedEvent):
        """Normalize live feed event to ThreatIntelItem. Returns None for anything that is not a valid indicator."""
        from .platform import ThreatIntelItem
        
        data = event.data
        if not isinstance(data, dict):
            return None
        feed = self.feed_sources.get(event.feed_name)
        
        # Extract IOC from event data
        ioc_value = None
        ioc_type = "unknown"
        
        # Try common IOC fields with proper type mapping
        ioc_fields = {
            'ipv4': ['ip', 'ipv4', 'destination.ip', 'source.ip', 'ip_src', 'ip_dst', 'ip_address'],
            'ipv6': ['ipv6'],
            'domain': ['domain', 'hostname', 'fqdn', 'url_domain'],
            'url': ['url', 'uri', 'link'],
            'md5': ['md5'],
            'sha1': ['sha1'],
            'sha256': ['sha256'],
            'sha512': ['sha512'],
            'hash': ['hash', 'file_hash'],
            'email': ['email', 'from', 'sender'],
            'cidr': ['cidr', 'network', 'subnet'],
            'file_path': ['file_path', 'path', 'filename'],
            'mutex': ['mutex', 'mutex_name'],
            'registry': ['registry', 'registry_key', 'regkey'],
            'cve': ['cve', 'cve_id', 'vulnerability']
        }
        
        for ioc_type_key, field_names in ioc_fields.items():
            for field_name in field_names:
                raw = data.get(field_name)
                if isinstance(raw, (str, int)) and not isinstance(raw, bool) and str(raw).strip():
                    ioc_value = str(raw).strip()
                    ioc_type = ioc_type_key
                    break
            if ioc_value:
                break
        
        # A field called 'ip' may hold an IPv6 address, 'domain' a URL, 'hash' any hash length
        if ioc_value and ioc_type in ("ipv4", "hash", "domain"):
            guessed = ioc.guess_type(ioc_value)
            if guessed != "unknown":
                ioc_type = guessed
        
        if not ioc_value:
            # Try to extract from STIX objects
            if event.event_type in ['indicator', 'malware', 'tool', 'attack-pattern', 'intrusion-set']:
                # STIX object. Extract the pattern
                pattern = data.get("pattern", "")
                if isinstance(pattern, str) and pattern:
                    # Turn "[ipv4-addr:value = '1.2.3.4']" into a plain indicator, so enrichment
                    # and matching see the address and not the whole pattern
                    parsed_type, parsed_value = self._parse_stix_pattern(pattern, str(data.get("pattern_type") or "stix"))
                    if parsed_value:
                        ioc_type, ioc_value = parsed_type, parsed_value
                    else:
                        ioc_value = pattern
                        ioc_type = "stix_pattern"
        
        if not ioc_value:
            return None
        
        normalized = ioc.normalize_ioc(ioc_type, ioc_value)
        if normalized is None:
            return None
        ioc_type, ioc_value = normalized
        
        feed_tags = feed.tags if feed else []
        event_id = event.event_id if isinstance(event.event_id, str) else ""
        return ThreatIntelItem(
            # Same indicator from the same feed always maps to the same row
            id=ioc.stable_id(event.feed_name, ioc_type, ioc_value),
            type=ioc_type,
            value=ioc_value,
            confidence=0.8,
            severity="MEDIUM",
            source=event.feed_name,
            first_seen=ioc.to_naive_utc(event.timestamp),
            last_seen=ioc.to_naive_utc(event.timestamp),
            tags=ioc.clean_tags(["live_feed"] + list(feed_tags)),
            context=ioc.clean_context({
                "feed_event": event.data,
                "feed_name": event.feed_name,
                "event_type": event.event_type,
                "event_id": event_id[:200],
            }),
            tlp=feed.tlp if feed else "WHITE"
        )
    
    def _validate_ioc(self, ioc_type: str, value: str) -> bool:
        """Validate IOC format"""
        return ioc.validate_ioc(ioc_type, value)
    
    MISP_TYPE_MAP = {
        "ip-src": "ip", "ip-dst": "ip", "domain": "domain", "hostname": "hostname",
        "url": "url", "md5": "md5", "sha1": "sha1", "sha256": "sha256", "sha512": "sha512",
        "email-src": "email", "email-dst": "email", "vulnerability": "cve",
    }

    def _parse_misp(self, content: bytes, feed: LiveFeedSource) -> List[LiveFeedEvent]:
        """Parse a MISP restSearch response into events.

        Shape is {"response": [{"Event": {..., "Attribute": [...]}}]}. An empty
        response is a valid result. Invalid JSON (for example an HTML login page) raises.
        """
        try:
            data = json.loads(content.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise ValueError("MISP returned non JSON content") from e
        if isinstance(data, dict):
            items = data.get("response", [])
            if isinstance(items, dict):
                items = [items]
        else:
            items = data
        events: List[LiveFeedEvent] = []
        if not isinstance(items, list):
            items = []
        for item in items:
            event = item.get("Event", item) if isinstance(item, dict) else {}
            if not isinstance(event, dict):
                continue
            attrs = [a for a in (event.get("Attribute") or []) if isinstance(a, dict)]
            for obj in event.get("Object") or []:
                if isinstance(obj, dict):
                    attrs.extend(a for a in (obj.get("Attribute") or []) if isinstance(a, dict))
            for attr in attrs:
                key = self.MISP_TYPE_MAP.get(attr.get("type"))
                value = attr.get("value")
                if not key or not isinstance(value, (str, int)) or not str(value).strip():
                    continue
                if key == "ip" and ":" in str(value):
                    key = "ipv6"
                uuid = attr.get("uuid")
                events.append(LiveFeedEvent(
                    feed_name=feed.name,
                    event_id=uuid if isinstance(uuid, str) and len(uuid) <= 100 else f"{feed.name}:{str(value)[:200]}",
                    timestamp=ioc.parse_timestamp(attr.get("timestamp")) or datetime.now(),
                    event_type="misp_attribute",
                    data={key: value, "category": attr.get("category"),
                          "misp_event_id": event.get("id"), "misp_event_info": str(event.get("info") or "")[:500]},
                    raw=attr
                ))
                if len(events) >= MAX_EVENTS_PER_POLL:
                    return events
        return events
    
    def _parse_opencti(self, content: bytes, feed: LiveFeedSource) -> List[LiveFeedEvent]:
        """Parse an OpenCTI GraphQL indicators response into events.
        
        Expected shape is {"data": {"indicators": {"edges": [{"node": {...}}]}}}
        """
        events: List[LiveFeedEvent] = []
        try:
            data = json.loads(content.decode("utf-8"))
        except (ValueError, UnicodeDecodeError) as e:
            raise ValueError("OpenCTI returned non JSON content") from e
        
        if not isinstance(data, dict):
            return events
        
        # GraphQL reports validation errors with HTTP 200, so surface them
        errors = data.get("errors")
        if errors:
            first = errors[0] if isinstance(errors, list) and errors else errors
            msg = first.get("message") if isinstance(first, dict) else str(first)
            raise ValueError("OpenCTI GraphQL error: " + str(msg)[:200])
        if data.get("data") is None:
            raise ValueError("OpenCTI GraphQL response has null data")
        
        indicators = data["data"].get("indicators") if isinstance(data["data"], dict) else None
        edges = indicators.get("edges") if isinstance(indicators, dict) else []
        for edge in (edges if isinstance(edges, list) else [])[:MAX_EVENTS_PER_POLL]:
            node = edge.get("node") if isinstance(edge, dict) else None
            if not isinstance(node, dict):
                continue
            
            pattern_type = node.get("pattern_type") or ""
            pattern = node.get("pattern") or ""
            
            # Parse STIX pattern to extract IOC value and type
            ioc_type, ioc_value = self._parse_stix_pattern(pattern, pattern_type)
            if not ioc_type or not ioc_value:
                continue
            
            ts = ioc.parse_timestamp(node.get("created")) or datetime.now()
            
            # objectLabel is a plain list
            labels = [
                lbl["value"] for lbl in (node.get("objectLabel") or [])
                if isinstance(lbl, dict) and lbl.get("value")
            ]
            
            # externalReferences is a connection
            ext_refs = []
            for ref_edge in (((node.get("externalReferences") or {}).get("edges") or [])[:50]):
                ref_node = ref_edge.get("node") if isinstance(ref_edge, dict) else None
                if not isinstance(ref_node, dict):
                    continue
                ext_refs.append({
                    "source_name": ref_node.get("source_name"),
                    "external_id": ref_node.get("external_id"),
                    "url": ref_node.get("url")
                })
            
            # killChainPhases is a plain list
            kill_chain = [
                {"kill_chain": kc.get("kill_chain_name"), "phase": kc.get("phase_name")}
                for kc in (node.get("killChainPhases") or []) if isinstance(kc, dict)
            ]
            
            events.append(LiveFeedEvent(
                feed_name=feed.name,
                event_id=node.get("id") or f"{feed.name}:{ioc_value}",
                timestamp=ts,
                event_type="opencti_indicator",
                data={
                    ioc_type: ioc_value,
                    "confidence": node.get("confidence"),
                    "labels": labels,
                    "external_references": ext_refs,
                    "kill_chain_phases": kill_chain,
                    "score": node.get("x_opencti_score"),
                    "valid_from": node.get("valid_from"),
                    "valid_until": node.get("valid_until"),
                    "description": node.get("description")
                },
                raw=node
            ))
        return events
    
    def _parse_stix_pattern(self, pattern: str, pattern_type: str) -> tuple:
        """Parse a STIX pattern to extract IOC type and value.
        
        Common patterns are listed below.
        "[ipv4-addr:value = '1.2.3.4']"
        "[domain-name:value = 'example.com']"
        "[url:value = 'http://example.com']"
        "[file:hashes.'MD5' = 'abc123']"
        """
        import re
        
        match = re.search(
            r"\[\s*([\w-]+):([\w.'\"-]+)\s*=\s*'((?:[^'\\]|\\.)*)'",
            pattern or "",
        )
        if not match:
            return (None, None)
        obj, prop, value = match.group(1).lower(), match.group(2), match.group(3)
        if not value:
            return (None, None)
        
        if obj == "ipv4-addr":
            return ("ipv4", value)
        if obj == "ipv6-addr":
            return ("ipv6", value)
        if obj == "domain-name":
            return ("domain", value)
        if obj == "url":
            return ("url", value)
        if obj == "email-addr":
            return ("email", value)
        if obj == "file" and "hashes" in prop.lower():
            algo = re.sub(r"[^a-z0-9]", "", prop.lower().split("hashes", 1)[1])
            if algo in ("md5", "sha1", "sha256", "sha512"):
                return (algo, value)
            return {32: ("md5", value), 40: ("sha1", value),
                    64: ("sha256", value), 128: ("sha512", value)}.get(len(value), ("hash", value))
        return (None, None)
    
    async def _parse_feed_content(self, content: bytes, feed: LiveFeedSource) -> List[LiveFeedEvent]:
        """Parse feed content into events. Raises ValueError when the payload is not in the expected format."""
        events: List[LiveFeedEvent] = []
        now = datetime.now()
        stamp = now.timestamp()

        def text_events(text: str) -> None:
            for i, line in enumerate(text.splitlines()):
                line = line.strip()
                if line and not line.startswith('#') and len(line) <= 2048:
                    events.append(LiveFeedEvent(
                        feed_name=feed.name, event_id=f"{feed.name}:{i}:{stamp}", timestamp=now,
                        event_type="text_line", data={"line": line}, raw=line))
                if len(events) >= MAX_EVENTS_PER_POLL:
                    break

        if feed.parser == "json" or feed.parser == "auto":
            try:
                data = json.loads(content.decode('utf-8-sig'))
            except (ValueError, RecursionError):
                if feed.parser == "json":
                    raise ValueError("feed is not valid JSON")
                text_events(content.decode('utf-8', errors='ignore'))
                return events
            if isinstance(data, list):
                for i, item in enumerate(data[:MAX_EVENTS_PER_POLL]):
                    if isinstance(item, dict):
                        events.append(LiveFeedEvent(
                            feed_name=feed.name,
                            event_id=f"{feed.name}:{i}:{stamp}",
                            timestamp=now,
                            event_type="feed_item",
                            data=item,
                            raw=item
                        ))
            elif isinstance(data, dict):
                events.append(LiveFeedEvent(
                    feed_name=feed.name,
                    event_id=f"{feed.name}:{stamp}",
                    timestamp=now,
                    event_type="feed_data",
                    data=data,
                    raw=data
                ))
        elif feed.parser == "misp":
            events.extend(self._parse_misp(content, feed))
        elif feed.parser == "csv":
            import csv
            import io
            text = content.decode('utf-8-sig', errors='ignore')
            try:
                for i, row in enumerate(csv.DictReader(io.StringIO(text))):
                    events.append(LiveFeedEvent(
                        feed_name=feed.name,
                        event_id=f"{feed.name}:{i}:{stamp}",
                        timestamp=now,
                        event_type="csv_row",
                        data={str(k)[:64]: (v[:4096] if isinstance(v, str) else v) for k, v in row.items() if k},
                        raw=row
                    ))
                    if len(events) >= MAX_EVENTS_PER_POLL:
                        break
            except csv.Error as e:
                raise ValueError("feed is not valid CSV") from e
        elif feed.parser in ["txt", "text"]:
            text_events(content.decode('utf-8', errors='ignore'))
        elif feed.parser == "opencti":
            events.extend(self._parse_opencti(content, feed))
        
        return events
    
    def get_feed_status(self) -> Dict:
        """Get status of all live feeds"""
        return {
            name: {
                "enabled": feed.enabled,
                "protocol": feed.protocol.value,
                "connection_state": feed.connection_state,
                "last_update": feed.last_update.isoformat() if feed.last_update else None,
                "error_count": feed.error_count,
                "interval": feed.interval,
                "last_event_id": feed.last_event_id,
                "disabled_reason": feed.disabled_reason
            }
            for name, feed in self.feed_sources.items()
        }
    
    def get_metrics(self) -> Dict:
        return self.metrics.copy()
    
    async def add_feed(self, feed: LiveFeedSource):
        """Add a new live feed. An existing feed with the same name is stopped and replaced."""
        if feed.name not in self.feed_sources and len(self.feed_sources) >= MAX_LIVE_FEEDS:
            raise ValueError(f"too many live feeds (limit {MAX_LIVE_FEEDS})")
        if feed.name in self.feed_tasks:
            await self._stop_task(feed.name)
        self.feed_sources[feed.name] = feed
        if feed.enabled and self.running:
            await self._start_feed(feed)

    async def _stop_task(self, name: str):
        task = self.feed_tasks.pop(name, None)
        if task:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        conn = self.connections.pop(name, None)
        if conn is not None and hasattr(conn, "close"):
            try:
                await conn.close()
            except Exception:
                pass
    
    async def remove_feed(self, name: str):
        """Remove a live feed"""
        await self._stop_task(name)
        self._last_error.pop(name, None)
        self.feed_sources.pop(name, None)
    
    async def enable_feed(self, name: str):
        """Enable a live feed"""
        if name in self.feed_sources:
            self.feed_sources[name].enabled = True
            if self.running and name not in self.feed_tasks:
                await self._start_feed(self.feed_sources[name])
    
    async def disable_feed(self, name: str):
        """Disable a live feed"""
        if name in self.feed_sources:
            self.feed_sources[name].enabled = False
            await self._stop_task(name)
