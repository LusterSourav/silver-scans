"""
Living Threat Intelligence Platform
Self updating, plugin based threat intelligence platform with live feeds
"""
import asyncio
import logging
import json
import os
import re
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timedelta
import asyncpg
import redis.asyncio as redis

from . import ioc
from .security import env_int, env_flag
from .log_redact import redact_exception

logger = logging.getLogger(__name__)


def is_placeholder(value: Any) -> bool:
    """True when a setting is empty or still holds a template value from the example file."""
    if value is None:
        return True
    text = str(value).strip().lower()
    if not text or text in ("none", "null"):
        return True
    return text.startswith(("your_", "your-", "<", "${")) or "://your-" in text or "your_" in text


def configured_value(value: Any) -> Optional[Any]:
    """Return the value, or None when it is empty or a placeholder."""
    return None if is_placeholder(value) else value


# Environment variables a feed may reference as ${NAME}. Anything else (DATABASE_URL, the API key
# itself, cloud credentials) is never substituted, so a feed definition cannot read it.
FEED_ENV_ALLOWLIST = frozenset({
    "OTX_API_KEY", "URLHAUS_API_KEY", "NVD_API_KEY", "GITHUB_TOKEN", "VT_API_KEY",
    "MISP_URL", "MISP_KEY", "OPENCTI_URL", "OPENCTI_TOKEN",
    "TAXII_URL", "TAXII_USER", "TAXII_PASS",
    "HYBRID_ANALYSIS_API_KEY", "GREYNOISE_API_KEY", "SHODAN_API_KEY",
    "PASSIVETOTAL_USERNAME", "PASSIVETOTAL_API_KEY",
})


def feed_env_allowlist() -> frozenset:
    extra = {n.strip() for n in os.getenv("LIVING_INTEL_FEED_ENV_ALLOWLIST", "").split(",") if n.strip()}
    return FEED_ENV_ALLOWLIST | extra


def substitute_env_vars(obj: Any) -> Any:
    """Recursively substitute ${VAR_NAME} from the environment, for allow listed names only."""
    if isinstance(obj, str):
        allowed = feed_env_allowlist()

        def replace_var(match):
            var_name = match.group(1)
            if var_name not in allowed:
                return match.group(0)
            return os.getenv(var_name, match.group(0))
        return re.sub(r'\$\{([A-Za-z_][A-Za-z0-9_]*)\}', replace_var, obj)
    elif isinstance(obj, dict):
        return {k: substitute_env_vars(v) for k, v in obj.items()}
    elif isinstance(obj, list):
        return [substitute_env_vars(item) for item in obj]
    else:
        return obj


def _json_field(value: Any, default: Any) -> Any:
    """asyncpg returns JSONB as text unless a codec is set. Accept either form."""
    if value is None:
        return default
    if isinstance(value, (str, bytes)):
        try:
            value = json.loads(value)
        except (ValueError, TypeError):
            return default
    return value if isinstance(value, type(default)) else default


@dataclass
class ThreatIntelItem:
    """Universal threat intelligence item"""
    id: str
    type: str  # ioc, cve, malware, campaign, actor, tool, technique
    value: str
    confidence: float
    severity: str
    source: str
    first_seen: datetime
    last_seen: datetime
    tags: List[str] = field(default_factory=list)
    context: Dict = field(default_factory=dict)
    tlp: str = "WHITE"  # Traffic Light Protocol
    expired: bool = False


@dataclass
class FeedSource:
    """Threat intelligence feed source configuration"""
    name: str
    url: str
    type: str  # json, csv, stix, misp, opencti, taxii, rss
    auth: Dict = field(default_factory=dict)
    headers: Dict = field(default_factory=dict)
    parser: str = "auto"
    enabled: bool = True
    interval: int = 3600  # seconds
    tlp: str = "WHITE"
    tags: List[str] = field(default_factory=list)
    filters: Dict = field(default_factory=dict)
    last_update: Optional[datetime] = None
    last_hash: str = ""
    error_count: int = 0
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


class LivingIntelPlatform:
    """
    Living Threat Intelligence Platform
    Self updating, plugin based, real time threat intelligence platform
    """
    
    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.running = False
        self.startup_state = "starting"
        self.startup_error = None
        
        # Core components
        self.feed_manager = None
        self.plugin_manager = None
        self.auto_updater = None
        self.live_feed_manager = None
        
        # Storage
        self.db_pool = None
        self.redis = None
        
        # Runtime state
        self.threat_items: Dict[str, Any] = {}
        self.feed_sources: Dict[str, FeedSource] = {}
        self.plugins: Dict[str, Any] = {}
        
        # Background tasks
        self.background_tasks: List[asyncio.Task] = []
        
        # Metrics
        self.metrics = {
            "feeds_processed": 0,
            "items_ingested": 0,
            "alerts_generated": 0,
            "errors": 0,
            "last_update": None
        }
        
    async def initialize(self):
        """Initialize the platform"""
        logger.info("Initializing Living Intel Platform")
        
        # Initialize database connections
        await self._init_database()
        
        # Initialize components
        from .feeds import FeedManager
        from .plugins import PluginManager
        from .auto_updater import AutoUpdater
        from .live_feeds import LiveFeedManager
        from .enrichment import ENRICHMENT_PLUGINS
        
        self.feed_manager = FeedManager(self)
        self.plugin_manager = PluginManager(self)
        self.auto_updater = AutoUpdater(self)
        self.live_feed_manager = LiveFeedManager(self)
        self.enrichment_plugins = ENRICHMENT_PLUGINS
        
        # Load feed sources
        await self._load_feed_sources()
        
        # Load plugins
        await self.plugin_manager.load_plugins()
        
        # Start auto updater
        await self.auto_updater.start()
        
        # Register live feed event handler for automatic enrichment
        self.live_feed_manager.add_event_handler(self._enrich_and_ingest_event)
        
        # Start background tasks
        self.background_tasks = [
            asyncio.create_task(self._metrics_loop()),
            asyncio.create_task(self._health_check_loop()),
            asyncio.create_task(self._cleanup_loop())
        ]
        
        logger.info("Living Intel Platform initialized")
    
    async def _init_database(self):
        """Initialize database connections. PostgreSQL and Redis may start slower than this service,
        so connecting is retried a limited number of times with growing delays."""
        attempts = env_int("LIVING_INTEL_CONNECT_ATTEMPTS", 10, 1, 60)

        if self.config.get("postgres"):
            delay = 1.0
            for attempt in range(1, attempts + 1):
                try:
                    self.db_pool = await asyncpg.create_pool(
                        self.config["postgres"],
                        min_size=2,
                        max_size=20,
                        command_timeout=60,
                        timeout=15,
                        max_inactive_connection_lifetime=300,
                        server_settings={"application_name": "living_intel", "statement_timeout": "60000"},
                    )
                    break
                except (OSError, asyncpg.PostgresError, asyncio.TimeoutError) as e:
                    if attempt == attempts:
                        raise
                    logger.warning("PostgreSQL not ready (attempt %d/%d): %s", attempt, attempts, redact_exception(e))
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, 15.0)
            await self._init_schema()

        if self.config.get("redis"):
            self.redis = redis.from_url(
                self.config["redis"],
                encoding="utf-8",
                decode_responses=True,
                socket_connect_timeout=5,
                socket_timeout=10,
                health_check_interval=30,
            )
            delay = 1.0
            for attempt in range(1, attempts + 1):
                try:
                    await self.redis.ping()
                    break
                except Exception as e:
                    if attempt == attempts:
                        # Redis only holds a health key. Keep running, the client reconnects on its own.
                        logger.warning("Redis unreachable after %d attempts, continuing: %s", attempts, redact_exception(e))
                        break
                    logger.warning("Redis not ready (attempt %d/%d): %s", attempt, attempts, redact_exception(e))
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, 15.0)

    async def _init_schema(self):
        """Initialize database schema"""
        async with self.db_pool.acquire() as conn:
            await conn.execute("""
                CREATE TABLE IF NOT EXISTS threat_intel (
                    id TEXT PRIMARY KEY,
                    type TEXT NOT NULL,
                    value TEXT NOT NULL,
                    confidence REAL,
                    severity TEXT,
                    source TEXT,
                    first_seen TIMESTAMP,
                    last_seen TIMESTAMP,
                    tags TEXT[],
                    context JSONB,
                    tlp TEXT DEFAULT 'WHITE',
                    expired BOOLEAN DEFAULT FALSE,
                    created_at TIMESTAMP DEFAULT NOW(),
                    updated_at TIMESTAMP DEFAULT NOW()
                );
                
                CREATE INDEX IF NOT EXISTS idx_threat_intel_value ON threat_intel(value);
                CREATE INDEX IF NOT EXISTS idx_threat_intel_type ON threat_intel(type);
                CREATE INDEX IF NOT EXISTS idx_threat_intel_source ON threat_intel(source);
                CREATE INDEX IF NOT EXISTS idx_threat_intel_last_seen ON threat_intel(last_seen);
                
                CREATE TABLE IF NOT EXISTS feed_sources (
                    name TEXT PRIMARY KEY,
                    url TEXT NOT NULL,
                    type TEXT NOT NULL,
                    auth JSONB,
                    headers JSONB,
                    parser TEXT,
                    enabled BOOLEAN DEFAULT TRUE,
                    interval INTEGER DEFAULT 3600,
                    tlp TEXT DEFAULT 'WHITE',
                    tags TEXT[],
                    filters JSONB,
                    last_update TIMESTAMP,
                    last_hash TEXT,
                    error_count INTEGER DEFAULT 0,
                    created_at TIMESTAMP DEFAULT NOW(),
                    updated_at TIMESTAMP DEFAULT NOW()
                );
                
                CREATE TABLE IF NOT EXISTS feed_items (
                    id TEXT PRIMARY KEY,
                    feed_source TEXT REFERENCES feed_sources(name),
                    item_id TEXT NOT NULL,
                    data JSONB NOT NULL,
                    ingested_at TIMESTAMP DEFAULT NOW(),
                    processed BOOLEAN DEFAULT FALSE
                );
                
                CREATE INDEX IF NOT EXISTS idx_feed_items_source ON feed_items(feed_source);
                CREATE INDEX IF NOT EXISTS idx_feed_items_ingested ON feed_items(ingested_at);
            """)
    
    async def _load_feed_sources(self):
        """Load feed sources from database and config"""
        # Builtin feed sources with environment variable placeholders
        default_feeds_raw = {
            "alienvault_otx": {
                "name": "alienvault_otx",
                "url": "https://otx.alienvault.com/api/v1/pulses/subscribed",
                "type": "json",
                "auth": {"api_key": "${OTX_API_KEY}"},
                "parser": "alienvault_otx",
                "interval": 3600,
                "tags": ["otx", "pulses", "ioc"]
            },
            "abuse_ch_sslbl": {
                "name": "abuse_ch_sslbl",
                "url": "https://sslbl.abuse.ch/blacklist/sslipblacklist.csv",
                "type": "csv",
                "parser": "abuse_ch_sslbl",
                "interval": 3600,
                "tags": ["ssl", "c2", "malware"]
            },
            "abuse_ch_feodotracker": {
                "name": "abuse_ch_feodotracker",
                "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
                "type": "csv",
                "parser": "abuse_ch_feodo",
                "interval": 3600,
                "tags": ["feodo", "c2", "banking"]
            },
            "abuse_ch_urlhaus": {
                "name": "abuse_ch_urlhaus",
                "url": "https://urlhaus-api.abuse.ch/v1/urls/recent/",
                "type": "json",
                "auth": {"api_key": "${URLHAUS_API_KEY}", "auth_type": "header_auth_key"},
                "parser": "urlhaus_api",
                "interval": 1800,
                "tags": ["urlhaus", "malware", "url"]
            },
            "blocklist_de": {
                "name": "blocklist_de",
                "url": "https://lists.blocklist.de/lists/all.txt",
                "type": "txt",
                "parser": "blocklist_de",
                "interval": 3600,
                "tags": ["blocklist", "ssh", "bruteforce"]
            },
            "spamhaus_drop": {
                "name": "spamhaus_drop",
                "url": "https://www.spamhaus.org/drop/drop.txt",
                "type": "txt",
                "parser": "spamhaus_drop",
                "interval": 86400,
                "tags": ["spamhaus", "drop", "network"]
            },
            "spamhaus_edrop": {
                "name": "spamhaus_edrop",
                "url": "https://www.spamhaus.org/drop/edrop.txt",
                "type": "txt",
                "parser": "spamhaus_edrop",
                "interval": 86400,
                "tags": ["spamhaus", "edrop", "network"]
            },
            "emerging_threats": {
                "name": "emerging_threats",
                "url": "https://rules.emergingthreats.net/blockrules/compromised-ips.txt",
                "type": "txt",
                "parser": "emerging_threats",
                "interval": 3600,
                "tags": ["emerging_threats", "compromised"]
            },
            "tor_exit_nodes": {
                "name": "tor_exit_nodes",
                "url": "https://check.torproject.org/torbulkexitlist",
                "type": "txt",
                "parser": "tor_exit_nodes",
                "interval": 3600,
                "tags": ["tor", "exit_nodes", "anonymity"]
            },
            "cisa_known_exploited": {
                "name": "cisa_known_exploited",
                "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "type": "json",
                "parser": "cisa_kev",
                "interval": 86400,
                "tags": ["cisa", "kev", "exploited", "vulnerability"]
            },
            "nvd_recent": {
                "name": "nvd_recent",
                "url": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                "type": "json",
                "auth": {"api_key": "${NVD_API_KEY}"},
                "parser": "nvd_cve_api",
                "interval": 3600,
                "tags": ["nvd", "cve", "vulnerability"]
            },
            "github_advisories": {
                "name": "github_advisories",
                "url": "https://api.github.com/advisories",
                "type": "json",
                # A token raises the GitHub rate limit from 60 to 5000 requests per hour
                "auth": {"token": "${GITHUB_TOKEN}"},
                "parser": "github_advisories",
                "interval": 3600,
                "enabled": True,
                "tags": ["github", "advisory", "vulnerability"]
            }
        }
        
        # Store raw auth with placeholders for runtime resolution
        default_feeds = {}
        for name, feed_dict in default_feeds_raw.items():
            raw_auth = feed_dict.pop("auth", {}).copy()
            feed = FeedSource(**feed_dict)
            feed.set_raw_auth(raw_auth)
            default_feeds[name] = feed
        
        # Load from database
        if self.db_pool:
            async with self.db_pool.acquire() as conn:
                rows = await conn.fetch("SELECT * FROM feed_sources WHERE enabled = TRUE")
                for row in rows:
                    raw_auth = _json_field(row["auth"], {})
                    feed = FeedSource(
                        name=row["name"],
                        url=row["url"],
                        type=row["type"],
                        headers=_json_field(row["headers"], {}),
                        parser=row["parser"],
                        enabled=row["enabled"],
                        interval=row["interval"],
                        tlp=row["tlp"],
                        tags=row["tags"] or [],
                        filters=_json_field(row["filters"], {}),
                        last_update=row["last_update"],
                        last_hash=row["last_hash"] or "",
                        error_count=row["error_count"] or 0
                    )
                    feed.set_raw_auth(raw_auth)
                    self.feed_sources[row["name"]] = feed
        
        # Add defaults for any missing
        for name, feed in default_feeds.items():
            if name not in self.feed_sources:
                self.feed_sources[name] = feed
    
    async def start(self):
        """Start the platform"""
        self.running = True
        logger.info("Living Intel Platform started")
        
        # Start feed processing
        self.background_tasks.append(asyncio.create_task(self.feed_manager.run_feeds()))
        
        # Start live feeds
        await self.live_feed_manager.start()
    
    async def stop(self):
        """Stop the platform"""
        self.running = False
        
        for task in self.background_tasks:
            task.cancel()
        
        await asyncio.gather(*self.background_tasks, return_exceptions=True)
        
        if self.feed_manager:
            await self.feed_manager.stop()

        # Stop live feed manager
        if self.live_feed_manager:
            await self.live_feed_manager.stop()
        
        # Stop auto updater
        if self.auto_updater:
            self.auto_updater.stop()
        
        # Cleanup plugins
        if self.plugin_manager:
            await self.plugin_manager.cleanup()
        
        if self.db_pool:
            await self.db_pool.close()
        
        if self.redis:
            closer = getattr(self.redis, "aclose", None) or self.redis.close
            await closer()
        
        logger.info("Living Intel Platform stopped")
    
    async def _metrics_loop(self):
        """Collect and log metrics"""
        while True:
            await asyncio.sleep(300)
            logger.debug(f"Platform Metrics: {self.metrics}")
    
    async def _health_check_loop(self):
        """Health check for all components"""
        while True:
            await asyncio.sleep(60)
            try:
                await self._check_health()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.warning("Health check failed: %s", redact_exception(e))
    
    async def _cleanup_loop(self):
        """Cleanup old data"""
        while True:
            await asyncio.sleep(3600)
            try:
                await self._cleanup_old_data()
            except asyncio.CancelledError:
                raise
            except Exception as e:
                logger.warning("Cleanup failed: %s", redact_exception(e))
    
    async def _check_health(self):
        """Check health of all components"""
        health = {
            "database": "ok" if self.db_pool else "not_configured",
            "redis": "ok" if self.redis else "not_configured",
            "feeds": len([f for f in self.feed_sources.values() if f.enabled]),
            "plugins": len(self.plugins),
            "metrics": self.metrics
        }
        
        # Store health in Redis
        if self.redis:
            await self.redis.setex(
                "living_intel:health",
                120,
                json.dumps(health, default=str)
            )
    
    async def _cleanup_old_data(self):
        """Clean up old threat intelligence data"""
        if not self.db_pool:
            return
        
        async with self.db_pool.acquire() as conn:
            # Archive old items
            await conn.execute("""
                DELETE FROM threat_intel 
                WHERE last_seen < $1 AND expired = TRUE
            """, datetime.now() - timedelta(days=365))
            
            # Clean old feed items
            await conn.execute("""
                DELETE FROM feed_items 
                WHERE ingested_at < $1
            """, datetime.now() - timedelta(days=30))
    
    async def ingest_threat_item(self, item: ThreatIntelItem) -> bool:
        """Ingest a threat intelligence item. The indicator is validated and normalized first,
        so malformed or hostile values from any source never reach the database."""
        if not self.db_pool:
            return False

        try:
            if not ioc.sanitize_item(item):
                self.metrics["rejected"] = self.metrics.get("rejected", 0) + 1
                return False
            async with self.db_pool.acquire() as conn:
                await conn.execute("""
                    INSERT INTO threat_intel (id, type, value, confidence, severity, source, first_seen, last_seen, tags, context, tlp, expired)
                    VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
                    ON CONFLICT (id) DO UPDATE SET
                        last_seen = EXCLUDED.last_seen,
                        confidence = GREATEST(threat_intel.confidence, EXCLUDED.confidence),
                        tags = ARRAY(SELECT DISTINCT t FROM unnest(threat_intel.tags || EXCLUDED.tags) AS t LIMIT 50),
                        context = threat_intel.context || EXCLUDED.context,
                        updated_at = NOW()
                """, 
                item.id, item.type, item.value, item.confidence, item.severity,
                item.source, item.first_seen, item.last_seen,
                item.tags, json.dumps(item.context, default=str), item.tlp, item.expired
                )
            
            self.metrics["items_ingested"] += 1
            return True
        except Exception as e:
            logger.error("Failed to ingest threat item: %s", redact_exception(e))
            self.metrics["errors"] += 1
            return False
    
    MAX_QUERY_LIMIT = 5000
    DEFAULT_QUERY_LIMIT = 1000
    MAX_QUERY_OFFSET = 1_000_000

    @staticmethod
    def _like_escape(text: str) -> str:
        """Escape LIKE wildcards so a caller cannot turn a lookup into a full table scan."""
        return text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")

    async def query_threat_intel(self, query: Dict) -> List[Dict]:
        """Query threat intelligence. All values are bound parameters. Raises ValueError for bad input."""
        if not self.db_pool:
            return []
        if not isinstance(query, dict):
            raise ValueError("query must be an object")

        def text_field(name: str, max_len: int = 256) -> Optional[str]:
            val = query.get(name)
            if val is None:
                return None
            if not isinstance(val, str) or not val or len(val) > max_len or ioc.has_control_chars(val):
                raise ValueError(f"{name} must be a short string")
            return val

        conditions = []
        params = []

        def add(sql: str, value):
            params.append(value)
            conditions.append(sql.format(n=len(params)))

        if (v := text_field("type")) is not None:
            add("type = ${n}", v.lower())
        if (v := text_field("value")) is not None:
            add("value ILIKE ${n} ESCAPE '\\'", f"%{self._like_escape(v)}%")
        if (v := text_field("source")) is not None:
            add("source = ${n}", v)
        if (v := text_field("severity", 16)) is not None:
            add("severity = ${n}", v.upper())
        if query.get("tags") is not None:
            tags = query["tags"]
            if not isinstance(tags, list) or len(tags) > 50 or not all(isinstance(t, str) and 0 < len(t) <= 64 for t in tags):
                raise ValueError("tags must be a list of up to 50 short strings")
            add("tags && ${n}", tags)
        if query.get("since") is not None:
            since = ioc.parse_timestamp(query["since"])
            if since is None:
                raise ValueError("since must be an ISO 8601 date or an epoch time")
            add("last_seen > ${n}", since)

        def int_field(name: str, default: int, low: int, high: int) -> int:
            raw = query.get(name, default)
            if isinstance(raw, bool) or not isinstance(raw, (int, str)):
                raise ValueError(f"{name} must be an integer")
            try:
                return max(low, min(high, int(raw)))
            except ValueError:
                raise ValueError(f"{name} must be an integer")

        limit = int_field("limit", self.DEFAULT_QUERY_LIMIT, 1, self.MAX_QUERY_LIMIT)
        offset = int_field("offset", 0, 0, self.MAX_QUERY_OFFSET)

        where_clause = "WHERE " + " AND ".join(conditions) if conditions else ""
        params.extend([limit, offset])
        query_sql = f"""
            SELECT * FROM threat_intel 
            {where_clause}
            ORDER BY last_seen DESC
            LIMIT ${len(params) - 1} OFFSET ${len(params)}
        """
        
        async with self.db_pool.acquire() as conn:
            rows = await conn.fetch(query_sql, *params)
            return [dict(row) for row in rows]
    
    async def search_iocs(self, ioc_type: str, value: str) -> List[Dict]:
        """Search for specific IOC"""
        return await self.query_threat_intel({
            "type": ioc_type,
            "value": value
        })
    
    def get_feed_status(self) -> Dict:
        return {
            name: {
                "enabled": feed.enabled,
                "last_update": feed.last_update.isoformat() if feed.last_update else None,
                "error_count": feed.error_count,
                "interval": feed.interval
            }
            for name, feed in self.feed_sources.items()
        }
    
    async def _enrich_and_ingest_event(self, item: 'ThreatIntelItem'):
        """Enrich and ingest a threat intelligence item from live feeds"""
        # Run plugin manager enrichment (which uses already initialized plugins)
        item = await self.plugin_manager.enrich_item(item)
        
        # Ingest into platform
        await self.ingest_threat_item(item)
    
    def get_live_feed_status(self) -> Dict:
        """Get live feed manager status"""
        return self.live_feed_manager.get_feed_status()
    
    def get_live_feed_metrics(self) -> Dict:
        """Get live feed manager metrics"""
        return self.live_feed_manager.get_metrics()
    
    async def add_live_feed(self, feed):
        """Add a new live feed"""
        await self.live_feed_manager.add_feed(feed)
    
    async def remove_live_feed(self, name: str):
        """Remove a live feed"""
        await self.live_feed_manager.remove_feed(name)
    
    def get_enrichment_plugins(self) -> List[str]:
        """Get list of available enrichment plugins"""
        return list(self.enrichment_plugins.keys())
    
    def get_metrics(self) -> Dict:
        base_metrics = self.metrics.copy()
        base_metrics["live_feeds"] = self.live_feed_manager.get_metrics()
        return base_metrics

    async def delete_user_intel(self, user_id: str):
        """Delete user's threat intelligence data"""
        if not self.db_pool:
            return
        async with self.db_pool.acquire() as conn:
            await conn.execute(
                "DELETE FROM threat_intel WHERE context->>'user_id' = $1",
                user_id
            )
            await conn.execute(
                "DELETE FROM feed_items WHERE data->>'user_id' = $1",
                user_id
            )


class ThreatIntelPlugin:
    """Base class for threat intelligence plugins"""
    
    def __init__(self, platform: 'LivingIntelPlatform'):
        self.platform = platform
        self.name = self.__class__.__name__
        self.enabled = True
    
    async def initialize(self):
        """Initialize plugin"""
        pass
    
    async def process(self, item: ThreatIntelItem) -> Optional[ThreatIntelItem]:
        """Process a threat intelligence item"""
        return item
    
    async def enrich(self, item: ThreatIntelItem) -> ThreatIntelItem:
        """Enrich threat intelligence item"""
        return item
    
    async def hunt(self, query: Dict) -> List[ThreatIntelItem]:
        """Threat hunting query"""
        return []
    
    async def cleanup(self):
        """Cleanup resources"""
        pass
