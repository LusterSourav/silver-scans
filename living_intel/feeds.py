"""
Feed Management System
Handles ingestion, parsing, and processing of threat intelligence feeds

Every download goes through security.request_limited: SSRF checks on each hop, a byte cap and
timeouts. Every parsed indicator goes through ioc.normalize_ioc, so junk never reaches the
database. A failing feed backs off on its own and never stops the other feeds.
"""
import asyncio
import csv
import hashlib
import io
import json
import logging
import random
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

from living_intel import ioc
from living_intel.log_redact import redact_exception
from living_intel.platform import ThreatIntelItem, FeedSource, substitute_env_vars
from living_intel.security import (
    env_int, gunzip_limited, make_session, max_feed_bytes, request_limited, validate_headers,
)

logger = logging.getLogger(__name__)

# Rows read from one CSV feed and items kept from one feed run
MAX_ITEMS_PER_FEED = 250_000
MAX_CSV_FIELD = 4096
MIN_BACKOFF = 60
MAX_BACKOFF = 3600


def _first(row: Dict, *names: str) -> str:
    """First non empty string value in a row for any of the given lower case column names."""
    for name in names:
        value = row.get(name)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ""



# Feeds whose token only raises a rate limit. When the provider rejects the token,
# the feed falls back to anonymous access instead of failing.
OPTIONAL_TOKEN_FEEDS = {"github_advisories", "github_advisories_live"}
_warned_token_rejected: set = set()

class FeedManager:
    """Manages threat intelligence feed ingestion and processing"""
    
    def __init__(self, platform):
        self.platform = platform
        self.parsers = {}
        self.running = False
        self.feed_tasks: Dict[str, asyncio.Task] = {}
        
        # Register builtin parsers
        self._register_parsers()
    
    def _register_parsers(self):
        """Register builtin feed parsers"""
        self.parsers = {
            "json": self._parse_json,
            "json_gz": self._parse_json_gz,
            "csv": self._parse_csv,
            "txt": self._parse_txt,
            "stix": self._parse_stix,
            "misp": self._parse_misp,
            "alienvault_otx": self._parse_alienvault_otx,
            "abuse_ch_sslbl": self._parse_abuse_ch_sslbl,
            "abuse_ch_feodo": self._parse_abuse_ch_feodo,
            "urlhaus": self._parse_urlhaus,
            "urlhaus_api": self._parse_urlhaus_api,
            "blocklist_de": self._parse_blocklist_de,
            "spamhaus_drop": self._parse_spamhaus_drop,
            "spamhaus_edrop": self._parse_spamhaus_edrop,
            "emerging_threats": self._parse_emerging_threats,
            "tor_exit_nodes": self._parse_tor_exit_nodes,
            "cisa_kev": self._parse_cisa_kev,
            "nvd_cve": self._parse_nvd_cve,
            "nvd_cve_api": self._parse_nvd_cve_api,
            "github_advisories": self._parse_github_advisories,
        }
    
    # Task control

    async def run_feeds(self):
        """Start a loop for every enabled feed that has none"""
        self.running = True
        for name, feed in list(self.platform.feed_sources.items()):
            if feed.enabled:
                self.start_feed(name)

    def start_feed(self, name: str):
        task = self.feed_tasks.get(name)
        if task and not task.done():
            return
        self.feed_tasks[name] = asyncio.create_task(self._run_feed_loop(name))

    def stop_feed(self, name: str):
        task = self.feed_tasks.pop(name, None)
        if task:
            task.cancel()

    async def stop(self):
        self.running = False
        tasks = list(self.feed_tasks.values())
        self.feed_tasks.clear()
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

    @staticmethod
    def backoff_seconds(error_count: int, interval: int = 0) -> float:
        """Delay after a failure: doubles with each consecutive error, capped, with jitter."""
        base = min(MAX_BACKOFF, MIN_BACKOFF * (2 ** max(0, min(error_count, 10) - 1)))
        return base * random.uniform(0.9, 1.1)

    async def _run_feed_loop(self, feed_name: str):
        """Run a single feed on its interval. Errors are logged and retried with backoff."""
        feed = self.platform.feed_sources.get(feed_name)
        if feed is None:
            return
        # Spread start times so every feed does not hit the network at once
        await asyncio.sleep(random.uniform(0, 5))
        
        while self.platform.feed_sources.get(feed_name) is feed:
            try:
                if feed.enabled:
                    await self._process_feed(feed)
                await asyncio.sleep(max(60, feed.interval))
            except asyncio.CancelledError:
                break
            except Exception:
                # _process_feed has logged the failure and counted it
                await asyncio.sleep(self.backoff_seconds(feed.error_count, feed.interval))
    
    # Download and ingest

    def _auth_headers(self, feed: FeedSource) -> Dict[str, str]:
        headers = validate_headers(dict(feed.headers) if isinstance(feed.headers, dict) else {})
        auth = feed.get_resolved_auth()
        if not isinstance(auth, dict):
            logger.warning("Feed %s: auth is not an object, ignoring it", feed.name)
            auth = {}
        api_key = auth.get("api_key")
        token = auth.get("token")
        if isinstance(api_key, str) and api_key:
            if feed.name == "nvd_recent":
                headers["apiKey"] = api_key
            elif feed.name == "abuse_ch_urlhaus" or auth.get("auth_type") == "header_auth_key":
                headers["Auth-Key"] = api_key
            elif auth.get("auth_type") == "header_api_key":
                headers["apiKey"] = api_key
            else:
                headers["Authorization"] = f"Bearer {api_key}"
        elif isinstance(token, str) and token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    async def _process_feed(self, feed: FeedSource):
        """Download, parse and ingest a single feed"""
        logger.debug("Processing feed: %s", feed.name)
        
        try:
            headers = self._auth_headers(feed)
            url = substitute_env_vars(feed.url).strip()
            async with make_session(total=120) as session:
                status, content = await request_limited(
                    session, "GET", url, headers=headers, max_bytes=max_feed_bytes())
                if status == 401 and feed.name in OPTIONAL_TOKEN_FEEDS and "Authorization" in headers:
                    # The token is optional for this feed. A rejected token should not stop the feed.
                    if feed.name not in _warned_token_rejected:
                        _warned_token_rejected.add(feed.name)
                        logger.warning("Feed %s: GitHub rejected GITHUB_TOKEN, using anonymous access. "
                                       "Replace the token in .env to get the higher rate limit.", feed.name)
                    headers.pop("Authorization", None)
                    status, content = await request_limited(
                        session, "GET", url, headers=headers, max_bytes=max_feed_bytes())
            if status != 200:
                snippet = " ".join(content.decode("utf-8", "replace").split())[:200]
                raise RuntimeError(f"HTTP {status} {snippet}".strip())

            content_hash = hashlib.sha256(content).hexdigest()
            if content_hash == feed.last_hash:
                logger.debug("Feed %s unchanged, skipping", feed.name)
                feed.error_count = 0
                return

            parser = self.parsers.get(feed.parser, self._parse_auto)
            items = await parser(content, feed)
            if len(items) > MAX_ITEMS_PER_FEED:
                logger.warning("Feed %s produced %d items, keeping the first %d", feed.name, len(items), MAX_ITEMS_PER_FEED)
                items = items[:MAX_ITEMS_PER_FEED]

            ingested = 0
            for item in items:
                try:
                    if isinstance(item, dict):
                        item = ThreatIntelItem(**item)
                    if await self.platform.ingest_threat_item(item):
                        ingested += 1
                except Exception as e:
                    logger.debug("Feed %s: skipped one item: %s", feed.name, redact_exception(e))
                if ingested % 500 == 499:
                    await asyncio.sleep(0)

            feed.last_hash = content_hash
            feed.last_update = datetime.now()
            feed.error_count = 0
            self.platform.metrics["feeds_processed"] += 1
            await self._update_feed_status(feed, success=True)
            log = logger.info if ingested else logger.debug
            log("Feed %s: ingested %d of %d items", feed.name, ingested, len(items))

        except asyncio.CancelledError:
            raise
        except Exception as e:
            feed.error_count += 1
            logger.error("Feed %s failed: %s", feed.name, redact_exception(e))
            await self._update_feed_status(feed, success=False)
            raise
    
    async def _update_feed_status(self, feed, success: bool, error: str = None):
        """Update feed status in database"""
        if not self.platform.db_pool:
            return
        
        try:
            async with self.platform.db_pool.acquire() as conn:
                await conn.execute("""
                    UPDATE feed_sources SET 
                        last_update = $1,
                        last_hash = $2,
                        error_count = $3,
                        updated_at = NOW()
                    WHERE name = $4
                """, 
                feed.last_update,
                feed.last_hash,
                feed.error_count,
                feed.name
                )
        except Exception as e:
            logger.error("Failed to update feed status: %s", redact_exception(e))
    
    # Parser helpers

    @staticmethod
    def _decode(content: bytes) -> str:
        return content.decode("utf-8-sig", errors="ignore")

    @staticmethod
    def _load_json(content: bytes) -> Any:
        try:
            return json.loads(content.decode("utf-8-sig"))
        except (ValueError, RecursionError) as e:
            raise ValueError("feed is not valid JSON") from e

    def _make_item(self, feed, source: str, ioc_type: str, value: Any, *, confidence: float,
                   severity: str, tags: List[str], context: Optional[Dict] = None) -> Optional[Dict]:
        """Build an item dict from one indicator, or None when the indicator fails validation."""
        normalized = ioc.normalize_ioc(ioc_type, value)
        if normalized is None:
            return None
        ioc_type, value = normalized
        now = datetime.now()
        tlp = str(getattr(feed, "tlp", "WHITE") or "WHITE").upper()
        return {
            "id": ioc.stable_id(source, ioc_type, value),
            "type": ioc_type,
            "value": value,
            "confidence": confidence,
            "severity": severity,
            "source": source,
            "first_seen": now,
            "last_seen": now,
            "tags": ioc.clean_tags(tags),
            "context": ioc.clean_context(context or {}),
            "tlp": tlp if tlp in ioc.VALID_TLP else "WHITE",
        }

    def _csv_rows(self, content: bytes) -> List[Dict[str, str]]:
        """Read CSV text that may carry '#' comment lines, including a commented header.

        Column names are lower cased and stripped. Over long fields, ragged rows and bad quoting
        are tolerated. Reading stops at MAX_ITEMS_PER_FEED rows.
        """
        text = self._decode(content)
        lines = text.splitlines()
        header_hint: Optional[str] = None
        data_lines: List[str] = []
        for line in lines:
            stripped = line.strip()
            if not stripped:
                continue
            if stripped.startswith(("#", ";")):
                candidate = stripped.lstrip("#; ").strip()
                if "," in candidate:
                    header_hint = candidate
                continue
            data_lines.append(line)
        if not data_lines:
            return []

        def split(line: str) -> List[str]:
            try:
                return next(csv.reader([line], skipinitialspace=True))
            except (csv.Error, StopIteration):
                return []

        header: List[str]
        first = split(data_lines[0])
        if header_hint:
            hint = split(header_hint)
            hint_l = [h.strip().lower() for h in hint]
            if len(hint) == len(first) and any(h and h in [c.strip().lower() for c in first] for h in hint_l):
                data_lines = data_lines[1:]        # the first line repeats the header
            header = hint_l
        else:
            header = [h.strip().lower() for h in first]
            data_lines = data_lines[1:]
        rows: List[Dict[str, str]] = []
        for line in data_lines:
            values = split(line)
            if not values:
                continue
            rows.append({h: v[:MAX_CSV_FIELD] for h, v in zip(header, values) if h})
            if len(rows) >= MAX_ITEMS_PER_FEED:
                break
        return rows

    @staticmethod
    def _text_lines(content: bytes, comment_prefixes=("#", ";")) -> List[str]:
        text = content.decode("utf-8-sig", errors="ignore")
        lines = []
        for line in text.splitlines():
            line = line.strip()
            if line and not line.startswith(comment_prefixes) and len(line) <= 2048:
                lines.append(line)
            if len(lines) >= MAX_ITEMS_PER_FEED:
                break
        return lines

    # Generic parsers
    
    async def _parse_auto(self, content: bytes, feed) -> List:
        """Auto detect and parse feed content"""
        head = content.lstrip()[:200]
        if head.startswith((b'{', b'[')):
            return await self._parse_json(content, feed)
        elif content.startswith(b'\x1f\x8b'):  # gzip
            return await self._parse_json_gz(content, feed)
        elif b',' in head and b'\n' in content[:400]:
            return await self._parse_csv(content, feed)
        else:
            return await self._parse_txt(content, feed)
    
    async def _parse_json(self, content: bytes, feed) -> List:
        data = self._load_json(content)
        items: Any = []
        
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            for key in ('data', 'results', 'pulses'):
                if key in data:
                    items = data[key]
                    break
            else:
                items = [data]
        if not isinstance(items, list):
            items = [items]
        
        out = []
        for item in items[:MAX_ITEMS_PER_FEED]:
            if isinstance(item, dict):
                normalized = self._normalize_item(item, feed)
                if normalized:
                    out.append(normalized)
        return out
    
    async def _parse_json_gz(self, content: bytes, feed) -> List:
        decompressed = gunzip_limited(content, max_feed_bytes())
        return await self._parse_json(decompressed, feed)
    
    async def _parse_csv(self, content: bytes, feed) -> List:
        items = []
        for row in self._csv_rows(content):
            item = self._normalize_item(row, feed)
            if item:
                items.append(item)
        return items
    
    async def _parse_txt(self, content: bytes, feed) -> List:
        items = []
        for line in self._text_lines(content):
            items.extend(self._parse_text_line(line, feed))
        return items
    
    def _parse_text_line(self, line: str, feed=None) -> List[Dict]:
        """Extract IOCs from one text line. Each whitespace, comma or semicolon separated token
        is typed and validated, and tokens that are not indicators are ignored."""
        out: List[Dict] = []
        seen = set()
        for token in re.split(r"[\s,;|]+", line)[:20]:
            token = token.strip("\"'()[]<>")
            kind = ioc.guess_type(token)
            if kind == "unknown":
                continue
            item = self._make_item(
                feed, "text_feed", kind, token, confidence=0.7, severity="MEDIUM",
                tags=["text_feed"], context={"source_line": line[:256]})
            if item and (item["type"], item["value"]) not in seen:
                seen.add((item["type"], item["value"]))
                out.append(item)
            if len(out) >= 5:
                break
        return out
    
    async def _parse_stix(self, content: bytes, feed) -> List:
        # STIX/TAXII parsing would go here
        return []
    
    async def _parse_misp(self, content: bytes, feed) -> List:
        # MISP format parsing
        return []
    
    def _normalize_item(self, item: Dict, feed) -> Optional[Dict]:
        """Normalize feed item to ThreatIntelItem format. Returns None when no valid indicator is found."""
        # Extract IOC from various feed formats
        ioc_mappings = {
            'ip': ['ip', 'ipv4', 'ipv6', 'destination.ip', 'source.ip', 'ip_src', 'ip_dst'],
            'url': ['url', 'uri', 'link'],
            'domain': ['domain', 'hostname', 'fqdn', 'url_domain'],
            'hash': ['hash', 'md5', 'sha1', 'sha256', 'sha512', 'file_hash'],
            'email': ['email', 'from', 'sender'],
            'cidr': ['cidr', 'network', 'subnet'],
            'registry': ['registry', 'registry_key', 'regkey'],
            'mutex': ['mutex', 'mutex_name'],
            'file_path': ['file_path', 'path', 'filename'],
            'registry_value': ['registry_value', 'reg_value']
        }
        
        ioc_value = None
        ioc_type = "unknown"
        
        for ioc_type_key, field_names in ioc_mappings.items():
            for field in field_names:
                value = item.get(field)
                if isinstance(value, str) and value.strip():
                    ioc_value = value.strip()
                    ioc_type = ioc_type_key
                    break
            if ioc_value:
                break
        
        # Check for direct IOC fields
        if not ioc_value:
            for key in ['indicator', 'ioc', 'observable', 'value', 'artifact']:
                value = item.get(key)
                if isinstance(value, (str, int)) and not isinstance(value, bool) and str(value).strip():
                    ioc_value = str(value).strip()
                    ioc_type = self._guess_ioc_type(ioc_value)
                    break
        
        if not ioc_value:
            return None

        # A field name can lie (a "domain" column holding a URL, a "hash" column holding a SHA-256)
        if ioc_type in ("ip", "domain", "hash", "url"):
            guessed = ioc.guess_type(ioc_value)
            if guessed != "unknown":
                ioc_type = guessed

        source = getattr(feed, "name", "feed") or "feed"
        return self._make_item(
            feed, "feed", ioc_type, ioc_value, confidence=0.7, severity="MEDIUM",
            tags=["feed"] + list(getattr(feed, "tags", []) or []),
            context={"source_feed": source})
    
    def _guess_ioc_type(self, value: str) -> str:
        guessed = ioc.guess_type(value)
        # Keep the historic generic name for unmatched strings
        return guessed
    
    def _validate_ioc(self, ioc_type: str, value: str) -> bool:
        return ioc.validate_ioc(ioc_type, value)
    
    # Feed specific parsers
    
    async def _parse_alienvault_otx(self, content: bytes, feed) -> List:
        data = self._load_json(content)
        pulses = data.get('results', data.get('pulses', [])) if isinstance(data, dict) else data
        items = []
        
        for pulse in pulses if isinstance(pulses, list) else []:
            if not isinstance(pulse, dict):
                continue
            indicators = pulse.get('indicators', [])
            for indicator in indicators if isinstance(indicators, list) else []:
                if not isinstance(indicator, dict):
                    continue
                item = self._normalize_item(indicator, feed)
                if item:
                    item['context'] = ioc.clean_context({
                        'pulse_id': pulse.get('id'),
                        'pulse_name': pulse.get('name'),
                        'pulse_tags': pulse.get('tags', []),
                        'pulse_created': pulse.get('created'),
                        'pulse_modified': pulse.get('modified')
                    })
                    items.append(item)
            if len(items) >= MAX_ITEMS_PER_FEED:
                break
        return items
    
    async def _parse_abuse_ch_sslbl(self, content: bytes, feed) -> List:
        items = []
        for row in self._csv_rows(content):
            item = self._make_item(
                feed, "abuse_ch_sslbl", "ipv4", _first(row, "ip_address", "ip", "dstip", "dst_ip"),
                confidence=0.9, severity="HIGH", tags=["sslbl", "c2", "malware"],
                context={"port": _first(row, "port", "dstport", "dst_port"),
                         "first_seen": _first(row, "first_seen", "listingdate"),
                         "last_online": _first(row, "last_online")})
            if item:
                items.append(item)
        return items
    
    async def _parse_abuse_ch_feodo(self, content: bytes, feed) -> List:
        items = []
        for row in self._csv_rows(content):
            item = self._make_item(
                feed, "abuse_ch_feodo", "ipv4", _first(row, "ip", "ip_address", "dst_ip", "dstip"),
                confidence=0.9, severity="HIGH", tags=["feodo", "c2", "banking", "trojan"],
                context={"port": _first(row, "port", "dst_port"), "version": _first(row, "version"),
                         "malware": _first(row, "malware")})
            if item:
                items.append(item)
        return items
    
    async def _parse_urlhaus(self, content: bytes, feed) -> List:
        items = []
        for row in self._csv_rows(content):
            item = self._make_item(
                feed, "urlhaus", "url", _first(row, "url"),
                confidence=0.9, severity="HIGH", tags=["urlhaus", "malware", "url"],
                context={"threat": _first(row, "threat"), "tags": _first(row, "tags"),
                         "urlhaus_link": _first(row, "urlhaus_link"), "date_added": _first(row, "date_added", "dateadded")})
            if item:
                items.append(item)
        return items
    
    async def _parse_blocklist_de(self, content: bytes, feed) -> List:
        items = []
        for line in self._text_lines(content, ("#",)):
            parts = line.split('\t') if '\t' in line else line.split()
            item = self._make_item(
                feed, "blocklist_de", "ipv4", parts[0] if parts else "",
                confidence=0.8, severity="HIGH", tags=["blocklist", "ssh", "bruteforce"],
                context={"port": parts[1] if len(parts) > 1 else "", "service": parts[2] if len(parts) > 2 else ""})
            if item:
                items.append(item)
        return items
    
    async def _parse_spamhaus_drop(self, content: bytes, feed) -> List:
        items = []
        for line in self._text_lines(content, (";", "#")):
            # "1.2.3.0/24 ; SBL12345"
            head, _, rest = line.partition(";")
            item = self._make_item(
                feed, "spamhaus_drop", "cidr", head.strip().split()[0] if head.strip() else "",
                confidence=0.9, severity="HIGH", tags=["spamhaus", "drop", "network"],
                context={"description": rest.strip()[:128]})
            if item:
                items.append(item)
        return items
    
    async def _parse_spamhaus_edrop(self, content: bytes, feed) -> List:
        return await self._parse_spamhaus_drop(content, feed)
    
    async def _parse_emerging_threats(self, content: bytes, feed) -> List:
        items = []
        for line in self._text_lines(content, ("#",)):
            item = self._make_item(
                feed, "emerging_threats", "ipv4", line.split()[0],
                confidence=0.8, severity="HIGH", tags=["emerging_threats", "compromised"])
            if item:
                items.append(item)
        return items
    
    async def _parse_tor_exit_nodes(self, content: bytes, feed) -> List:
        items = []
        for line in self._text_lines(content, ("#",)):
            item = self._make_item(
                feed, "tor_exit_nodes", "ip", line.split()[0],
                confidence=0.9, severity="MEDIUM", tags=["tor", "exit_node", "anonymity"])
            if item:
                items.append(item)
        return items
    
    async def _parse_cisa_kev(self, content: bytes, feed) -> List:
        data = self._load_json(content)
        vulnerabilities = data.get('vulnerabilities', []) if isinstance(data, dict) else []
        items = []
        
        for vuln in vulnerabilities if isinstance(vulnerabilities, list) else []:
            if not isinstance(vuln, dict):
                continue
            item = self._make_item(
                feed, "cisa_kev", "cve", vuln.get('cveID'),
                confidence=1.0, severity="CRITICAL",
                tags=["cisa", "kev", "exploited", "vulnerability"],
                context={
                    "vendor": vuln.get('vendorProject'),
                    "product": vuln.get('product'),
                    "vulnerability_name": vuln.get('vulnerabilityName'),
                    "date_added": vuln.get('dateAdded'),
                    "short_description": vuln.get('shortDescription'),
                    "required_action": vuln.get('requiredAction'),
                    "due_date": vuln.get('dueDate')
                })
            if item:
                # Keep the plain CVE id as the row id, as before
                item["id"] = item["value"]
                items.append(item)
        return items
    
    async def _parse_nvd_cve(self, content: bytes, feed) -> List:
        data = self._load_json(gunzip_limited(content, max_feed_bytes()))
        vulnerabilities = data.get('CVE_Items', []) if isinstance(data, dict) else []
        items = []
        
        for vuln in vulnerabilities if isinstance(vulnerabilities, list) else []:
            if not isinstance(vuln, dict):
                continue
            try:
                cve = vuln.get('cve') or {}
                descs = (cve.get('description') or {}).get('description_data') or [{}]
                description = descs[0].get('value', '') if isinstance(descs[0], dict) else ''
                impact = vuln.get('impact') or {}
                cvss_v3 = (impact.get('baseMetricV3') or {}).get('cvssV3') or {}
                cvss_v2 = (impact.get('baseMetricV2') or {}).get('cvssV2') or {}
                cve_id = (cve.get('CVE_data_meta') or {}).get('ID', '')
                refs = [r.get('url') for r in (cve.get('references') or {}).get('reference_data', []) if isinstance(r, dict)][:50]
            except (AttributeError, IndexError, TypeError):
                continue
            item = self._make_item(
                feed, "nvd", "cve", cve_id, confidence=1.0,
                severity=str(cvss_v3.get('baseSeverity', cvss_v2.get('baseSeverity', 'UNKNOWN'))).upper(),
                tags=["nvd", "cve", "vulnerability"],
                context={"description": str(description)[:4000], "cvss_v3": cvss_v3, "cvss_v2": cvss_v2, "references": refs})
            if item:
                item["id"] = item["value"]
                items.append(item)
        return items
    
    async def _parse_github_advisories(self, content: bytes, feed) -> List:
        data = self._load_json(content)
        items = []
        
        for advisory in data if isinstance(data, list) else []:
            if not isinstance(advisory, dict):
                continue
            package = advisory.get('package') if isinstance(advisory.get('package'), dict) else {}
            refs = advisory.get('references', [])
            item = self._make_item(
                feed, "github_advisory", "advisory", advisory.get('ghsa_id'),
                confidence=1.0, severity=str(advisory.get('severity') or 'UNKNOWN').upper(),
                tags=["github", "advisory", "vulnerability"],
                context={
                    "summary": advisory.get('summary'),
                    "description": str(advisory.get('description') or "")[:4000],
                    "severity": advisory.get('severity'),
                    "package": package.get('name'),
                    "ecosystem": package.get('ecosystem'),
                    "cvss": advisory.get('cvss'),
                    "references": [r if isinstance(r, str) else (r.get('url', '') if isinstance(r, dict) else '')
                                   for r in (refs if isinstance(refs, list) else [])][:50],
                    "published_at": advisory.get('published_at'),
                    "updated_at": advisory.get('updated_at')
                })
            if item:
                item["id"] = item["value"]
                items.append(item)
        return items

    async def _parse_urlhaus_api(self, content: bytes, feed) -> List:
        """Parse URLhaus API v1 response format"""
        data = self._load_json(content)
        urls = data.get('urls', []) if isinstance(data, dict) else []
        items = []
        
        for url_data in urls if isinstance(urls, list) else []:
            if not isinstance(url_data, dict):
                continue
            item = self._make_item(
                feed, "urlhaus_api", "url", url_data.get('url'),
                confidence=0.9, severity="HIGH", tags=["urlhaus", "malware", "url"],
                context={
                    "urlhaus_id": url_data.get('id'),
                    "url_status": url_data.get('url_status'),
                    "host": url_data.get('host'),
                    "date_added": url_data.get('date_added'),
                    "threat": url_data.get('threat'),
                    "tags": url_data.get('tags') or [],
                    "urlhaus_reference": url_data.get('urlhaus_reference')
                })
            if item:
                items.append(ThreatIntelItem(**item))
        
        return items
    
    async def _parse_nvd_cve_api(self, content: bytes, feed) -> List:
        """Parse NVD API 2.0 response format"""
        data = self._load_json(content)
        vulnerabilities = data.get('vulnerabilities', []) if isinstance(data, dict) else []
        items = []
        
        for vuln in vulnerabilities if isinstance(vulnerabilities, list) else []:
            try:
                cve = vuln.get('cve') or {}
                descriptions = cve.get('descriptions') or [{}]
                description = descriptions[0].get('value', '')
                
                cvss_v3 = {}
                cvss_v2 = {}
                metrics = cve.get('metrics') or {}
                if metrics.get('cvssMetricV31'):
                    cvss_v3 = metrics['cvssMetricV31'][0].get('cvssData', {})
                elif metrics.get('cvssMetricV30'):
                    cvss_v3 = metrics['cvssMetricV30'][0].get('cvssData', {})
                if metrics.get('cvssMetricV2'):
                    cvss_v2 = metrics['cvssMetricV2'][0].get('cvssData', {})
                
                cwe_list = []
                for w in cve.get('weaknesses') or []:
                    for desc in w.get('description', []):
                        cwe_list.append(desc.get('value', ''))
                refs = [r.get('url', '') for r in (cve.get('references') or []) if isinstance(r, dict)][:50]
                severity = str(cvss_v3.get('baseSeverity', cvss_v2.get('baseSeverity', 'UNKNOWN'))).upper()
            except (AttributeError, IndexError, KeyError, TypeError):
                continue
            
            item = self._make_item(
                feed, "nvd", "cve", cve.get('id'), confidence=1.0, severity=severity,
                tags=["nvd", "cve", "vulnerability"],
                context={"description": str(description)[:4000], "cvss_v3": cvss_v3, "cvss_v2": cvss_v2,
                         "references": refs, "cwe": cwe_list})
            if item:
                item["id"] = item["value"]
                items.append(ThreatIntelItem(**item))
        
        return items
