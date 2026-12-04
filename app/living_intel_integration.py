"""
Living Intelligence Integration
Connects the main scanner with the Living Threat Intelligence Platform
"""
import logging
import os
import re
import threading
from urllib.parse import quote
from typing import Dict, List, Optional
from datetime import datetime
import aiohttp

logger = logging.getLogger(__name__)

MAX_IOCS = 500          # per scan, a hostile APK can contain millions of strings
MAX_IOC_LENGTH = 2048
_IOC_TYPE = re.compile(r"^[a-z0-9_]{1,32}$")


class LivingIntelClient:
    """Client for interacting with Living Intel Platform API"""
    
    def __init__(self, base_url: str = None, api_key: str = None, timeout: int = 60):
        self.base_url = base_url or os.getenv("LIVING_INTEL_URL", "http://localhost:8080")
        self.api_key = api_key or os.getenv("LIVING_INTEL_API_KEY")
        self.timeout = timeout
        self.session = None
        self._connected = False
    
    async def connect(self):
        """Initialize HTTP session"""
        if not self.session:
            headers = {}
            if self.api_key:
                headers["X-API-Key"] = self.api_key
            self.session = aiohttp.ClientSession(
                base_url=self.base_url,
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=self.timeout)
            )
            self._connected = True
    
    async def close(self):
        """Close HTTP session"""
        if self.session:
            await self.session.close()
            self.session = None
            self._connected = False
    
    async def _request(self, method: str, path: str, **kwargs) -> Optional[Dict]:
        """Make HTTP request"""
        if not self._connected:
            await self.connect()
        
        try:
            async with self.session.request(method, path, **kwargs) as resp:
                if resp.status == 200:
                    return await resp.json()
                else:
                    logger.error("Living Intel API error: %s", resp.status)
                    return None
        except Exception as e:
            logger.error("Living Intel request failed: %s", type(e).__name__)
            return None
    
    # Health & Status
    async def health_check(self) -> Optional[Dict]:
        return await self._request("GET", "/api/v1/health")
    
    async def get_metrics(self) -> Optional[Dict]:
        return await self._request("GET", "/api/v1/metrics")
    
    # Threat Intelligence Queries
    async def search_ioc(self, ioc_type: str, value: str) -> Optional[Dict]:
        if not _IOC_TYPE.match(str(ioc_type)):
            return None
        # The value can hold slashes or dots from a hostile APK, so it must not shape the path
        return await self._request("GET", f"/api/v1/threat-intel/search/{ioc_type}/{quote(str(value), safe='')}")
    
    async def query_threat_intel(self, query: Dict) -> Optional[Dict]:
        return await self._request("POST", "/api/v1/threat-intel/query", json=query)
    
    async def get_stats(self) -> Optional[Dict]:
        return await self._request("GET", "/api/v1/threat-intel/stats")
    
    # Enrichment
    async def enrich_ioc(self, ioc_type: str, value: str) -> Optional[Dict]:
        return await self._request("POST", "/api/v1/enrich", json={"type": ioc_type, "value": value})
    
    async def bulk_enrich(self, iocs: List[Dict]) -> Optional[Dict]:
        return await self._request("POST", "/api/v1/enrich/bulk", json={"iocs": iocs})
    
    # Feed Management
    async def list_feeds(self) -> Optional[Dict]:
        return await self._request("GET", "/api/v1/feeds")
    
    async def refresh_feed(self, name: str) -> Optional[Dict]:
        return await self._request("POST", f"/api/v1/feeds/{name}/refresh")
    
    # Live Feeds
    async def list_live_feeds(self) -> Optional[Dict]:
        return await self._request("GET", "/api/v1/live-feeds")
    
    async def get_live_feed_metrics(self) -> Optional[Dict]:
        return await self._request("GET", "/api/v1/live-feeds/metrics")
    
    # Threat Hunting
    async def threat_hunt(self, query: Dict) -> Optional[Dict]:
        return await self._request("POST", "/api/v1/hunt", json=query)
    
    # Export
    async def export_stix(self, limit: int = 1000, since: str = None) -> Optional[Dict]:
        params = {"limit": limit}
        if since:
            params["since"] = since
        return await self._request("GET", "/api/v1/export/stix", params=params)
    
    async def export_csv(self, limit: int = 1000, since: str = None) -> Optional[str]:
        params = {"limit": limit}
        if since:
            params["since"] = since
        if not self._connected:
            await self.connect()
        async with self.session.get("/api/v1/export/csv", params=params) as resp:
            if resp.status == 200:
                return await resp.text()
            return None


class ScanEnricher:
    """Enrich scan results with Living Intel threat intelligence"""
    
    def __init__(self, client: LivingIntelClient = None):
        self.client = client or LivingIntelClient()
    
    async def enrich_scan_result(self, scan_result: Dict) -> Dict:
        """Enrich a complete scan result with threat intelligence"""
        enriched = scan_result.copy()
        
        # Extract IOCs from scan result
        iocs = self._extract_iocs(scan_result)
        
        if iocs:
            # Bulk enrich in batches of 20 to avoid timeout
            batch_size = 20
            all_results = []
            
            for i in range(0, len(iocs), batch_size):
                batch = iocs[i:i + batch_size]
                enrichment_results = await self.client.bulk_enrich(batch)
                if enrichment_results and enrichment_results.get("results"):
                    all_results.extend(enrichment_results["results"])
            
            if all_results:
                enriched["threat_intelligence"] = all_results[:MAX_IOCS]
        
        return enriched
    
    async def enrich_apk_analysis(self, apk_analysis: Dict) -> Dict:
        """Enrich APK analysis with threat intelligence"""
        enriched = apk_analysis.copy()
        iocs = []
        
        # Extract network IOCs
        if "network" in apk_analysis:
            network = apk_analysis["network"]
            if "urls" in network:
                for url in network["urls"]:
                    iocs.append({"type": "url", "value": url})
            if "ips" in network:
                for ip in network["ips"]:
                    iocs.append({"type": "ipv4", "value": ip})
            if "domains" in network:
                for domain in network["domains"]:
                    iocs.append({"type": "domain", "value": domain})
        
        # Extract file hashes
        if "file_info" in apk_analysis:
            file_info = apk_analysis["file_info"]
            for hash_type in ["md5", "sha1", "sha256"]:
                if hash_type in file_info:
                    iocs.append({"type": hash_type, "value": file_info[hash_type]})
        
        # Enrich IOCs
        if iocs:
            enrichment_results = await self.client.bulk_enrich(iocs)
            if enrichment_results:
                enriched["threat_intelligence"] = enrichment_results.get("results", [])
        
        return enriched
    
    def _extract_iocs(self, scan_result: Dict) -> List[Dict]:
        """Extract IOCs from a scan result.

        The scan result comes from an untrusted APK and from third party reports, so every value is
        type checked, length limited and deduplicated, and the total is capped.
        """
        iocs: List[Dict] = []
        seen = set()

        def add(ioc_type: str, value) -> None:
            if len(iocs) >= MAX_IOCS or not isinstance(value, str):
                return
            value = value.strip()
            if not value or len(value) > MAX_IOC_LENGTH or any(ord(c) < 32 for c in value):
                return
            key = (ioc_type, value)
            if key not in seen:
                seen.add(key)
                iocs.append({"type": ioc_type, "value": value})

        def as_list(value) -> list:
            return value if isinstance(value, list) else []

        def extract_from_dict(d: Dict):
            # Network IOCs use the standard structure
            network = d.get("network")
            if isinstance(network, dict):
                for url in as_list(network.get("urls")):
                    add("url", url)
                for ip in as_list(network.get("ips")):
                    add("ipv4", ip)
                for domain in as_list(network.get("domains")):
                    add("domain", domain)

            # MobSF structure. The urls value is a list of dicts with 'urls' and 'path'
            for item in as_list(d.get("urls")):
                if isinstance(item, dict):
                    for url in as_list(item.get("urls")):
                        add("url", url)

            # MobSF domains are a dict that maps each domain to its details
            if isinstance(d.get("domains"), dict):
                for domain in d["domains"].keys():
                    add("domain", domain)

            # MobSF emails are a list of dicts with an 'emails' key
            for item in as_list(d.get("emails")):
                if isinstance(item, dict):
                    for email in as_list(item.get("emails")):
                        add("email", email)

            # MobSF firebase_urls
            for url in as_list(d.get("firebase_urls")):
                add("url", url)

            # File hashes
            file_info = d.get("file_info")
            if isinstance(file_info, dict):
                for hash_type in ["md5", "sha1", "sha256"]:
                    add(hash_type, file_info.get(hash_type))

            # File hashes at top level (MobSF)
            for hash_type in ["md5", "sha1", "sha256"]:
                add(hash_type, d.get(hash_type))

        # Check top level
        if isinstance(scan_result, dict):
            extract_from_dict(scan_result)

            # Check scans subdicts
            scans = scan_result.get("scans")
            if isinstance(scans, dict):
                for scan_data in scans.values():
                    if isinstance(scan_data, dict):
                        extract_from_dict(scan_data)

        return iocs

    async def check_ioc_reputation(self, ioc_type: str, value: str) -> Dict:
        """Check reputation of a single IOC"""
        return await self.client.enrich_ioc(ioc_type, value)
    
    async def hunt_related_threats(self, query: Dict) -> List[Dict]:
        """Hunt for related threats"""
        result = await self.client.threat_hunt(query)
        if result:
            return result.get("results", [])
        return []


class FeedSyncManager:
    """Manage synchronization of threat feeds with scan engine"""
    
    def __init__(self, client: LivingIntelClient = None):
        self.client = client or LivingIntelClient()
        self.last_sync = None
    
    async def sync_yara_rules(self) -> Dict:
        """Sync YARA rules from threat intelligence"""
        # Query for YARA rules in threat intel
        query = {
            "type": "yara",
            "tags": ["yara", "rule"],
            "since": self.last_sync.isoformat() if self.last_sync else None
        }
        result = await self.client.query_threat_intel(query)
        
        if result and result.get("results"):
            self.last_sync = datetime.now()
            return {
                "synced": len(result["results"]),
                "rules": result["results"]
            }
        return {"synced": 0, "rules": []}
    
    async def sync_malware_hashes(self) -> Dict:
        """Sync known malware hashes"""
        query = {
            "type": "hash",
            "tags": ["malware", "hash"],
            "since": self.last_sync.isoformat() if self.last_sync else None
        }
        result = await self.client.query_threat_intel(query)
        
        if result and result.get("results"):
            self.last_sync = datetime.now()
            return {
                "synced": len(result["results"]),
                "hashes": result["results"]
            }
        return {"synced": 0, "hashes": []}
    
    async def sync_c2_indicators(self) -> Dict:
        """Sync C2 indicators"""
        query = {
            "tags": ["c2", "c2_server", "command_control"],
            "since": self.last_sync.isoformat() if self.last_sync else None
        }
        result = await self.client.query_threat_intel(query)
        
        if result and result.get("results"):
            self.last_sync = datetime.now()
            return {
                "synced": len(result["results"]),
                "indicators": result["results"]
            }
        return {"synced": 0, "indicators": []}
    
    async def full_sync(self) -> Dict:
        """Perform full synchronization"""
        results = {}
        results["yara"] = await self.sync_yara_rules()
        results["malware_hashes"] = await self.sync_malware_hashes()
        results["c2"] = await self.sync_c2_indicators()
        return results


# Thread local storage for client instances
_client_local = threading.local()


def get_living_intel_client() -> LivingIntelClient:
    """Get or create Living Intel client for current thread/process"""
    if not hasattr(_client_local, 'client') or _client_local.client is None:
        _client_local.client = LivingIntelClient()
    return _client_local.client


async def enrich_scan_with_threat_intel(scan_result: Dict) -> Dict:
    """Convenience function to enrich scan with threat intelligence.

    Hashes, URLs and domains of the sample go to the Living Intel service. A service on this host
    or the compose network always gets them. A remote one only when hash lookups are allowed.
    """
    # Create a new client for each call to avoid issues with forked processes
    client = LivingIntelClient()
    from app.privacy_policy import is_local_url, hash_lookup_allowed
    if not is_local_url(client.base_url) and not hash_lookup_allowed():
        logger.info("Threat intel enrichment skipped, remote service and hash lookups are disabled")
        return scan_result
    enricher = ScanEnricher(client)
    try:
        result = await enricher.enrich_scan_result(scan_result)
        logger.info("Threat intel enrichment finished, items=%d", len(result.get("threat_intelligence", [])))
        return result
    except Exception as e:
        logger.error("Threat intel enrichment failed: %s", type(e).__name__)
        raise
    finally:
        await client.close()


async def check_ioc_threat_intel(ioc_type: str, value: str) -> Dict:
    """Convenience function to check IOC reputation"""
    client = LivingIntelClient()
    enricher = ScanEnricher(client)
    try:
        return await enricher.check_ioc_reputation(ioc_type, value)
    finally:
        await client.close()