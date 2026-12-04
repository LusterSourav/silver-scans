"""
Auto updater system
Automatic updates for threat intelligence platform components
"""
import asyncio
import logging
import json
from typing import Dict, List, Optional, Any, Callable
from dataclasses import dataclass
from datetime import datetime
import os
import tempfile
import aiohttp

from .log_redact import redact_exception
from .security import (
    ResponseTooLarge, check_url_syntax, env_flag, gunzip_limited, make_session, read_limited, request_limited,
)

logger = logging.getLogger(__name__)


@dataclass
class UpdateInfo:
    """Information about an available update"""
    component: str
    current_version: str
    latest_version: str
    release_notes: str
    download_url: str
    checksum: str
    critical: bool = False
    release_date: Optional[datetime] = None


@dataclass
class UpdateStatus:
    """Status of an update operation"""
    component: str
    status: str  # pending, downloading, installing, completed, failed
    progress: float = 0.0
    message: str = ""
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    error: Optional[str] = None


# Components whose data may be refreshed. "platform" and "plugins" are code, and the updater
# never downloads or applies code: it only reports that a newer release exists.
DATA_COMPONENTS = ("cve_database", "threat_intel_feeds", "geoip_database")
MAX_CVE_DOWNLOAD = 200 * 1024 * 1024
MAX_CVE_UNPACKED = 1024 * 1024 * 1024
MAX_GEOIP_DOWNLOAD = 200 * 1024 * 1024
MAX_MMDB_SIZE = 250 * 1024 * 1024


def api_updates_enabled() -> bool:
    """POST /api/v1/updates/{component} works only when LIVING_INTEL_ALLOW_API_UPDATES is true."""
    return env_flag("LIVING_INTEL_ALLOW_API_UPDATES", False)


class AutoUpdater:
    """
    Automatic updater for threat intelligence platform components.
    It refreshes data (CVE feed, threat intel feeds, GeoIP databases) from fixed vendor URLs.
    It never downloads, installs or executes code.
    """
    
    def __init__(self, platform):
        self.platform = platform
        self.running = False
        self.update_tasks: Dict[str, asyncio.Task] = {}
        self.update_status: Dict[str, UpdateStatus] = {}
        self.update_callbacks: List[Callable] = []
        
        # Update configurations
        self.update_config = {
            "cve_database": {
                "enabled": True,
                "interval": 86400,  # Daily
                "source": "nvd",
                "url": "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json.gz",
                "critical": True
            },
            "threat_intel_feeds": {
                "enabled": True,
                "interval": 3600,  # Hourly
                "sources": "all"
            },
            "geoip_database": {
                "enabled": True,
                "interval": 604800,  # Weekly
                "url": "https://download.maxmind.com/app/geoip_download",
                "edition": "GeoLite2-City",
                "critical": False
            },
            "platform": {
                "enabled": True,
                "interval": 86400,  # Daily
                "source": "github",
                "repo": "silver-scan/silver-scan"
            },
            "plugins": {
                "enabled": True,
                "interval": 86400,
                "source": "pypi"
            }
        }
        
        self.running = False
        self.update_callbacks: List[Callable] = []
    
    def add_update_callback(self, callback: Callable):
        """Add callback for update events"""
        self.update_callbacks.append(callback)
    
    async def start(self):
        """Start auto updater"""
        self.running = True
        logger.info("Auto-updater started")
        
        # Start update loops for each component
        self.update_tasks = {
            "cve_database": asyncio.create_task(self._update_cve_loop()),
            "threat_intel_feeds": asyncio.create_task(self._update_feeds_loop()),
            "geoip_database": asyncio.create_task(self._update_geoip_loop()),
            "platform": asyncio.create_task(self._update_platform_loop()),
            "plugins": asyncio.create_task(self._update_plugins_loop()),
        }
        
        # Initial check runs in the background, so a slow vendor never delays startup
        self.update_tasks["initial_check"] = asyncio.create_task(self._initial_check())

    async def _initial_check(self):
        try:
            await self.check_all_updates()
        except asyncio.CancelledError:
            raise
        except Exception as e:
            logger.warning("Initial update check failed: %s", redact_exception(e))
    
    async def _update_cve_loop(self):
        """Update CVE database periodically.

        NVD retired the JSON 1.1 data feeds this loop downloaded, and the old address now
        returns 403. CVEs arrive through the nvd_recent batch feed and the nvd_recent_live feed,
        which use the NVD API 2.0, so this loop stays off unless LIVING_INTEL_LEGACY_CVE_FEED is on.
        """
        if not env_flag("LIVING_INTEL_LEGACY_CVE_FEED"):
            logger.info("Legacy NVD 1.1 CVE download is off, CVEs come from the NVD API 2.0 feeds")
            return
        while self.running:
            try:
                await self._update_cve_database()
            except Exception as e:
                logger.error("CVE database update loop error: %s", redact_exception(e))
            await asyncio.sleep(86400)  # Daily
    
    async def _update_feeds_loop(self):
        """Update threat intel feeds periodically"""
        while self.running:
            try:
                await self._update_threat_intel_feeds()
            except Exception as e:
                logger.error("Threat intel feed update loop error: %s", redact_exception(e))
            await asyncio.sleep(3600)  # Hourly
    
    async def _update_geoip_loop(self):
        """Update GeoIP database periodically"""
        while self.running:
            try:
                # Only attempt if license key is configured
                if self.platform.config.get("maxmind_license_key"):
                    await self._update_geoip_database()
                else:
                    logger.debug("GeoIP update skipped: no MaxMind license key configured")
            except RecursionError:
                logger.error("GeoIP database update loop hit recursion limit, skipping")
            except Exception as e:
                logger.error("GeoIP database update loop error: %s", redact_exception(e))
            await asyncio.sleep(604800)  # Weekly
    
    async def _update_platform_loop(self):
        """Check for platform updates periodically"""
        while self.running:
            try:
                await self._update_platform()
            except Exception as e:
                logger.error("Platform update loop error: %s", redact_exception(e))
            await asyncio.sleep(86400)  # Daily
    
    async def _update_plugins_loop(self):
        """Check for plugin updates periodically"""
        while self.running:
            try:
                # Check PyPI for plugin updates
                pass
            except Exception as e:
                logger.error("Plugin update loop error: %s", redact_exception(e))
            await asyncio.sleep(86400)  # Daily
    
    async def _notify_update(self, event: str, data: Dict):
        """Notify all callbacks of update event"""
        for callback in self.update_callbacks:
            try:
                if asyncio.iscoroutinefunction(callback):
                    await callback(event, data)
                else:
                    callback(event, data)
            except Exception as e:
                logger.error("Update callback error: %s", redact_exception(e))
    
    async def check_all_updates(self) -> Dict[str, UpdateInfo]:
        """Check for updates for all components"""
        updates = {}
        
        for component, config in self.update_config.items():
            if not config.get("enabled", True):
                continue
            
            try:
                update_info = await self._check_component_update(component, config)
                if update_info:
                    updates[component] = update_info
            except Exception as e:
                logger.error("Update check failed for %s: %s", component, redact_exception(e))
        
        return updates
    
    async def _check_component_update(self, component: str, config: Dict) -> Optional[Any]:
        """Check for updates for a specific component"""
        if component == "cve_database":
            return await self._check_cve_update()
        elif component == "threat_intel_feeds":
            return await self._check_feed_updates()
        elif component == "geoip_database":
            return await self._check_geoip_update()
        elif component == "platform":
            return await self._check_platform_update()
        elif component == "plugins":
            return await self._check_plugin_updates()
        return None
    
    async def _check_cve_update(self) -> Optional[Any]:
        """Check for CVE database updates. Off by default, see _update_cve_loop."""
        if not env_flag("LIVING_INTEL_LEGACY_CVE_FEED"):
            return None
        try:
            async with make_session(total=20) as session:
                status, body = await request_limited(
                    session, "GET", "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.meta", max_bytes=64 * 1024)
            if status == 200:
                # The .meta file is "key:value" lines. It is not JSON.
                meta = dict(
                    line.split(":", 1) for line in body.decode("utf-8", "replace").splitlines() if ":" in line)
                return {
                    "component": "cve_database",
                    "latest_version": meta.get("sha256", "unknown")[:64],
                    "release_date": meta.get("lastModifiedDate"),
                    "download_url": "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json.gz"
                }
        except Exception as e:
            logger.error("CVE update check failed: %s", redact_exception(e))
        return None
    
    async def _check_feed_updates(self) -> List[Dict]:
        """Check for feed updates (HEAD requests, SSRF checked, at most 50 feeds, 10 s each)"""
        updates = []
        feeds = [f for f in list(self.platform.feed_sources.values()) if f.enabled][:50]
        if not feeds:
            return updates
        async with make_session(total=15) as session:
            for feed in feeds:
                try:
                    check_url_syntax(feed.url)
                    async with session.head(feed.url, allow_redirects=False) as resp:
                        last_modified = resp.headers.get("Last-Modified")
                        etag = resp.headers.get("ETag")
                        if last_modified or etag:
                            updates.append({
                                "feed": feed.name,
                                "last_modified": last_modified,
                                "etag": etag
                            })
                except Exception:
                    pass
        return updates
    
    async def _check_geoip_update(self) -> Optional[Dict]:
        """Check for GeoIP database updates"""
        try:
            # Check MaxMind for updates
            return {"available": True, "edition": "GeoLite2-City"}
        except Exception:
            return None
    
    async def _check_platform_update(self) -> Optional[Dict]:
        """Report the latest platform release from GitHub. Information only, nothing is downloaded."""
        try:
            async with make_session(total=20) as session:
                status, body = await request_limited(
                    session, "GET", "https://api.github.com/repos/silver-scan/silver-scan/releases/latest",
                    max_bytes=2 * 1024 * 1024, headers={"Accept": "application/vnd.github+json"})
            if status == 200:
                release = json.loads(body.decode("utf-8"))
                return {
                    "component": "platform",
                    "latest_version": release.get("tag_name"),
                    "release_notes": str(release.get("body") or "")[:2000],
                    "download_url": release.get("tarball_url"),
                    "published_at": release.get("published_at")
                }
        except Exception as e:
            logger.error("Platform update check failed: %s", redact_exception(e))
        return None
    
    async def _check_plugin_updates(self) -> List[Dict]:
        """Check for plugin updates"""
        updates = []
        # Check PyPI for plugin updates
        return updates
    
    async def apply_update(self, component: str, force: bool = False) -> bool:
        """Apply a data update for a component. Code components ("platform", "plugins") are refused."""
        if component not in DATA_COMPONENTS:
            logger.warning("Update refused for %r: only data components can be updated automatically", str(component)[:64])
            return False

        status = UpdateStatus(
            component=component,
            status="installing",
            started_at=datetime.now()
        )
        self.update_status[component] = status
        
        await self._notify_update("update_started", {"component": component})
        
        try:
            if component == "cve_database":
                success = await self._update_cve_database()
            elif component == "threat_intel_feeds":
                success = await self._update_threat_intel_feeds()
            else:
                success = await self._update_geoip_database()
            
            status.status = "completed" if success else "failed"
            status.completed_at = datetime.now()
            status.progress = 1.0
            
            await self._notify_update("update_completed", {
                "component": component,
                "success": success
            })
            
            return success
            
        except Exception as e:
            message = redact_exception(e)
            status.status = "failed"
            status.error = message
            status.completed_at = datetime.now()
            await self._notify_update("update_failed", {"component": component, "error": message})
            return False
    
    async def _update_cve_database(self) -> bool:
        """Download the NVD recent feed (size capped, kept in memory) and import it"""
        try:
            async with make_session(total=300) as session:
                status, content = await request_limited(
                    session, "GET", "https://nvd.nist.gov/feeds/json/cve/1.1/nvdcve-1.1-recent.json.gz",
                    max_bytes=MAX_CVE_DOWNLOAD)
            if status == 200:
                await self._import_cve_data(content)
                return True
        except Exception as e:
            logger.error("CVE database update failed: %s", redact_exception(e))
        return False
    
    async def _import_cve_data(self, content: bytes):
        """Import CVE data from NVD feed"""
        try:
            decompressed = gunzip_limited(content, MAX_CVE_UNPACKED)
            data = json.loads(decompressed.decode('utf-8'))
            
            cve_items = data.get('CVE_Items', []) if isinstance(data, dict) else []
            logger.debug(f"Processing {len(cve_items)} CVEs")
            
            # Process in batches
            batch_size = 100
            for i in range(0, len(cve_items), batch_size):
                batch = cve_items[i:i+batch_size]
                await self._import_cve_batch(batch)
                
        except Exception as e:
            logger.error("CVE import failed: %s", redact_exception(e))
    
    async def _import_cve_batch(self, batch: List):
        """Import a batch of CVEs"""
        # This would insert into the threat_intel table
        pass
    
    async def _update_threat_intel_feeds(self) -> bool:
        """Update threat intelligence feeds"""
        try:
            # Trigger feed refresh
            await self.platform.feed_manager.run_feeds()
            return True
        except Exception as e:
            logger.error("Threat intel feed update failed: %s", redact_exception(e))
        return False
    
    async def _update_geoip_database(self) -> bool:
        """Download GeoLite2-City and replace the .mmdb file. Only a file named *.mmdb is extracted,
        into a private temp directory, and moved into place atomically."""
        license_key = self.platform.config.get("maxmind_license_key")
        if not license_key:
            logger.debug("GeoIP update skipped: no MaxMind license key configured")
            return False
            
        try:
            url = "https://download.maxmind.com/app/geoip_download"
            params = {
                "edition_id": "GeoLite2-City",
                "license_key": license_key,
                "suffix": "tar.gz"
            }
            async with make_session(total=600) as session:
                async with session.get(url, params=params, allow_redirects=False) as resp:
                    if resp.status != 200:
                        return False
                    content = await read_limited(resp, MAX_GEOIP_DOWNLOAD)
            return await asyncio.get_running_loop().run_in_executor(None, self._install_geoip_archive, content)
        except Exception as e:
            # The error text can hold the license key in the URL, so it is redacted
            logger.error("GeoIP update failed: %s", redact_exception(e))
        return False

    @staticmethod
    def _install_geoip_archive(content: bytes, dest_dir: str = "/usr/share/GeoIP") -> bool:
        """Extract GeoLite2 *.mmdb members from a tar.gz held in memory. Path traversal, links,
        devices and oversized members are skipped."""
        import io
        import tarfile
        installed = False
        with tempfile.TemporaryDirectory(prefix="geoip_") as tmp:
            with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as tar:
                for member in tar:
                    name = os.path.basename(member.name)
                    if not (member.isreg() and name.startswith("GeoLite2-") and name.endswith(".mmdb")):
                        continue
                    if member.size <= 0 or member.size > MAX_MMDB_SIZE:
                        continue
                    src = tar.extractfile(member)
                    if src is None:
                        continue
                    staged = os.path.join(tmp, name)
                    with open(staged, "wb") as out:
                        remaining = member.size
                        while remaining > 0:
                            chunk = src.read(min(1 << 20, remaining))
                            if not chunk:
                                break
                            out.write(chunk)
                            remaining -= len(chunk)
                    final = os.path.join(dest_dir, name)
                    os.replace(staged, final) if os.stat(tmp).st_dev == os.stat(dest_dir).st_dev else _copy_over(staged, final)
                    installed = True
        return installed
    
    async def _update_platform(self) -> bool:
        """Update the platform itself"""
        try:
            # This would pull latest code and restart
            # For safety, this should be done externally
            logger.info("Platform update requested - should be handled by deployment system")
            return False
        except Exception as e:
            logger.error("Platform update failed: %s", redact_exception(e))
        return False
    
    def stop(self):
        self.running = False
        
        for task in self.update_tasks.values():
            task.cancel()
    
    def get_update_status(self, component: str = None) -> Dict:
        """Get update status for all or specific component"""
        if component:
            return self.update_status.get(component, {})
        return {k: v.__dict__ for k, v in self.update_status.items()}
    
    async def check_and_update_all(self) -> Dict[str, bool]:
        """Check and apply all available updates"""
        results = {}
        
        updates = await self.check_all_updates()
        
        for component, update_info in updates.items():
            if update_info:
                success = await self.apply_update(component)
                results[component] = success
        
        return results


def _copy_over(src: str, dst: str) -> None:
    """Copy across filesystems, then rename into place so readers never see a partial file."""
    import shutil
    partial = dst + ".part"
    shutil.copyfile(src, partial)
    os.replace(partial, dst)


class UpdateScheduler:
    """Schedule and manage updates"""
    
    def __init__(self, updater: AutoUpdater):
        self.updater = updater
        self.schedules: Dict[str, Dict] = {}
        self.jobs: Dict[str, asyncio.Task] = {}
    
    def add_schedule(self, name: str, component: str, cron_expression: str = None, interval: int = None):
        """Add update schedule. Only data components can be scheduled."""
        if component not in DATA_COMPONENTS:
            raise ValueError("only data components can be scheduled")
        self.schedules[name] = {
            "component": component,
            "cron": cron_expression,
            "interval": interval,
            "next_run": datetime.now()
        }
    
    async def start(self):
        """Start scheduler"""
        for name, schedule in self.schedules.items():
            self.jobs[name] = asyncio.create_task(self._run_job(name, schedule))
    
    async def _run_job(self, name: str, schedule: Dict):
        """Run scheduled job"""
        while True:
            try:
                if schedule.get("interval"):
                    await asyncio.sleep(schedule["interval"])
                elif schedule.get("cron"):
                    # Calculate next run time from cron
                    await asyncio.sleep(60)  # Check every minute
                    
                await self.updater.apply_update(schedule["component"])
                
            except asyncio.CancelledError:
                break
            except Exception as e:
                logger.error("Scheduled job %s error: %s", name, redact_exception(e))
                await asyncio.sleep(60)
    
    def stop(self):
        for job in self.jobs.values():
            job.cancel()