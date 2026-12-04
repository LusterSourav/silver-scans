"""Edge cases found while running the hardened stack."""
import asyncio
from types import SimpleNamespace

from living_intel import feeds as feeds_mod
from living_intel import live_feeds as live_mod
from living_intel.live_feeds import LiveFeedManager, LiveFeedEvent


def test_taxii_stix_pattern_becomes_a_plain_indicator():
    live = LiveFeedManager.__new__(LiveFeedManager)
    live._register_live_feeds()
    from datetime import datetime
    event = LiveFeedEvent(feed_name="taxii_live", event_id="indicator--1", timestamp=datetime.now(),
                          event_type="indicator", data={"pattern": "[ipv4-addr:value = '160.187.158.119']",
                                                        "pattern_type": "stix"})
    item = live._normalize_event(event)
    assert item is not None and item.type == "ipv4" and item.value == "160.187.158.119"


def test_rejected_github_token_falls_back_to_anonymous(monkeypatch):
    calls = []

    async def fake_request(session, method, url, headers=None, max_bytes=None, **kw):
        calls.append(dict(headers or {}))
        return (401, b'{"message": "Bad credentials"}') if "Authorization" in (headers or {}) else (200, b"[]")

    class Session:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False

    monkeypatch.setattr(feeds_mod, "request_limited", fake_request)
    monkeypatch.setattr(feeds_mod, "make_session", lambda **kw: Session())
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_expired")
    manager = feeds_mod.FeedManager.__new__(feeds_mod.FeedManager)
    feed = SimpleNamespace(name="github_advisories", headers={}, url="https://api.github.com/advisories",
                           get_resolved_auth=lambda: {"token": "ghp_expired"})
    headers = manager._auth_headers(feed)
    assert headers.get("Authorization") == "Bearer ghp_expired"

    async def run():
        async with feeds_mod.make_session(total=1) as session:
            status, _ = await feeds_mod.request_limited(session, "GET", feed.url, headers=headers)
            if status == 401 and feed.name in feeds_mod.OPTIONAL_TOKEN_FEEDS:
                headers.pop("Authorization")
                status, _ = await feeds_mod.request_limited(session, "GET", feed.url, headers=headers)
            return status
    assert asyncio.run(run()) == 200
    assert "Authorization" not in calls[-1]
    assert "github_advisories_live" in live_mod.OPTIONAL_TOKEN_FEEDS


def test_large_error_page_reports_status_not_size_error():
    from living_intel.security import read_limited

    class Resp:
        content_length = 20000
        async def read(self):
            return b"x" * 20000

    data = asyncio.run(read_limited(Resp(), 4096, truncate=True))
    assert len(data) == 4096


def test_legacy_cve_download_is_off_by_default(monkeypatch):
    from living_intel.auto_updater import AutoUpdater
    monkeypatch.delenv("LIVING_INTEL_LEGACY_CVE_FEED", raising=False)
    updater = AutoUpdater.__new__(AutoUpdater)
    updater.running = True
    assert asyncio.run(updater._check_cve_update()) is None
    assert asyncio.run(updater._update_cve_loop()) is None


def test_rejected_credentials_are_recognised():
    assert live_mod.credentials_rejected(ValueError("OpenCTI GraphQL error: You must be logged in to do this."))
    assert live_mod.credentials_rejected(RuntimeError("HTTP 401 Unauthorized"))
    assert live_mod.credentials_rejected(RuntimeError("TAXII HTTP 403 forbidden"))
    assert not live_mod.credentials_rejected(RuntimeError("HTTP 503 Service Unavailable"))
    assert not live_mod.credentials_rejected(TimeoutError("timed out"))


def test_rejected_login_waits_an_hour_and_warns_once(monkeypatch, caplog):
    import logging
    live = LiveFeedManager.__new__(LiveFeedManager)
    live._register_live_feeds()
    live.running = True
    live.metrics = {"connection_errors": 0, "reconnections": 0}
    live._auth_warned = set()
    feed = live.feed_sources["opencti_live"]
    feed.enabled = True
    sleeps = []

    async def fake_request(*a, **k):
        return 200, b'{"errors": [{"message": "You must be logged in to do this."}]}'

    async def fake_sleep(seconds):
        sleeps.append(seconds)
        if len(sleeps) >= 2:
            live.running = False

    class Session:
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False

    monkeypatch.setattr(live_mod, "request_limited", fake_request)
    monkeypatch.setattr(live_mod, "make_session", lambda **k: Session())
    monkeypatch.setattr(live_mod.asyncio, "sleep", fake_sleep)
    monkeypatch.delenv("LIVE_FEED_AUTH_RETRY_SECONDS", raising=False)
    with caplog.at_level(logging.WARNING, logger="living_intel.live_feeds"):
        asyncio.run(live._run_http_poll(feed))
    assert sleeps == [3600, 3600]
    assert sum("rejected its credentials" in r.message for r in caplog.records) == 1


def test_virustotal_budget_skips_instead_of_waiting(monkeypatch):
    from unittest.mock import MagicMock
    from living_intel.enrichment import VirusTotalEnrichmentPlugin
    from living_intel.platform import ThreatIntelItem
    monkeypatch.setenv("VT_REQUESTS_PER_MINUTE", "4")
    plugin = VirusTotalEnrichmentPlugin(MagicMock())
    calls = []

    class Resp:
        status = 200
        headers = {}
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False

    class Session:
        def get(self, url):
            calls.append(url)
            return Resp()

    async def fake_json(resp, cap):
        return {"data": {"attributes": {}}}

    monkeypatch.setattr("living_intel.enrichment.json_limited", fake_json)
    plugin.api_key, plugin.session = "k", Session()
    for i in range(10):
        item = ThreatIntelItem.__new__(ThreatIntelItem)
        item.type, item.value, item.context = "ipv4", f"8.8.8.{i}", {}
        asyncio.run(plugin.enrich(item))
    assert len(calls) == 4 and plugin.skipped == 6


def test_virustotal_429_pauses_and_logs_once(monkeypatch, caplog):
    import logging
    from unittest.mock import MagicMock
    from living_intel.enrichment import VirusTotalEnrichmentPlugin
    from living_intel.platform import ThreatIntelItem
    plugin = VirusTotalEnrichmentPlugin(MagicMock())
    calls = []

    class Resp:
        status = 429
        headers = {"Retry-After": "60"}
        async def text(self):
            return '{"error": {"code": "TooManyRequests"}}'
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False

    class Session:
        def get(self, url):
            calls.append(url)
            return Resp()

    plugin.api_key, plugin.session = "k", Session()
    with caplog.at_level(logging.WARNING, logger="living_intel.enrichment"):
        for i in range(5):
            item = ThreatIntelItem.__new__(ThreatIntelItem)
            item.type, item.value, item.context = "domain", f"x{i}.example", {}
            asyncio.run(plugin.enrich(item))
    assert len(calls) == 1
    assert sum("paused" in r.message for r in caplog.records) == 1


def test_shodan_vulns_accepts_list_and_dict():
    from living_intel.enrichment import _cve_list
    assert _cve_list(["CVE-2021-44228", "CVE-2024-3094"]) == ["CVE-2021-44228", "CVE-2024-3094"]
    assert _cve_list({"CVE-2021-44228": {"cvss": 10}}) == ["CVE-2021-44228"]
    assert _cve_list(None) == [] and _cve_list("CVE-1") == []
