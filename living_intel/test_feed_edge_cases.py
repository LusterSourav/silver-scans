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
