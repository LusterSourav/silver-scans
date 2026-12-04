"""
Tests for Living Threat Intelligence Platform
"""
import asyncio
import pytest
import os
import sys
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime

# Add parent directory to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from living_intel import (
    LivingIntelPlatform, ThreatIntelItem, FeedSource, FeedManager, PluginManager, PluginInfo,
    LiveFeedManager, LiveFeedSource, FeedProtocol,
    VirusTotalEnrichmentPlugin, ThreatFoxEnrichmentPlugin,
    ENRICHMENT_PLUGINS
)


@pytest.fixture
def platform_config():
    return {
        "postgres": None,
        "redis": None,
        "virustotal_api_key": "test_key",
        "otx_api_key": "test_key"
    }


@pytest.fixture
def platform(platform_config):
    platform = LivingIntelPlatform(platform_config)
    platform.db_pool = None
    platform.redis = None
    yield platform


class TestThreatIntelItem:
    def test_create_item(self):
        item = ThreatIntelItem(
            id="test123",
            type="ipv4",
            value="1.2.3.4",
            confidence=0.9,
            severity="HIGH",
            source="test",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            tags=["test"],
            context={},
            tlp="WHITE"
        )
        assert item.id == "test123"
        assert item.type == "ipv4"
        assert item.value == "1.2.3.4"
        assert item.confidence == 0.9


class TestFeedManager:
    @pytest.fixture
    def feed_manager(self, platform):
        return FeedManager(platform)

    def test_register_parsers(self, feed_manager):
        assert "json" in feed_manager.parsers
        assert "csv" in feed_manager.parsers
        assert "txt" in feed_manager.parsers
        assert "alienvault_otx" in feed_manager.parsers

    @pytest.mark.asyncio
    async def test_parse_json(self, feed_manager):
        feed = FeedSource(name="test", url="http://test.com", type="json", parser="json")
        content = b'[{"ip": "1.2.3.4"}, {"domain": "example.com"}]'
        items = await feed_manager._parse_json(content, feed)
        assert len(items) == 2
        assert items[0]["value"] == "1.2.3.4"
        assert items[1]["value"] == "example.com"

    @pytest.mark.asyncio
    async def test_parse_csv(self, feed_manager):
        feed = FeedSource(name="test", url="http://test.com", type="csv", parser="csv")
        content = b"ip,port\n1.2.3.4,443\n5.6.7.8,80"
        items = await feed_manager._parse_csv(content, feed)
        assert len(items) == 2

    @pytest.mark.asyncio
    async def test_parse_txt(self, feed_manager):
        feed = FeedSource(name="test", url="http://test.com", type="txt", parser="txt")
        content = b"1.2.3.4\n5.6.7.8\n# comment\n"
        items = await feed_manager._parse_txt(content, feed)
        assert len(items) == 2

    def test_guess_ioc_type(self, feed_manager):
        assert feed_manager._guess_ioc_type("1.2.3.4") == "ipv4"
        assert feed_manager._guess_ioc_type("example.com") == "domain"
        assert feed_manager._guess_ioc_type("http://example.com") == "url"
        assert feed_manager._guess_ioc_type("a" * 32) == "md5"
        assert feed_manager._guess_ioc_type("a" * 40) == "sha1"
        assert feed_manager._guess_ioc_type("a" * 64) == "sha256"

    def test_validate_ioc(self, feed_manager):
        assert feed_manager._validate_ioc("ipv4", "1.2.3.4") is True
        assert feed_manager._validate_ioc("ipv4", "999.999.999.999") is False
        assert feed_manager._validate_ioc("domain", "example.com") is True
        assert feed_manager._validate_ioc("domain", "invalid") is False
        assert feed_manager._validate_ioc("md5", "a" * 32) is True
        assert feed_manager._validate_ioc("sha256", "a" * 64) is True
        assert feed_manager._validate_ioc("url", "http://example.com") is True
        assert feed_manager._validate_ioc("url", "ftp://example.com") is False


class TestLiveFeedManager:
    @pytest.fixture
    def live_feed_manager(self, platform):
        manager = LiveFeedManager(platform)
        # Add a test feed source
        manager.feed_sources["test"] = LiveFeedSource(
            name="test",
            url="http://test.com",
            protocol=FeedProtocol.HTTP_POLL,
            tags=["test_tag"]
        )
        return manager

    def test_register_live_feeds(self, live_feed_manager):
        assert "alienvault_otx_pulses" in live_feed_manager.feed_sources
        assert "urlhaus_recent" in live_feed_manager.feed_sources
        assert "cisa_kev_live" in live_feed_manager.feed_sources

    def test_repeated_feed_errors_are_throttled(self, live_feed_manager, caplog):
        import logging
        feed = live_feed_manager.feed_sources["test"]
        with caplog.at_level(logging.WARNING, logger="living_intel.live_feeds"):
            for _ in range(5):
                live_feed_manager._log_feed_error("Feed test", feed, Exception("HTTP 403"))
                feed.error_count += 1
            assert len(caplog.records) == 1
            live_feed_manager._log_feed_error("Feed test", feed, Exception("HTTP 500"))
            assert len(caplog.records) == 2

    def test_feed_protocols(self, live_feed_manager):
        feed = live_feed_manager.feed_sources["alienvault_otx_pulses"]
        assert feed.protocol == FeedProtocol.HTTP_POLL
        assert feed.interval == 300

    @pytest.mark.asyncio
    async def test_normalize_event_ip(self, live_feed_manager):
        from living_intel.live_feeds import LiveFeedEvent
        event = LiveFeedEvent(
            feed_name="test",
            event_id="evt1",
            timestamp=datetime.now(),
            event_type="indicator",
            data={"ip": "1.2.3.4", "tags": ["malware"]}
        )
        item = live_feed_manager._normalize_event(event)
        assert item is not None
        assert item.type == "ipv4"
        assert item.value == "1.2.3.4"

    @pytest.mark.asyncio
    async def test_normalize_event_domain(self, live_feed_manager):
        from living_intel.live_feeds import LiveFeedEvent
        event = LiveFeedEvent(
            feed_name="test",
            event_id="evt1",
            timestamp=datetime.now(),
            event_type="indicator",
            data={"domain": "example.com"}
        )
        item = live_feed_manager._normalize_event(event)
        assert item is not None
        assert item.type == "domain"
        assert item.value == "example.com"

    @pytest.mark.asyncio
    async def test_normalize_event_hash(self, live_feed_manager):
        from living_intel.live_feeds import LiveFeedEvent
        event = LiveFeedEvent(
            feed_name="test",
            event_id="evt1",
            timestamp=datetime.now(),
            event_type="indicator",
            data={"sha256": "a" * 64}
        )
        item = live_feed_manager._normalize_event(event)
        assert item is not None
        assert item.type == "sha256"
        assert item.value == "a" * 64


class TestEnrichmentPlugins:
    @pytest.fixture
    def mock_platform(self):
        platform = MagicMock()
        platform.config = {
            "virustotal_api_key": "test_key",
            "otx_api_key": "test_key"
        }
        return platform

    @pytest.mark.asyncio
    async def test_virustotal_plugin_init(self, mock_platform):
        plugin = VirusTotalEnrichmentPlugin(mock_platform)
        await plugin.initialize()
        assert plugin.name == "VirusTotalEnrichment"
        assert plugin.api_key == "test_key"

    @pytest.mark.asyncio
    async def test_threatfox_plugin_init(self, mock_platform):
        plugin = ThreatFoxEnrichmentPlugin(mock_platform)
        await plugin.initialize()
        assert plugin.name == "ThreatFoxEnrichment"

    def test_enrichment_plugins_registry(self):
        assert "virustotal" in ENRICHMENT_PLUGINS
        assert "threatfox" in ENRICHMENT_PLUGINS
        assert "geoip" in ENRICHMENT_PLUGINS
        assert "misp" in ENRICHMENT_PLUGINS
        assert "abuse_ch" in ENRICHMENT_PLUGINS
        assert "hybrid_analysis" in ENRICHMENT_PLUGINS
        assert "greynoise" in ENRICHMENT_PLUGINS
        assert "shodan" in ENRICHMENT_PLUGINS
        assert "passivetotal" in ENRICHMENT_PLUGINS
        assert "alienvault_otx" in ENRICHMENT_PLUGINS
        assert "circl" in ENRICHMENT_PLUGINS
        assert "cisco_talos" not in ENRICHMENT_PLUGINS  # Talos has no public API


class TestPluginManager:
    @pytest.fixture
    def plugin_manager(self, platform):
        return PluginManager(platform)

    def test_hook_points(self, plugin_manager):
        assert "on_startup" in plugin_manager.hook_points
        assert "on_shutdown" in plugin_manager.hook_points
        assert "on_ingest" in plugin_manager.hook_points
        assert "on_enrich" in plugin_manager.hook_points
        assert "on_alert" in plugin_manager.hook_points
        assert "on_hunt" in plugin_manager.hook_points


class TestPlatformIntegration:
    @pytest.mark.asyncio
    async def test_platform_initialization(self, platform):
        # Components are initialized in initialize() method
        assert platform is not None
        assert platform.config is not None
        # Check attributes exist (initialized to None)
        assert hasattr(platform, 'feed_manager')
        assert hasattr(platform, 'plugin_manager')
        assert hasattr(platform, 'auto_updater')
        assert hasattr(platform, 'live_feed_manager')

    @pytest.mark.asyncio
    async def test_ingest_threat_item(self, platform):
        # Mock the db_pool acquire to return a proper async context manager
        mock_conn = AsyncMock()
        mock_conn.execute = AsyncMock(return_value=None)
        
        mock_pool = MagicMock()
        mock_pool.acquire = MagicMock(return_value=AsyncContextManager(mock_conn))
        platform.db_pool = mock_pool
        
        item = ThreatIntelItem(
            id="test123",
            type="ipv4",
            value="1.2.3.4",
            confidence=0.9,
            severity="HIGH",
            source="test",
            first_seen=datetime.now(),
            last_seen=datetime.now(),
            tags=["test"],
            context={},
            tlp="WHITE"
        )
        
        result = await platform.ingest_threat_item(item)
        assert result is True
        mock_conn.execute.assert_called_once()

    @pytest.mark.asyncio
    async def test_query_threat_intel(self, platform):
        mock_conn = AsyncMock()
        mock_conn.fetch = AsyncMock(return_value=[{"id": "1", "type": "ipv4", "value": "1.2.3.4"}])
        
        mock_pool = MagicMock()
        mock_pool.acquire = MagicMock(return_value=AsyncContextManager(mock_conn))
        platform.db_pool = mock_pool
        
        results = await platform.query_threat_intel({"type": "ipv4"})
        assert len(results) == 1
        assert results[0]["value"] == "1.2.3.4"


class AsyncContextManager:
    """Helper to create async context manager for mocking"""
    def __init__(self, obj):
        self.obj = obj
    
    async def __aenter__(self):
        return self.obj
    
    async def __aexit__(self, *args):
        pass


class TestAutoUpdater:
    @pytest.fixture
    def auto_updater(self, platform):
        from living_intel.auto_updater import AutoUpdater
        return AutoUpdater(platform)

    def test_update_config(self, auto_updater):
        assert "cve_database" in auto_updater.update_config
        assert "threat_intel_feeds" in auto_updater.update_config
        assert "geoip_database" in auto_updater.update_config
        assert "platform" in auto_updater.update_config
        assert "plugins" in auto_updater.update_config

    @pytest.mark.asyncio
    async def test_check_all_updates(self, auto_updater):
        auto_updater._check_component_update = AsyncMock(return_value=None)
        updates = await auto_updater.check_all_updates()
        assert isinstance(updates, dict)


class TestStartupResilience:
    @pytest.mark.asyncio
    async def test_failed_initialize_still_serves_health(self, platform_config):
        from aiohttp.test_utils import TestClient, TestServer
        from living_intel.api import create_app
        from living_intel.main import start_platform

        platform = LivingIntelPlatform(platform_config)
        platform.initialize = AsyncMock(side_effect=RuntimeError("database unreachable"))
        app = create_app(platform)
        async with TestClient(TestServer(app)) as client:
            resp = await client.get("/api/v1/health")
            assert resp.status == 200
            assert (await resp.json())["status"] == "starting"

            await start_platform(platform)

            resp = await client.get("/api/v1/health")
            body = await resp.json()
            assert resp.status == 503
            assert body["status"] == "failed"
            assert "database unreachable" in body["error"]
            assert body["plugins"] == 0

    @pytest.mark.asyncio
    async def test_successful_start_reports_healthy(self, platform_config):
        from aiohttp.test_utils import TestClient, TestServer
        from living_intel.api import create_app
        from living_intel.main import start_platform

        platform = LivingIntelPlatform(platform_config)
        platform.initialize = AsyncMock()
        platform.start = AsyncMock(side_effect=lambda: setattr(platform, "running", True))
        async with TestClient(TestServer(create_app(platform))) as client:
            await start_platform(platform)
            resp = await client.get("/api/v1/health")
            assert resp.status == 200
            assert (await resp.json())["status"] == "healthy"

    @pytest.mark.asyncio
    async def test_stop_after_partial_init_does_not_raise(self, platform_config):
        platform = LivingIntelPlatform(platform_config)
        await platform.stop()

    @pytest.mark.asyncio
    async def test_plugins_endpoint_serialises_datetimes(self, platform_config):
        from aiohttp.test_utils import TestClient, TestServer
        from living_intel.api import create_app

        platform = LivingIntelPlatform(platform_config)
        info = PluginInfo(name="demo", version="1", description="d", author="a",
                          entry_point="x", loaded_at=datetime(2024, 1, 2, 3, 4, 5))
        platform.plugin_manager = MagicMock()
        platform.plugin_manager.list_plugins.return_value = [info]
        platform.plugin_manager.get_plugin_info.return_value = info
        async with TestClient(TestServer(create_app(platform))) as client:
            resp = await client.get("/api/v1/plugins")
            assert resp.status == 200
            assert (await resp.json())["plugins"][0]["loaded_at"] == "2024-01-02T03:04:05"
            resp = await client.get("/api/v1/plugins/demo")
            assert resp.status == 200
            assert (await resp.json())["loaded_at"] == "2024-01-02T03:04:05"


if __name__ == "__main__":
    pytest.main([__file__, "-v"])

class TestPlaceholderConfig:
    @pytest.mark.parametrize("value", [None, "", "  ", "your_token", "your-key", "https://your-opencti-instance.com",
                                       "your_passivetotal_api_key", "${OPENCTI_TOKEN}"])
    def test_placeholders_detected(self, value):
        from living_intel.platform import is_placeholder, configured_value
        assert is_placeholder(value) is True
        assert configured_value(value) is None

    @pytest.mark.parametrize("value", ["abc123", "https://opencti.example.org", "0123456789abcdef"])
    def test_real_values_kept(self, value):
        from living_intel.platform import is_placeholder, configured_value
        assert is_placeholder(value) is False
        assert configured_value(value) == value

    def test_unconfigured_live_feeds_are_disabled(self, platform, monkeypatch):
        monkeypatch.setenv("OPENCTI_URL", "https://your-opencti-instance.com")
        monkeypatch.setenv("OPENCTI_TOKEN", "your_opencti_token")
        monkeypatch.setenv("TAXII_URL", "https://taxii.example.org")
        monkeypatch.setenv("TAXII_USER", "user1")
        monkeypatch.setenv("TAXII_PASS", "pass1")
        monkeypatch.delenv("MISP_URL", raising=False)
        monkeypatch.setenv("MISP_KEY", "realkey")
        feeds = LiveFeedManager(platform).feed_sources
        assert feeds["opencti_live"].enabled is False
        assert "OPENCTI_URL" in feeds["opencti_live"].disabled_reason
        assert feeds["misp_live"].enabled is False
        assert "MISP_URL" in feeds["misp_live"].disabled_reason
        assert feeds["taxii_live"].enabled is True
        assert feeds["taxii_live"].disabled_reason is None

    def test_status_reports_disabled_reason(self, platform, monkeypatch):
        monkeypatch.setenv("OPENCTI_URL", "your_url")
        status = LiveFeedManager(platform).get_feed_status()
        assert status["opencti_live"]["enabled"] is False
        assert status["opencti_live"]["disabled_reason"]


class FakeResponse:
    def __init__(self, status=200, payload=b"{}"):
        self.status = status
        self._payload = payload

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def read(self):
        return self._payload

    async def text(self):
        return self._payload.decode()

    async def json(self, content_type=None):
        import json as _json
        return _json.loads(self._payload)


class FakeSession:
    """Records requests and returns canned responses by URL, no network."""
    def __init__(self, responses):
        self.responses = responses
        self.calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def _resp(self, method, url, kwargs):
        self.calls.append((method, url, kwargs))
        return self.responses.get(url, FakeResponse(404, b"not found"))

    def request(self, method, url, **kwargs):
        return self._resp(method, url, kwargs)

    def get(self, url, **kwargs):
        return self._resp("GET", url, kwargs)


MISP_SAMPLE = (
    b'{"response":[{"Event":{"id":"7","info":"Test event","Attribute":['
    b'{"uuid":"u1","type":"ip-dst","value":"8.8.4.4","category":"Network activity","timestamp":"1700000000"},'
    b'{"uuid":"u2","type":"domain","value":"evil.example.com","category":"Network activity","timestamp":"1700000001"},'
    b'{"uuid":"u3","type":"comment","value":"ignored"}]}}]}'
)


class TestMispLiveFeed:
    @pytest.fixture
    def manager(self, platform, monkeypatch):
        monkeypatch.setenv("MISP_URL", "https://misp:443")
        monkeypatch.setenv("MISP_KEY", "k" * 40)
        return LiveFeedManager(platform)

    def test_misp_feed_definition(self, manager):
        feed = manager.feed_sources["misp_live"]
        assert feed.method == "POST"
        assert feed.headers["Accept"] == "application/json"
        assert feed.headers["Content-Type"] == "application/json"
        assert feed.body["returnFormat"] == "json"
        assert manager.feed_sources["urlhaus_recent"].method == "GET"
        assert manager.feed_sources["urlhaus_recent"].body is None

    @pytest.mark.asyncio
    async def test_poll_sends_post_with_json_body(self, manager):
        feed = manager.feed_sources["misp_live"]
        session = FakeSession({"https://misp:443/events/restSearch": FakeResponse(200, MISP_SAMPLE)})
        manager.running = True
        with patch("living_intel.live_feeds.aiohttp.ClientSession", return_value=session), \
             patch("living_intel.live_feeds.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            await manager._run_http_poll(feed)
        method, url, kwargs = session.calls[0]
        assert method == "POST"
        assert url == "https://misp:443/events/restSearch"
        assert kwargs["json"] == feed.body
        assert kwargs["headers"]["Accept"] == "application/json"
        assert kwargs["headers"]["Authorization"] == "k" * 40
        assert manager.event_queue.qsize() == 2

    @pytest.mark.asyncio
    async def test_non_200_error_includes_body_snippet(self, manager, caplog):
        feed = manager.feed_sources["misp_live"]
        session = FakeSession({"https://misp:443/events/restSearch": FakeResponse(403, b'{"message":"Not allowed"}')})
        manager.running = True
        with patch("living_intel.live_feeds.aiohttp.ClientSession", return_value=session), \
             patch("living_intel.live_feeds.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            with pytest.raises(asyncio.CancelledError):
                await manager._run_http_poll(feed)
        assert feed.error_count == 1
        assert "HTTP 403" in caplog.text and "Not allowed" in caplog.text

    @pytest.mark.asyncio
    async def test_parser_sample_response(self, manager):
        feed = manager.feed_sources["misp_live"]
        events = await manager._parse_feed_content(MISP_SAMPLE, feed)
        assert len(events) == 2
        items = [manager._normalize_event(e) for e in events]
        assert {(i.type, i.value) for i in items} == {("ipv4", "8.8.4.4"), ("domain", "evil.example.com")}

    @pytest.mark.asyncio
    async def test_parser_empty_response_is_success(self, manager):
        feed = manager.feed_sources["misp_live"]
        assert await manager._parse_feed_content(b'{"response": []}', feed) == []
        assert await manager._parse_feed_content(b'[]', feed) == []

    @pytest.mark.asyncio
    async def test_parser_html_raises(self, manager):
        feed = manager.feed_sources["misp_live"]
        with pytest.raises(ValueError):
            await manager._parse_feed_content(b"<html>login</html>", feed)


class TestTaxii21:
    @pytest.fixture
    def manager(self, platform, monkeypatch):
        monkeypatch.setenv("TAXII_URL", "https://pulsedive.com/taxii2/")
        monkeypatch.setenv("TAXII_USER", "taxii2")
        monkeypatch.setenv("TAXII_PASS", "apikey123")
        monkeypatch.delenv("TAXII_COLLECTIONS", raising=False)
        return LiveFeedManager(platform)

    def test_headers(self, manager):
        import base64
        h = manager._taxii_headers({"username": "taxii2", "password": "apikey123"})
        assert h["Accept"] == "application/taxii+json;version=2.1"
        assert h["Authorization"] == "Basic " + base64.b64encode(b"taxii2:apikey123").decode()

    @pytest.mark.asyncio
    async def test_discovery_collections_objects(self, manager):
        import json
        disc = "https://pulsedive.com/taxii2/"
        root = "https://pulsedive.com/taxii2/api"
        obj = {"type": "indicator", "id": "indicator--1", "created": "2024-01-01T00:00:00.000Z",
               "pattern": "[ipv4-addr:value = '1.2.3.4']"}
        session = FakeSession({
            disc: FakeResponse(200, json.dumps({"api_roots": [root + "/"], "default": root + "/"}).encode()),
            root + "/collections/": FakeResponse(200, json.dumps({"collections": [
                {"id": "c1", "can_read": True}, {"id": "c2", "can_read": False}]}).encode()),
            root + "/collections/c1/objects/": FakeResponse(200, json.dumps({"objects": [obj]}).encode()),
        })
        feed = manager.feed_sources["taxii_live"]
        manager.running = True
        with patch("living_intel.live_feeds.aiohttp.ClientSession", return_value=session), \
             patch("living_intel.live_feeds.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            await manager._run_taxii(feed)
        urls = [c[1] for c in session.calls]
        assert urls == [disc, root + "/collections/", root + "/collections/c1/objects/"]
        assert all(c[2]["headers"]["Accept"] == "application/taxii+json;version=2.1" for c in session.calls)
        assert all(c[2]["headers"]["Authorization"].startswith("Basic ") for c in session.calls)
        assert manager.event_queue.qsize() == 1
        assert feed.error_count == 0
        assert feed.last_event_id == "2024-01-01T00:00:00.000Z"

    @pytest.mark.asyncio
    async def test_discovery_error_counts(self, manager):
        session = FakeSession({"https://pulsedive.com/taxii2/": FakeResponse(401, b"unauthorized")})
        feed = manager.feed_sources["taxii_live"]
        manager.running = True
        with patch("living_intel.live_feeds.aiohttp.ClientSession", return_value=session), \
             patch("living_intel.live_feeds.asyncio.sleep", AsyncMock(side_effect=asyncio.CancelledError)):
            with pytest.raises(asyncio.CancelledError):
                await manager._run_taxii(feed)
        assert feed.error_count == 1
        assert feed.connection_state == "error"


class TestLiveFeedManagerStart:
    @pytest.mark.asyncio
    async def test_second_start_does_not_duplicate_feed_tasks(self):
        manager = LiveFeedManager(MagicMock())
        started = []

        async def fake_start_feed(feed):
            started.append(feed.name)

        manager._start_feed = fake_start_feed
        with patch.object(manager, "_process_event_queue", AsyncMock()):
            await manager.start()
            first = list(started)
            await manager.start()
        assert started == first


def test_plugins_module_imports_cleanly():
    from living_intel import plugins
    from living_intel.platform import ThreatIntelPlugin
    assert plugins.ThreatIntelPlugin is ThreatIntelPlugin
    assert plugins.json and plugins.subprocess


class TestOpenCTIParser:
    @pytest.fixture
    def manager(self, platform):
        return LiveFeedManager(platform)

    @pytest.fixture
    def feed(self):
        return LiveFeedSource(name="opencti_live", url="https://x/graphql",
                              protocol=FeedProtocol.HTTP_POLL, parser="opencti")

    def test_valid_response(self, manager, feed):
        import json
        node = {
            "id": "ind-1", "pattern_type": "stix", "pattern": "[ipv4-addr:value = '1.2.3.4']",
            "created": "2024-01-01T00:00:00.000Z", "confidence": 80, "x_opencti_score": 70,
            "objectLabel": [{"id": "l1", "value": "malware", "color": "#fff"}],
            "externalReferences": {"edges": [{"node": {"source_name": "s", "external_id": "e", "url": "u"}}]},
            "killChainPhases": [{"kill_chain_name": "mitre", "phase_name": "c2"}],
        }
        body = {"data": {"indicators": {"edges": [{"node": node}],
                                        "pageInfo": {"hasNextPage": False, "endCursor": None}}}}
        events = manager._parse_opencti(json.dumps(body).encode(), feed)
        assert len(events) == 1
        d = events[0].data
        assert d["ipv4"] == "1.2.3.4"
        assert d["labels"] == ["malware"]
        assert d["external_references"][0]["source_name"] == "s"
        assert d["kill_chain_phases"] == [{"kill_chain": "mitre", "phase": "c2"}]

    def test_graphql_errors_raise(self, manager, feed):
        import json
        body = {"errors": [{"message": "Cannot query field \"labels\" on type \"Indicator\""}], "data": None}
        with pytest.raises(ValueError, match="Cannot query field"):
            manager._parse_opencti(json.dumps(body).encode(), feed)

    def test_null_data_raises(self, manager, feed):
        with pytest.raises(ValueError, match="null data"):
            manager._parse_opencti(b'{"data": null}', feed)

    @pytest.mark.parametrize("pattern,expected", [
        ("[ipv4-addr:value = '1.2.3.4']", ("ipv4", "1.2.3.4")),
        ("[ipv6-addr:value = '::1']", ("ipv6", "::1")),
        ("[domain-name:value = 'evil.com']", ("domain", "evil.com")),
        ("[url:value = 'http://evil.com/a']", ("url", "http://evil.com/a")),
        ("[file:hashes.'SHA-256' = '" + "a" * 64 + "']", ("sha256", "a" * 64)),
        ("[file:hashes.MD5 = '" + "b" * 32 + "']", ("md5", "b" * 32)),
        ("[file:hashes.'SHA-1' = '" + "c" * 40 + "']", ("sha1", "c" * 40)),
        ("[email-addr:value = 'a@b.com']", ("email", "a@b.com")),
        ("garbage", (None, None)),
    ])
    def test_stix_patterns(self, manager, pattern, expected):
        assert manager._parse_stix_pattern(pattern, "stix") == expected


def test_plugin_manager_loads_every_registered_plugin():
    """The loader reads ENRICHMENT_PLUGINS, so no registered plugin is left out."""
    import asyncio
    from unittest.mock import MagicMock
    from living_intel.plugins import PluginManager

    manager = PluginManager(MagicMock())
    loaded = []

    async def register(plugin):
        loaded.append(type(plugin))

    manager._register_plugin = register
    asyncio.run(manager._load_builtin_plugins())
    assert set(loaded) == set(ENRICHMENT_PLUGINS.values())


def test_circl_hash_and_cve_lookups():
    import asyncio
    from unittest.mock import MagicMock
    from living_intel.enrichment import CIRCLEnrichmentPlugin
    from living_intel.platform import ThreatIntelItem

    calls = []

    class Resp:
        def __init__(self, status, body):
            self.status, self._body = status, body
        async def json(self):
            return self._body
        async def __aenter__(self):
            return self
        async def __aexit__(self, *a):
            return False

    class Session:
        def get(self, url):
            calls.append(url)
            if "hashlookup" in url:
                return Resp(200, {"FileName": "libc.so", "source": "NSRL"})
            return Resp(200, {"cveMetadata": {"state": "PUBLISHED"},
                              "containers": {"cna": {"title": "Log4Shell", "descriptions": [{"value": "RCE"}]}}})

    plugin = CIRCLEnrichmentPlugin(MagicMock())
    plugin.session = Session()
    h = ThreatIntelItem.__new__(ThreatIntelItem)
    h.type, h.value, h.context = "sha256", "A" * 64, {}
    asyncio.run(plugin.enrich(h))
    assert calls[-1] == "https://hashlookup.circl.lu/lookup/sha256/" + "a" * 64
    assert h.context["circl_hashlookup"]["known_file"] is True
    c = ThreatIntelItem.__new__(ThreatIntelItem)
    c.type, c.value, c.context = "cve", "cve-2021-44228", {}
    asyncio.run(plugin.enrich(c))
    assert calls[-1] == "https://cve.circl.lu/api/cve/CVE-2021-44228"
    assert c.context["circl_cve"]["title"] == "Log4Shell"


def test_github_feeds_send_token_only_when_set(monkeypatch):
    from living_intel.live_feeds import LiveFeedManager

    live = LiveFeedManager.__new__(LiveFeedManager)
    live._register_live_feeds()
    feed = live.feed_sources["github_advisories_live"]
    monkeypatch.delenv("GITHUB_TOKEN", raising=False)
    assert "token" not in feed.get_resolved_auth()
    monkeypatch.setenv("GITHUB_TOKEN", "ghp_example")
    assert feed.get_resolved_auth()["token"] == "ghp_example"
