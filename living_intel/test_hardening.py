"""Security hardening tests: SSRF policy, bounded reads, IOC validation, API input checks,
plugin and updater code paths, TLS policy and redaction. No network access is needed."""
import asyncio
import gzip
import io
import json
import os
import ssl
import stat
import sys
import tarfile
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiohttp.test_utils import TestClient, TestServer

from living_intel import ioc, security
from living_intel.api import create_app
from living_intel.live_feeds import FeedProtocol, LiveFeedEvent, LiveFeedManager, LiveFeedSource
from living_intel.platform import LivingIntelPlatform, ThreatIntelItem, substitute_env_vars
from living_intel.security import ResponseTooLarge, UnsafeURLError

KEY = "k" * 32
H = {"X-API-Key": KEY}


# ---------------------------------------------------------------- helpers

class Content:
    def __init__(self, data: bytes):
        self._data = data

    async def iter_chunked(self, n):
        for i in range(0, len(self._data), n):
            yield self._data[i:i + n]


class Resp:
    def __init__(self, status=200, body=b"", headers=None, content_length=None):
        self.status = status
        self.headers = headers or {}
        self.content_length = content_length
        self.content = Content(body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False


class Session:
    """Returns canned responses in order and records the calls."""

    def __init__(self, *responses):
        self.responses = list(responses)
        self.calls = []

    def request(self, method, url, **kw):
        self.calls.append((method, url, kw))
        return self.responses.pop(0)


@pytest.fixture(autouse=True)
def _env(monkeypatch):
    monkeypatch.setenv("LIVING_INTEL_API_KEY", KEY)
    monkeypatch.delenv("ALLOW_OPEN_DEV", raising=False)
    for name in ("LIVING_INTEL_ALLOWED_HOSTS", "MISP_URL", "OPENCTI_URL", "TAXII_URL", "MISP_CA_CERT",
                 "LIVING_INTEL_ALLOW_INSECURE_TLS", "LIVING_INTEL_ALLOW_API_UPDATES",
                 "LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS", "LIVING_INTEL_PLUGIN_DIRS",
                 "LIVING_INTEL_ALLOW_API_ENV_AUTH", "LIVING_INTEL_PLUGIN_ALLOWLIST"):
        monkeypatch.delenv(name, raising=False)


def _platform():
    p = LivingIntelPlatform({})
    p.running = True
    p.startup_state = "ready"
    p.metrics["start_time"] = 0.0
    p.feed_manager = MagicMock()
    p.feed_manager.parsers = {"json": 1, "csv": 1}
    p.plugin_manager = MagicMock()
    p.auto_updater = MagicMock()
    p.auto_updater.apply_update = AsyncMock(return_value=True)
    p.live_feed_manager = LiveFeedManager(p)
    return p


async def _client(platform=None):
    return TestClient(TestServer(create_app(platform or _platform())))


# ---------------------------------------------------------------- SSRF policy

@pytest.mark.parametrize("addr", [
    "127.0.0.1", "10.0.0.5", "172.17.0.2", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0",
    "224.0.0.1", "::1", "fe80::1", "fd00:ec2::254", "::ffff:127.0.0.1", "::ffff:169.254.169.254",
    "2002:7f00:1::", "64:ff9b::a00:1",
])
def test_non_public_addresses_are_blocked(addr):
    assert security.is_blocked_ip(addr)


@pytest.mark.parametrize("addr", ["8.8.8.8", "1.1.1.1", "2606:4700:4700::1111", "::ffff:8.8.8.8"])
def test_public_addresses_pass(addr):
    assert not security.is_blocked_ip(addr)


@pytest.mark.parametrize("url", [
    "file:///etc/passwd", "gopher://example.com/", "ftp://example.com/x", "http://user:pw@example.com/",
    "http://example.com\\@evil.com/", "http://exa mple.com/", "http:///nohost", "http://example.com:0/",
    "http://127.0.0.1/", "http://[::1]/", "http://169.254.169.254/latest/meta-data/",
    "http://metadata.google.internal/", "http://localhost/", "http://redis.internal/", "http://x" + "a" * 3000,
    "", None, 5,
])
def test_unsafe_urls_rejected(url):
    with pytest.raises(UnsafeURLError):
        security.check_url_syntax(url)


def test_public_urls_accepted_and_allow_list_works(monkeypatch):
    assert security.check_url_syntax("https://example.com/path?q=1").hostname == "example.com"
    with pytest.raises(UnsafeURLError):
        security.check_url_syntax("http://10.1.2.3:8080/")
    monkeypatch.setenv("LIVING_INTEL_ALLOWED_HOSTS", "10.1.2.3, intel.corp")
    assert security.check_url_syntax("http://10.1.2.3:8080/").hostname == "10.1.2.3"
    monkeypatch.setenv("MISP_URL", "https://misp.lan:8443")
    assert "misp.lan" in security.allowed_hosts()


@pytest.mark.asyncio
async def test_resolver_blocks_names_that_resolve_to_loopback(monkeypatch):
    with pytest.raises(UnsafeURLError):
        await security.SafeResolver().resolve("localhost", 80)
    with pytest.raises(UnsafeURLError):
        await security.validate_url("http://localhost:8080/x")
    # The same name is fine once an operator allows it
    monkeypatch.setenv("LIVING_INTEL_ALLOWED_HOSTS", "localhost")
    assert await security.SafeResolver().resolve("localhost", 80)


@pytest.mark.asyncio
async def test_redirect_to_private_address_is_refused():
    session = Session(Resp(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"}))
    with pytest.raises(UnsafeURLError):
        await security.request_limited(session, "GET", "https://example.com/feed")
    assert len(session.calls) == 1
    assert session.calls[0][2]["allow_redirects"] is False


@pytest.mark.asyncio
async def test_https_to_http_redirect_refused_and_headers_dropped_cross_origin():
    with pytest.raises(UnsafeURLError):
        await security.request_limited(
            Session(Resp(301, headers={"Location": "http://example.com/x"})), "GET", "https://example.com/a")
    session = Session(Resp(302, headers={"Location": "https://other.example.org/b"}), Resp(200, b"ok"))
    status, body = await security.request_limited(
        session, "GET", "https://example.com/a", headers={"Authorization": "Bearer s3", "Accept": "x"})
    assert (status, body) == (200, b"ok")
    assert session.calls[0][2]["headers"]["Authorization"] == "Bearer s3"
    assert "Authorization" not in session.calls[1][2]["headers"]


@pytest.mark.asyncio
async def test_download_is_cut_off_at_the_byte_limit():
    with pytest.raises(ResponseTooLarge):
        await security.request_limited(Session(Resp(200, b"x" * 5000)), "GET", "https://example.com/", max_bytes=1000)
    with pytest.raises(ResponseTooLarge):
        await security.request_limited(Session(Resp(200, b"x", content_length=10 ** 9)), "GET", "https://example.com/", max_bytes=1000)
    status, body = await security.request_limited(Session(Resp(200, b"x" * 900)), "GET", "https://example.com/", max_bytes=1000)
    assert len(body) == 900


def test_gzip_bomb_is_rejected():
    bomb = gzip.compress(b"\0" * (5 * 1024 * 1024))
    assert len(bomb) < 10_000
    with pytest.raises(ResponseTooLarge):
        security.gunzip_limited(bomb, 1024 * 1024)
    assert security.gunzip_limited(gzip.compress(b"hello"), 100) == b"hello"


def test_header_validation():
    assert security.validate_headers({"X-Custom": "v"}) == {"X-Custom": "v"}
    for bad in ({"Host": "evil"}, {"X-A": "a\r\nInjected: 1"}, {"bad name": "v"}, {"X-A": 5}, ["x"]):
        with pytest.raises(ValueError):
            security.validate_headers(bad)


def test_redact_url_hides_query_and_userinfo():
    assert security.redact_url("https://u:p@h.example/a/b?key=SECRET") == "https://h.example/a/b?[REDACTED]"


# ---------------------------------------------------------------- TLS policy

def test_tls_verification_is_on_unless_explicitly_disabled(monkeypatch):
    ctx = security.tls_context("", "feed", verify=False)
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
    monkeypatch.setenv("LIVING_INTEL_ALLOW_INSECURE_TLS", "true")
    assert security.tls_context("", "feed", verify=False).verify_mode == ssl.CERT_NONE
    assert security.tls_context("", "feed", verify=True).verify_mode == ssl.CERT_REQUIRED


def test_misp_live_feed_verifies_certificates_by_default():
    feeds = LiveFeedManager(_platform()).feed_sources
    assert feeds["misp_live"].verify_ssl is True


def test_misp_ca_cert_is_used(monkeypatch, tmp_path):
    import certifi
    monkeypatch.setenv("MISP_CA_CERT", certifi.where())
    ctx = security.tls_context("MISP_CA_CERT", "misp_live", verify=False)
    assert ctx.verify_mode == ssl.CERT_REQUIRED


# ---------------------------------------------------------------- IOC validation

@pytest.mark.parametrize("kind,value,expected", [
    ("ip", "8.8.8.8", ("ipv4", "8.8.8.8")),
    ("ipv6", "2001:DB8::1", ("ipv6", "2001:db8::1")),
    ("domain", "Evil.Example.COM.", ("domain", "evil.example.com")),
    ("hash", "A" * 32, ("md5", "a" * 32)),
    ("sha256", "B" * 64, ("sha256", "b" * 64)),
    ("cve", "cve-2021-44228", ("cve", "CVE-2021-44228")),
    ("cidr", "10.0.0.5/8", ("cidr", "10.0.0.0/8")),
    ("email", "A@Example.com", ("email", "a@example.com")),
    ("url", "http://evil.example/p?q=1", ("url", "http://evil.example/p?q=1")),
])
def test_ioc_normalization(kind, value, expected):
    assert ioc.normalize_ioc(kind, value) == expected


@pytest.mark.parametrize("kind,value", [
    ("ipv4", "999.1.1.1"), ("ipv4", "01.1.1.1"), ("ipv4", "1.1.1.1\n2.2.2.2"), ("domain", "no_tld"),
    ("domain", "-bad.example.com"), ("domain", "a" * 64 + ".com"), ("domain", "x.c"), ("md5", "z" * 32),
    ("sha256", "a" * 63), ("url", "javascript:alert(1)"), ("url", "http://"), ("url", "http://a b.com"),
    ("cve", "CVE-1-1"), ("email", "a@b"), ("unknown", "x"), ("domain", "x\x00.com"), ("ipv4", None),
    ("ipv4", ["1.1.1.1"]), (None, "1.1.1.1"), ("url", "http://example.com/" + "a" * 3000), ("ipv4", True),
])
def test_junk_is_rejected(kind, value):
    assert ioc.normalize_ioc(kind, value) is None


def test_timestamp_parsing_handles_odd_formats():
    assert ioc.parse_timestamp("2024-03-01T10:00:00Z") == datetime(2024, 3, 1, 10, 0)
    assert ioc.parse_timestamp("2024-03-01 10:00:00 UTC") == datetime(2024, 3, 1, 10, 0)
    assert ioc.parse_timestamp("2024-03-01T12:00:00+02:00") == datetime(2024, 3, 1, 10, 0)
    assert ioc.parse_timestamp(1709287200) == ioc.parse_timestamp("1709287200000") == datetime(2024, 3, 1, 10, 0)
    for bad in ("", "yesterday", "9999-01-01", "0001-01-01", None, True, "9" * 400, 10 ** 30, -5):
        assert ioc.parse_timestamp(bad) is None


def test_csv_formula_injection_is_neutralised():
    assert ioc.csv_safe("=HYPERLINK(\"http://x\")") == "'=HYPERLINK(\"http://x\")"
    assert ioc.csv_safe("@SUM(A1)").startswith("'")
    assert ioc.csv_safe("plain") == "plain"
    assert "\n" not in ioc.csv_safe("a\nb")


def test_sanitize_item_clamps_everything():
    item = ThreatIntelItem(
        id="x" * 500, type="IP", value=" 8.8.8.8 ", confidence=7, severity="bogus", source="s\x00rc",
        first_seen=datetime(2030, 1, 1, tzinfo=timezone.utc), last_seen=datetime(2024, 1, 1, 12, tzinfo=timezone.utc),
        tags=["a"] * 100 + [5, None], context={"big": "z" * 200_000}, tlp="PURPLE")
    assert ioc.sanitize_item(item)
    assert item.type == "ipv4" and item.value == "8.8.8.8" and len(item.id) == 32
    assert item.confidence == 1.0 and item.severity == "UNKNOWN" and item.tlp == "WHITE"
    assert item.last_seen.tzinfo is None and item.first_seen.year < 2030
    assert item.tags == ["a"] and item.context.get("truncated") is True and "\x00" not in item.source


# ---------------------------------------------------------------- platform: SQL, env, ingest

class _Conn:
    def __init__(self):
        self.sql, self.args = None, None
        self.execute_calls = 0

    async def fetch(self, sql, *args):
        self.sql, self.args = sql, args
        return []

    async def execute(self, sql, *args):
        self.execute_calls += 1
        self.sql, self.args = sql, args


class _Pool:
    def __init__(self, conn):
        self.conn = conn

    def acquire(self):
        conn = self.conn

        class Ctx:
            async def __aenter__(self_):
                return conn

            async def __aexit__(self_, *a):
                return False
        return Ctx()


@pytest.mark.asyncio
async def test_query_uses_bound_parameters_only():
    p = _platform()
    p.db_pool = _Pool(_Conn())
    evil = "x'; DROP TABLE threat_intel; --"
    await p.query_threat_intel({"type": evil, "value": "100%_real", "source": evil, "severity": "high",
                                "tags": [evil], "since": "2024-01-01", "limit": 10 ** 9, "offset": -4})
    conn = p.db_pool.conn
    assert "DROP" not in conn.sql and "'x" not in conn.sql
    assert evil.lower() in conn.args and evil in conn.args
    assert "100\\%\\_real" in conn.args[1] and "ESCAPE" in conn.sql
    assert conn.args[-2] == p.MAX_QUERY_LIMIT and conn.args[-1] == 0


@pytest.mark.asyncio
@pytest.mark.parametrize("query", [
    {"type": ["a"]}, {"value": "x" * 300}, {"tags": "a"}, {"tags": [1]}, {"since": "not a date"},
    {"limit": "abc"}, {"severity": "a\nb"}, "text",
])
async def test_bad_query_values_raise_value_error(query):
    p = _platform()
    p.db_pool = _Pool(_Conn())
    with pytest.raises(ValueError):
        await p.query_threat_intel(query)


def test_env_substitution_only_for_allow_listed_names(monkeypatch):
    monkeypatch.setenv("DATABASE_URL", "postgresql://u:secret@db/x")
    monkeypatch.setenv("OTX_API_KEY", "otx-value")
    assert substitute_env_vars("${DATABASE_URL}") == "${DATABASE_URL}"
    assert substitute_env_vars({"a": ["${OTX_API_KEY}", "${LIVING_INTEL_API_KEY}"]}) == {"a": ["otx-value", "${LIVING_INTEL_API_KEY}"]}
    monkeypatch.setenv("LIVING_INTEL_FEED_ENV_ALLOWLIST", "DATABASE_URL")
    assert substitute_env_vars("${DATABASE_URL}").startswith("postgresql://")


@pytest.mark.asyncio
async def test_ingest_drops_junk_and_accepts_aware_timestamps():
    p = _platform()
    p.db_pool = _Pool(_Conn())
    now = datetime.now(timezone.utc)
    bad = ThreatIntelItem(id="1", type="ipv4", value="1.2.3.4; DROP", confidence=1, severity="HIGH", source="s",
                          first_seen=now, last_seen=now)
    assert await p.ingest_threat_item(bad) is False
    assert p.db_pool.conn.execute_calls == 0
    good = ThreatIntelItem(id="2", type="domain", value="Evil.COM", confidence=1, severity="HIGH", source="s",
                           first_seen=now, last_seen=now)
    assert await p.ingest_threat_item(good) is True
    args = p.db_pool.conn.args
    assert args[2] == "evil.com" and args[6].tzinfo is None and args[7].tzinfo is None
    assert "DISTINCT" in p.db_pool.conn.sql      # tag arrays are de-duplicated on conflict


@pytest.mark.asyncio
async def test_database_connection_is_retried_with_a_limit(monkeypatch):
    import living_intel.platform as plat
    monkeypatch.setenv("LIVING_INTEL_CONNECT_ATTEMPTS", "3")
    calls = []

    async def fake_pool(*a, **kw):
        calls.append(1)
        raise OSError("connection refused")

    async def no_sleep(*a, **kw):
        return None
    monkeypatch.setattr(plat.asyncpg, "create_pool", fake_pool)
    monkeypatch.setattr(plat.asyncio, "sleep", no_sleep)
    p = LivingIntelPlatform({"postgres": "postgresql://u:pw@db/x"})
    with pytest.raises(OSError):
        await p._init_database()
    assert len(calls) == 3


# ---------------------------------------------------------------- API: auth, headers, limits

@pytest.mark.asyncio
async def test_auth_and_security_headers():
    async with await _client() as c:
        for path in ("/api/v1/feeds", "/api/v1/nope", "/api/v1/metrics"):
            r = await c.get(path)
            assert r.status == 401, path
            assert r.headers["X-Content-Type-Options"] == "nosniff"
            assert r.headers["Cache-Control"] == "no-store"
            assert "frame-ancestors 'none'" in r.headers["Content-Security-Policy"]
            assert "aiohttp" not in r.headers["Server"]
        assert (await c.get("/api/v1/feeds", headers={"X-API-Key": KEY + "x"})).status == 401
        assert (await c.get("/api/v1/feeds", headers={"X-API-Key": ""})).status == 401
        ok = await c.get("/api/v1/feeds", headers=H)
        assert ok.status == 200 and ok.headers["X-Frame-Options"] == "DENY"


def test_key_compare_survives_non_ascii_and_is_constant_time_api():
    from living_intel import api
    req = SimpleNamespace(headers={"X-API-Key": "\udcff\u00e9"})
    assert api._key_matches(req) is False
    assert api._key_matches(SimpleNamespace(headers={"X-API-Key": KEY})) is True


@pytest.mark.asyncio
async def test_health_hides_details_from_unauthenticated_callers():
    async with await _client() as c:
        anon = await (await c.get("/api/v1/health")).json()
        assert set(anon) == {"status", "timestamp"}
        full = await (await c.get("/api/v1/health", headers=H)).json()
        assert "database" in full and "plugins" in full


@pytest.mark.asyncio
async def test_cors_never_uses_wildcard(monkeypatch):
    monkeypatch.setenv("LIVING_INTEL_CORS_ORIGINS", "*, https://ui.example")
    async with await _client() as c:
        r = await c.get("/api/v1/health", headers={"Origin": "https://ui.example"})
        assert r.headers.get("Access-Control-Allow-Origin") == "https://ui.example"
        assert r.headers.get("Access-Control-Allow-Credentials") is None
        r = await c.get("/api/v1/health", headers={"Origin": "https://evil.example"})
        assert r.headers.get("Access-Control-Allow-Origin") is None


@pytest.mark.asyncio
async def test_oversized_body_is_rejected(monkeypatch):
    monkeypatch.setenv("LIVING_INTEL_MAX_BODY_BYTES", "2048")
    async with await _client() as c:
        r = await c.post("/api/v1/hunt", data=b'{"malware":"' + b"a" * 5000 + b'"}', headers=H)
        assert r.status == 413


@pytest.mark.asyncio
async def test_malformed_and_deeply_nested_json_is_a_400():
    async with await _client() as c:
        for raw in (b"{", b"[1,2]", b"[" * 100000 + b"]" * 100000, b"null"):
            r = await c.post("/api/v1/hunt", data=raw, headers=H)
            assert r.status == 400, raw[:10]


@pytest.mark.asyncio
async def test_unexpected_errors_do_not_leak_details():
    p = _platform()
    p.get_feed_status = MagicMock(side_effect=RuntimeError("postgres://u:hunter2@db/secret exploded"))
    async with await _client(p) as c:
        r = await c.get("/api/v1/feeds", headers=H)
        assert r.status == 500
        text = await r.text()
        assert "hunter2" not in text and "exploded" not in text


# ---------------------------------------------------------------- API: SSRF on feed creation

@pytest.mark.asyncio
@pytest.mark.parametrize("url", [
    "http://169.254.169.254/latest/meta-data/", "http://127.0.0.1:5432/", "http://localhost/x", "http://[::1]/",
    "http://10.0.0.1/", "http://172.17.0.1:2375/", "file:///etc/passwd", "ftp://example.com/x",
    "http://user:pw@example.com/", "http://metadata.google.internal/", "http://redis.internal:6379/",
    "https://example.com/${DATABASE_URL}",
])
async def test_feed_creation_rejects_ssrf_targets(url):
    p = _platform()
    async with await _client(p) as c:
        r = await c.post("/api/v1/feeds", json={"name": "f1", "url": url}, headers=H)
        assert r.status == 400, url
        assert "f1" not in p.feed_sources


@pytest.mark.asyncio
@pytest.mark.parametrize("url", ["http://169.254.169.254/", "http://127.0.0.1/", "ws://127.0.0.1:9/", "file:///x"])
async def test_live_feed_creation_rejects_ssrf_targets(url):
    p = _platform()
    async with await _client(p) as c:
        proto = "websocket" if url.startswith("ws") else "http_poll"
        r = await c.post("/api/v1/live-feeds", json={"name": "l1", "url": url, "protocol": proto}, headers=H)
        assert r.status == 400
        assert "l1" not in p.live_feed_manager.feed_sources


@pytest.mark.asyncio
async def test_feed_creation_accepts_a_public_literal_and_validates_fields(monkeypatch):
    p = _platform()
    async with await _client(p) as c:
        ok = await c.post("/api/v1/feeds", json={"name": "good", "url": "https://8.8.8.8/feed.json", "type": "json",
                                                 "interval": 120, "tags": ["a", "b"]}, headers=H)
        assert ok.status == 200, await ok.text()
        assert p.feed_sources["good"].interval == 120
        p.feed_manager.start_feed.assert_called_once_with("good")
        bad_bodies = [
            {"name": "../x", "url": "https://8.8.8.8/"}, {"name": "a" * 80, "url": "https://8.8.8.8/"},
            {"name": "x", "url": "https://8.8.8.8/", "interval": 1}, {"name": "x", "url": "https://8.8.8.8/", "interval": "60"},
            {"name": "x", "url": "https://8.8.8.8/", "type": "exe"}, {"name": "x", "url": "https://8.8.8.8/", "parser": "evil"},
            {"name": "x", "url": "https://8.8.8.8/", "tlp": "PURPLE"}, {"name": "x", "url": "https://8.8.8.8/", "enabled": "yes"},
            {"name": "x", "url": "https://8.8.8.8/", "headers": {"Host": "evil"}},
            {"name": "x", "url": "https://8.8.8.8/", "auth": {"api_key": "${DATABASE_URL}"}},
            {"name": "x", "url": "https://8.8.8.8/", "tags": "a"}, {"name": "x"}, {"url": "https://8.8.8.8/"},
        ]
        for body in bad_bodies:
            r = await c.post("/api/v1/feeds", json=body, headers=H)
            assert r.status == 400, body
        assert set(p.feed_sources) == {"good"}


@pytest.mark.asyncio
async def test_feed_update_rejects_unknown_fields_and_ssrf_urls():
    p = _platform()
    p.feed_sources["good"] = __import__("living_intel.platform", fromlist=["FeedSource"]).FeedSource(
        name="good", url="https://8.8.8.8/f", type="json")
    async with await _client(p) as c:
        for body in ({"last_hash": "x"}, {"_raw_auth": {}}, {"error_count": 0}, {"name": "other"}, {"url": "http://127.0.0.1/"}):
            r = await c.put("/api/v1/feeds/good", json=body, headers=H)
            assert r.status == 400, body
        r = await c.put("/api/v1/feeds/good", json={"interval": 600}, headers=H)
        assert r.status == 200 and p.feed_sources["good"].interval == 600


@pytest.mark.asyncio
async def test_feed_url_is_redacted_in_responses():
    p = _platform()
    from living_intel.platform import FeedSource
    p.feed_sources["k"] = FeedSource(name="k", url="https://example.com/f?apikey=TOPSECRET", type="json")
    async with await _client(p) as c:
        text = await (await c.get("/api/v1/feeds/k", headers=H)).text()
        assert "TOPSECRET" not in text and "[REDACTED]" in text


@pytest.mark.asyncio
async def test_path_names_are_validated():
    async with await _client() as c:
        for path in ("/api/v1/feeds/a%00b", "/api/v1/plugins/..%2fx", "/api/v1/live-feeds/x%20y"):
            assert (await c.get(path, headers=H)).status in (400, 404)


# ---------------------------------------------------------------- API: enrichment, hunt, export, updates

@pytest.mark.asyncio
async def test_enrich_validates_input_and_bulk_is_capped(monkeypatch):
    p = _platform()
    p.plugin_manager.enrich_item = AsyncMock(side_effect=lambda item: item)
    monkeypatch.setenv("LIVING_INTEL_MAX_BULK_ENRICH", "3")
    async with await _client(p) as c:
        for body in ({"type": "ipv4", "value": "../../x"}, {"type": "url", "value": "javascript:1"}, {"type": 5, "value": "x"}, {}):
            assert (await c.post("/api/v1/enrich", json=body, headers=H)).status == 400
        ok = await c.post("/api/v1/enrich", json={"type": "domain", "value": "Example.COM"}, headers=H)
        assert ok.status == 200 and (await ok.json())["value"] == "example.com"
        too_many = {"iocs": [{"type": "ipv4", "value": "8.8.8.8"}] * 4}
        assert (await c.post("/api/v1/enrich/bulk", json=too_many, headers=H)).status == 413
        assert (await c.post("/api/v1/enrich/bulk", json={"iocs": "x"}, headers=H)).status == 400
        mixed = {"iocs": [{"type": "ipv4", "value": "8.8.8.8"}, {"type": "ipv4", "value": "junk"}, "str"]}
        body = await (await c.post("/api/v1/enrich/bulk", json=mixed, headers=H)).json()
        assert body["count"] == 1 and body["skipped"] == 2


@pytest.mark.asyncio
async def test_hunt_query_is_restricted():
    p = _platform()
    p.plugin_manager.run_hunt = AsyncMock(return_value=[])
    async with await _client(p) as c:
        for body in ({"pulse": "../../x"}, {"evil": 1}, {"tags": "x"}, {"malware": 5}):
            assert (await c.post("/api/v1/hunt", json=body, headers=H)).status == 400
        assert (await c.post("/api/v1/hunt", json={"malware": "emotet", "tags": ["a"]}, headers=H)).status == 200


@pytest.mark.asyncio
async def test_updates_are_off_by_default_and_never_apply_code(monkeypatch):
    p = _platform()
    async with await _client(p) as c:
        r = await c.post("/api/v1/updates/cve_database", headers=H)
        assert r.status == 403
        p.auto_updater.apply_update.assert_not_called()
        monkeypatch.setenv("LIVING_INTEL_ALLOW_API_UPDATES", "true")
        for comp in ("platform", "plugins", "bogus"):
            assert (await c.post(f"/api/v1/updates/{comp}", headers=H)).status == 400
        p.auto_updater.apply_update.assert_not_called()
        assert (await c.post("/api/v1/updates/geoip_database", headers=H)).status == 200


@pytest.mark.asyncio
async def test_exports_cap_the_limit_and_escape_csv():
    p = _platform()
    captured = {}

    async def fake_query(q):
        captured.update(q)
        return [{"id": "1", "type": "url", "value": "=cmd|' /C calc'!A0", "tags": ["x"], "first_seen": datetime(2024, 1, 1),
                 "last_seen": datetime(2024, 1, 2), "confidence": None, "severity": "HIGH", "source": "s", "tlp": "WHITE"}]
    p.query_threat_intel = fake_query
    async with await _client(p) as c:
        r = await c.get("/api/v1/export/csv?limit=999999999", headers=H)
        assert r.status == 200 and captured["limit"] == 5000
        assert "'=cmd" in await r.text()
        assert (await c.get("/api/v1/export/csv?limit=abc", headers=H)).status == 400
        assert (await c.get("/api/v1/export/stix", headers=H)).status == 200
        assert (await c.get("/api/v1/export/misp", headers=H)).status == 200


# ---------------------------------------------------------------- feeds

@pytest.fixture
def feed_manager():
    from living_intel.feeds import FeedManager
    return FeedManager(_platform())


@pytest.mark.asyncio
async def test_text_feed_yields_dicts_with_stable_ids(feed_manager):
    from living_intel.platform import FeedSource
    feed = FeedSource(name="t", url="https://example.com/x", type="txt")
    first = await feed_manager._parse_txt(b"1.2.3.4\nevil.example.com extra\n# c\nnot an ioc !!\n8.8.8.8,9.9.9.9\n", feed)
    second = await feed_manager._parse_txt(b"1.2.3.4\n", feed)
    assert all(isinstance(i, dict) for i in first)
    assert [i["value"] for i in first] == ["1.2.3.4", "evil.example.com", "8.8.8.8", "9.9.9.9"]
    assert first[0]["id"] == second[0]["id"]


@pytest.mark.asyncio
async def test_parsers_survive_wrong_types_and_junk(feed_manager):
    from living_intel.platform import FeedSource
    feed = FeedSource(name="t", url="https://example.com/x", type="json")
    mixed = await feed_manager._parse_json(b'[1, "a", null, {"ip": 5}, {"ip": "1.2.3.4"}, {"domain": ["x"]}]', feed)
    assert [i["value"] for i in mixed] == ["1.2.3.4"]
    items = await feed_manager._parse_json(b'{"data": "not a list"}', feed)
    assert items == []
    for name, parser in feed_manager.parsers.items():
        for payload in (b"", b"[]", b"{}", b"\xff\xfe\x00", b"[[[[", b'"str"', b"1"):
            try:
                result = await parser(payload, feed)
            except (ValueError, OSError):
                continue          # a clean refusal is fine
            assert isinstance(result, list), (name, payload)


@pytest.mark.asyncio
async def test_feed_parsers_reject_invalid_indicators(feed_manager):
    from living_intel.platform import FeedSource
    feed = FeedSource(name="t", url="https://example.com/x", type="csv")
    csv_data = b"# Listingdate,DstIP,DstPort\n# comment\n2024-01-01 00:00:00,1.2.3.4,443\n2024-01-01,<script>,80\n2024-01-01,999.1.1.1,1\n"
    items = await feed_manager._parse_abuse_ch_sslbl(csv_data, feed)
    assert [i["value"] for i in items] == ["1.2.3.4"]
    kev = json.dumps({"vulnerabilities": [{"cveID": "CVE-2024-0001"}, {"cveID": "'; DROP"}, "x", None]}).encode()
    assert [i["value"] for i in await feed_manager._parse_cisa_kev(kev, feed)] == ["CVE-2024-0001"]
    with pytest.raises(ValueError):
        await feed_manager._parse_cisa_kev(b"<html>", feed)


@pytest.mark.asyncio
async def test_oversized_feed_is_an_error_and_other_feeds_continue(feed_manager, monkeypatch):
    import living_intel.feeds as feeds_mod
    from living_intel.platform import FeedSource
    monkeypatch.setenv("LIVING_INTEL_MAX_FEED_BYTES", "2048")
    big = FeedSource(name="big", url="https://example.com/big", type="txt", parser="txt")
    small = FeedSource(name="small", url="https://example.com/small", type="txt", parser="txt")
    pages = {"https://example.com/big": b"1.2.3.4\n" * 1000, "https://example.com/small": b"1.2.3.4\n"}

    class S:
        async def __aenter__(self): return self
        async def __aexit__(self, *a): return False

        def request(self, method, url, **kw):
            return Resp(200, pages[url])
    monkeypatch.setattr(feeds_mod, "make_session", lambda **kw: S())
    feed_manager.platform.ingest_threat_item = AsyncMock(return_value=True)
    with pytest.raises(ResponseTooLarge):
        await feed_manager._process_feed(big)
    assert big.error_count == 1 and big.last_hash == ""
    await feed_manager._process_feed(small)
    assert small.error_count == 0 and small.last_hash


def test_feed_backoff_grows_and_is_capped(feed_manager):
    delays = [feed_manager.backoff_seconds(n) for n in (1, 2, 3, 6, 50)]
    assert delays[0] < delays[1] < delays[2] < delays[3]
    assert delays[4] <= 3600 * 1.1


# ---------------------------------------------------------------- live feeds

@pytest.mark.asyncio
async def test_event_queue_is_bounded_and_counts_drops(monkeypatch):
    import living_intel.live_feeds as lf
    monkeypatch.setattr(lf, "MAX_QUEUE_SIZE", 3)
    m = LiveFeedManager(_platform())
    m.event_queue = asyncio.Queue(maxsize=3)
    ev = LiveFeedEvent("f", "1", datetime.now(), "x", {})
    results = [m._enqueue(ev) for _ in range(5)]
    assert results == [True, True, True, False, False]
    assert m.metrics["events_dropped"] == 2 and m.metrics["events_received"] == 3


def test_live_item_ids_are_stable_and_hostile_values_are_dropped():
    m = LiveFeedManager(_platform())
    m.feed_sources["f"] = LiveFeedSource(name="f", url="https://example.com/", protocol=FeedProtocol.HTTP_POLL)
    e1 = LiveFeedEvent("f", "a", datetime.now(), "t", {"ip": "8.8.8.8"})
    e2 = LiveFeedEvent("f", "b", datetime.now(), "t", {"ip": "8.8.8.8"})
    assert m._normalize_event(e1).id == m._normalize_event(e2).id
    for data in ({"ip": "8.8.8.8; rm -rf /"}, {"url": "javascript:alert(1)"}, {"domain": {"a": 1}}, {"md5": "zz"}, {}):
        assert m._normalize_event(LiveFeedEvent("f", "c", datetime.now(), "t", data)) is None
    aware = LiveFeedEvent("f", "d", datetime(2024, 1, 1, tzinfo=timezone.utc), "t", {"ip": "1.1.1.1"})
    assert m._normalize_event(aware).first_seen.tzinfo is None


@pytest.mark.asyncio
async def test_taxii_api_root_must_stay_on_the_discovery_host():
    m = LiveFeedManager(_platform())

    async def fake_get(session, url, headers, params=None):
        return {"api_roots": ["https://evil.example/root/"], "default": "https://evil.example/root/"}
    m._taxii_get_json = fake_get
    with pytest.raises(UnsafeURLError):
        await m._taxii_resolve_api_root(None, "https://taxii.example.org/taxii2/", {})

    async def fake_ok(session, url, headers, params=None):
        return {"default": "/taxii2/api/"}
    m._taxii_get_json = fake_ok
    assert await m._taxii_resolve_api_root(None, "https://taxii.example.org/taxii2/", {}) == "https://taxii.example.org/taxii2/api/"


@pytest.mark.asyncio
async def test_removing_a_running_feed_does_not_raise():
    m = LiveFeedManager(_platform())
    m.feed_sources["x"] = LiveFeedSource(name="x", url="https://example.com/", protocol=FeedProtocol.HTTP_POLL)
    m.feed_tasks["x"] = asyncio.create_task(asyncio.sleep(60))
    await m.remove_feed("x")
    assert "x" not in m.feed_sources and "x" not in m.feed_tasks


@pytest.mark.asyncio
async def test_poll_error_is_redacted_in_the_log(caplog):
    import logging
    from living_intel.log_redact import RedactFilter
    m = LiveFeedManager(_platform())
    feed = LiveFeedSource(name="f", url="https://example.com/", protocol=FeedProtocol.HTTP_POLL)
    with caplog.at_level(logging.WARNING, logger="living_intel.live_feeds"):
        m._log_feed_error("Feed f", feed, RuntimeError("503 for https://api.example.com/v1?apikey=SUPERSECRET123&x=1"))
    assert "SUPERSECRET123" not in caplog.text


def test_log_redaction_covers_urls_in_exceptions():
    from living_intel.log_redact import redact_exception, redact_text
    out = redact_exception(RuntimeError("GET https://dl.example/g?license_key=ABCDEF123456&edition=x failed"))
    assert "ABCDEF123456" not in out and "edition=x" in out
    assert "hunter2" not in redact_text("postgresql://user:hunter2@db:5432/x")
    assert "tok123456789" not in redact_text("https://h/p?access_token=tok123456789")


# ---------------------------------------------------------------- plugins and updater

PLUGIN_SRC = '''
from living_intel.platform import ThreatIntelPlugin
class Demo(ThreatIntelPlugin):
    def __init__(self, platform):
        super().__init__(platform)
        self.name = "DemoPlugin"
'''


@pytest.mark.asyncio
async def test_external_plugins_do_not_load_by_default(tmp_path, monkeypatch):
    from living_intel.plugins import PluginManager
    (tmp_path / "demo.py").write_text(PLUGIN_SRC)
    os.chmod(tmp_path / "demo.py", 0o600)
    monkeypatch.setenv("LIVING_INTEL_PLUGIN_DIRS", str(tmp_path))
    pm = PluginManager(MagicMock())
    assert pm.plugin_dirs == []
    pm._register_plugin = AsyncMock()
    await pm.load_plugins()
    assert "DemoPlugin" not in pm.plugins


@pytest.mark.asyncio
async def test_external_plugin_loading_when_enabled_is_checked(tmp_path, monkeypatch):
    from living_intel.plugins import PluginManager, EXTERNAL_NAMESPACE
    monkeypatch.setenv("LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS", "true")
    monkeypatch.setenv("LIVING_INTEL_PLUGIN_DIRS", str(tmp_path))
    good = tmp_path / "demo.py"
    good.write_text(PLUGIN_SRC)
    os.chmod(good, 0o600)
    shadow = tmp_path / "json.py"       # must not replace the stdlib json module
    shadow.write_text(PLUGIN_SRC.replace("DemoPlugin", "ShadowPlugin"))
    os.chmod(shadow, 0o600)
    loose = tmp_path / "loose.py"
    loose.write_text(PLUGIN_SRC.replace("DemoPlugin", "LoosePlugin"))
    os.chmod(loose, 0o666)
    link = tmp_path / "linked.py"
    target = tmp_path.parent / "outside_plugin.py"
    target.write_text(PLUGIN_SRC.replace("DemoPlugin", "LinkedPlugin"))
    os.chmod(target, 0o600)
    link.symlink_to(target)
    (tmp_path / "bad-name.py").write_text(PLUGIN_SRC)

    real_json = sys.modules["json"]
    pm = PluginManager(MagicMock())
    for d in pm.plugin_dirs:
        await pm._load_plugins_from_dir(d)
    assert sys.modules["json"] is real_json
    assert "DemoPlugin" in pm.plugins and "ShadowPlugin" in pm.plugins
    assert "LoosePlugin" not in pm.plugins and "LinkedPlugin" not in pm.plugins
    assert f"{EXTERNAL_NAMESPACE}.demo" in sys.modules


@pytest.mark.asyncio
async def test_plugin_allow_list_and_reload_gate(tmp_path, monkeypatch):
    from living_intel.plugins import PluginManager
    monkeypatch.setenv("LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS", "true")
    monkeypatch.setenv("LIVING_INTEL_PLUGIN_DIRS", str(tmp_path))
    monkeypatch.setenv("LIVING_INTEL_PLUGIN_ALLOWLIST", "wanted")
    for stem, cls in (("wanted", "WantedPlugin"), ("other", "OtherPlugin")):
        f = tmp_path / f"{stem}.py"
        f.write_text(PLUGIN_SRC.replace("DemoPlugin", cls))
        os.chmod(f, 0o600)
    pm = PluginManager(MagicMock())
    await pm._load_plugins_from_dir(tmp_path)
    assert set(pm.plugins) == {"WantedPlugin"}
    monkeypatch.setenv("LIVING_INTEL_ENABLE_EXTERNAL_PLUGINS", "false")
    assert await pm.reload_plugin("WantedPlugin") is False


@pytest.mark.asyncio
async def test_builtin_reload_does_not_reimport_modules():
    from living_intel.plugins import PluginManager
    pm = PluginManager(MagicMock())
    await pm._load_builtin_plugins()
    module = sys.modules["living_intel.enrichment"]
    before = pm.plugins["CIRCLEnrichment"]
    assert await pm.reload_plugin("CIRCLEnrichment") is True
    assert sys.modules["living_intel.enrichment"] is module
    assert pm.plugins["CIRCLEnrichment"] is not before


@pytest.mark.asyncio
async def test_no_remote_code_paths_remain(monkeypatch):
    import subprocess
    from living_intel import plugins
    boom = MagicMock(side_effect=AssertionError("subprocess must not run"))
    monkeypatch.setattr(subprocess, "run", boom)
    assert await plugins.PluginDiscovery.load_from_pypi("evil-package") is False
    assert await plugins.PluginDiscovery.load_from_git("https://evil.example/x.git") is False
    boom.assert_not_called()
    with pytest.raises(PermissionError):
        plugins.PluginSandbox("x").execute_safe("__import__('os').system('id')")


@pytest.mark.asyncio
async def test_enrichment_makes_no_requests_for_invalid_indicators():
    from living_intel.plugins import PluginManager
    pm = PluginManager(MagicMock())
    plugin = MagicMock()
    plugin.enabled = True
    plugin.name = "P"
    plugin.enrich = AsyncMock()
    pm.plugins["P"] = plugin
    now = datetime.now()
    bad = ThreatIntelItem(id="1", type="domain", value="../../etc/passwd", confidence=1, severity="LOW", source="a", first_seen=now, last_seen=now)
    assert await pm.enrich_item(bad) is bad
    plugin.enrich.assert_not_called()


@pytest.mark.asyncio
async def test_one_failing_or_hanging_plugin_does_not_stop_the_rest(monkeypatch):
    from living_intel.plugins import PluginManager
    pm = PluginManager(MagicMock())
    calls = []

    class P:
        enabled = True

        def __init__(self, name, fn):
            self.name, self._fn = name, fn

        async def enrich(self, item):
            calls.append(self.name)
            return await self._fn(item)

    async def boom(item):
        raise RuntimeError("x")

    async def fine(item):
        item.context["ok"] = True
        return item
    pm.plugins = {"a": P("a", boom), "b": P("b", fine)}
    now = datetime.now()
    item = ThreatIntelItem(id="1", type="ipv4", value="8.8.8.8", confidence=1, severity="LOW", source="a", first_seen=now, last_seen=now)
    out = await pm.enrich_item(item)
    assert calls == ["a", "b"] and out.context["ok"]


def test_enrichment_path_segments_are_encoded():
    from living_intel.enrichment import _seg
    assert _seg("a/b?c#d") == "a%2Fb%3Fc%23d"
    assert ".." not in _seg("../../x").replace("..%2F", "")


@pytest.mark.asyncio
async def test_updater_refuses_code_components_and_unknown_names():
    from living_intel.auto_updater import AutoUpdater
    u = AutoUpdater(_platform())
    for comp in ("platform", "plugins", "../../etc", ""):
        assert await u.apply_update(comp) is False
    assert u.update_status == {}


def _tar_with(members):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        for name, data, kind in members:
            info = tarfile.TarInfo(name)
            if kind == "sym":
                info.type = tarfile.SYMTYPE
                info.linkname = "/etc/passwd"
                tar.addfile(info)
            else:
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))
    return buf.getvalue()


def test_geoip_archive_extraction_is_confined(tmp_path):
    from living_intel.auto_updater import AutoUpdater
    dest = tmp_path / "geo"
    dest.mkdir()
    archive = _tar_with([
        ("../../evil.txt", b"x", "file"),
        ("GeoLite2-City_2024/GeoLite2-City.mmdb", b"mmdb-data", "file"),
        ("GeoLite2-City_2024/GeoLite2-ASN.mmdb", b"", "file"),
        ("GeoLite2-City_2024/link.mmdb", b"", "sym"),
        ("/abs/GeoLite2-Evil.txt", b"x", "file"),
    ])
    assert AutoUpdater._install_geoip_archive(archive, str(dest)) is True
    assert sorted(p.name for p in dest.iterdir()) == ["GeoLite2-City.mmdb"]
    assert not (tmp_path / "evil.txt").exists()
    assert AutoUpdater._install_geoip_archive(_tar_with([("a.txt", b"x", "file")]), str(dest)) is False


# ---------------------------------------------------------------- Dockerfile and requirements

def test_dockerfile_is_hardened():
    root = os.path.dirname(__file__)
    raw = open(os.path.join(root, "Dockerfile")).read()
    text = "\n".join(l for l in raw.splitlines() if not l.lstrip().startswith("#"))
    assert any("@sha256:" in l for l in text.splitlines() if l.startswith("FROM"))
    assert "USER 10001" in text and "HEALTHCHECK" in text
    assert "gcc" not in text and "curl" not in text and "pip install -e" not in text
    for module in ("security.py", "ioc.py"):
        assert module in text, f"{module} is imported by the app but not copied into the image"


def test_requirements_have_no_dev_tools_and_are_pinned():
    root = os.path.dirname(__file__)
    lines = [l.strip() for l in open(os.path.join(root, "requirements.txt")) if l.strip() and not l.startswith("#")]
    assert lines and all("==" in l for l in lines)
    joined = " ".join(lines).lower()
    for dev in ("pytest", "black", "ruff", "mypy", "aioredis", "semver"):
        assert dev not in joined
