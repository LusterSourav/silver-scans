"""Auth and CORS tests for the Living Intel API."""
import pytest
from unittest.mock import MagicMock
from aiohttp.test_utils import TestClient, TestServer

from living_intel.api import create_app


def _platform():
    p = MagicMock()
    p.running = True
    p.metrics = {"start_time": 0.0}
    return p


@pytest.mark.asyncio
async def test_requires_key_except_health(monkeypatch):
    monkeypatch.setenv("LIVING_INTEL_API_KEY", "s3cret")
    monkeypatch.delenv("ALLOW_OPEN_DEV", raising=False)
    async with TestClient(TestServer(create_app(_platform()))) as c:
        assert (await c.get("/api/v1/feeds")).status == 401
        assert (await c.get("/api/v1/feeds", headers={"X-API-Key": "wrong"})).status == 401
        assert (await c.post("/api/v1/feeds", json={})).status == 401
        assert (await c.delete("/api/v1/feeds/x")).status == 401
        assert (await c.get("/api/v1/health")).status != 401
        assert (await c.get("/api/v1/plugins", headers={"X-API-Key": "s3cret"})).status != 401


@pytest.mark.asyncio
async def test_fails_closed_without_key(monkeypatch):
    monkeypatch.delenv("LIVING_INTEL_API_KEY", raising=False)
    monkeypatch.delenv("ALLOW_OPEN_DEV", raising=False)
    async with TestClient(TestServer(create_app(_platform()))) as c:
        assert (await c.get("/api/v1/feeds")).status == 503


@pytest.mark.asyncio
async def test_cors_only_allows_configured_origins(monkeypatch):
    monkeypatch.setenv("LIVING_INTEL_API_KEY", "s3cret")
    monkeypatch.delenv("LIVING_INTEL_CORS_ORIGINS", raising=False)
    async with TestClient(TestServer(create_app(_platform()))) as c:
        good = await c.get("/api/v1/health", headers={"Origin": "http://127.0.0.1:8000"})
        assert good.headers.get("Access-Control-Allow-Origin") == "http://127.0.0.1:8000"
        assert "Access-Control-Allow-Credentials" not in good.headers
        bad = await c.get("/api/v1/health", headers={"Origin": "http://evil.example"})
        assert bad.headers.get("Access-Control-Allow-Origin") is None


def test_live_feed_metrics_route_is_not_shadowed():
    """/live-feeds/metrics must reach the metrics handler, not the {name} handler."""
    from living_intel import api
    import inspect
    src = inspect.getsource(api)
    assert src.index('"/api/v1/live-feeds/metrics"') < src.index('"/api/v1/live-feeds/{name}"')
