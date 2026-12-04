"""Tests for the unified dashboard API and static page."""
import os
import shutil
import subprocess
import sys
from datetime import datetime

import httpx
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import dashboard
from app.config import settings


class FakeCursor(list):
    def sort(self, key, direction):
        return FakeCursor(sorted(self, key=lambda d: d.get(key) or datetime.min, reverse=direction < 0))

    def skip(self, n):
        return FakeCursor(self[n:])

    def limit(self, n):
        return FakeCursor(self[:n])


def _get_path(doc, dotted):
    cur = doc
    for part in dotted.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def _matches(doc, query):
    """Small subset of the Mongo query language used by the dashboard."""
    for key, cond in query.items():
        if key == "$or":
            if not any(_matches(doc, q) for q in cond):
                return False
            continue
        val = _get_path(doc, key)
        if isinstance(cond, dict):
            for op, arg in cond.items():
                if op == "$gte" and not (val is not None and val >= arg):
                    return False
                if op == "$lt" and not (val is not None and val < arg):
                    return False
                if op == "$in" and val not in arg:
                    return False
                if op == "$nin" and val in arg:
                    return False
        elif val != cond:
            return False
    return True


class FakeScans:
    def __init__(self, docs):
        self.docs = docs

    def find(self, query=None, projection=None):
        rows = [d for d in self.docs if _matches(d, query or {})]
        return FakeCursor(dict(r) for r in rows)

    def aggregate(self, pipeline):
        counts = {}
        for d in self.docs:
            counts[d.get("status")] = counts.get(d.get("status"), 0) + 1
        return [{"_id": k, "n": v} for k, v in counts.items()]

    def find_one(self, query, projection=None):
        for d in self.docs:
            if d.get("job_id") == query.get("job_id"):
                return {k: v for k, v in d.items() if k != "_id"}
        return None


class FakeDb:
    def __init__(self, docs, healthy=True):
        self.scans = FakeScans(docs)
        self.healthy = healthy

    def command(self, name):
        if not self.healthy:
            raise RuntimeError("mongo unreachable")
        return {"ok": 1}


def make_doc(job_id, risk, status="completed", ts=1):
    return {
        "job_id": job_id,
        "filename": job_id + ".apk",
        "status": status,
        "created_at": datetime(2025, 1, ts),
        "updated_at": datetime(2025, 1, ts),
        "result": {
            "risk_score": risk,
            "sha256": "ab" * 32,
            "size": 10,
            "scans": {"static": {"success": True}, "mobsf": {"error": "boom"}, "yara": {"status": "skipped"}},
        },
    }


@pytest.fixture
def docs():
    return [make_doc("a", 80, ts=3), make_doc("b", 45, ts=2), make_doc("c", 5, ts=1),
            {"job_id": "d", "filename": "d.apk", "status": "started", "created_at": datetime(2025, 1, 4)}]


@pytest.fixture
def client_factory(monkeypatch, docs):
    monkeypatch.setattr(settings, "api_keys", "secret1,secret2")
    monkeypatch.setattr(settings, "redis_url", "redis://127.0.0.1:1/0")
    monkeypatch.setattr(settings, "mobsf_url", "http://mobsf.invalid")
    monkeypatch.setattr(settings, "living_intel_url", "http://intel.invalid")
    monkeypatch.setattr(settings, "misp_url", None)

    def build(db=None):
        app = FastAPI()
        app.include_router(dashboard.router)
        app.include_router(dashboard.ui_router)
        app.dependency_overrides[dashboard.get_db] = lambda: db or FakeDb(docs)
        return TestClient(app)

    return build


HEADERS = {"X-API-Key": "secret2"}


def test_page_is_public_and_has_security_headers(client_factory):
    r = client_factory().get("/")
    assert r.status_code == 200
    assert "Silver Scan" in r.text
    assert "default-src 'self'" in r.headers["content-security-policy"]
    assert r.headers["x-content-type-options"] == "nosniff"


def test_static_assets_served(client_factory):
    c = client_factory()
    assert "text/css" in c.get("/styles.css").headers["content-type"]
    for name in ("main.js", "app.js"):
        assert "javascript" in c.get("/" + name).headers["content-type"]
    r = c.get("/assets/scene/scene.json")
    assert r.status_code == 200 and "application/json" in r.headers["content-type"]
    assert c.get("/assets/draco/draco_decoder.wasm").headers["content-type"] == "application/wasm"
    assert c.get("/assets/ghost/ghost-cloth.glb").status_code == 200
    assert "wasm-unsafe-eval" in r.headers["content-security-policy"]


@pytest.mark.parametrize("path", [
    "/package.json", "/README.md", "/src/scene.js", "/assets/../package.json",
    "/assets/scene/..%2F..%2Fpackage.json", "/assets/src/scene.js", "/assets/js/.hidden.js",
    "/assets/img/thumb-dark.exe", "/poster/POSTER-MAP.md", "/tools/blend.py",
])
def test_ui_never_serves_private_files(client_factory, path):
    assert client_factory().get(path).status_code == 404


def test_ui_has_no_catch_all_route():
    # A single segment catch all would shadow app routes such as the health check
    paths = [r.path for r in dashboard.ui_router.routes]
    assert not any("{" in p and p.count("/") == 1 for p in paths)
    assert {"/", "/styles.css", "/main.js", "/app.js"} <= set(paths)


def test_page_has_no_inline_script_or_external_resources(client_factory):
    html = client_factory().get("/").text
    assert "http://" not in html and "https://" not in html
    assert "<script>" not in html and "onclick" not in html


@pytest.mark.parametrize("path", ["/api/dashboard/overview", "/api/dashboard/scans",
                                  "/api/dashboard/services", "/api/dashboard/intel",
                                  "/api/dashboard/scans/a"])
def test_data_routes_require_key(client_factory, path):
    c = client_factory()
    assert c.get(path).status_code == 401
    assert c.get(path, headers={"X-API-Key": "wrong"}).status_code == 401


def test_scans_sorted_newest_first_and_summarised(client_factory):
    r = client_factory().get("/api/dashboard/scans", headers=HEADERS)
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["job_id"] for i in items] == ["d", "a", "b", "c"]
    a = items[1]
    assert a["risk_score"] == 80
    assert a["modules"]["static"] == "ok"
    assert a["modules"]["mobsf"] == "error"
    assert a["modules"]["yara"] == "skipped"
    assert a["modules"]["ghidra"] == "missing"


def test_scans_pagination(client_factory):
    r = client_factory().get("/api/dashboard/scans?limit=2&skip=1", headers=HEADERS)
    assert [i["job_id"] for i in r.json()["items"]] == ["a", "b"]


def test_scans_rejects_bad_limit(client_factory):
    assert client_factory().get("/api/dashboard/scans?limit=0", headers=HEADERS).status_code == 422
    assert client_factory().get("/api/dashboard/scans?limit=1000", headers=HEADERS).status_code == 422


def test_scan_detail_found_and_missing(client_factory):
    c = client_factory()
    ok = c.get("/api/dashboard/scans/a", headers=HEADERS)
    assert ok.status_code == 200
    assert ok.json()["summary"]["sha256"] == "ab" * 32
    assert "_id" not in ok.json()["document"]
    assert c.get("/api/dashboard/scans/nope", headers=HEADERS).status_code == 404


def test_overview_aggregates_and_isolates_failures(client_factory):
    r = client_factory().get("/api/dashboard/overview", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    names = {s["name"]: s for s in body["services"]}
    assert names["api"]["status"] == "up"
    assert names["mongo"]["status"] == "up"
    assert names["redis"]["status"] == "down"
    assert names["mobsf"]["status"] == "down"
    assert names["living-intel"]["status"] == "down"
    assert "misp" not in names
    stats = body["scans"]["stats"]["data"]
    assert stats["total"] == 4
    assert stats["by_status"]["completed"] == 3
    assert stats["risk_bands"] == {"high": 1, "medium": 1, "low": 1, "unknown": 0}
    assert stats["verdicts"] == {"clear": 1, "suspicious": 1, "critical": 1, "pending": 1, "failed": 0}
    assert body["intel"]["stats"]["ok"] is False


@pytest.mark.parametrize("verdict,expected", [
    ("critical", ["a"]), ("suspicious", ["b"]), ("clear", ["c"]), ("pending", ["d"]), ("failed", []),
])
def test_scans_filtered_by_verdict(client_factory, verdict, expected):
    r = client_factory().get(f"/api/dashboard/scans?verdict={verdict}", headers=HEADERS)
    assert r.status_code == 200
    items = r.json()["items"]
    assert [i["job_id"] for i in items] == expected
    assert all(i["verdict"] == verdict for i in items)


def test_scans_rejects_unknown_verdict(client_factory):
    assert client_factory().get("/api/dashboard/scans?verdict=evil", headers=HEADERS).status_code == 422


@pytest.mark.parametrize("status,score,verdict", [
    ("completed", 5, "clear"), ("completed", 40, "suspicious"), ("completed", None, "suspicious"),
    ("completed", 70, "critical"), ("failed", None, "failed"), ("started", None, "pending"),
])
def test_scan_verdict(status, score, verdict):
    assert dashboard.scan_verdict(status, score) == verdict


def test_scan_signals_explain_score():
    sig = dashboard.scan_signals({
        "mvt": {"iocs_found": 2}, "yara": {"matches": [{"rule": "x"}]},
        "virustotal": {"status": "completed", "malicious": 7}, "mobsf": {"security_score": 30},
        "ghidra": {"output": "SUSPICIOUS call"},
    })
    assert [g["module"] for g in sig] == ["mvt", "yara", "virustotal", "mobsf", "ghidra"]
    assert all(isinstance(g["text"], str) and g["text"] for g in sig)
    assert dashboard.scan_signals({"mobsf": {"security_score": 90}, "ghidra": {"error": "x"}}) == []


def test_mongo_down_is_reported_not_raised(client_factory):
    class BrokenScans:
        def aggregate(self, *a, **k):
            raise RuntimeError("mongo unreachable")

        def find(self, *a, **k):
            raise RuntimeError("mongo unreachable")

    db = FakeDb([], healthy=False)
    db.scans = BrokenScans()
    c = client_factory(db)
    r = c.get("/api/dashboard/overview", headers=HEADERS)
    assert r.status_code == 200
    body = r.json()
    assert body["scans"]["stats"]["ok"] is False
    assert {s["name"]: s for s in body["services"]}["mongo"]["status"] == "down"
    assert c.get("/api/dashboard/scans", headers=HEADERS).status_code == 503


def test_misp_probe_included_when_configured(client_factory, monkeypatch):
    monkeypatch.setattr(settings, "misp_url", "https://misp.invalid")
    r = client_factory().get("/api/dashboard/services", headers=HEADERS)
    assert "misp" in {s["name"] for s in r.json()["services"]}


@pytest.mark.parametrize("score,band", [(None, "unknown"), (0, "low"), (39, "low"),
                                        (40, "medium"), (69, "medium"), (70, "high"), (100, "high")])
def test_risk_band_boundaries(score, band):
    assert dashboard.risk_band(score) == band


@pytest.mark.asyncio
async def test_living_intel_probe_states(monkeypatch):
    def handler_for(payload):
        def handler(request):
            return httpx.Response(200, json=payload)
        return handler

    real = httpx.AsyncClient

    async def run(payload):
        monkeypatch.setattr(dashboard.httpx, "AsyncClient",
                            lambda **kw: real(transport=httpx.MockTransport(handler_for(payload)), **kw))
        return await dashboard._probe_living_intel()

    healthy = await run({"status": "healthy", "database": "connected", "redis": "connected", "feeds": 3})
    assert "status" not in healthy and healthy["feeds"] == 3
    degraded = await run({"status": "healthy", "database": "disconnected", "redis": "connected"})
    assert degraded["status"] == "degraded"
    stopped = await run({"status": "stopped", "database": "connected", "redis": "connected"})
    assert stopped["status"] == "down"


def _mock_intel(monkeypatch, handler):
    real = httpx.AsyncClient
    monkeypatch.setattr(settings, "living_intel_url", "http://intel.invalid")
    monkeypatch.setattr(dashboard.httpx, "AsyncClient",
                        lambda **kw: real(transport=httpx.MockTransport(handler), **kw))


@pytest.mark.asyncio
async def test_collect_intel_unavailable_shape(monkeypatch):
    def handler(request):
        raise httpx.ConnectError("All connection attempts failed")

    _mock_intel(monkeypatch, handler)
    intel = await dashboard.collect_intel()
    assert intel["available"] is False
    assert "ConnectError" in intel["error"]
    for key in ("health", "stats", "feeds", "live_feeds", "plugins"):
        assert intel[key]["ok"] is False


@pytest.mark.asyncio
async def test_collect_intel_plugins_fallback(monkeypatch):
    def handler(request):
        path = request.url.path
        if path == "/api/v1/enrich/plugins":
            return httpx.Response(404, json={})
        if path == "/api/v1/plugins":
            return httpx.Response(200, json={"plugins": [{"name": "alpha", "enabled": True}]})
        return httpx.Response(200, json={"status": "healthy"})

    _mock_intel(monkeypatch, handler)
    intel = await dashboard.collect_intel()
    assert intel["available"] is True and intel["error"] is None
    assert intel["plugins"]["data"]["plugins"][0]["name"] == "alpha"


@pytest.mark.asyncio
async def test_collect_intel_prefers_enrich_plugins_and_wraps_names(monkeypatch):
    def handler(request):
        if request.url.path == "/api/v1/enrich/plugins":
            return httpx.Response(200, json={"plugins": ["virustotal", "otx"]})
        return httpx.Response(200, json={})

    _mock_intel(monkeypatch, handler)
    intel = await dashboard.collect_intel()
    assert intel["plugins"]["data"]["plugins"] == [{"name": "virustotal"}, {"name": "otx"}]


NODE = shutil.which("node") or ("/opt/homebrew/bin/node" if os.path.exists("/opt/homebrew/bin/node") else None)


@pytest.mark.skipif(NODE is None, reason="node is not installed")
def test_ui_js_helpers():
    script = r"""
const fs = require('fs'), vm = require('vm');
const sandbox = {module: {exports: {}}};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8'), sandbox);
const u = sandbox.module.exports;
const assert = require('assert');
const id = '123e4567-e89b-12d3-a456-426614174000';
assert.strictEqual(u.shortName(id + '_app-release.apk'), 'app-release.apk');
assert.strictEqual(u.shortName(id + '-x.apk'), 'x.apk');
assert.strictEqual(u.shortName('plain.apk'), 'plain.apk');
assert.strictEqual(u.relAge('2025-01-31T10:00:00Z', Date.parse('2025-01-31T13:00:30Z')), '3h ago');
assert.strictEqual(u.relAge(null), '');
assert.strictEqual(u.verdictFor('completed', 10), 'clear');
assert.strictEqual(u.verdictFor('completed', 45), 'suspicious');
assert.strictEqual(u.verdictFor('completed', null), 'suspicious');
assert.strictEqual(u.verdictFor('completed', 70), 'critical');
assert.strictEqual(u.verdictFor('failed', null), 'failed');
assert.strictEqual(u.verdictFor('started', null), 'pending');
assert.strictEqual(u.sceneIndexFor('suspicious'), 0);
assert.strictEqual(u.sceneIndexFor('clear'), 1);
assert.strictEqual(u.sceneIndexFor('critical'), 2);
"""
    path = str(dashboard.UI_DIR / "app.js")
    res = subprocess.run([NODE, "-e", script, path], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stderr


def test_ui_js_never_uses_inner_html():
    for name in ("app.js", "main.js"):
        src = (dashboard.UI_DIR / name).read_text()
        assert "innerHTML" not in src and "insertAdjacentHTML" not in src and "eval(" not in src
        assert "localStorage.setItem" not in src


def test_quiet_access_filter_drops_polling_paths():
    import logging
    from app.log_filters import QuietAccessFilter

    def rec(path):
        return logging.LogRecord("uvicorn.access", logging.INFO, "", 0,
                                 '%s - "%s %s HTTP/%s" %d',
                                 ("1.2.3.4:5", "GET", path, "1.1", 200), None)

    f = QuietAccessFilter()
    assert not f.filter(rec("/health"))
    assert not f.filter(rec("/api/dashboard/summary?x=1"))
    assert f.filter(rec("/scan/abc"))
