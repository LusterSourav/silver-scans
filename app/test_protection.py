"""Rate limits, lockout, bot filter, size caps, and security headers."""
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app import protection
from app.auth import verify_api_key
from app.config import settings


def make_client(monkeypatch, **env):
    defaults = {"RATE_LIMIT_PER_MINUTE": "5", "UPLOAD_LIMIT_PER_HOUR": "2", "AUTH_FAIL_LIMIT": "3",
                "AUTH_LOCKOUT_SECONDS": "60", "TRUST_PROXY_HEADERS": "false", "MAX_UPLOAD_MB": "1"}
    for k, v in {**defaults, **env}.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setattr(settings, "api_keys", "right-key")
    monkeypatch.setattr(settings, "allow_open_dev", False)
    app = FastAPI()

    @app.get("/api/thing", dependencies=[Depends(verify_api_key)])
    def thing():
        return {"ok": True}

    @app.post("/scan/upload", dependencies=[Depends(verify_api_key)])
    def upload():
        return {"ok": True}

    @app.get("/")
    def page():
        return {"page": True}

    protection.install(app)
    return TestClient(app)


KEY = {"X-API-Key": "right-key"}


def test_api_rate_limit_returns_429_with_retry_after(monkeypatch):
    c = make_client(monkeypatch)
    codes = [c.get("/api/thing", headers=KEY).status_code for _ in range(6)]
    assert codes[:5] == [200] * 5 and codes[5] == 429
    assert int(c.get("/api/thing", headers=KEY).headers["retry-after"]) >= 1


def test_ui_pages_are_not_rate_limited(monkeypatch):
    c = make_client(monkeypatch)
    assert all(c.get("/").status_code == 200 for _ in range(20))


def test_wrong_keys_lock_the_client_out_even_with_the_right_key(monkeypatch):
    c = make_client(monkeypatch, RATE_LIMIT_PER_MINUTE="100")
    assert [c.get("/api/thing", headers={"X-API-Key": "guess"}).status_code for _ in range(3)] == [401] * 3
    r = c.get("/api/thing", headers=KEY)
    assert r.status_code == 429 and "wrong API keys" in r.json()["detail"]


def test_upload_limit_is_separate_and_smaller(monkeypatch):
    c = make_client(monkeypatch, RATE_LIMIT_PER_MINUTE="100")
    codes = [c.post("/scan/upload", headers=KEY).status_code for _ in range(3)]
    assert codes == [200, 200, 429]


def test_oversized_body_is_refused_before_reading(monkeypatch):
    c = make_client(monkeypatch)
    big = {"Content-Length": str(3 * 1024 * 1024), **KEY}
    assert c.post("/scan/upload", headers=big, content=b"x").status_code == 413
    assert c.post("/api/thing", headers={"Content-Length": str(2 * 1024 * 1024)}, content=b"x").status_code == 413


def test_api_calls_without_user_agent_are_refused(monkeypatch):
    c = make_client(monkeypatch)
    assert c.get("/api/thing", headers={**KEY, "User-Agent": ""}).status_code == 403


def test_security_headers_and_no_store(monkeypatch):
    c = make_client(monkeypatch)
    r = c.get("/api/thing", headers=KEY)
    assert r.headers["x-frame-options"] == "DENY" and r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["cache-control"] == "no-store" and "noindex" in r.headers["x-robots-tag"]
    assert "strict-transport-security" not in r.headers
    assert "Disallow: /" in c.get("/robots.txt").text


def test_spoofed_forwarded_for_does_not_dodge_the_limit(monkeypatch):
    c = make_client(monkeypatch, TRUST_PROXY_HEADERS="true", TRUSTED_PROXY_HOPS="1")
    codes = [c.get("/api/thing", headers={**KEY, "X-Forwarded-For": f"10.0.0.{i}, 203.0.113.7"}).status_code
             for i in range(6)]
    assert codes[5] == 429  # the client changed the first entry each time, the proxy entry stayed the same


def test_proxy_headers_are_ignored_unless_trusted(monkeypatch):
    scope = {"headers": [(b"x-forwarded-for", b"1.2.3.4")], "client": ("9.9.9.9", 1)}
    assert protection.client_ip(scope, trust_proxy=False) == "9.9.9.9"
    assert protection.client_ip(scope, trust_proxy=True) == "1.2.3.4"


def test_counter_names_never_hold_the_api_key():
    assert "right-key" not in protection._key_id("right-key")
