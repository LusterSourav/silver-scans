"""API hardening: owner bound keys, upload edge cases, input validation, client address handling."""
import io
import os
import sys
import types
from datetime import datetime
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from fastapi import FastAPI, Depends
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import celery  # noqa: F401
except ImportError:
    _celery_app = types.ModuleType("app.celery_app")
    _celery_app.celery_app = MagicMock()
    _tasks = types.ModuleType("app.tasks")
    _tasks.scan_file_task = MagicMock()
    _tasks.get_user_scans = MagicMock()
    sys.modules.setdefault("app.celery_app", _celery_app)
    sys.modules.setdefault("app.tasks", _tasks)

from app import auth, dashboard, protection, retention
from app.config import settings

ALICE = {"X-API-Key": "alice-key-0123456789"}
BOB = {"X-API-Key": "bob-key-0123456789ab"}
ADMIN = {"X-API-Key": "admin-key-0123456789a"}
KEYS = "alice-key-0123456789=alice,bob-key-0123456789ab=bob,admin-key-0123456789a"


def _relax_limits(monkeypatch, app):
    """The shared app keeps rate counters between tests, so give these tests their own stack and room."""
    stack = app.build_middleware_stack()
    layer = stack
    while layer is not None and not isinstance(layer, protection.ProtectionMiddleware):
        layer = getattr(layer, "app", None)
    layer.limits.uploads_per_hour = layer.limits.api_per_minute = layer.limits.auth_failures = 10**6
    monkeypatch.setattr(app, "middleware_stack", stack)


@pytest.fixture
def keys(monkeypatch):
    monkeypatch.setattr(settings, "api_keys", KEYS)
    monkeypatch.setattr(settings, "allow_open_dev", False)


# Key parsing and uniform errors

def test_key_entries_parse(monkeypatch):
    monkeypatch.setattr(settings, "api_keys", "plain, bound=u1 ,pad==,bad=not valid!,=x")
    owners = sorted((o or "-") for _, o, _ in auth.configured_keys())
    # "plain" and "pad==" are admin keys, "bound=u1" is bound, the two broken entries are ignored
    assert owners == ["-", "-", "u1"]


def test_missing_and_wrong_key_get_identical_401(keys):
    app = FastAPI()
    app.get("/x", dependencies=[Depends(auth.verify_api_key)])(lambda: {})
    c = TestClient(app)
    a, b = c.get("/x"), c.get("/x", headers={"X-API-Key": "nope"})
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_bound_key_is_not_admin(keys):
    p = auth.verify_api_key(SimpleNamespace(client=None, method="GET", url=SimpleNamespace(path="/")), "alice-key-0123456789")
    assert p.owner == "alice" and not p.is_admin and p.can_access("alice") and not p.can_access("bob")


# Privacy routes

@pytest.fixture
def privacy(monkeypatch, tmp_path, keys):
    from app import main, audit
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "artifact_dir", str(tmp_path / "art"))
    db = MagicMock()
    db.audit_logs.count_documents.return_value = 0
    db.audit_logs.update_many.return_value.modified_count = 0
    monkeypatch.setattr(audit, "_db", db)
    calls = []

    async def scans(user_id):
        return [{"job_id": "j-" + user_id, "user_id": user_id}]

    async def delete_scans(user_id):
        calls.append(user_id)
        return 1

    async def count(user_id):
        return 1

    fake = types.ModuleType("app.tasks")
    fake.get_user_scans, fake.delete_user_scans, fake.get_scan_count = scans, delete_scans, count
    monkeypatch.setitem(sys.modules, "app.tasks", fake)
    _relax_limits(monkeypatch, main.app)
    return TestClient(main.app), calls


def test_cross_owner_privacy_access_is_404(privacy):
    c, calls = privacy
    assert c.get("/privacy/inventory/bob", headers=ALICE).status_code == 404
    assert c.post("/privacy/export", json={"user_id": "bob"}, headers=ALICE).status_code == 404
    r = c.post("/privacy/delete", json={"user_id": "bob", "confirm": True}, headers=ALICE)
    assert r.status_code == 404 and calls == []
    # unknown owner and other owner look the same
    assert c.get("/privacy/inventory/nobody", headers=ALICE).json() == c.get("/privacy/inventory/bob", headers=ALICE).json()


def test_own_and_admin_privacy_access_works(privacy):
    c, calls = privacy
    assert c.get("/privacy/inventory/alice", headers=ALICE).status_code == 200
    assert c.post("/privacy/export", json={"user_id": "alice"}, headers=ALICE).status_code == 200
    assert c.post("/privacy/delete", json={"user_id": "alice", "confirm": True}, headers=ALICE).status_code == 200
    assert c.get("/privacy/inventory/bob", headers=ADMIN).status_code == 200
    assert c.post("/privacy/delete", json={"user_id": "bob", "confirm": True}, headers=ADMIN).status_code == 200
    assert calls == ["alice", "bob"]


def test_privacy_rejects_unknown_fields_and_newline_ids(privacy):
    c, _ = privacy
    assert c.post("/privacy/export", json={"user_id": "alice", "x": 1}, headers=ADMIN).status_code == 422
    assert c.post("/privacy/export", json={"user_id": "alice\n"}, headers=ADMIN).status_code == 422
    assert not retention.valid_user_id("alice\n")
    r = c.post("/privacy/export", json={"user_id": "a b"}, headers=ADMIN)
    assert r.status_code == 422 and "a b" not in r.text  # the submitted value is never echoed


# Dashboard

class _Cursor(list):
    def sort(self, key, direction):
        return _Cursor(sorted(self, key=lambda d: d.get(key) or datetime.min, reverse=direction < 0))

    def skip(self, n):
        return _Cursor(self[n:])

    def limit(self, n):
        return _Cursor(self[:n])


class _Scans:
    def __init__(self, docs):
        self.docs = docs

    def find(self, query=None, projection=None):
        q = query or {}
        return _Cursor(dict(d) for d in self.docs if all(d.get(k) == v for k, v in q.items() if k == "user_id"))

    def aggregate(self, pipeline):
        return []

    def find_one(self, query, projection=None):
        return next((dict(d) for d in self.docs if d.get("job_id") == query.get("job_id")), None)


class _Db:
    def __init__(self, docs):
        self.scans = _Scans(docs)

    def command(self, name):
        return {"ok": 1}


def _doc(job, owner, ts=1):
    return {"job_id": job, "user_id": owner, "filename": job + ".apk", "status": "completed",
            "created_at": datetime(2025, 1, ts), "result": {"risk_score": 5, "scans": {}}}


@pytest.fixture
def dash(monkeypatch, keys):
    docs = [_doc("aaaa", "alice", 1), _doc("bbbb", "bob", 2)]
    app = FastAPI()
    app.include_router(dashboard.router)
    app.dependency_overrides[dashboard.get_db] = lambda: _Db(docs)
    monkeypatch.setattr(dashboard, "get_db", lambda: _Db(docs))
    return TestClient(app)


def test_dashboard_list_is_filtered_by_owner(dash):
    ids = lambda h: [i["job_id"] for i in dash.get("/api/dashboard/scans", headers=h).json()["items"]]
    assert ids(ALICE) == ["aaaa"] and ids(BOB) == ["bbbb"] and sorted(ids(ADMIN)) == ["aaaa", "bbbb"]


def test_dashboard_detail_cross_owner_is_404(dash):
    assert dash.get("/api/dashboard/scans/bbbb", headers=ALICE).status_code == 404
    assert dash.get("/api/dashboard/scans/zzzz", headers=ALICE).status_code == 404  # same as missing
    assert dash.get("/api/dashboard/scans/aaaa", headers=ALICE).status_code == 200
    assert dash.get("/api/dashboard/scans/bbbb", headers=ADMIN).status_code == 200


def test_dashboard_parameter_limits(dash):
    assert dash.get("/api/dashboard/scans?skip=10001", headers=ADMIN).status_code == 422
    assert dash.get("/api/dashboard/scans?skip=10000", headers=ADMIN).status_code == 200
    assert dash.get("/api/dashboard/scans?limit=101", headers=ADMIN).status_code == 422
    assert dash.get("/api/dashboard/scans?verdict=%24ne", headers=ADMIN).status_code == 422
    assert dash.get("/api/dashboard/scans/" + "a" * 65, headers=ADMIN).status_code == 404
    assert dash.get("/api/dashboard/scans/%7B%22%24ne%22%3A1%7D", headers=ADMIN).status_code == 404


def test_dashboard_mongo_error_is_generic(monkeypatch, keys):
    class Boom:
        class scans:
            @staticmethod
            def find(*a, **k):
                raise RuntimeError("mongodb://user:pw@10.1.2.3:27017 timed out")
    app = FastAPI()
    app.include_router(dashboard.router)
    app.dependency_overrides[dashboard.get_db] = lambda: Boom()
    r = TestClient(app).get("/api/dashboard/scans", headers=ADMIN)
    assert r.status_code == 503 and "10.1.2.3" not in r.text


def test_asset_with_null_byte_is_404(dash):
    app = FastAPI()
    app.include_router(dashboard.ui_router)
    assert TestClient(app).get("/assets/js/a%00b.js").status_code == 404


# Job status

@pytest.fixture
def scan_api(monkeypatch, tmp_path, keys):
    from app import main
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(dashboard, "get_db", lambda: _Db([_doc("11111111-1111-1111-1111-111111111111", "alice")]))

    class R:
        status, result = "SUCCESS", {"ok": 1}

        def __init__(self, job):
            pass

        def ready(self):
            return True

    monkeypatch.setattr(main, "celery_app", SimpleNamespace(AsyncResult=R))
    _relax_limits(monkeypatch, main.app)
    return TestClient(main.app)


def test_scan_status_cross_owner_is_404(scan_api):
    job = "11111111-1111-1111-1111-111111111111"
    assert scan_api.get(f"/scan/{job}", headers=ALICE).status_code == 200
    assert scan_api.get(f"/scan/{job}", headers=BOB).status_code == 404
    assert scan_api.get(f"/scan/{job}", headers=ADMIN).status_code == 200
    assert scan_api.get("/scan/not%20valid", headers=ADMIN).status_code == 404


def test_scan_status_uses_upload_record_before_mongo_has_the_job(scan_api, tmp_path):
    fid = "22222222-2222-2222-2222-222222222222"
    retention.write_owner_record(fid, "bob", "0" * 64, str(tmp_path))
    retention.attach_job(fid, "job-new", str(tmp_path))
    assert scan_api.get("/scan/job-new", headers=BOB).status_code == 200
    assert scan_api.get("/scan/job-new", headers=ALICE).status_code == 404


# Uploads

@pytest.fixture
def upload(monkeypatch, tmp_path, keys):
    from app import main
    queued = []

    class T:
        id = "job-1"

    monkeypatch.setattr(main, "scan_file_task", SimpleNamespace(delay=lambda *a: queued.append(a) or T()))
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "max_upload_mb", 1)
    monkeypatch.setattr(settings, "strict_apk_check", True)
    monkeypatch.setenv("MAX_UPLOAD_MB", "1")
    _relax_limits(monkeypatch, main.app)
    return TestClient(main.app), queued, tmp_path, main


def _apk(size=5000):
    return b"PK\x03\x04" + b"0" * (size - 26) + b"PK\x05\x06" + b"\0" * 18


def _up(c, name, data, headers=ADMIN, **form):
    return c.post("/scan/upload", files={"file": (name, io.BytesIO(data), "application/octet-stream")},
                  data=form, headers=headers)


@pytest.mark.parametrize("name,data", [
    ("a.apk", b""), ("", b"PK\x03\x04abc"), ("...", b"PK\x03\x04abc"), (".apk", b"PK\x03\x04abc"),
    ("a.apk", b"PK\x03\x04" + b"0" * 5000),  # truncated, no end record
    ("a.apk", b"PK"), ("a.apk.exe", _apk()), ("a." + "b" * 300, _apk()),
])
def test_upload_rejects_and_leaves_nothing(upload, name, data):
    c, queued, d, _ = upload
    assert _up(c, name, data).status_code in (400, 422)
    assert os.listdir(d) == [] and not queued


def test_upload_accepts_complete_apk_unicode_and_long_names(upload):
    c, queued, d, _ = upload
    assert _up(c, "تطبيق.apk", _apk()).status_code == 200
    assert _up(c, "x" * 400 + ".apk", _apk()).status_code == 200
    assert all(len(q[2]) <= 100 for q in queued)
    # the owner record gets the job id so the owner can poll before Mongo has it
    recs = [r for r in os.listdir(d) if r.endswith(".json")]
    assert len(recs) == 2


def test_upload_bound_key_cannot_write_into_another_owner(upload):
    c, queued, d, _ = upload
    assert _up(c, "a.apk", _apk(), headers=ALICE, user_id="bob").status_code == 403
    assert _up(c, "a.apk", _apk(), headers=ALICE).status_code == 200
    assert queued[-1][4] == "alice"
    assert not any(q[4] == "bob" for q in queued)


def test_upload_removes_files_when_queue_is_down(upload):
    c, queued, d, main = upload

    def boom(*a):
        raise ConnectionError("redis://secret-host:6379 refused")

    main.scan_file_task = SimpleNamespace(delay=boom)
    r = _up(c, "a.apk", _apk())
    assert r.status_code == 503 and "secret-host" not in r.text
    assert os.listdir(d) == []


def test_upload_disk_full_is_507_and_cleaned(upload, monkeypatch):
    import errno
    c, queued, d, main = upload

    def full(*a, **k):
        raise OSError(errno.ENOSPC, "No space left")

    monkeypatch.setattr(main.retention, "write_owner_record", full)
    assert _up(c, "a.apk", _apk()).status_code == 507
    assert os.listdir(d) == []


def test_chunked_body_over_cap_is_cut_off(upload):
    c, queued, d, _ = upload

    def gen():
        yield b"--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.apk\"\r\n\r\n"
        for _ in range(4):
            yield b"PK\x03\x04" + b"0" * (1024 * 1024)

    r = c.post("/scan/upload", content=gen(), headers={**ADMIN, "Content-Type": "multipart/form-data; boundary=b"})
    assert r.status_code == 413
    assert os.listdir(d) == [] and not queued


@pytest.mark.asyncio
async def test_unicode_digit_content_length_does_not_crash():
    sent = []

    async def app(scope, receive, send):
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    async def send(message):
        sent.append(message)

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    mw = protection.ProtectionMiddleware(app)
    scope = {"type": "http", "method": "GET", "path": "/api/x", "raw_path": b"/api/x", "query_string": b"",
             "scheme": "http", "client": ("1.2.3.4", 1), "server": ("t", 80),
             "headers": [(b"content-length", b"\xb2"), (b"user-agent", b"t")]}
    await mw(scope, receive, send)
    assert sent[0]["status"] == 200


# Client address and request checks

@pytest.mark.parametrize("raw,expected", [
    ("1.2.3.4", "1.2.3.4"), ("1.2.3.4:5555", "1.2.3.4"), ("::ffff:1.2.3.4", "1.2.3.4"),
    ("2001:db8:1:2:aaaa:bbbb:cccc:dddd", "2001:db8:1:2::/64"),
    ("2001:db8:1:2:1111:2222:3333:4444", "2001:db8:1:2::/64"),
    ("[2001:db8::1]:443", "2001:db8::/64"), ("fe80::1%eth0", "fe80::/64"),
    ("junk", None), ("", None), ("[::1", None), ("1" * 500, None),
])
def test_normalize_ip(raw, expected):
    assert protection.normalize_ip(raw) == expected


def test_client_ip_rotating_ipv6_shares_one_bucket():
    def ip(addr):
        return protection.client_ip({"client": (addr, 1), "headers": []}, False)
    assert ip("2001:db8:0:9::1") == ip("2001:db8:0:9:ffff::2")
    assert protection.client_ip({"headers": []}, False) == "unknown"  # no client on the socket


def test_junk_proxy_header_falls_back_to_the_socket_peer():
    scope = {"client": ("10.0.0.1", 1), "headers": [(b"x-forwarded-for", b"junk-1"), ]}
    assert protection.client_ip(scope, True) == "10.0.0.1"
    scope["headers"] = [(b"cf-connecting-ip", b"x" * 5000)]
    assert protection.client_ip(scope, True) == "10.0.0.1"


def test_repeated_forwarded_for_headers_are_joined():
    scope = {"client": ("10.0.0.1", 1), "headers": [(b"x-forwarded-for", b"6.6.6.6"), (b"x-forwarded-for", b"203.0.113.9")]}
    assert protection.client_ip(scope, True) == "203.0.113.9"


def test_bad_host_header_is_400_and_allowlist_applies(monkeypatch):
    monkeypatch.setenv("ALLOWED_HOSTS", "scanner.example.com,*.lan")
    app = FastAPI()
    app.get("/")(lambda: {})
    protection.install(app)
    c = TestClient(app)
    assert c.get("/", headers={"Host": "scanner.example.com:8000"}).status_code == 200
    assert c.get("/", headers={"Host": "x.lan"}).status_code == 200
    assert c.get("/", headers={"Host": "evil.test"}).status_code == 400
    assert c.get("/", headers={"Host": "scanner.example.com/../x"}).status_code == 400
    assert c.get("/", headers={"Host": "a b"}).status_code == 400


def test_api_headers_have_csp_and_options_head_work(monkeypatch):
    monkeypatch.delenv("ALLOWED_HOSTS", raising=False)
    app = FastAPI()
    app.get("/api/x")(lambda: {})
    protection.install(app)
    c = TestClient(app)
    r = c.get("/api/x", headers={"User-Agent": "t"})
    assert "default-src 'none'" in r.headers["content-security-policy"]
    assert c.options("/api/x", headers={"User-Agent": "t"}).status_code == 405
    assert c.head("/api/x", headers={"User-Agent": "t"}).status_code == 405
    assert "access-control-allow-origin" not in r.headers


@pytest.mark.asyncio
async def test_memory_counter_stays_bounded(monkeypatch):
    monkeypatch.setattr(protection, "SWEEP_AT", 100)
    monkeypatch.setattr(protection, "HARD_CAP", 200)
    c = protection.Counter(None)
    for i in range(1000):
        c._last_sweep = 0.0
        await c.hit(f"k{i}", 3600)
    assert len(c._memory) <= 201


# Config and logging

def test_secret_key_checks():
    from app.config import Settings, check_secret_key
    for bad in ("", "changeme", "short", "dev-secret-change-in-production"):
        with pytest.raises(RuntimeError):
            check_secret_key(Settings(secret_key=bad, allow_open_dev=False))
    check_secret_key(Settings(secret_key="x" * 32, allow_open_dev=False))


def test_log_events_hide_keys_and_forged_lines():
    from app.log_filters import redact_event
    out = redact_event(None, None, {"event": "e", "x_api_key": "abc", "detail": "a\nFAKE LINE x-api-key: abc"})
    assert out["x_api_key"] == "[REDACTED]" and "\n" not in out["detail"] and "abc" not in out["detail"]
