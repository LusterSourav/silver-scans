"""Tests for auth fail closed, upload hardening, filename and path validation."""
import io
from types import SimpleNamespace
import os
import sys

import pytest
from fastapi import FastAPI, Depends
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import types
from unittest.mock import MagicMock

try:  # celery may be missing in a minimal test environment, stub the task layer
    import celery  # noqa: F401
except ImportError:
    _celery_app = types.ModuleType("app.celery_app")
    _celery_app.celery_app = MagicMock()
    _tasks = types.ModuleType("app.tasks")
    _tasks.scan_file_task = MagicMock()
    _tasks.get_user_scans = MagicMock()
    sys.modules.setdefault("app.celery_app", _celery_app)
    sys.modules.setdefault("app.tasks", _tasks)

from app import auth
from app.config import settings
from app.security_utils import ensure_under, sanitize_filename


def _client():
    app = FastAPI()

    @app.get("/x", dependencies=[Depends(auth.verify_api_key)])
    def x():
        return {"ok": True}

    return TestClient(app)


def test_auth_fails_closed_without_keys(monkeypatch):
    monkeypatch.setattr(settings, "api_keys", "")
    monkeypatch.setattr(settings, "allow_open_dev", False)
    assert _client().get("/x").status_code == 503


def test_auth_open_only_with_explicit_flag(monkeypatch):
    monkeypatch.setattr(settings, "api_keys", "")
    monkeypatch.setattr(settings, "allow_open_dev", True)
    assert _client().get("/x").status_code == 200


def test_auth_requires_matching_key(monkeypatch):
    monkeypatch.setattr(settings, "api_keys", "k1,k2")
    monkeypatch.setattr(settings, "allow_open_dev", False)
    c = _client()
    assert c.get("/x").status_code == 401
    assert c.get("/x", headers={"X-API-Key": "bad"}).status_code == 401
    assert c.get("/x", headers={"X-API-Key": "k2"}).status_code == 200


@pytest.mark.parametrize("raw,expected", [
    ("../../etc/passwd", "passwd"),
    ("..\\..\\evil.apk", "evil.apk"),
    ("a b$%.apk", "a b__.apk"),
    ("", "upload.apk"),
    (None, "upload.apk"),
    ("..", "upload.apk"),
])
def test_sanitize_filename(raw, expected):
    assert sanitize_filename(raw) == expected


def test_sanitize_filename_truncates():
    assert len(sanitize_filename("a" * 500 + ".apk")) <= 100
    assert sanitize_filename("a" * 500 + ".apk").endswith(".apk")


def test_ensure_under(tmp_path):
    ok = tmp_path / "a.apk"
    ok.write_bytes(b"x")
    assert ensure_under(str(ok), str(tmp_path)) == os.path.realpath(ok)
    with pytest.raises(ValueError):
        ensure_under(str(tmp_path / ".." / "x.apk"), str(tmp_path))
    with pytest.raises(ValueError):
        ensure_under("/etc/passwd", str(tmp_path))


@pytest.fixture
def upload_client(monkeypatch, tmp_path):
    from app import main

    queued = []

    class FakeTask:
        id = "job1"

    # Replace the whole task. Celery task proxies ignore a patched delay attribute.
    monkeypatch.setattr(main, "scan_file_task", SimpleNamespace(delay=lambda *a: queued.append(a) or FakeTask()))
    monkeypatch.setattr(settings, "upload_dir", str(tmp_path))
    monkeypatch.setattr(settings, "max_upload_mb", 1)
    monkeypatch.setattr(settings, "api_keys", "")
    monkeypatch.setattr(settings, "allow_open_dev", True)
    return TestClient(main.app), queued, tmp_path


def _post(client, name, data):
    return client.post("/scan/upload", files={"file": (name, io.BytesIO(data), "application/octet-stream")})


def test_upload_accepts_apk_and_sets_mode(upload_client):
    client, queued, d = upload_client
    r = _post(client, "../../evil name.apk", b"PK\x03\x04" + b"0" * 100)
    assert r.status_code == 200
    stored = [n for n in os.listdir(d) if n.endswith(".apk")]
    assert len(stored) == 1
    assert sorted(n.rsplit(".", 1)[1] for n in os.listdir(d)) == ["apk", "json"]
    assert (os.stat(d / stored[0]).st_mode & 0o777) == 0o600
    assert queued[0][2] == "evil name.apk"


def test_upload_rejects_non_apk_extension(upload_client):
    client, queued, d = upload_client
    assert _post(client, "a.txt", b"PK\x03\x04").status_code == 400
    assert not os.listdir(d) and not queued


def test_upload_rejects_bad_magic(upload_client):
    client, queued, d = upload_client
    assert _post(client, "a.apk", b"MZ" + b"0" * 50).status_code == 400
    assert not os.listdir(d) and not queued


def test_upload_rejects_oversize(upload_client):
    client, queued, d = upload_client
    assert _post(client, "a.apk", b"PK\x03\x04" + b"0" * (1024 * 1024 + 10)).status_code == 413
    assert not os.listdir(d) and not queued


def test_privacy_routes_require_key(monkeypatch):
    from app import main
    monkeypatch.setattr(settings, "api_keys", "secret")
    monkeypatch.setattr(settings, "allow_open_dev", False)
    c = TestClient(main.app)
    assert c.get("/privacy/inventory/u1").status_code == 401
    assert c.post("/privacy/export", json={"user_id": "u1"}).status_code == 401
    assert c.post("/privacy/delete", json={"user_id": "u1", "confirm": True}).status_code == 401
