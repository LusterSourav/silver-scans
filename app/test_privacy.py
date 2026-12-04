"""Tests for retention, external sharing gates, privacy endpoints and log redaction."""
import asyncio
from types import SimpleNamespace
import io
import os
import sys
import time
import types
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    import celery  # noqa: F401
except ImportError:  # minimal environment, stub the task layer like test_security does
    _celery_app = types.ModuleType("app.celery_app")
    _celery_app.celery_app = MagicMock()
    _tasks = types.ModuleType("app.tasks")
    _tasks.scan_file_task = MagicMock()
    _tasks.get_user_scans = MagicMock()
    sys.modules.setdefault("app.celery_app", _celery_app)
    sys.modules.setdefault("app.tasks", _tasks)

from app import retention
from app.config import settings
from app.log_filters import redact_event, redact_text, mask_filename
from app.privacy_policy import is_local_url, sample_upload_allowed, hash_lookup_allowed

FID = "11111111-1111-1111-1111-111111111111"
FID2 = "22222222-2222-2222-2222-222222222222"


@pytest.fixture
def dirs(monkeypatch, tmp_path):
    up = tmp_path / "uploads"
    art = tmp_path / "art"
    up.mkdir()
    art.mkdir()
    monkeypatch.setattr(settings, "upload_dir", str(up))
    monkeypatch.setattr(settings, "artifact_dir", str(art))
    return up, art


def _make_upload(up, fid, owner, content=b"PK\x03\x04secret"):
    (up / f"{fid}.apk").write_bytes(content)
    retention.write_owner_record(fid, owner, "abc", str(up))


def test_defaults_share_nothing():
    fresh = type(settings)(_env_file=None)
    assert fresh.share_samples_externally is False
    assert fresh.hash_lookups_enabled is False
    assert fresh.delete_after_scan is True
    assert fresh.retention_days == 30


def test_secure_delete_overwrites_then_unlinks(tmp_path, monkeypatch):
    f = tmp_path / "x.bin"
    f.write_bytes(b"A" * 5000)
    seen = {}
    real_unlink = os.unlink

    def spy(path):
        seen["data"] = open(path, "rb").read()
        real_unlink(path)

    monkeypatch.setattr(os, "unlink", spy)
    assert retention.secure_delete(str(f)) is True
    assert seen["data"] == b"\0" * 5000
    assert not f.exists()


def test_secure_delete_does_not_follow_symlink(tmp_path):
    target = tmp_path / "keep.txt"
    target.write_text("keep")
    link = tmp_path / "link"
    link.symlink_to(target)
    retention.secure_delete(str(link))
    assert target.read_text() == "keep" and not link.exists()


def test_purge_expired_files_removes_only_old(dirs):
    up, art = dirs
    _make_upload(up, FID, "u1")
    _make_upload(up, FID2, "u1")
    old = time.time() - 40 * 86400
    for name in (f"{FID}.apk", f"{FID}.json"):
        os.utime(up / name, (old, old))
    (art / f"jadx_{FID}.apk").mkdir()
    (art / f"jadx_{FID}.apk" / "A.java").write_text("class A {}")
    os.utime(art / f"jadx_{FID}.apk", (old, old))
    (art / "unrelated.txt").write_text("x")
    removed = retention.purge_expired_files(days=30)
    assert removed == 3
    assert not (up / f"{FID}.apk").exists() and not (up / f"{FID}.json").exists()
    assert (up / f"{FID2}.apk").exists()
    assert not (art / f"jadx_{FID}.apk").exists()
    assert (art / "unrelated.txt").exists()


def test_purge_disabled_when_zero(dirs):
    up, _ = dirs
    _make_upload(up, FID, "u1")
    old = time.time() - 400 * 86400
    os.utime(up / f"{FID}.apk", (old, old))
    assert retention.purge_expired_files(days=0) == 0
    assert (up / f"{FID}.apk").exists()


def test_delete_sample_removes_everything(dirs):
    up, art = dirs
    _make_upload(up, FID, "u1")
    (art / f"apktool_{FID}.apk").mkdir()
    (art / f"apktool_{FID}.apk" / "m.xml").write_text("x")
    assert retention.delete_sample(FID) == 3
    assert os.listdir(up) == [] and os.listdir(art) == []


def test_user_id_validation():
    assert retention.valid_user_id("alice@example.com")
    assert not retention.valid_user_id("../etc")
    assert not retention.valid_user_id("")
    assert not retention.valid_user_id("a" * 65)


def test_pseudonym_is_keyed(monkeypatch):
    a = retention.pseudonym("alice")
    monkeypatch.setattr(settings, "secret_key", "another")
    assert a != retention.pseudonym("alice")
    assert "alice" not in a


@pytest.mark.parametrize("url,local", [
    ("http://mobsf:8000", True),
    ("http://localhost:8000", True),
    ("http://127.0.0.1:8000", True),
    ("http://10.1.2.3", True),
    ("https://mobsf.example.com", False),
    ("https://8.8.8.8", False),
    ("", False),
])
def test_is_local_url(url, local):
    assert is_local_url(url) is local


def test_sample_upload_gate(monkeypatch):
    monkeypatch.setattr(settings, "share_samples_externally", False)
    assert sample_upload_allowed("http://mobsf:8000")
    assert not sample_upload_allowed("https://mobsf.example.com")
    assert not sample_upload_allowed()
    monkeypatch.setattr(settings, "share_samples_externally", True)
    assert sample_upload_allowed("https://mobsf.example.com")


def test_hash_lookup_gate(monkeypatch):
    monkeypatch.setattr(settings, "share_samples_externally", False)
    monkeypatch.setattr(settings, "hash_lookups_enabled", False)
    assert not hash_lookup_allowed()
    monkeypatch.setattr(settings, "hash_lookups_enabled", True)
    assert hash_lookup_allowed()


def _tasks_module():
    pytest.importorskip("celery")
    from app import tasks
    return tasks


def test_virustotal_skipped_by_default(monkeypatch, tmp_path):
    tasks = _tasks_module()
    monkeypatch.setattr(settings, "vt_api_key", "k")
    monkeypatch.setattr(settings, "share_samples_externally", False)
    monkeypatch.setattr(settings, "hash_lookups_enabled", False)
    result = asyncio.run(tasks._virustotal_scan(str(tmp_path / "a.apk")))
    assert "skipped" in result


def test_mobsf_remote_blocked_by_default(monkeypatch, tmp_path):
    tasks = _tasks_module()
    monkeypatch.setattr(settings, "mobsf_api_key", "k")
    monkeypatch.setattr(settings, "mobsf_url", "https://mobsf.example.com")
    monkeypatch.setattr(settings, "share_samples_externally", False)
    assert "skipped" in asyncio.run(tasks._mobsf_scan(str(tmp_path / "a.apk")))


def test_tool_wrappers_block_remote_upload(monkeypatch, tmp_path):
    from app.opensource_tools.mobsf_integration import MobSFIntegration
    from app.opensource_tools.cuckoo_integration import CuckooIntegration
    monkeypatch.setattr(settings, "share_samples_externally", False)
    f = tmp_path / "a.apk"
    f.write_bytes(b"PK")
    for tool in (MobSFIntegration(api_url="https://remote.example.com", api_key="k"),
                 CuckooIntegration(api_url="https://remote.example.com")):
        result = asyncio.run(tool.analyze(str(f)))
        assert result.success is False and "blocked" in result.error


def test_run_retention_summary(monkeypatch, dirs):
    tasks = _tasks_module()
    db = MagicMock()
    db.scans.delete_many.return_value.deleted_count = 2
    db.audit_logs.delete_many.return_value.deleted_count = 1
    monkeypatch.setattr(tasks, "get_mongo_db", lambda: db)
    summary = tasks.run_retention()
    assert summary["scans"] == 2 and summary["audit"] == 1
    assert "$lt" in db.scans.delete_many.call_args[0][0]["created_at"]


def test_cleanup_after_scan_respects_setting(monkeypatch, dirs):
    tasks = _tasks_module()
    up, _ = dirs
    _make_upload(up, FID, "u1")
    monkeypatch.setattr(settings, "delete_after_scan", False)
    tasks._cleanup_after_scan(FID, "job")
    assert (up / f"{FID}.apk").exists()
    monkeypatch.setattr(settings, "delete_after_scan", True)
    tasks._cleanup_after_scan(FID, "job")
    assert not (up / f"{FID}.apk").exists()


# Privacy endpoints

@pytest.fixture
def privacy_client(monkeypatch, dirs):
    from app import main, audit
    from app.api import privacy
    monkeypatch.setattr(settings, "api_keys", "good")
    monkeypatch.setattr(settings, "allow_open_dev", False)
    db = MagicMock()
    db.audit_logs.count_documents.return_value = 0
    db.audit_logs.update_many.return_value.modified_count = 0
    monkeypatch.setattr(audit, "_db", db)

    async def scans(user_id):
        return [{"job_id": "j1", "user_id": user_id}] if user_id == "u1" else []

    async def delete_scans(user_id):
        return 1 if user_id == "u1" else 0

    async def count(user_id):
        return len(await scans(user_id))

    fake = types.ModuleType("app.tasks")
    fake.get_user_scans, fake.delete_user_scans, fake.get_scan_count = scans, delete_scans, count
    monkeypatch.setitem(sys.modules, "app.tasks", fake)
    return TestClient(main.app), db, privacy


H = {"X-API-Key": "good"}


def test_privacy_endpoints_require_key(privacy_client):
    c, _, _ = privacy_client
    assert c.post("/privacy/export", json={"user_id": "u1"}).status_code == 401
    assert c.post("/privacy/delete", json={"user_id": "u1", "confirm": True}).status_code == 401
    assert c.get("/privacy/inventory/u1").status_code == 401


def test_export_finds_user_data(privacy_client, dirs):
    c, _, _ = privacy_client
    up, _ = dirs
    _make_upload(up, FID, "u1")
    _make_upload(up, FID2, "u2")
    r = c.post("/privacy/export", json={"user_id": "u1"}, headers=H)
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["file_count"] == 1 and body["summary"]["scan_count"] == 1
    assert body["uploads"][0]["file_id"] == FID
    assert "secret" not in r.text


def test_export_rejects_bad_user_id(privacy_client):
    c, _, _ = privacy_client
    assert c.post("/privacy/export", json={"user_id": "../x"}, headers=H).status_code == 422
    assert c.get("/privacy/inventory/bad id", headers=H).status_code == 400


def test_delete_erases_files_and_keeps_audit_clean(privacy_client, dirs):
    c, db, _ = privacy_client
    up, _ = dirs
    _make_upload(up, FID, "u1")
    _make_upload(up, FID2, "u2")
    r = c.post("/privacy/delete", json={"user_id": "u1", "confirm": True, "reason": "my name is Bob"}, headers=H)
    assert r.status_code == 200
    assert not (up / f"{FID}.apk").exists() and not (up / f"{FID}.json").exists()
    assert (up / f"{FID2}.apk").exists()
    entry = db.deletion_logs.insert_one.call_args[0][0]
    assert "u1" not in str(entry) and "Bob" not in str(entry)
    assert entry["user"].startswith("anon_")
    assert "u1" not in r.text


def test_delete_requires_confirm(privacy_client):
    c, _, _ = privacy_client
    assert c.post("/privacy/delete", json={"user_id": "u1"}, headers=H).status_code == 400


def test_upload_records_owner(monkeypatch, dirs):
    from app import main
    up, _ = dirs
    queued = []

    class T:
        id = "j"

    # Replace the whole task. Celery task proxies ignore a patched delay attribute.
    monkeypatch.setattr(main, "scan_file_task", SimpleNamespace(delay=lambda *a: queued.append(a) or T()))
    monkeypatch.setattr(settings, "api_keys", "")
    monkeypatch.setattr(settings, "allow_open_dev", True)
    c = TestClient(main.app)
    r = c.post("/scan/upload", data={"user_id": "alice"},
               files={"file": ("a.apk", io.BytesIO(b"PK\x03\x04data"), "application/octet-stream")})
    assert r.status_code == 200
    recs = retention.list_owner_records("alice", str(up))
    assert len(recs) == 1 and len(recs[0]["sha256"]) == 64
    assert queued[0][4] == "alice"
    bad = c.post("/scan/upload", data={"user_id": "../x"},
                 files={"file": ("a.apk", io.BytesIO(b"PK\x03\x04"), "application/octet-stream")})
    assert bad.status_code == 400


# Log redaction

def test_redact_text_hides_secrets():
    assert "abc123secret" not in redact_text("X-API-Key: abc123secret")
    assert "hunter2" not in redact_text("password=hunter2 ok")
    assert "tok123456789" not in redact_text("Authorization: Bearer tok123456789")
    assert "pw" not in redact_text("mongodb://admin:pw@mongo:27017")
    assert "a" * 40 not in redact_text("key " + "a" * 40)
    assert redact_text("scan started") == "scan started"


def test_mask_filename():
    assert mask_filename("/x/secret_photo.apk") == "se***.apk"
    assert mask_filename("noext") == "no***"


def test_redact_event_masks_filename_and_keys():
    out = redact_event(None, "info", {
        "event": "scan_started with token=abcdefgh", "filename": "banking_app.apk",
        "vt_api_key": "zzz", "job_id": "j1",
    })
    assert out["filename"] == "ba***.apk"
    assert out["vt_api_key"] == "[REDACTED]"
    assert "abcdefgh" not in out["event"]
    assert out["job_id"] == "j1"


def test_stdlib_filter_redacts():
    import logging
    from app.log_filters import RedactFilter
    rec = logging.LogRecord("t", logging.INFO, "p", 1, "key %s", ("api_key=abc12345",), None)
    RedactFilter().filter(rec)
    assert "abc12345" not in rec.getMessage()
