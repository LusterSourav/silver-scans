"""MVT matches an uploaded APK on file hash, package name, or signing certificate."""
import asyncio
import json
import uuid

import pytest

pytest.importorskip("mvt")
pytest.importorskip("celery")

from app import tasks  # noqa: E402


def _stix(path, pattern):
    # Real STIX2 files use unique IDs, and MVT caches parsed objects by ID
    u = uuid.uuid4()
    bundle = {"type": "bundle", "id": f"bundle--{u}", "objects": [
        {"type": "malware", "id": f"malware--{u}", "name": "TestSpy", "is_family": False,
         "spec_version": "2.1", "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"},
        {"type": "indicator", "id": f"indicator--{u}", "pattern": pattern, "pattern_type": "stix",
         "spec_version": "2.1", "valid_from": "2026-01-01T00:00:00Z",
         "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"},
        {"type": "relationship", "id": f"relationship--{u}", "relationship_type": "indicates",
         "source_ref": f"indicator--{u}", "target_ref": f"malware--{u}", "spec_version": "2.1",
         "created": "2026-01-01T00:00:00Z", "modified": "2026-01-01T00:00:00Z"},
    ]}
    path.write_text(json.dumps(bundle))


@pytest.fixture
def apk(tmp_path, monkeypatch):
    f = tmp_path / "sample.apk"
    f.write_bytes(b"PK\x03\x04 test apk")
    monkeypatch.setattr(tasks, "_apk_identity", lambda p: {
        "md5": "0" * 32, "sha1": "0" * 40, "sha256": "a" * 64,
        "package": "com.evil.spy", "certificates": ["b" * 64]})
    return f


def _run(tmp_path, monkeypatch, pattern, apk):
    # MVT caches parsed files by name within one process, so each test uses its own name
    ioc = tmp_path / f"test_{abs(hash(pattern))}.stix2"
    _stix(ioc, pattern)
    # MVT reads MVT_STIX2 once at import, so set its setting directly
    import mvt.common.indicators as mvt_indicators
    monkeypatch.setattr(mvt_indicators.settings, "STIX2", str(ioc))
    return asyncio.run(tasks._mvt_scan(str(apk)))


def test_package_name_match(tmp_path, monkeypatch, apk):
    r = _run(tmp_path, monkeypatch, "[app:id = 'com.evil.spy']", apk)
    assert r["iocs_found"] == 1 and r["iocs"][0]["indicator"] == "TestSpy"


def test_file_hash_match(tmp_path, monkeypatch, apk):
    r = _run(tmp_path, monkeypatch, "[file:hashes.sha256 = '" + "a" * 64 + "']", apk)
    assert r["iocs_found"] == 1


def test_clean_apk_has_no_match(tmp_path, monkeypatch, apk):
    r = _run(tmp_path, monkeypatch, "[app:id = 'com.other.app']", apk)
    assert r["iocs_found"] == 0 and r["indicators_loaded"] >= 1, r


def test_ghidra_text_reads_apk_results():
    assert "suspicious" in tasks.ghidra_text({"dex_analyzed": 1, "results": ["Suspicious call"]}).lower()
    assert tasks._calculate_risk({"ghidra": {"results": ["suspicious native code"]}}) == 15
