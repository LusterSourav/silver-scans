"""Hardening tests for the scan pipeline: archives, subprocesses, Celery, scoring and outbound calls."""
import asyncio
import os
import stat
import sys
import time
import zipfile
from unittest.mock import MagicMock

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app.config import settings  # noqa: E402
from app.opensource_tools import safe_io  # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _zip(path, entries, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, "w", compression) as zf:
        for name, data in entries:
            zf.writestr(name, data)
    return str(path)


# ------------------------------------------------------------------ archives

def test_zip_bomb_ratio_is_rejected(tmp_path):
    apk = _zip(tmp_path / "bomb.apk", [("classes.dex", b"\0" * (64 * 1024 * 1024))])
    with pytest.raises(safe_io.UnsafeArchive):
        safe_io.extract_dex_files(apk, str(tmp_path))
    assert not list(tmp_path.glob("dex_*"))


def test_too_many_entries_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(safe_io, "MAX_ZIP_ENTRIES", 10)
    apk = _zip(tmp_path / "many.apk", [(f"f{i}.txt", b"x") for i in range(11)])
    with pytest.raises(safe_io.UnsafeArchive):
        safe_io.list_apk_names(apk)


def test_declared_total_size_limit(tmp_path, monkeypatch):
    monkeypatch.setattr(safe_io, "MAX_ZIP_TOTAL_BYTES", 1000)
    apk = _zip(tmp_path / "big.apk", [("a.bin", os.urandom(800)), ("b.bin", os.urandom(800))])
    with pytest.raises(safe_io.UnsafeArchive):
        safe_io.list_apk_names(apk)


def test_duplicate_entry_names_are_rejected(tmp_path):
    path = tmp_path / "dup.apk"
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("classes.dex", b"one")
        with pytest.warns(UserWarning):
            zf.writestr("classes.dex", b"two")
    with pytest.raises(safe_io.UnsafeArchive):
        safe_io.list_apk_names(str(path))


def test_zip_slip_names_never_reach_the_file_system(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    apk = _zip(tmp_path / "slip.apk", [("../../evil.dex", b"dex\n035"), ("/abs/evil.dex", b"x"),
                                         ("a\\..\\b.dex", b"x"), ("ok/classes.dex", b"dex\n035")])
    out = safe_io.extract_dex_files(apk, str(work))
    assert [os.path.basename(p) for p in out] == ["dex_0.dex"]  # only the safe entry, under a generated name
    assert sorted(os.listdir(work)) == ["dex_0.dex"]
    assert not (tmp_path.parent / "evil.dex").exists()


def test_symlink_and_encrypted_entries_are_skipped(tmp_path):
    path = tmp_path / "link.apk"
    with zipfile.ZipFile(path, "w") as zf:
        info = zipfile.ZipInfo("link.dex")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with zipfile.ZipFile(path) as zf:
        assert safe_io.entry_skip_reason(zf.infolist()[0]) == "symlink"
    enc = zipfile.ZipInfo("secret.dex")
    enc.flag_bits |= 0x1
    assert safe_io.entry_skip_reason(enc) == "encrypted"
    out_dir = tmp_path / "o"
    out_dir.mkdir()
    assert safe_io.extract_dex_files(str(path), str(out_dir)) == []


def test_entry_that_expands_past_its_header_is_cut_off(tmp_path):
    apk = _zip(tmp_path / "a.apk", [("classes.dex", os.urandom(4096))])
    with zipfile.ZipFile(apk) as zf:
        info = zf.infolist()[0]
        dest = str(tmp_path / "out.dex")
        with pytest.raises(safe_io.UnsafeArchive):
            safe_io.read_entry_limited(zf, info, dest, max_bytes=100)
    assert not os.path.exists(dest)  # partial output is removed


def test_corrupt_zip_raises_badzipfile(tmp_path):
    f = tmp_path / "bad.apk"
    f.write_bytes(b"PK\x03\x04 not a zip")
    with pytest.raises(zipfile.BadZipFile):
        safe_io.list_apk_names(str(f))


def test_private_workdir_is_removed_on_error(tmp_path):
    seen = {}
    with pytest.raises(RuntimeError):
        with safe_io.private_workdir("t", str(tmp_path)) as d:
            seen["d"] = d
            open(os.path.join(d, "x"), "w").close()
            assert oct(os.stat(d).st_mode & 0o777) == "0o700"
            raise RuntimeError
    assert not os.path.exists(seen["d"])


# ---------------------------------------------------------------- subprocesses

def test_run_limited_timeout_kills_the_whole_group(tmp_path):
    pidfile = tmp_path / "child.pid"
    code = f"import subprocess,time;p=subprocess.Popen(['sleep','60']);open(r'{pidfile}','w').write(str(p.pid));time.sleep(60)"
    start = time.monotonic()
    res = safe_io.run_limited([sys.executable, "-c", code], timeout=2)
    assert res.timed_out and time.monotonic() - start < 15
    child = int(pidfile.read_text())
    time.sleep(0.3)
    with pytest.raises(ProcessLookupError):
        os.kill(child, 0)


def test_run_limited_caps_output():
    res = safe_io.run_limited([sys.executable, "-c", "print('x'*5_000_000)"], timeout=20, max_output=1000)
    assert len(res.stdout) == 1000 and res.returncode == 0


def test_run_limited_kills_on_disk_growth(tmp_path):
    code = f"import time\nwhile True:\n  open(r'{tmp_path}/f','ab').write(b'0'*100000); time.sleep(0.05)"
    res = safe_io.run_limited([sys.executable, "-c", code], timeout=30, watch_dir=str(tmp_path), max_dir_bytes=300000)
    assert res.killed_reason == "disk_limit"


def test_run_limited_does_not_use_a_shell(tmp_path):
    marker = tmp_path / "pwned"
    res = safe_io.run_limited(["echo", f"; touch {marker}"], timeout=5)
    assert "touch" in res.stdout and not marker.exists()


def test_tool_env_drops_secrets(monkeypatch):
    monkeypatch.setenv("MOBSF_API_KEY", "secret-value")
    monkeypatch.setenv("REDIS_URL", "redis://:pw@redis")
    env = safe_io.tool_env()
    assert "MOBSF_API_KEY" not in env and "REDIS_URL" not in env and "PATH" in env


def test_safe_exec_kills_group_on_timeout(tmp_path):
    pidfile = tmp_path / "pid"
    code = f"import subprocess,time;p=subprocess.Popen(['sleep','60']);open(r'{pidfile}','w').write(str(p.pid));time.sleep(60)"

    async def run():
        proc = await safe_io.safe_exec(sys.executable, "-c", code)
        with pytest.raises(asyncio.TimeoutError):
            await asyncio.wait_for(proc.communicate(), timeout=1.5)

    asyncio.run(run())
    time.sleep(0.3)
    with pytest.raises(ProcessLookupError):
        os.kill(int(pidfile.read_text()), 0)


def test_no_shell_subprocesses_left_in_integrations():
    tool_dir = os.path.join(ROOT, "app", "opensource_tools")
    for name in os.listdir(tool_dir):
        if name.endswith(".py"):
            text = open(os.path.join(tool_dir, name)).read()
            assert "create_subprocess_shell" not in text, name
            assert "shell=True" not in text, name
            if name != "safe_io.py":
                assert "asyncio.create_subprocess_exec" not in text, name


def test_package_import_is_lazy():
    import app.opensource_tools as pkg
    assert "MobSFIntegration" in pkg.__all__
    with pytest.raises(AttributeError):
        pkg.DoesNotExist


# ----------------------------------------------------------------- Celery config

def test_celery_config_is_json_only_and_bounded():
    pytest.importorskip("celery")
    from app.celery_app import celery_app
    c = celery_app.conf
    assert c.task_serializer == "json" and c.result_serializer == "json"
    assert list(c.accept_content) == ["json"]
    assert 0 < c.task_soft_time_limit < c.task_time_limit
    assert c.task_acks_late and c.task_reject_on_worker_lost
    assert c.worker_max_tasks_per_child and c.result_expires
    assert c.broker_transport_options["visibility_timeout"] > c.task_time_limit


# ------------------------------------------------------------------------- tasks

@pytest.fixture
def tasks():
    pytest.importorskip("celery")
    from app import tasks as t
    return t


def test_risk_score_edge_cases(tasks):
    calc = tasks._calculate_risk
    assert calc(None) == 0 and calc([]) == 0 and calc({}) == 0
    assert calc({"mvt": None, "yara": "x", "virustotal": 5, "static": [], "mobsf": "bad", "ghidra": 3}) == 0
    assert calc({"mvt": {"iocs_found": "9"}}) == 0
    assert calc({"mvt": {"iocs_found": True}}) == 0
    assert calc({"mvt": {"iocs_found": -5}}) == 0
    assert calc({"virustotal": {"status": "completed", "malicious": -3}}) == 0
    assert calc({"virustotal": {"status": "completed", "malicious": float("nan")}}) == 0
    assert calc({"virustotal": {"status": "completed", "malicious": 10 ** 12}}) == 30
    assert calc({"mobsf": {"security_score": None}}) == 0
    assert calc({"mobsf": {"security_score": float("nan")}}) == 0
    assert calc({"mobsf": {"security_score": -10 ** 9}}) == 25
    assert calc({"ghidra": {"output": None, "results": "suspicious"}}) == 0
    assert calc({"ghidra": {"results": [None, 5, "Suspicious"]}}) == 15
    assert calc({"yara": {"matches": [{"rule": "r"}]}, "mvt": {"iocs_found": 10 ** 9}}) == 70


def test_risk_score_is_bounded(tasks):
    scans = {"mvt": {"iocs_found": 1}, "yara": {"matches": [1]}, "static": {"success": True},
             "virustotal": {"status": "completed", "malicious": 50}, "mobsf": {"security_score": 1},
             "ghidra": {"output": "suspicious"}}
    assert tasks._calculate_risk(scans) == 100


def test_step_failure_and_timeout_are_structured(tasks):
    async def boom():
        raise ValueError("bad " + "x" * 1000)

    async def slow():
        await asyncio.sleep(10)

    async def not_a_dict():
        return "oops"

    async def run():
        return (await tasks._step("a", boom(), 5), await tasks._step("b", slow(), 0.05),
                await tasks._step("c", not_a_dict(), 5))

    a, b, c = asyncio.run(run())
    assert a["error"].startswith("ValueError") and len(a["error"]) < 400
    assert b["timeout"] is True and "error" in b
    assert "error" in c


def test_fit_document_shrinks_the_largest_scan(tasks):
    doc = {"scans": {"mobsf": {"security_score": 40, "blob": "x" * 3000, "list": list(range(1000))},
                     "yara": {"matches": []}}}
    out = tasks._fit_document(doc, limit=1000)
    assert out["scans"]["mobsf"]["security_score"] == 40 and out["scans"]["mobsf"]["truncated"] is True
    assert len(out["scans"]["mobsf"]["blob"]) <= 500 and "list" not in out["scans"]["mobsf"]
    assert out["scans"]["yara"] == {"matches": []}


class FakeDB:
    def __init__(self, docs=None):
        self.docs = docs or {}
        self.scans = self

    def find_one(self, query, projection=None):
        doc = self.docs.get(query.get("job_id"))
        if doc and all(doc.get(k) == v for k, v in query.items() if k != "job_id"):
            return doc
        return None

    def update_one(self, query, update, upsert=False):
        doc = self.docs.setdefault(query["job_id"], {})
        doc.update(update["$set"])


def _task_env(tasks, monkeypatch, tmp_path, db, delete=True):
    up = tmp_path / "up"
    up.mkdir(exist_ok=True)
    monkeypatch.setattr(settings, "upload_dir", str(up))
    monkeypatch.setattr(settings, "artifact_dir", str(tmp_path))
    monkeypatch.setattr(settings, "delete_after_scan", delete)
    monkeypatch.setattr(tasks, "get_mongo_db", lambda: db)
    fid = "11111111-2222-3333-4444-555555555555"
    sample = up / f"{fid}.apk"
    sample.write_bytes(b"PK")
    return fid, sample


def test_scan_failure_writes_failed_document_and_deletes_sample(tasks, monkeypatch, tmp_path):
    db = FakeDB()
    fid, sample = _task_env(tasks, monkeypatch, tmp_path, db)

    async def explode(*a, **k):
        raise RuntimeError("parser crashed")

    monkeypatch.setattr(tasks, "_run_scans", explode)
    res = tasks.scan_file_task.apply(args=[fid, str(sample), "evil.apk", "x"], task_id="job-1")
    assert res.failed()
    assert db.docs["job-1"]["status"] == "failed" and "RuntimeError" in db.docs["job-1"]["error"]
    assert not sample.exists()


def test_failed_status_is_written_even_when_the_file_is_outside_uploads(tasks, monkeypatch, tmp_path):
    db = FakeDB()
    fid, _ = _task_env(tasks, monkeypatch, tmp_path, db)
    res = tasks.scan_file_task.apply(args=[fid, "/etc/passwd", "a.apk", "x"], task_id="job-2")
    assert res.failed() and db.docs["job-2"]["status"] == "failed"


def test_completed_job_is_not_run_or_overwritten_twice(tasks, monkeypatch, tmp_path):
    stored = {"sha256": "abc", "risk_score": 7}
    db = FakeDB({"job-3": {"job_id": "job-3", "status": "completed", "result": stored}})
    fid, sample = _task_env(tasks, monkeypatch, tmp_path, db)
    calls = []

    async def fake(*a, **k):
        calls.append(1)
        return {}

    monkeypatch.setattr(tasks, "_run_scans", fake)
    res = tasks.scan_file_task.apply(args=[fid, str(sample), "a.apk", "x"], task_id="job-3")
    assert res.result == stored and not calls
    assert db.docs["job-3"]["status"] == "completed"
    tasks._save_failed("job-3", "late failure")  # must not clobber the finished result
    assert db.docs["job-3"]["status"] == "completed"


def test_sample_kept_when_delete_after_scan_is_off(tasks, monkeypatch, tmp_path):
    db = FakeDB()
    fid, sample = _task_env(tasks, monkeypatch, tmp_path, db, delete=False)

    async def ok(*a, **k):
        return {"risk_score": 0}

    monkeypatch.setattr(tasks, "_run_scans", ok)
    tasks.scan_file_task.apply(args=[fid, str(sample), "a.apk", "x"], task_id="job-4")
    assert sample.exists() and db.docs["job-4"]["status"] == "completed"


def test_only_infrastructure_errors_are_retried(tasks):
    from pymongo.errors import AutoReconnect, ServerSelectionTimeoutError
    assert tasks._is_transient(AutoReconnect("x")) and tasks._is_transient(ServerSelectionTimeoutError("x"))
    assert tasks._is_transient(ConnectionResetError())
    assert not tasks._is_transient(ValueError()) and not tasks._is_transient(zipfile.BadZipFile())
    delays = [tasks._backoff(i) for i in range(4)]
    assert delays[0] < delays[1] < delays[2] and delays[3] <= 615


def test_maintenance_tasks_do_not_overlap(tasks, monkeypatch):
    fake = MagicMock()
    fake.set.return_value = None  # lock already held
    import redis
    monkeypatch.setattr(redis.Redis, "from_url", lambda *a, **k: fake)
    monkeypatch.setattr(tasks.safe_io, "run_limited", lambda *a, **k: pytest.fail("must not run"))
    assert "skipped" in tasks.refresh_mvt_iocs_task()
    assert "skipped" in tasks.purge_expired_task()
    fake.set.return_value = True
    fake.get.return_value = b"x"
    monkeypatch.setattr(tasks, "run_retention", lambda: {"files": 0})
    assert tasks.purge_expired_task() == {"files": 0}


# --------------------------------------------------------------------- YARA

def test_yara_rules_compile_without_warnings():
    yara = pytest.importorskip("yara")
    yara.compile(filepath=os.path.join(ROOT, "rules", "mobile.yar"), error_on_warning=True)


def test_yara_compile_error_is_reported_not_skipped(tasks, monkeypatch, tmp_path):
    pytest.importorskip("yara")
    bad = tmp_path / "bad.yar"
    bad.write_text("rule x { condition: nope }")
    monkeypatch.setenv("YARA_RULES_PATH", str(bad))
    monkeypatch.setattr(tasks, "_yara_loaded", False)
    monkeypatch.setattr(tasks, "_yara_rules", None)
    monkeypatch.setattr(tasks, "_yara_error", None)
    res = asyncio.run(tasks._yara_scan(str(bad)))
    assert "error" in res and "skipped" not in res


def test_yara_matches_dex_extracted_from_the_apk(tasks, tmp_path):
    pytest.importorskip("yara")
    apk = tmp_path / "x.apk"
    dex = tmp_path / "d.dex"
    dex.write_bytes(b"dex\n035 ... .onion http://10.1.2.3/x command")
    apk.write_bytes(b"PK")
    res = asyncio.run(tasks._yara_scan(str(apk), [str(dex)]))
    assert "Suspicious_Network_Indicators" in [m["rule"] for m in res["matches"]]


def test_yara_common_words_alone_do_not_match(tasks, tmp_path):
    pytest.importorskip("yara")
    f = tmp_path / "benign.bin"
    f.write_bytes(b"command control su Predator Pegasus")
    assert asyncio.run(tasks._yara_scan(str(f)))["matches"] == []
    f.write_bytes(b"x .onion x")  # a Tor string alone is not enough either
    assert asyncio.run(tasks._yara_scan(str(f)))["matches"] == []


# ----------------------------------------------------- VirusTotal and MobSF

import httpx as _httpx  # noqa: E402

_REAL_CLIENT = _httpx.AsyncClient


class Recorder:
    """httpx transport that records requests and replays canned responses."""

    def __init__(self, responses):
        self.responses = list(responses)
        self.requests = []

    def __call__(self, request):
        import httpx
        self.requests.append(request)
        status, body, headers = self.responses.pop(0) if len(self.responses) > 1 else self.responses[0]
        return httpx.Response(status, json=body, headers=headers)


def _patch_http(tasks, monkeypatch, recorder):
    import httpx
    real = _REAL_CLIENT

    def factory(*a, **k):
        k["transport"] = httpx.MockTransport(recorder)
        return real(*a, **k)

    monkeypatch.setattr(tasks.httpx, "AsyncClient", factory)

    async def no_sleep(_):
        return None

    monkeypatch.setattr(tasks.asyncio, "sleep", no_sleep)


@pytest.fixture
def sample(tmp_path):
    f = tmp_path / "s.apk"
    f.write_bytes(b"PK\x03\x04 sample bytes")
    return str(f)


def test_virustotal_sends_nothing_by_default(tasks, monkeypatch, sample):
    rec = Recorder([(200, {}, {})])
    _patch_http(tasks, monkeypatch, rec)
    monkeypatch.setattr(settings, "vt_api_key", "vt-secret")
    monkeypatch.setattr(settings, "share_samples_externally", False)
    monkeypatch.setattr(settings, "hash_lookups_enabled", False)
    assert "skipped" in asyncio.run(tasks._virustotal_scan(sample))
    # Direct calls to the inner functions honour the switches too
    assert "skipped" in asyncio.run(tasks._virustotal_hash_lookup(sample))
    assert "skipped" in asyncio.run(tasks._virustotal_upload(sample))
    assert rec.requests == []


def test_virustotal_hash_lookup_sends_only_the_hash_in_a_header_key(tasks, monkeypatch, sample):
    body = {"data": {"attributes": {"last_analysis_stats": {"malicious": 7}}}}
    rec = Recorder([(200, body, {})])
    _patch_http(tasks, monkeypatch, rec)
    monkeypatch.setattr(settings, "vt_api_key", "vt-secret")
    monkeypatch.setattr(settings, "share_samples_externally", False)
    monkeypatch.setattr(settings, "hash_lookups_enabled", True)
    res = asyncio.run(tasks._virustotal_scan(sample))
    assert res["status"] == "completed" and res["malicious"] == 7
    (req,) = rec.requests
    assert req.method == "GET" and req.url.path == f"/api/v3/files/{tasks._sha256(sample)}"
    assert req.headers["x-apikey"] == "vt-secret" and "vt-secret" not in str(req.url)
    assert b"sample bytes" not in req.content


def test_virustotal_not_found_and_rate_limit(tasks, monkeypatch, sample):
    monkeypatch.setattr(settings, "vt_api_key", "k")
    monkeypatch.setattr(settings, "hash_lookups_enabled", True)
    _patch_http(tasks, monkeypatch, Recorder([(404, {}, {})]))
    assert asyncio.run(tasks._virustotal_hash_lookup(sample))["status"] == "not_found"
    rec = Recorder([(429, {}, {"Retry-After": "1"})])
    _patch_http(tasks, monkeypatch, rec)
    res = asyncio.run(tasks._virustotal_hash_lookup(sample))
    assert res["status_code"] == 429 and len(rec.requests) == 3  # waited and retried twice, then gave up
    assert "k" not in res["error"].split()  # structured error, no key


def test_virustotal_upload_only_with_sharing_enabled(tasks, monkeypatch, sample):
    rec = Recorder([(200, {"data": {"id": "an1"}}, {}),
                    (200, {"data": {"attributes": {"status": "completed", "stats": {"malicious": 2}}}}, {})])
    _patch_http(tasks, monkeypatch, rec)
    monkeypatch.setattr(settings, "vt_api_key", "vt-secret")
    monkeypatch.setattr(settings, "share_samples_externally", True)
    res = asyncio.run(tasks._virustotal_scan(sample))
    assert res == {"analysis_id": "an1", "status": "completed", "malicious": 2, "stats": {"malicious": 2}}
    up = rec.requests[0]
    assert up.method == "POST" and up.url.path == "/api/v3/files" and b"sample bytes" in up.content
    assert b'filename="sample.apk"' in up.content  # generated name, not the client's
    assert all("vt-secret" not in str(r.url) for r in rec.requests)


def test_mobsf_uses_header_key_retries_429_and_deletes_the_scan(tasks, monkeypatch, sample):
    md5 = "a" * 32
    rec = Recorder([(429, {}, {"Retry-After": "1"}), (200, {"hash": md5}, {}), (200, {}, {}),
                    (200, {"security_score": 41}, {}), (200, {}, {})])
    _patch_http(tasks, monkeypatch, rec)
    monkeypatch.setattr(settings, "mobsf_api_key", "mobsf-secret")
    monkeypatch.setattr(settings, "mobsf_url", "http://mobsf:8000")
    monkeypatch.setattr(settings, "delete_after_scan", True)
    res = asyncio.run(tasks._mobsf_scan(sample))
    assert res == {"security_score": 41}
    assert all(r.headers["x-mobsf-api-key"] == "mobsf-secret" for r in rec.requests)
    assert all("mobsf-secret" not in str(r.url) for r in rec.requests)
    assert rec.requests[-1].url.path == "/api/v1/delete_scan"


def test_mobsf_rejects_a_bad_hash_and_remote_url(tasks, monkeypatch, sample):
    rec = Recorder([(200, {"hash": "../../etc"}, {})])
    _patch_http(tasks, monkeypatch, rec)
    monkeypatch.setattr(settings, "mobsf_api_key", "k")
    monkeypatch.setattr(settings, "mobsf_url", "http://mobsf:8000")
    assert "error" in asyncio.run(tasks._mobsf_scan(sample))
    monkeypatch.setattr(settings, "mobsf_url", "https://mobsf.example.com")
    monkeypatch.setattr(settings, "share_samples_externally", False)
    n = len(rec.requests)
    assert "skipped" in asyncio.run(tasks._mobsf_scan(sample)) and len(rec.requests) == n


# ----------------------------------------------------------------- Ghidra, MVT

def test_ghidra_command_has_timeout_and_cleanup_and_no_shell_string(tasks):
    cmd = tasks._ghidra_cmd("/w/p", "/w/dex_0.dex", "/w/out.txt")
    assert isinstance(cmd, list) and "-deleteProject" in cmd and "-analysisTimeoutPerFile" in cmd


def test_ghidra_unsafe_archive_is_an_error_and_leaves_no_files(tasks, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "artifact_dir", str(tmp_path))
    apk = _zip(tmp_path / "bomb.apk", [("classes.dex", b"\0" * (64 * 1024 * 1024))])
    res = asyncio.run(tasks._ghidra_scan(apk, "job-9"))
    assert "unsafe archive" in res["error"]
    assert not [p for p in os.listdir(tmp_path) if p.startswith("ghidra_")]


def test_ghidra_uses_own_output_file_per_dex(tasks, monkeypatch, tmp_path):
    monkeypatch.setattr(settings, "artifact_dir", str(tmp_path))
    apk = _zip(tmp_path / "a.apk", [("classes.dex", b"dex\n035"), ("classes2.dex", b"dex\n035")])
    outputs = []

    class R:
        returncode, stderr, stdout, timed_out, killed_reason = 0, "", "", False, None

    def fake_run(cmd, **kw):
        out = cmd[cmd.index("ExtractInfo.java") + 1]
        outputs.append(out)
        if len(outputs) == 1:  # the second DEX produces no output, it must not see the first one's
            open(out, "w").write("first result")
        return R()

    monkeypatch.setattr(tasks.safe_io, "run_limited", fake_run)
    res = asyncio.run(tasks._ghidra_scan(apk, "job-10"))
    assert res["dex_analyzed"] == 2 and res["results"][0] == "first result"
    assert isinstance(res["results"][1], dict) and len(set(outputs)) == 2


def test_mvt_indicators_are_cached_and_refresh_is_picked_up(tasks, monkeypatch, tmp_path):
    pytest.importorskip("mvt")
    import json
    import uuid
    import mvt.common.indicators as mi

    def stix(path, app_id):
        u = uuid.uuid4()
        t = "2026-01-01T00:00:00Z"
        path.write_text(json.dumps({"type": "bundle", "id": f"bundle--{u}", "objects": [
            {"type": "malware", "id": f"malware--{u}", "name": "X", "is_family": False, "spec_version": "2.1",
             "created": t, "modified": t},
            {"type": "indicator", "id": f"indicator--{u}", "pattern": f"[app:id = '{app_id}']",
             "pattern_type": "stix", "spec_version": "2.1", "valid_from": t, "created": t, "modified": t},
            {"type": "relationship", "id": f"relationship--{u}", "relationship_type": "indicates",
             "source_ref": f"indicator--{u}", "target_ref": f"malware--{u}", "spec_version": "2.1",
             "created": t, "modified": t}]}))

    folder = tmp_path / "iocs"
    folder.mkdir()
    stix(folder / "a.stix2", "com.a")
    monkeypatch.setattr(mi.settings, "STIX2", str(folder))
    monkeypatch.setattr(mi, "MVT_INDICATORS_FOLDER", str(tmp_path / "none"))
    first = tasks._load_mvt_indicators()
    assert tasks._load_mvt_indicators() is first  # no re-parse
    stix(folder / "b.stix2", "com.b")  # a refresh adds a file
    second = tasks._load_mvt_indicators()
    assert second is not first and second.total_ioc_count > first.total_ioc_count


# ---------------------------------------------------------------- Living Intel

def test_living_intel_ioc_extraction_is_bounded_and_type_safe():
    from app.living_intel_integration import ScanEnricher, MAX_IOCS
    enricher = ScanEnricher(client=MagicMock())
    hostile = {
        "sha256": "a" * 64, "md5": None, "sha1": 5,
        "scans": {
            "mobsf": {"urls": [{"urls": [f"http://e{i}.example/{i}" for i in range(5000)]}, "str", None],
                      "domains": ["not", "a", "dict"], "emails": "x", "firebase_urls": [1, None, "http://f.example"],
                      "file_info": "nope"},
            "net": {"network": {"urls": [{"a": 1}, "x\x00y", "z" * 5000], "ips": None, "domains": 7}},
            "bad": "string", "worse": None,
        },
    }
    iocs = enricher._extract_iocs(hostile)
    assert len(iocs) == MAX_IOCS
    assert all(isinstance(i["value"], str) and "\x00" not in i["value"] and len(i["value"]) <= 2048 for i in iocs)
    assert enricher._extract_iocs(None) == [] and enricher._extract_iocs({"scans": 3}) == []


def test_living_intel_remote_service_needs_hash_lookup_opt_in(monkeypatch):
    from app import living_intel_integration as li
    monkeypatch.setenv("LIVING_INTEL_URL", "https://intel.example.com")
    monkeypatch.setattr(settings, "share_samples_externally", False)
    monkeypatch.setattr(settings, "hash_lookups_enabled", False)
    data = {"sha256": "a" * 64, "scans": {}}
    assert asyncio.run(li.enrich_scan_with_threat_intel(data)) is data


@pytest.mark.parametrize("value", ["../../admin", "a/b", "x?y=1"])
def test_living_intel_ioc_value_cannot_change_the_path(value, monkeypatch):
    from app.living_intel_integration import LivingIntelClient
    client = LivingIntelClient(base_url="http://x")
    seen = []

    async def fake(method, path, **kw):
        seen.append(path)

    monkeypatch.setattr(client, "_request", fake)
    asyncio.run(client.search_ioc("domain", value))
    assert seen and seen[0].count("/") == 6 and "?" not in seen[0]
    assert asyncio.run(client.search_ioc("../x", "v")) is None


# ---------------------------------------------------------------- Dockerfiles

def _read(name):
    return open(os.path.join(ROOT, name)).read()


@pytest.mark.parametrize("name", ["Dockerfile.worker", "Dockerfile.ghidra"])
def test_dockerfiles_pin_and_verify_downloads(name):
    text = _read(name)
    assert "sha256sum -c" in text and "@sha256:" in text and "USER " in text
    assert "if [ -n \"$GHIDRA_SHA256\" ]" not in text  # no fail-open verification
    assert "ARG GHIDRA_SHA256=bcda0a9de8993444766cc255964c65c042b291ddaf6c50d654e316e442b441fa" in text


def test_worker_final_stage_has_no_build_tools_or_docker():
    final = _read("Dockerfile.worker").split("# ---------------------------------------------------------------- stage 3")[1]
    code = "\n".join(line for line in final.splitlines() if not line.lstrip().startswith("#"))
    for word in ("gcc", "build-essential", "docker.io", "wget", "curl", "unzip"):
        assert word not in code
    assert "USER appuser" in code


def test_ghidra_entrypoint_is_valid_shell():
    import subprocess
    path = os.path.join(ROOT, "app", "ghidra_entrypoint.sh")
    assert subprocess.run(["bash", "-n", path]).returncode == 0


def test_stale_started_scans_are_marked_failed(monkeypatch):
    import pytest
    pytest.importorskip("celery")
    from datetime import datetime, timedelta
    from unittest.mock import MagicMock
    from app import tasks
    db = MagicMock()
    db.scans.find.return_value.limit.return_value = [{"job_id": "j1", "file_id": "f1"}, {"job_id": "j2", "file_id": "f2"}]
    db.scans.update_many.return_value.modified_count = 2
    cleaned = []
    monkeypatch.setattr(tasks, "_cleanup_after_scan", lambda f, j: cleaned.append((f, j)))
    now = datetime(2026, 12, 4, 13, 0, 0)
    assert tasks.mark_stale_scans(db, now) == 2
    query, update = db.scans.update_many.call_args[0]
    assert query["status"] == "started" and query["job_id"] == {"$in": ["j1", "j2"]}
    assert query["updated_at"]["$lt"] == now - timedelta(seconds=tasks.SCAN_HARD_TIME_LIMIT + 600)
    assert update["$set"]["status"] == "failed" and "Upload the file again" in update["$set"]["error"]
    assert cleaned == [("f1", "j1"), ("f2", "j2")]


def test_no_stale_scans_means_no_writes():
    import pytest
    pytest.importorskip("celery")
    from unittest.mock import MagicMock
    from app import tasks
    db = MagicMock()
    db.scans.find.return_value.limit.return_value = []
    assert tasks.mark_stale_scans(db) == 0
    db.scans.update_many.assert_not_called()


def test_stale_scan_job_is_scheduled():
    import pytest
    pytest.importorskip("celery")
    from app.celery_app import celery_app
    entry = celery_app.conf.beat_schedule["recover-stale-scans"]
    assert entry["task"] == "app.tasks.recover_stale_scans" and entry["schedule"] <= 900
