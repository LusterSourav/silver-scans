from celery import shared_task
from celery.exceptions import Retry, SoftTimeLimitExceeded
from app.celery_app import celery_app, SCAN_HARD_TIME_LIMIT, SCAN_SOFT_TIME_LIMIT  # noqa: F401  binds shared_task to the app
from app.config import settings
import structlog
import asyncio
import contextlib
import glob
import json
import math
import time
import random
import re
import shutil
import tempfile
import threading
from pymongo import MongoClient
import os
import hashlib
import zipfile
from datetime import datetime
import httpx
from concurrent.futures import ThreadPoolExecutor

from app.security_utils import ensure_under, sanitize_filename
from app.privacy_policy import sample_upload_allowed, hash_lookup_allowed
from app.log_filters import redact_text
from app import retention
from app.living_intel_integration import enrich_scan_with_threat_intel
from app.opensource_tools import safe_io

logger = structlog.get_logger()

# ---------------------------------------------------------------------------------------------
# Limits. Every external call has a budget, and each scanner step has an overall budget on top.
# ---------------------------------------------------------------------------------------------
TOOL_TIMEOUT = 300           # apktool, jadx, ghidra per DEX
GHIDRA_ANALYSIS_TIMEOUT = 240  # Ghidra -analysisTimeoutPerFile, below the process timeout
GHIDRA_MAX_DEX = 3
STEP_TIMEOUTS = {"static": 780, "mvt": 120, "yara": 150, "virustotal": 420, "mobsf": 1020, "ghidra": 1000,
                 "intel": 120}
YARA_TIMEOUT = 60
HTTP_TIMEOUT = httpx.Timeout(30.0, connect=10.0)
UPLOAD_TIMEOUT = httpx.Timeout(300.0, connect=10.0)
VT_API = "https://www.virustotal.com/api/v3"
VT_SMALL_FILE_LIMIT = 32 * 1024 * 1024  # POST /files accepts up to 32 MB, larger needs /files/upload_url
MAX_DOCUMENT_BYTES = 6 * 1024 * 1024    # MongoDB documents stop at 16 MB, Redis results should stay small
MAX_INLINE_TEXT = 10000
DEX_TOTAL_BYTES = 512 * 1024 * 1024
MAINTENANCE_LOCK_TTL = 1800

_MD5 = re.compile(r"^[0-9a-fA-F]{32}$")


def _err(exc: BaseException) -> str:
    """Short error text for a result document. Redacted, no traceback, no key material."""
    return f"{type(exc).__name__}: {redact_text(str(exc))[:300]}"


# ---------------------------------------------------------------------------------------------
# YARA rules. Compiled once per process on first use, a compile failure is remembered and reported.
# ---------------------------------------------------------------------------------------------
_yara_rules = None
_yara_error = None
_yara_lock = threading.Lock()
_yara_loaded = False


def _yara_rules_path():
    here = os.path.dirname(os.path.abspath(__file__))
    for candidate in (os.environ.get("YARA_RULES_PATH"), "/app/rules/mobile.yar",
                      os.path.join(here, "..", "rules", "mobile.yar")):
        if candidate and os.path.isfile(candidate):
            return candidate
    return None


def _get_yara_rules():
    """Return compiled rules, or None. The reason is kept in _yara_error."""
    global _yara_rules, _yara_error, _yara_loaded
    with _yara_lock:
        if _yara_loaded:
            return _yara_rules
        _yara_loaded = True
        try:
            import yara
            path = _yara_rules_path()
            if path is None:
                logger.warning("yara_rules_missing")
                return None
            _yara_rules = yara.compile(filepath=path)
            logger.info("yara_rules_compiled")
        except Exception as exc:
            _yara_error = _err(exc)
            logger.error("yara_compile_failed", error=type(exc).__name__)
        return _yara_rules


# One thread pool for blocking work (external tools, hashing). Tools run in their own process
# groups, so a timeout kills the tool and its children, not just the thread.
_subprocess_executor = ThreadPoolExecutor(max_workers=2, thread_name_prefix="subprocess")


# ---------------------------------------------------------------------------------------------
# MongoDB
# ---------------------------------------------------------------------------------------------
_mongo = {"key": None, "client": None}
_mongo_lock = threading.Lock()


def get_mongo_db():
    """One MongoClient per process (the old code opened a new, never closed client on every call).

    The pid is part of the key, so a forked pool child opens its own connection. The caller should
    put timeouts in MONGO_URL, for example ?serverSelectionTimeoutMS=10000&socketTimeoutMS=60000.
    """
    key = (os.getpid(), settings.mongo_url, MongoClient)
    with _mongo_lock:
        if _mongo["key"] != key:
            _mongo["client"] = MongoClient(settings.mongo_url)
            _mongo["key"] = key
        return _mongo["client"][settings.mongo_db]


def save_result(job_id: str, result: dict):
    db = get_mongo_db()
    db.scans.update_one(
        {"job_id": job_id},
        {"$set": {**result, "updated_at": datetime.utcnow()}},
        upsert=True
    )


def save_started(job_id: str, file_id: str, filename: str, user_id: str = "default"):
    """Save initial 'started' state. A completed scan is never reset by a redelivered task."""
    db = get_mongo_db()
    db.scans.update_one(
        {"job_id": job_id},
        {"$set": {
            "job_id": job_id,
            "file_id": file_id,
            "user_id": user_id,
            "filename": filename,
            "status": "started",
            "created_at": datetime.utcnow(),
            "updated_at": datetime.utcnow()
        }},
        upsert=True
    )


def _completed_result(job_id: str):
    """The stored result when this job already finished, so a second run is a no-op."""
    doc = get_mongo_db().scans.find_one({"job_id": job_id, "status": "completed"}, {"result": 1})
    if isinstance(doc, dict) and isinstance(doc.get("result"), dict):
        return doc["result"]
    return None


def _save_failed(job_id: str, message: str):
    """Always try to leave a failed document, but never overwrite a completed one."""
    try:
        if _completed_result(job_id) is None:
            save_result(job_id, {"job_id": job_id, "status": "failed", "error": message})
    except Exception as exc:
        logger.error("save_failed_status_failed", job_id=job_id, error=type(exc).__name__)


def _is_transient(exc: BaseException) -> bool:
    """Only infrastructure hiccups are worth a retry. A bad file or a logic error will fail again."""
    from pymongo.errors import ConnectionFailure, NetworkTimeout
    transient = (ConnectionFailure, NetworkTimeout, ConnectionError, TimeoutError)
    with contextlib.suppress(ImportError):
        from redis.exceptions import ConnectionError as RedisConnectionError, TimeoutError as RedisTimeout
        transient += (RedisConnectionError, RedisTimeout)
    return isinstance(exc, transient)


def _backoff(retries: int) -> int:
    """60s, 120s, 240s ... capped at 10 minutes, with jitter so retries do not synchronise."""
    return min(60 * (2 ** retries), 600) + random.randint(0, 15)


@shared_task(bind=True, max_retries=3, acks_late=True, reject_on_worker_lost=True,
             soft_time_limit=SCAN_SOFT_TIME_LIMIT, time_limit=SCAN_HARD_TIME_LIMIT)
def scan_file_task(self, file_id: str, file_path: str, filename: str, content_type: str, user_id: str = "default"):
    job_id = self.request.id
    retrying = False
    try:
        file_path = ensure_under(file_path, settings.upload_dir)
        filename = sanitize_filename(filename)
        logger.info("scan_started", job_id=job_id, file_id=file_id)

        # acks_late means a task can run twice. A finished job returns its stored result.
        done = _completed_result(job_id)
        if done is not None:
            logger.info("scan_already_completed", job_id=job_id)
            return done

        # Save started state BEFORE running scans so crash = retryable
        save_started(job_id, file_id, filename, user_id)

        result = asyncio.run(_run_scans(file_id, file_path, filename, content_type, job_id))
        save_result(job_id, {"job_id": job_id, "status": "completed", "result": result})
        return result
    except SoftTimeLimitExceeded:
        logger.error("scan_soft_time_limit", job_id=job_id)
        _save_failed(job_id, "scan exceeded its time limit")
        raise
    except Retry:
        raise
    except Exception as exc:
        logger.error("scan_failed", job_id=job_id, error=type(exc).__name__)
        if _is_transient(exc) and self.request.retries < self.max_retries:
            try:
                self.retry(exc=exc, countdown=_backoff(self.request.retries))
            except Retry:
                retrying = True
                raise
        _save_failed(job_id, _err(exc))
        raise
    finally:
        # Delete the sample on success, on failure and on a timeout, but keep it while a retry is queued
        if not retrying:
            _cleanup_after_scan(file_id, job_id)


def _cleanup_after_scan(file_id: str, job_id: str):
    """Securely remove the sample and decompiler output once the scan is over."""
    if not settings.delete_after_scan:
        return
    try:
        retention.delete_sample(file_id)
        retention.purge_artifacts(file_id=job_id)
        logger.info("sample_deleted", file_id=file_id)
    except Exception as exc:
        logger.warning("sample_delete_failed", file_id=file_id, error=type(exc).__name__)


# ---------------------------------------------------------------------------------------------
# Maintenance tasks. They share one Redis lock so they never overlap and a double schedule is skipped.
# ---------------------------------------------------------------------------------------------
@contextlib.contextmanager
def _maintenance_lock(name: str):
    """Yield True when this run owns the lock. Without Redis it fails open, these jobs are idempotent."""
    client = token = None
    key = "silver-scan:maintenance"
    try:
        import redis
        client = redis.Redis.from_url(settings.redis_url, socket_timeout=5, socket_connect_timeout=5)
        token = f"{name}:{os.getpid()}:{random.random()}"
        if not client.set(key, token, nx=True, ex=MAINTENANCE_LOCK_TTL):
            yield False
            return
    except Exception as exc:
        logger.warning("maintenance_lock_unavailable", error=type(exc).__name__)
        client = None
    try:
        yield True
    finally:
        if client is not None:
            with contextlib.suppress(Exception):
                if client.get(key) == token.encode():
                    client.delete(key)


@shared_task(name="app.tasks.refresh_mvt_iocs", soft_time_limit=700, time_limit=780)
def refresh_mvt_iocs_task():
    """Download the latest public MVT indicators into the worker."""
    with _maintenance_lock("refresh_mvt_iocs") as owned:
        if not owned:
            return {"skipped": "another maintenance task is running"}
        try:
            result = safe_io.run_limited(["mvt-android", "download-iocs"], timeout=600, max_output=64 * 1024)
        except OSError as exc:
            logger.warning("mvt_iocs_refresh_failed", error=type(exc).__name__)
            return {"returncode": -1, "error": type(exc).__name__}
        logger.info("mvt_iocs_refreshed", returncode=result.returncode, timed_out=result.timed_out)
        return {"returncode": result.returncode}


STALE_SCAN_MESSAGE = ("The scan was interrupted before it finished, for example by a Docker restart. "
                      "Upload the file again.")


def mark_stale_scans(db=None, now=None) -> int:
    """Mark scans that are still started long after the hard time limit as failed.

    A scan cannot run longer than SCAN_HARD_TIME_LIMIT, so a started scan older than that plus
    10 minutes belongs to a worker that stopped, for example when Docker restarted. Without this
    it would show as started until the broker redelivers it. A redelivered task still runs and
    then writes its real result, because only completed scans are protected from overwrites.
    """
    from datetime import timedelta
    db = db if db is not None else get_mongo_db()
    now = now or datetime.utcnow()
    cutoff = now - timedelta(seconds=SCAN_HARD_TIME_LIMIT + 600)
    query = {"status": "started", "updated_at": {"$lt": cutoff}}
    stale = list(db.scans.find(query, {"job_id": 1, "file_id": 1}).limit(500))
    if not stale:
        return 0
    result = db.scans.update_many(
        {**query, "job_id": {"$in": [d.get("job_id") for d in stale]}},
        {"$set": {"status": "failed", "error": STALE_SCAN_MESSAGE, "updated_at": now}},
    )
    count = getattr(result, "modified_count", 0) or 0
    # An interrupted scan never reached its own cleanup, so the sample would stay on disk
    for doc in stale:
        if isinstance(doc.get("file_id"), str) and isinstance(doc.get("job_id"), str):
            _cleanup_after_scan(doc["file_id"], doc["job_id"])
    logger.warning("stale_scans_marked_failed", count=count)
    return count


@shared_task(name="app.tasks.recover_stale_scans", soft_time_limit=120, time_limit=180)
def recover_stale_scans_task():
    """Periodic job that clears scans left behind by a stopped worker."""
    try:
        return {"marked_failed": mark_stale_scans()}
    except Exception as exc:
        logger.warning("stale_scan_check_failed", error=type(exc).__name__)
        return {"error": type(exc).__name__}


@shared_task(name="app.tasks.purge_expired", soft_time_limit=1500, time_limit=1700)
def purge_expired_task():
    """Periodic retention job, see docs/privacy.md."""
    with _maintenance_lock("purge_expired") as owned:
        if not owned:
            return {"skipped": "another maintenance task is running"}
        return run_retention()


def run_retention() -> dict:
    """Delete expired files, scan records and audit entries. Safe to call by hand."""
    from datetime import timedelta
    summary = {"files": retention.purge_expired_files(), "scans": 0, "audit": 0}
    try:
        db = get_mongo_db()
        if settings.scan_retention_days > 0:
            cutoff = datetime.utcnow() - timedelta(days=settings.scan_retention_days)
            summary["scans"] = db.scans.delete_many({"created_at": {"$lt": cutoff}}).deleted_count
        if settings.audit_retention_days > 0:
            cutoff = datetime.utcnow() - timedelta(days=settings.audit_retention_days)
            summary["audit"] = db.audit_logs.delete_many({"timestamp": {"$lt": cutoff}}).deleted_count
    except Exception as exc:
        logger.warning("retention_db_failed", error=type(exc).__name__)
    logger.info("retention_done", **summary)
    return summary


# ---------------------------------------------------------------------------------------------
# Scan pipeline
# ---------------------------------------------------------------------------------------------
async def _step(name: str, coro, timeout: float):
    """Run one scanner step. A failure or timeout becomes a structured error, never a crash."""
    try:
        result = await asyncio.wait_for(coro, timeout)
        return result if isinstance(result, dict) else {"error": f"{name} returned an unexpected result"}
    except SoftTimeLimitExceeded:
        raise
    except asyncio.TimeoutError:
        logger.warning("scan_step_timeout", step=name)
        return {"error": f"{name} timed out after {int(timeout)}s", "timeout": True}
    except Exception as exc:
        logger.warning("scan_step_failed", step=name, error=type(exc).__name__)
        return {"error": _err(exc)}


def _prepare_apk(file_path: str, work_dir: str):
    """Validate the archive and pull out its DEX files. Returns (error or None, dex paths)."""
    try:
        return None, safe_io.extract_dex_files(file_path, work_dir, max_files=GHIDRA_MAX_DEX)
    except safe_io.UnsafeArchive as exc:
        return f"unsafe archive: {exc}", []
    except zipfile.BadZipFile:
        return "corrupt or invalid zip archive", []
    except (OSError, RuntimeError, NotImplementedError) as exc:
        return f"archive could not be read: {type(exc).__name__}", []


async def _run_scans(file_id: str, file_path: str, filename: str, content_type: str, job_id: str):
    loop = asyncio.get_running_loop()
    results = {
        "file_id": file_id,
        "filename": filename,
        "content_type": content_type,
        "sha256": await loop.run_in_executor(_subprocess_executor, _sha256, file_path),
        "size": os.path.getsize(file_path),
        "scans": {}
    }
    scans = results["scans"]
    is_apk = file_path.lower().endswith(".apk") or filename.lower().endswith(".apk")

    # One private working directory per job. It is removed even when a step blows up.
    # The name starts with ghidra_ and holds the job id, so the retention purge also finds leftovers.
    with safe_io.private_workdir(f"ghidra_{job_id}", settings.artifact_dir) as work_dir:
        archive_error, dex_files = None, []
        if is_apk:
            archive_error, dex_files = await loop.run_in_executor(
                _subprocess_executor, _prepare_apk, file_path, work_dir)

        scans["static"] = await _step("static", _static_analysis(file_path, filename, job_id, archive_error),
                                      STEP_TIMEOUTS["static"])
        scans["mvt"] = await _step("mvt", _mvt_scan(file_path, archive_error), STEP_TIMEOUTS["mvt"])
        scans["yara"] = await _step("yara", _yara_scan(file_path, dex_files), STEP_TIMEOUTS["yara"])
        scans["virustotal"] = await _step("virustotal", _virustotal_scan(file_path), STEP_TIMEOUTS["virustotal"])
        scans["mobsf"] = await _step("mobsf", _mobsf_scan(file_path), STEP_TIMEOUTS["mobsf"])
        scans["ghidra"] = await _step(
            "ghidra", _ghidra_scan(file_path, job_id, work_dir, dex_files, archive_error), STEP_TIMEOUTS["ghidra"])

    results["risk_score"] = _calculate_risk(scans)
    results["completed_at"] = datetime.utcnow().isoformat()

    # Enrich with Living Threat Intelligence
    try:
        results = await asyncio.wait_for(enrich_scan_with_threat_intel(results), STEP_TIMEOUTS["intel"])
    except SoftTimeLimitExceeded:
        raise
    except Exception as e:
        logger.warning("threat_intel_enrichment_failed", error=type(e).__name__)

    return _fit_document(results)


def _shrink(value: dict, original: int) -> dict:
    """Keep the scalar fields of a very large scan entry. Field names stay the same."""
    kept = {}
    for key, item in value.items():
        if isinstance(item, (bool, int, float)) or item is None:
            kept[key] = item
        elif isinstance(item, str):
            kept[key] = item[:500]
    kept["truncated"] = True
    kept["original_bytes"] = original
    return kept


def _fit_document(results: dict, limit: int = MAX_DOCUMENT_BYTES) -> dict:
    """Make the result fit in one MongoDB document and a Redis value, biggest scan entries first."""
    def size(obj):
        return len(json.dumps(obj, default=str))

    try:
        if size(results) <= limit:
            return results
        scans = results.get("scans") if isinstance(results.get("scans"), dict) else {}
        for name in sorted(scans, key=lambda n: size(scans[n]), reverse=True):
            if isinstance(scans[name], dict):
                scans[name] = _shrink(scans[name], size(scans[name]))
                if size(results) <= limit:
                    return results
        results.pop("threat_intelligence", None)
    except (TypeError, ValueError):
        pass
    return results


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _run_subprocess(cmd, **kwargs):
    """Run a tool in the thread pool. No shell, own process group, timeout, capped output."""
    loop = asyncio.get_running_loop()
    kwargs.setdefault("env", safe_io.tool_env())
    return loop.run_in_executor(_subprocess_executor, lambda: safe_io.run_limited(cmd, **kwargs))


def _tool_failure(result, tool: str) -> str:
    if getattr(result, "timed_out", False):
        return f"{tool} timed out"
    if getattr(result, "killed_reason", None) == "disk_limit":
        return f"{tool} stopped, output too large"
    return (result.stderr or "")[:2000] or f"{tool} failed"


async def _static_analysis(file_path: str, filename: str, job_id: str = "job", archive_error=None):
    if not filename.lower().endswith(".apk"):
        return {"skipped": "not an apk"}
    if archive_error:
        return {"success": False, "error": archive_error}
    try:
        with safe_io.private_workdir(f"apktool_{job_id}", settings.artifact_dir) as work:
            result = await _run_subprocess(
                ["apktool", "d", "-f", "-o", os.path.join(work, "out"), file_path],
                timeout=TOOL_TIMEOUT, cwd=work, watch_dir=work)
        base_result = {"success": result.returncode == 0, "output": result.stdout[:5000]}
        if result.returncode != 0:
            base_result["error"] = _tool_failure(result, "apktool")

        if result.returncode == 0:
            flutter_info = await _flutter_analysis(file_path)
            base_result["flutter"] = flutter_info

        jadx_result = await _jadx_analysis(file_path, job_id)
        base_result["jadx"] = jadx_result

        return base_result
    except Exception as e:
        return {"error": _err(e)}


async def _jadx_analysis(file_path: str, job_id: str = "job"):
    keep = not settings.delete_after_scan
    output_dir = None
    try:
        output_dir = tempfile.mkdtemp(prefix=f"jadx_{job_id}_", dir=settings.artifact_dir)
        result = await _run_subprocess(
            ["jadx", "-d", output_dir, "-j", "2", "--no-res", "--no-debug-info", file_path],
            timeout=TOOL_TIMEOUT, cwd=output_dir, watch_dir=output_dir)
        # JADX returns a nonzero exit code even on partial success
        # Check if output directory was created with decompiled sources
        sources_dir = os.path.join(output_dir, "sources")
        java_files = 0
        if os.path.isdir(sources_dir):
            for root, _dirs, files in os.walk(sources_dir):
                java_files += sum(1 for f in files if f.endswith(".java"))
        if java_files > 0:
            return {"success": True, "output_dir": output_dir if keep else None,
                    "output_retained": keep, "classes_decompiled": java_files}
        return {"error": _tool_failure(result, "jadx")}
    except Exception as e:
        return {"error": _err(e)}
    finally:
        if output_dir and not keep:
            shutil.rmtree(output_dir, ignore_errors=True)


async def _flutter_analysis(file_path: str):
    """Detect Flutter from entry names only. The archive is never unpacked to disk."""
    try:
        flutter_info = {"detected": False, "dart_snapshot": None, "assets": [], "libflutter": None}
        loop = asyncio.get_running_loop()
        file_list = await loop.run_in_executor(_subprocess_executor, safe_io.list_apk_names, file_path)

        flutter_info["detected"] = any(
            "flutter" in f.lower() or "dart" in f.lower()
            for f in file_list
        )

        if flutter_info["detected"]:
            for f in file_list:
                if f.endswith(".so") and ("flutter" in f or "dart" in f):
                    flutter_info["libflutter"] = f
                elif f.endswith("kernel_blob.bin") or f.endswith("app.dill") or f.endswith("app.so"):
                    flutter_info["dart_snapshot"] = f
                elif (f.startswith("assets/") or f.startswith("flutter_assets/")) and len(flutter_info["assets"]) < 200:
                    flutter_info["assets"].append(f)

        return flutter_info
    except Exception as e:
        return {"error": _err(e)}

def _file_hashes(file_path: str) -> dict:
    hashes = {name: hashlib.new(name) for name in ("md5", "sha1", "sha256")}
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            for h in hashes.values():
                h.update(chunk)
    return {name: h.hexdigest() for name, h in hashes.items()}


_androguard_quiet = False


def _quiet_androguard():
    """androguard logs every parsing step at DEBUG, which floods the worker log. Keep errors only."""
    global _androguard_quiet
    if _androguard_quiet:
        return
    with contextlib.suppress(Exception):
        from androguard.util import set_log
        set_log("ERROR")
    _androguard_quiet = True


def _apk_identity(file_path: str) -> dict:
    """File hashes, package name and signing certificate hashes of an APK."""
    identity = _file_hashes(file_path)
    identity["package"], identity["certificates"] = None, []
    try:
        from androguard.core.apk import APK
        _quiet_androguard()
        apk = APK(file_path)
        identity["package"] = apk.get_package()
        for cert in apk.get_certificates_der_v3() or apk.get_certificates_der_v2() or []:
            identity["certificates"].append(hashlib.sha256(cert).hexdigest())
        for cert in apk.get_certificates():
            identity["certificates"].append(hashlib.sha256(cert.dump()).hexdigest())
    except Exception as e:
        logger.warning("mvt_apk_identity_failed", error=type(e).__name__)
    identity["certificates"] = sorted(set(identity["certificates"]))
    return identity


# MVT parses every STIX2 file on each Indicators.load_indicators_files call, which takes seconds for
# the public lists. The parsed set is kept per process and rebuilt when a file is added, removed or
# changed (mvt-android download-iocs rewrites them), so a daily refresh is picked up without a restart.
_mvt_cache = {"sig": None, "indicators": None}
_mvt_lock = threading.Lock()


def _mvt_signature(mvt_indicators) -> tuple:
    stix2 = mvt_indicators.settings.STIX2 or ""
    paths = []
    folder = mvt_indicators.MVT_INDICATORS_FOLDER
    if os.path.isdir(folder):
        paths += [os.path.join(folder, n) for n in os.listdir(folder) if n.lower().endswith(".stix2")]
    for p in stix2.split(":"):
        if os.path.isfile(p):
            paths.append(p)
        elif os.path.isdir(p):
            paths += glob.glob(os.path.join(p, "**", "*.stix2"), recursive=True)
    sig = [stix2]
    for p in sorted(set(paths)):
        try:
            st = os.stat(p)
            sig.append((p, st.st_mtime_ns, st.st_size))
        except OSError:
            continue
    return tuple(sig)


def _load_mvt_indicators():
    from mvt.common import indicators as mvt_indicators
    sig = _mvt_signature(mvt_indicators)
    with _mvt_lock:
        if _mvt_cache["indicators"] is not None and _mvt_cache["sig"] == sig:
            return _mvt_cache["indicators"]
        indicators = mvt_indicators.Indicators()
        indicators.load_indicators_files([], load_default=True)
        _mvt_cache["sig"], _mvt_cache["indicators"] = sig, indicators
        return indicators


async def _mvt_scan(file_path: str, archive_error=None):
    """Match the APK against the public MVT spyware indicators.

    The indicators are STIX2 files that the worker image downloads with mvt-android download-iocs.
    An APK matches on its file hash, its package name, or its signing certificate.
    """
    try:
        loop = asyncio.get_running_loop()
        indicators = await loop.run_in_executor(_subprocess_executor, _load_mvt_indicators)
        if not indicators.total_ioc_count:
            return {"skipped": "no MVT indicators downloaded, run mvt-android download-iocs in the worker"}

        if not file_path.lower().endswith(".apk"):
            return {"skipped": "MVT checks APK files only"}

        if archive_error:
            # Do not hand a hostile archive to androguard. The file hashes still work.
            identity = await loop.run_in_executor(_subprocess_executor, _file_hashes, file_path)
            identity["package"], identity["certificates"] = None, []
        else:
            identity = await loop.run_in_executor(_subprocess_executor, _apk_identity, file_path)
        matches = []
        checks = [indicators.check_file_hash(identity[h]) for h in ("sha256", "sha1", "md5")]
        if identity["package"]:
            checks.append(indicators.check_app_id(identity["package"]))
        checks += [indicators.check_app_certificate_hash(c) for c in identity["certificates"]]
        for match in checks:
            if match:
                matches.append({"type": match.ioc.type, "indicator": match.ioc.name, "source": match.ioc.stix2_file_name,
                                "description": match.message})
        result = {"iocs_found": len(matches), "iocs": matches, "indicators_loaded": indicators.total_ioc_count,
                  "package": identity["package"]}
        if archive_error:
            result["warning"] = archive_error
        return result
    except Exception as e:
        return {"error": _err(e)}


async def _yara_scan(file_path: str, extra_files=()):
    """Match the YARA rules against the upload and the DEX files taken out of it.

    DEX files are stored uncompressed inside the APK, so their strings are visible here, while the
    deflated entries of the APK itself hide most of them from a raw scan.
    """
    try:
        rules = _get_yara_rules()
        if rules is None:
            return {"error": _yara_error} if _yara_error else {"skipped": "no yara rules"}
        import yara

        def run():
            found = {}
            deadline = time.monotonic() + YARA_TIMEOUT * 2
            for target in [file_path, *extra_files]:
                budget = int(deadline - time.monotonic())
                if budget < 1:
                    raise yara.TimeoutError("yara time budget used up")
                for m in rules.match(target, timeout=min(YARA_TIMEOUT, budget)):
                    found.setdefault(m.rule, list(m.tags))
            return found

        found = await asyncio.get_running_loop().run_in_executor(_subprocess_executor, run)
        return {"matches": [{"rule": rule, "tags": tags} for rule, tags in found.items()]}
    except Exception as e:
        if type(e).__name__ == "TimeoutError":
            return {"error": "yara scan timed out", "timeout": True}
        return {"error": _err(e)}


# ---------------------------------------------------------------------------------------------
# VirusTotal. API v3 over httpx. The key goes in the x-apikey header only and is never logged.
# ---------------------------------------------------------------------------------------------
def _retry_after(resp, default: float = 60.0) -> float:
    try:
        return max(1.0, min(float(resp.headers.get("Retry-After", default)), 120.0))
    except (TypeError, ValueError):
        return default


async def _vt_call(client, method: str, url: str, open_file=None, **kwargs):
    """One VirusTotal request with up to two waits on HTTP 429. The public API allows 4 requests a minute."""
    headers = {"x-apikey": settings.vt_api_key}
    resp = None
    for attempt in range(3):
        if open_file:
            with open(open_file, "rb") as fh:
                resp = await client.request(method, url, headers=headers, files={"file": ("sample.apk", fh)},
                                            timeout=UPLOAD_TIMEOUT, **kwargs)
        else:
            resp = await client.request(method, url, headers=headers, **kwargs)
        if resp.status_code != 429 or attempt == 2:
            return resp
        await asyncio.sleep(_retry_after(resp))
    return resp


def _vt_error(resp) -> dict:
    if resp.status_code == 429:
        return {"error": "virustotal rate limit reached", "status_code": 429}
    if resp.status_code in (401, 403):
        return {"error": "virustotal rejected the API key or the request", "status_code": resp.status_code}
    return {"error": "virustotal request failed", "status_code": resp.status_code}


def _vt_stats(attributes, key: str) -> dict:
    stats = attributes.get(key) if isinstance(attributes, dict) else None
    return stats if isinstance(stats, dict) else {}


async def _virustotal_scan(file_path: str):
    if not settings.vt_api_key:
        return {"skipped": "no api key"}
    if settings.share_samples_externally:
        return await _virustotal_upload(file_path)
    if hash_lookup_allowed():
        return await _virustotal_hash_lookup(file_path)
    return {"skipped": "external sharing disabled, see docs/privacy.md"}


async def _virustotal_hash_lookup(file_path: str):
    """Ask VirusTotal about the SHA 256 only. The file content never leaves this machine."""
    if not hash_lookup_allowed():
        return {"skipped": "hash lookups disabled, see docs/privacy.md"}
    try:
        digest = await asyncio.get_running_loop().run_in_executor(_subprocess_executor, _sha256, file_path)
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=False) as client:
            resp = await _vt_call(client, "GET", f"{VT_API}/files/{digest}")
        if resp.status_code == 404:
            return {"status": "not_found", "lookup": "hash"}
        if resp.status_code != 200:
            return _vt_error(resp)
        attributes = resp.json().get("data", {}).get("attributes", {})
        stats = _vt_stats(attributes, "last_analysis_stats")
        return {"status": "completed", "lookup": "hash", "malicious": stats.get("malicious", 0), "stats": stats}
    except Exception as e:
        return {"error": _err(e)}


async def _virustotal_upload(file_path: str):
    """Upload the sample. Only runs when SHARE_SAMPLES_EXTERNALLY is on, VirusTotal shares uploads with its community."""
    if not settings.share_samples_externally:
        return {"skipped": "external sharing disabled, see docs/privacy.md"}
    try:
        async with httpx.AsyncClient(timeout=HTTP_TIMEOUT, follow_redirects=False) as client:
            url = f"{VT_API}/files"
            if os.path.getsize(file_path) > VT_SMALL_FILE_LIMIT:
                resp = await _vt_call(client, "GET", f"{VT_API}/files/upload_url")
                if resp.status_code != 200:
                    return _vt_error(resp)
                url = resp.json().get("data")
                if not isinstance(url, str) or not url.startswith("https://"):
                    return {"error": "virustotal returned no upload url"}
            resp = await _vt_call(client, "POST", url, open_file=file_path)
            if resp.status_code != 200:
                return _vt_error(resp)
            analysis_id = resp.json()["data"]["id"]

            # Poll for the analysis (max 5 minutes). Start slowly, the public API allows 4 requests a minute.
            max_wait, poll_interval = 300, 20.0
            start_time = time.monotonic()
            while time.monotonic() - start_time < max_wait:
                await asyncio.sleep(poll_interval)
                poll_interval = min(poll_interval * 1.5, 60.0)
                analysis = await _vt_call(client, "GET", f"{VT_API}/analyses/{analysis_id}")
                if analysis.status_code != 200:
                    return {**_vt_error(analysis), "analysis_id": analysis_id}
                attributes = analysis.json().get("data", {}).get("attributes", {})
                if attributes.get("status") == "completed":
                    stats = _vt_stats(attributes, "stats")
                    return {
                        "analysis_id": analysis_id,
                        "status": "completed",
                        "malicious": stats.get("malicious", 0),
                        "stats": stats
                    }
            return {"analysis_id": analysis_id, "status": "timeout"}
    except Exception as e:
        return {"error": _err(e)}


# ---------------------------------------------------------------------------------------------
# MobSF. The key goes in a request header and is never logged.
# ---------------------------------------------------------------------------------------------
async def _mobsf_call(client, method: str, path: str, open_file=None, **kwargs):
    """MobSF request that waits and retries twice on HTTP 429."""
    headers = {"X-Mobsf-Api-Key": settings.mobsf_api_key}
    base = settings.mobsf_url.rstrip("/")
    resp = None
    for attempt in range(3):
        if open_file:
            with open(open_file, "rb") as fh:
                resp = await client.request(method, f"{base}{path}", headers=headers,
                                            files={"file": (os.path.basename(open_file), fh)}, **kwargs)
        else:
            resp = await client.request(method, f"{base}{path}", headers=headers, **kwargs)
        if resp.status_code != 429 or attempt == 2:
            return resp
        await asyncio.sleep(_retry_after(resp, 30.0))
    return resp


async def _mobsf_scan(file_path: str):
    if not settings.mobsf_api_key:
        return {"skipped": "no mobsf api key"}
    if not sample_upload_allowed(settings.mobsf_url):
        return {"skipped": "remote MobSF needs SHARE_SAMPLES_EXTERNALLY, see docs/privacy.md"}
    scan_hash = None
    try:
        timeout = httpx.Timeout(300.0, connect=10.0)
        async with httpx.AsyncClient(timeout=timeout, follow_redirects=False) as client:
            try:
                # The upload name is the generated file id, never the name the client sent
                upload = await _mobsf_call(client, "POST", "/api/v1/upload", open_file=file_path)
                if upload.status_code != 200:
                    return {"error": "upload failed", "status": upload.status_code}
                scan_hash = upload.json().get("hash")
                if not isinstance(scan_hash, str) or not _MD5.match(scan_hash):
                    return {"error": "upload returned no valid hash"}

                scan = await _mobsf_call(client, "POST", "/api/v1/scan", data={"hash": scan_hash},
                                         timeout=httpx.Timeout(900.0, connect=10.0))
                if scan.status_code != 200:
                    return {"error": "scan failed", "status": scan.status_code}

                # Poll for report with exponential backoff (max 10 minutes)
                max_wait = 600  # 10 minutes
                poll_interval = 10  # start at 10 seconds
                max_interval = 60   # cap at 60 seconds
                start_time = time.monotonic()

                while time.monotonic() - start_time < max_wait:
                    report = await _mobsf_call(client, "POST", "/api/v1/report_json", data={"hash": scan_hash})
                    if report.status_code == 200:
                        data = report.json()
                        return data if isinstance(data, dict) else {"error": "unexpected report format"}
                    elif report.status_code == 202:
                        # Scan still in progress
                        await asyncio.sleep(poll_interval)
                        poll_interval = min(poll_interval * 1.5, max_interval)
                    else:
                        return {"error": "report failed", "status": report.status_code}

                return {"error": "report timeout", "scan_hash": scan_hash}
            finally:
                if scan_hash and settings.delete_after_scan:
                    # Do not leave the sample in MobSF's own storage
                    with contextlib.suppress(Exception):
                        await _mobsf_call(client, "POST", "/api/v1/delete_scan", data={"hash": scan_hash})
    except Exception as e:
        return {"error": _err(e)}


# ---------------------------------------------------------------------------------------------
# Ghidra
# ---------------------------------------------------------------------------------------------
def _ghidra_cmd(project_dir: str, target: str, output_file: str) -> list:
    return [
        "bash", "/opt/ghidra/support/analyzeHeadless-fixed",
        project_dir, "analyze",
        "-import", target,
        "-scriptPath", "/app/ghidra_scripts",
        "-postScript", "ExtractInfo.java", output_file,
        "-analysisTimeoutPerFile", str(GHIDRA_ANALYSIS_TIMEOUT),
        "-deleteProject",
    ]


def _read_text(path: str, limit: int) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        return f.read(limit)


async def _ghidra_scan(file_path: str, job_id: str, work_dir=None, dex_files=None, archive_error=None):
    """Run Ghidra headless. Per DEX the output goes to its own file inside the job work directory."""
    try:
        if work_dir is None:
            with safe_io.private_workdir(f"ghidra_{job_id}", settings.artifact_dir) as own_dir:
                dex = []
                err = None
                if file_path.lower().endswith(".apk"):
                    err, dex = await asyncio.get_running_loop().run_in_executor(
                        _subprocess_executor, _prepare_apk, file_path, own_dir)
                return await _ghidra_scan(file_path, job_id, own_dir, dex, err)

        if file_path.lower().endswith(".apk"):
            if archive_error:
                return {"error": archive_error}
            if not dex_files:
                return {"skipped": "no dex files in apk"}

            logger.info("ghidra_dex_found", job_id=job_id, count=len(dex_files))
            results = []
            analyzed = dex_files[:GHIDRA_MAX_DEX]
            for index, dex_file in enumerate(analyzed):
                project_dir = os.path.join(work_dir, f"project_{index}")
                os.makedirs(project_dir, mode=0o700, exist_ok=True)
                output_file = os.path.join(work_dir, f"out_{index}.txt")
                result = await _run_subprocess(_ghidra_cmd(project_dir, dex_file, output_file),
                                               timeout=TOOL_TIMEOUT, cwd=work_dir, watch_dir=work_dir)
                logger.info("ghidra_dex_done", job_id=job_id, returncode=result.returncode)
                if os.path.exists(output_file):
                    results.append(_read_text(output_file, 5000))
                else:
                    results.append({"error": _tool_failure(result, "ghidra")})

            return {"dex_analyzed": len(analyzed), "dex_found": len(dex_files), "results": results}

        project_dir = os.path.join(work_dir, "project")
        os.makedirs(project_dir, mode=0o700, exist_ok=True)
        output_file = os.path.join(work_dir, "out.txt")
        result = await _run_subprocess(_ghidra_cmd(project_dir, file_path, output_file),
                                       timeout=TOOL_TIMEOUT * 2, cwd=work_dir, watch_dir=work_dir)
        if os.path.exists(output_file):
            return {"output": _read_text(output_file, MAX_INLINE_TEXT)}
        return {"error": _tool_failure(result, "ghidra")}
    except Exception as e:
        return {"error": _err(e)}


def ghidra_text(ghidra) -> str:
    """All text Ghidra produced. Single files store it in output, APKs store one entry per DEX file in results."""
    if not isinstance(ghidra, dict) or "error" in ghidra:
        return ""
    output = ghidra.get("output")
    parts = [output if isinstance(output, str) else ""]
    results = ghidra.get("results")
    parts += [r for r in results if isinstance(r, str)] if isinstance(results, list) else []
    return "\n".join(parts)


def _number(value):
    """A finite int or float, otherwise None. Booleans, strings, NaN and infinity are rejected."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value if math.isfinite(value) else None


def _calculate_risk(scans) -> int:
    """Risk score from 0 to 100. Tolerates missing keys, wrong types, None and absurd numbers."""
    if not isinstance(scans, dict):
        return 0

    def part(name):
        value = scans.get(name)
        return value if isinstance(value, dict) else {}

    score = 0
    iocs = _number(part("mvt").get("iocs_found"))
    if iocs is not None and iocs > 0:
        score += 40
    matches = part("yara").get("matches")
    if isinstance(matches, (list, tuple)) and matches:
        score += 30
    vt = part("virustotal")
    if vt.get("status") == "completed":
        malicious = _number(vt.get("malicious"))
        if malicious is not None and malicious > 5:
            score += 30
        elif malicious is not None and malicious > 0:
            score += 15
    elif vt.get("status") == "submitted":
        score += 5  # submitted but not yet completed
    if part("static").get("success") is True:
        score += 5
    security_score = _number(part("mobsf").get("security_score"))
    if security_score is not None:
        if security_score < 50:
            score += 25
        elif security_score < 75:
            score += 10
    if "suspicious" in ghidra_text(scans.get("ghidra")).lower():
        score += 15
    return max(0, min(score, 100))


# GDPR Privacy API helper functions
async def get_user_scans(user_id: str):
    """Get all scans for a user"""
    db = get_mongo_db()
    cursor = db.scans.find({"user_id": user_id}).sort("created_at", -1)
    scans = []
    for doc in cursor:
        doc["_id"] = str(doc["_id"])
        scans.append(doc)
    return scans

async def get_scan_count(user_id: str):
    """Get scan count for a user"""
    db = get_mongo_db()
    return db.scans.count_documents({"user_id": user_id})

async def delete_user_scans(user_id: str):
    """Delete all scans for a user"""
    db = get_mongo_db()
    result = db.scans.delete_many({"user_id": user_id})
    return result.deleted_count
