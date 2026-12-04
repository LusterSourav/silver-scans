"""Unified dashboard, one page and one aggregation API for every service.

The UI router serves the static single page. It carries no data, no secrets and no auth.
The JSON router lives under the dashboard API prefix and requires the API key header.

Each upstream (Redis, Mongo, MobSF, Living Intel, MISP) is probed with a short
timeout. Failures are reported as data and never raised, so one broken service
cannot blank the whole page.
"""
import os
import re
from urllib.parse import urlparse
import asyncio
import time
from pathlib import Path
from typing import Any, Awaitable, Callable, Dict, List, Optional

import httpx
import structlog
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, Response

from app.auth import Principal, not_found, verify_api_key
from app.config import settings

logger = structlog.get_logger()

# The web UI folder sits next to the app package, at the repo root locally and at /app/ui in the image
UI_DIR = Path(os.getenv("UI_DIR") or Path(__file__).resolve().parent.parent / "ui")
PROBE_TIMEOUT = 3.0

router = APIRouter(
    prefix="/api/dashboard",
    tags=["dashboard"],
    dependencies=[Depends(verify_api_key)],
)
ui_router = APIRouter(include_in_schema=False)

# Job ids come from Celery (uuid4). A wider charset is accepted for older records,
# anything else is answered with 404 before it reaches a query.
JOB_ID_PATTERN = re.compile(r"[A-Za-z0-9_.-]{1,64}")
MAX_SKIP = 10000  # deep pagination makes Mongo walk and discard every skipped row

# Scan modules written by the worker scan task, shown as columns in the UI.
SCAN_MODULES = ["static", "mvt", "yara", "virustotal", "mobsf", "ghidra"]


# Mongo access, overridable in tests through FastAPI dependency overrides
_mongo_client = None


def get_db():
    """Return the scans database. Client is cached; short selection timeout."""
    global _mongo_client
    from pymongo import MongoClient

    if _mongo_client is None:
        _mongo_client = MongoClient(
            settings.mongo_url, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000, socketTimeoutMS=10000,
        )
    return _mongo_client[settings.mongo_db]


# Service probes
async def _timed(name: str, label: str, coro: Awaitable[Dict[str, Any]]) -> Dict[str, Any]:
    """Run a probe and normalise its result to a dict of name, label, status, latency and detail."""
    started = time.perf_counter()
    try:
        detail = await asyncio.wait_for(coro, timeout=PROBE_TIMEOUT + 2)
        status = detail.pop("status", "up")
    except Exception as exc:  # probe failures are reported as data
        status, detail = "down", {"error": _short_error(exc)}
    return {
        "name": name,
        "label": label,
        "status": status,
        "latency_ms": round((time.perf_counter() - started) * 1000),
        "detail": detail,
    }


def _short_error(exc: Exception) -> str:
    text = str(exc) or exc.__class__.__name__
    return f"{exc.__class__.__name__}: {text}"[:200]


async def _probe_api() -> Dict[str, Any]:
    return {"note": "this process"}


async def _probe_redis() -> Dict[str, Any]:
    import redis.asyncio as aioredis

    client = aioredis.from_url(settings.redis_url, socket_connect_timeout=PROBE_TIMEOUT)
    try:
        await client.ping()
    finally:
        await client.aclose()
    return {}


async def _probe_mongo(db) -> Dict[str, Any]:
    await asyncio.to_thread(db.command, "ping")
    return {}


async def _probe_http(
    url: str, *, ok_below: int = 500, verify: bool = True, path: str = ""
) -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=PROBE_TIMEOUT, verify=verify, follow_redirects=False) as c:
        resp = await c.get(url.rstrip("/") + path)
    if resp.status_code >= ok_below:
        return {"status": "down", "error": f"HTTP {resp.status_code}"}
    return {"http_status": resp.status_code}


def _intel_headers() -> Dict[str, str]:
    key = settings.living_intel_api_key
    return {"X-API-Key": key} if key else {}


def _misp_verify() -> Any:
    """TLS verify setting for MISP. Matches living_intel/enrichment.py.

    A CA bundle path from MISP_CA_CERT turns verification on. Without it,
    verification is skipped only for the internal hosts misp, localhost and
    127.0.0.1, because MISP ships a self signed certificate on the compose
    network. Any other host is verified with the system trust store.
    """
    if settings.misp_ca_cert:
        return settings.misp_ca_cert
    host = urlparse(settings.misp_url or "").hostname or ""
    return host not in ("misp", "localhost", "127.0.0.1")


async def _probe_living_intel() -> Dict[str, Any]:
    async with httpx.AsyncClient(timeout=PROBE_TIMEOUT, headers=_intel_headers()) as c:
        resp = await c.get(settings.living_intel_url.rstrip("/") + "/api/v1/health")
    resp.raise_for_status()
    data = resp.json()
    out: Dict[str, Any] = {k: data.get(k) for k in ("database", "redis", "feeds", "live_feeds", "plugins", "uptime_seconds")}
    if data.get("status") != "healthy":
        out["status"] = "down"
    elif data.get("database") != "connected" or data.get("redis") != "connected":
        out["status"] = "degraded"
    return out


async def collect_services(db) -> List[Dict[str, Any]]:
    probes = [
        _timed("api", "Scanner API", _probe_api()),
        _timed("redis", "Redis (queue)", _probe_redis()),
        _timed("mongo", "MongoDB (scan results)", _probe_mongo(db)),
        _timed("mobsf", "MobSF", _probe_http(settings.mobsf_url)),
        _timed("living-intel", "Living Intel", _probe_living_intel()),
    ]
    if settings.misp_url:
        # The unauthenticated login page proves MISP is serving without sharing its key.
        probes.append(
            _timed("misp", "MISP", _probe_http(settings.misp_url, verify=_misp_verify(), path="/users/login"))
        )
    return list(await asyncio.gather(*probes))


# Living Intel passthrough
INTEL_ENDPOINTS = {
    "health": "/api/v1/health",
    "stats": "/api/v1/threat-intel/stats",
    "feeds": "/api/v1/feeds",
    "live_feeds": "/api/v1/live-feeds",
    "plugins": "/api/v1/enrich/plugins",
}
PLUGINS_FALLBACK = "/api/v1/plugins"


async def _intel_get(client: httpx.AsyncClient, path: str) -> Dict[str, Any]:
    try:
        resp = await client.get(settings.living_intel_url.rstrip("/") + path)
        resp.raise_for_status()
        return {"ok": True, "data": resp.json()}
    except Exception as exc:
        return {"ok": False, "error": _short_error(exc)}


def _normalise_plugins(data: Any) -> Dict[str, Any]:
    """Accept plugin names as strings or objects and always return a list of objects."""
    items = data.get("plugins", []) if isinstance(data, dict) else []
    out = [{"name": p} if isinstance(p, str) else p for p in items if p]
    return {"plugins": out}


async def _intel_plugins(client: httpx.AsyncClient) -> Dict[str, Any]:
    """Try the enrichment plugin list first and fall back to the general plugin list."""
    res = await _intel_get(client, INTEL_ENDPOINTS["plugins"])
    if not res["ok"]:
        res = await _intel_get(client, PLUGINS_FALLBACK)
    if res["ok"]:
        res["data"] = _normalise_plugins(res["data"])
    return res


async def collect_intel() -> Dict[str, Any]:
    """Probe Living Intel. Adds available (health answered) and the first error string."""
    async with httpx.AsyncClient(timeout=PROBE_TIMEOUT, headers=_intel_headers()) as client:
        keys = [k for k in INTEL_ENDPOINTS if k != "plugins"]
        results = await asyncio.gather(
            *(_intel_get(client, INTEL_ENDPOINTS[k]) for k in keys), _intel_plugins(client)
        )
    out: Dict[str, Any] = dict(zip(keys + ["plugins"], results))
    out = {k: out[k] for k in INTEL_ENDPOINTS}
    out["available"] = bool(out["health"]["ok"])
    out["error"] = next((r["error"] for r in out.values() if isinstance(r, dict) and not r.get("ok", True)), None)
    return out


# Scan summaries
def _module_status(scans: Dict[str, Any], name: str) -> str:
    mod = scans.get(name)
    if not isinstance(mod, dict):
        return "missing"
    if mod.get("error"):
        return "error"
    if mod.get("status") in ("skipped", "disabled"):
        return "skipped"
    return "ok"


def summarize_scan(doc: Dict[str, Any]) -> Dict[str, Any]:
    result = doc.get("result") or {}
    scans = result.get("scans") or {}
    return {
        "job_id": doc.get("job_id"),
        "filename": doc.get("filename") or result.get("filename"),
        "status": doc.get("status"),
        "risk_score": result.get("risk_score"),
        "sha256": result.get("sha256"),
        "size": result.get("size"),
        "created_at": doc.get("created_at"),
        "updated_at": doc.get("updated_at"),
        "error": doc.get("error"),
        "modules": {m: _module_status(scans, m) for m in SCAN_MODULES},
        "verdict": scan_verdict(doc.get("status"), result.get("risk_score")),
        "signals": scan_signals(scans),
    }


def risk_band(score: Optional[int]) -> str:
    if score is None:
        return "unknown"
    if score >= 70:
        return "high"
    if score >= 40:
        return "medium"
    return "low"


# The UI has one page per verdict. Light shows clear scans, dark shows suspicious
# ones and crimson shows serious findings. Unfinished or failed scans get their own verdicts.
VERDICTS = ("clear", "suspicious", "critical", "pending", "failed")
_BAND_VERDICT = {"low": "clear", "medium": "suspicious", "high": "critical", "unknown": "suspicious"}


def scan_verdict(status: Optional[str], score: Optional[int]) -> str:
    if status == "completed":
        return _BAND_VERDICT[risk_band(score)]
    if status in ("failed", "error"):
        return "failed"
    return "pending"


def _verdict_query(verdict: str) -> Dict[str, Any]:
    done = {"status": "completed"}
    if verdict == "critical":
        return {**done, "result.risk_score": {"$gte": 70}}
    if verdict == "suspicious":
        return {**done, "$or": [{"result.risk_score": {"$gte": 40, "$lt": 70}},
                                {"result.risk_score": None}]}
    if verdict == "clear":
        return {**done, "result.risk_score": {"$lt": 40}}
    if verdict == "failed":
        return {"status": {"$in": ["failed", "error"]}}
    return {"status": {"$nin": ["completed", "failed", "error"]}}


def scan_signals(scans: Dict[str, Any]) -> List[Dict[str, str]]:
    """Short readable reasons behind a risk score, each tagged with the module that found it.

    Mirrors the worker scoring so the UI can explain a verdict.
    """
    out: List[Dict[str, str]] = []

    def add(module: str, text: str) -> None:
        out.append({"module": module, "text": text})

    mvt = scans.get("mvt") or {}
    if (mvt.get("iocs_found") or 0) > 0:
        add("mvt", f"MVT matched {mvt['iocs_found']} known spyware indicators")
    yara = (scans.get("yara") or {}).get("matches") or []
    if yara:
        add("yara", f"YARA matched {len(yara)} rule(s)")
    vt = scans.get("virustotal") or {}
    if vt.get("status") == "completed" and (vt.get("malicious") or 0) > 0:
        add("virustotal", f"VirusTotal flagged by {vt['malicious']} engine(s)")
    mob = (scans.get("mobsf") or {}).get("security_score")
    if isinstance(mob, (int, float)) and mob < 75:
        add("mobsf", f"MobSF security score {mob} of 100")
    gh = scans.get("ghidra") or {}
    # Single files keep Ghidra text in output, APKs keep one entry per DEX file in results
    gh_text = " ".join([str(gh.get("output") or "")] + [r for r in gh.get("results") or [] if isinstance(r, str)])
    if "error" not in gh and "suspicious" in gh_text.lower():
        add("ghidra", "Ghidra reported suspicious native code")
    return out


def _scan_stats(db, owner: Optional[str] = None) -> Dict[str, Any]:
    match = {"user_id": owner} if owner is not None else {}
    by_status: Dict[str, int] = {}
    pipeline = ([{"$match": match}] if match else []) + [{"$group": {"_id": "$status", "n": {"$sum": 1}}}]
    for row in db.scans.aggregate(pipeline):
        by_status[str(row["_id"])] = row["n"]
    bands = {"high": 0, "medium": 0, "low": 0, "unknown": 0}
    verdicts = {v: 0 for v in VERDICTS}
    for doc in db.scans.find(match, {"status": 1, "result.risk_score": 1}):
        score = (doc.get("result") or {}).get("risk_score")
        if doc.get("status") == "completed":
            bands[risk_band(score)] += 1
        verdicts[scan_verdict(doc.get("status"), score)] += 1
    return {"total": sum(by_status.values()), "by_status": by_status, "risk_bands": bands, "verdicts": verdicts}


def _list_scans(db, limit: int, skip: int, verdict: Optional[str] = None,
                owner: Optional[str] = None) -> List[Dict[str, Any]]:
    query = _verdict_query(verdict) if verdict else {}
    if owner is not None:
        # The owner is set from the API key, never from the request, and always a plain string
        query = {**query, "user_id": str(owner)}
    cursor = (
        db.scans.find(query,
                      {"_id": 0, "result.scans": 1, "result.risk_score": 1, "result.sha256": 1,
                       "result.size": 1, "result.filename": 1, "job_id": 1, "filename": 1,
                       "status": 1, "error": 1, "created_at": 1, "updated_at": 1})
        .sort("created_at", -1)
        .skip(skip)
        .limit(limit)
    )
    return [summarize_scan(d) for d in cursor]


async def _safe(fn: Callable[[], Any], default: Any) -> Dict[str, Any]:
    try:
        return {"ok": True, "data": await asyncio.to_thread(fn)}
    except Exception as exc:
        # The real reason goes to the log only. Mongo errors carry host names and topology.
        logger.warning("dashboard_mongo_failed", error=_short_error(exc))
        return {"ok": False, "error": "Scan database unavailable", "data": default}



# Shared short cache for the health and intel probes. Every open dashboard polls them, so with
# many viewers the backends would be probed once per viewer. With the cache they are probed at
# most once per DASHBOARD_CACHE_SECONDS, and one lock per key stops a burst of parallel probes.
_probe_cache: Dict[str, Any] = {}
_probe_locks: Dict[str, asyncio.Lock] = {}


async def _cached(key: str, make):
    ttl = float(os.getenv("DASHBOARD_CACHE_SECONDS", "10"))
    if ttl <= 0:
        return await make()
    hit = _probe_cache.get(key)
    if hit and time.monotonic() - hit[0] < ttl:
        return hit[1]
    lock = _probe_locks.setdefault(key, asyncio.Lock())
    async with lock:
        hit = _probe_cache.get(key)
        if hit and time.monotonic() - hit[0] < ttl:
            return hit[1]
        value = await make()
        _probe_cache[key] = (time.monotonic(), value)
        return value


# JSON routes
def _scrub(data: Any) -> Any:
    """Drop error strings from probe output. Owner bound keys must not see hosts or internal messages."""
    if isinstance(data, dict):
        return {k: _scrub(v) for k, v in data.items() if k != "error"}
    if isinstance(data, list):
        return [_scrub(v) for v in data]
    return data


def _view(principal: Principal, data: Any) -> Any:
    return data if principal.is_admin else _scrub(data)


@router.get("/overview")
async def overview(db=Depends(get_db), recent: int = Query(10, ge=0, le=50),
                   principal: Principal = Depends(verify_api_key)):
    """Everything the landing view needs in one request."""
    owner = principal.owner
    services, intel, stats, recent_scans = await asyncio.gather(
        _cached("services", lambda: collect_services(db)),
        _cached("intel", collect_intel),
        _safe(lambda: _scan_stats(db, owner), {"total": 0, "by_status": {}, "risk_bands": {}}),
        _safe(lambda: _list_scans(db, recent, 0, None, owner), []),
    )
    return jsonable_encoder(_view(principal, {
        "generated_at": time.time(),
        "services": services,
        "scans": {"stats": stats, "recent": recent_scans},
        "intel": intel,
    }))


@router.get("/services")
async def services(db=Depends(get_db), principal: Principal = Depends(verify_api_key)):
    return jsonable_encoder(_view(principal, {"services": await _cached("services", lambda: collect_services(db))}))


@router.get("/intel")
async def intel(principal: Principal = Depends(verify_api_key)):
    return jsonable_encoder(_view(principal, await _cached("intel", collect_intel)))


@router.get("/scans")
async def scans(
    db=Depends(get_db),
    limit: int = Query(25, ge=1, le=100),
    skip: int = Query(0, ge=0, le=MAX_SKIP),
    verdict: Optional[str] = Query(None, pattern="^(clear|suspicious|critical|pending|failed)$"),
    principal: Principal = Depends(verify_api_key),
):
    res = await _safe(lambda: _list_scans(db, limit, skip, verdict, principal.owner), [])
    if not res["ok"]:
        raise HTTPException(status_code=503, detail="Scan database unavailable")
    return jsonable_encoder({"items": res["data"], "limit": limit, "skip": skip, "verdict": verdict})


@router.get("/scans/{job_id}")
async def scan_detail(job_id: str, db=Depends(get_db), principal: Principal = Depends(verify_api_key)):
    if not JOB_ID_PATTERN.fullmatch(job_id):
        raise not_found()
    try:
        doc = await asyncio.to_thread(db.scans.find_one, {"job_id": job_id}, {"_id": 0})
    except Exception as exc:
        logger.warning("dashboard_mongo_failed", error=_short_error(exc))
        raise HTTPException(status_code=503, detail="Scan database unavailable")
    # Someone else's scan answers exactly like a missing one
    if not doc or not principal.can_access(doc.get("user_id")):
        raise not_found()
    return jsonable_encoder({"summary": summarize_scan(doc), "document": doc})


# Static UI
# The 3D scene decodes meshes with WebAssembly inside a worker created from a blob,
# so the policy allows wasm compilation and blob workers and nothing from other hosts.
_UI_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self' blob:; "
        "style-src 'self'; img-src 'self' data: blob:; font-src 'self'; connect-src 'self' blob: data:; "
        "media-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=(), payment=()",
    "Cache-Control": "no-cache",
}

# Only these files and folders are ever served, everything else in the UI folder
# (sources, build tools, poster material) stays private.
_UI_FILES = {
    "styles.css": "text/css; charset=utf-8",
    "main.js": "application/javascript; charset=utf-8",
    "app.js": "application/javascript; charset=utf-8",
}
_ASSET_DIRS = {"js", "scene", "ghost", "draco", "fonts", "img"}
_ASSET_TYPES = {
    ".js": "application/javascript; charset=utf-8",
    ".json": "application/json",
    ".wasm": "application/wasm",
    ".glb": "model/gltf-binary",
    ".otf": "font/otf",
    ".ttf": "font/ttf",
    ".png": "image/png",
    ".webp": "image/webp",
}


def _ui_file(path: Path, media_type: str, cache: bool = False) -> Response:
    root = UI_DIR.resolve()
    try:
        real = path.resolve(strict=True)
    except (FileNotFoundError, OSError, ValueError):  # ValueError: embedded null byte
        raise HTTPException(status_code=404, detail="Not found")
    if not real.is_relative_to(root) or not real.is_file():
        raise HTTPException(status_code=404, detail="Not found")
    headers = dict(_UI_HEADERS)
    if cache:
        headers["Cache-Control"] = "public, max-age=3600"
    return FileResponse(real, media_type=media_type, headers=headers)


@ui_router.get("/")
async def ui_index():
    return _ui_file(UI_DIR / "index.html", "text/html; charset=utf-8")


def _ui_root_route(name: str):
    async def handler():
        return _ui_file(UI_DIR / name, _UI_FILES[name])
    handler.__name__ = "ui_" + name.replace(".", "_")
    ui_router.add_api_route("/" + name, handler, methods=["GET"])


for _name in _UI_FILES:
    _ui_root_route(_name)


@ui_router.get("/assets/{folder}/{name}")
async def ui_asset(folder: str, name: str):
    media = _ASSET_TYPES.get(Path(name).suffix.lower())
    if folder not in _ASSET_DIRS or not media or "/" in name or name.startswith("."):
        raise HTTPException(status_code=404, detail="Not found")
    return _ui_file(UI_DIR / "assets" / folder / name, media, cache=True)
