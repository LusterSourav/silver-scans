"""Run the dashboard UI with fake data so it can be reviewed without Docker.

Run it from the repo root with python3 on the demo script, then open the printed
local address and use the key demo.
Nothing here touches real services or real credentials.
"""
import os
import sys
import threading
from datetime import datetime, timedelta

import uvicorn
from fastapi import FastAPI

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app import dashboard
from app.config import settings
from app.test_dashboard import FakeDb, make_doc

# Render and other hosts set PORT and need the server on all interfaces. Locally it stays on 127.0.0.1:8099.
APP_PORT = int(os.getenv("PORT", "8099"))
APP_HOST = os.getenv("DEMO_HOST", "127.0.0.1")
STUB_PORT = 8098

settings.api_keys = "demo"
settings.living_intel_url = f"http://127.0.0.1:{STUB_PORT}"
settings.mobsf_url = f"http://127.0.0.1:{STUB_PORT}"
settings.misp_url = f"http://127.0.0.1:{STUB_PORT}"
settings.redis_url = "redis://127.0.0.1:1/0"
# The demo must not pick up anything from a local .env, such as a certificate path or real keys
settings.misp_ca_cert = None
settings.vt_api_key = None
settings.mobsf_api_key = None
settings.living_intel_api_key = "demo-stub"
settings.secret_key = "demo-only-secret-key-not-for-real-use"


async def _demo_redis():
    # The demo has no Redis. Report it as up, so the Services sheet shows the real layout.
    return {}


dashboard._probe_redis = _demo_redis

stub = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)


@stub.get("/")
def root():
    return {"ok": True}


@stub.get("/users/login")
def login():
    return {"ok": True}


@stub.get("/api/v1/health")
def health():
    return {"status": "healthy", "database": "connected", "redis": "connected",
            "feeds": 12, "live_feeds": 6, "plugins": 4, "uptime_seconds": 5400}


@stub.get("/api/v1/threat-intel/stats")
def stats():
    return {"total": 18342, "recent_24h": 912,
            "by_source": [{"source": "abuse.ch", "count": 7210}, {"source": "otx", "count": 5120},
                          {"source": "misp", "count": 3011}, {"source": "cisa kev", "count": 1190},
                          {"source": "urlhaus", "count": 811}],
            "by_type": [], "by_severity": []}


@stub.get("/api/v1/feeds")
def feeds():
    now = datetime.utcnow().isoformat()
    return {"urlhaus": {"enabled": True, "last_update": now, "error_count": 0, "interval": 300},
            "threatfox": {"enabled": True, "last_update": now, "error_count": 2, "interval": 600},
            "legacy feed": {"enabled": False, "last_update": None, "error_count": 0, "interval": 3600}}


@stub.get("/api/v1/live-feeds")
def live():
    return {"misp_live": {"enabled": True, "connection_state": "connected", "error_count": 0,
                          "last_update": datetime.utcnow().isoformat()},
            "opencti_live": {"enabled": False, "connection_state": "disconnected", "error_count": 0,
                             "last_update": None, "disabled_reason": "not configured"}}


@stub.get("/api/v1/plugins")
def plugins():
    return {"plugins": [{"name": "GeoIP", "enabled": True, "health": "healthy"},
                        {"name": "VirusTotal", "enabled": True, "health": "healthy"},
                        {"name": "PassiveTotal", "enabled": False, "health": "unknown"}]}


def build_docs():
    now = datetime.utcnow()
    docs = [make_doc("a1b2c3d4-aaaa", 82), make_doc("f00dbabe-eeee", 91), make_doc("e5f6a7b8-bbbb", 47),
            make_doc("c9d0e1f2-cccc", 6), make_doc("0a0b0c0d-ffff", 12)]
    docs[0]["result"]["scans"].update({"mvt": {"iocs_found": 3}, "yara": {"matches": [{"rule": "Pegasus"}]}})
    docs[1]["result"]["scans"].update({"virustotal": {"status": "completed", "malicious": 23},
                                       "mobsf": {"security_score": 22}})
    docs[2]["result"]["scans"].update({"mobsf": {"security_score": 61}})
    for i, d in enumerate(docs):
        d["updated_at"] = now - timedelta(minutes=10 * i)
        d["created_at"] = d["updated_at"]
    docs.append({"job_id": "99887766-dddd", "filename": "running.apk", "status": "started",
                 "created_at": now, "updated_at": now})
    docs.append({"job_id": "11223344-gggg", "filename": "broken.apk", "status": "failed",
                 "error": "apktool could not decode the archive", "created_at": now, "updated_at": now})
    return docs


main = FastAPI(title="Dashboard demo", docs_url=None, redoc_url=None, openapi_url=None)
main.include_router(dashboard.router)
main.include_router(dashboard.ui_router)
main.dependency_overrides[dashboard.get_db] = lambda: FakeDb(build_docs())
# The same protection as the real API. The demo has no Redis, so counters stay in memory.
from app import protection  # noqa: E402
protection.install(main)

if __name__ == "__main__":
    threading.Thread(target=lambda: uvicorn.run(stub, host="127.0.0.1", port=STUB_PORT, log_level="warning"),
                     daemon=True).start()
    print(f"Dashboard demo at http://{APP_HOST}:{APP_PORT} with API key demo")
    uvicorn.run(main, host=APP_HOST, port=APP_PORT, log_level="warning", proxy_headers=True)
