import asyncio
import errno
import hashlib
import os
import shutil
from typing import Optional

import aiofiles
from fastapi import FastAPI, UploadFile, File, Form, Depends, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
import uuid
import structlog

from app.celery_app import celery_app
from app.tasks import scan_file_task
from app.api import privacy
from app.auth import Principal, not_found, verify_api_key, warn_if_open
from app.config import settings, check_secret_key
from app.security_utils import sanitize_filename
from app import audit, dashboard, protection, retention
from app.dashboard import router as dashboard_router, ui_router

from app.log_filters import install_access_filter, configure_logging

configure_logging()
install_access_filter()
warn_if_open()
logger = structlog.get_logger()

# No built in docs pages. The web UI in ui/ is the only page this API serves.
app = FastAPI(title="Mobile Forensics Scanner", docs_url=None, redoc_url=None, openapi_url=None)
check_secret_key(settings)
# Rate limits, brute force lockout, bot filter, size caps, security headers and compression
protection.install(app, redis_url=settings.redis_url)

app.include_router(privacy.router)
app.include_router(dashboard_router)
app.include_router(ui_router)

class ScanRequest(BaseModel):
    file_id: str
    filename: str
    content_type: str

class ScanResponse(BaseModel):
    job_id: str
    status: str
    message: str

CHUNK_SIZE = 1024 * 1024
ZIP_MAGIC = b"PK\x03\x04"
ZIP_END_RECORD = b"PK\x05\x06"
# The end of central directory record sits in the last 22 bytes plus a comment of up to 65535 bytes
ZIP_TAIL = 22 + 65535
# A real APK is never this small. Smaller files skip the end record check.
MIN_STRICT_BYTES = 1024
QUEUE_TIMEOUT = 15.0   # seconds to wait for the broker before answering 503
BACKEND_TIMEOUT = 10.0  # seconds to wait for the result backend


@app.exception_handler(RequestValidationError)
async def validation_error(_request, exc: RequestValidationError):
    """Say which field is wrong. Never echo the submitted value, it can be large or sensitive."""
    errors = [{"loc": [str(p) for p in e.get("loc", ())], "msg": str(e.get("msg", "invalid"))[:200]}
              for e in exc.errors()[:10]]
    return JSONResponse({"detail": "Invalid request", "errors": errors}, status_code=422)


@app.exception_handler(Exception)
async def unhandled_error(request, exc: Exception):
    logger.error("unhandled_error", path=request.url.path, error=type(exc).__name__)
    return JSONResponse({"detail": "Internal server error"}, status_code=500)


def _remove_quietly(*paths: str) -> None:
    for path in paths:
        try:
            os.remove(path)
        except OSError:
            pass


def _no_space(exc: OSError) -> bool:
    return exc.errno in (errno.ENOSPC, errno.EDQUOT)


@app.post("/scan/upload", response_model=ScanResponse)
async def upload_and_scan(
    request: Request,
    file: UploadFile = File(...),
    user_id: Optional[str] = Form(None),
    principal: Principal = Depends(verify_api_key),
):
    if principal.owner is not None:
        # An owner bound key uploads into its own namespace only
        if user_id not in (None, "", principal.owner):
            raise HTTPException(status_code=403, detail="user_id does not match this API key")
        owner = principal.owner
    else:
        owner = user_id or "default"
    if not retention.valid_user_id(owner):
        raise HTTPException(status_code=400, detail="user_id must be 1 to 64 letters, digits or . _ @ -")
    safe_name = sanitize_filename((file.filename or "")[:4096], default="")
    if not safe_name:
        raise HTTPException(status_code=400, detail="A valid file name is required")
    if not safe_name.lower().endswith(".apk"):
        raise HTTPException(status_code=400, detail="Only .apk files are accepted")

    max_bytes = settings.max_upload_mb * 1024 * 1024
    upload_dir = settings.upload_dir
    try:
        os.makedirs(upload_dir, exist_ok=True)
        declared = request.headers.get("content-length", "")
        if declared.isascii() and declared.isdecimal() and shutil.disk_usage(upload_dir).free < int(declared) + 64 * 1024 * 1024:
            raise HTTPException(status_code=507, detail="Not enough storage space")
    except OSError:
        raise HTTPException(status_code=507, detail="Upload storage is unavailable")

    # Server generated name only, the client name is never used for storage. O_EXCL means an
    # id clash can never overwrite an existing upload, a clash just draws a new id.
    for _ in range(5):
        file_id = str(uuid.uuid4())
        file_path = os.path.join(upload_dir, f"{file_id}.apk")
        try:
            fd = os.open(file_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            break
        except FileExistsError:
            continue
        except OSError as exc:
            raise HTTPException(status_code=507 if _no_space(exc) else 500, detail="Could not store upload")
    else:
        raise HTTPException(status_code=500, detail="Could not store upload")
    record_path = os.path.join(upload_dir, f"{file_id}.json")

    total = 0
    first = True
    tail = b""
    digest = hashlib.sha256()
    try:
        async with aiofiles.open(fd, "wb", closefd=True) as f:
            while True:
                chunk = await file.read(CHUNK_SIZE)
                if not chunk:
                    break
                if first:
                    first = False
                    if not chunk.startswith(ZIP_MAGIC):
                        raise HTTPException(status_code=400, detail="File is not a valid APK (zip) archive")
                total += len(chunk)
                if total > max_bytes:
                    raise HTTPException(status_code=413, detail=f"File exceeds {settings.max_upload_mb} MB limit")
                digest.update(chunk)
                tail = (tail + chunk)[-ZIP_TAIL:]
                await f.write(chunk)
        if total == 0:
            raise HTTPException(status_code=400, detail="Empty file")
        if settings.strict_apk_check and total >= MIN_STRICT_BYTES and ZIP_END_RECORD not in tail:
            raise HTTPException(status_code=400, detail="File is not a complete APK (zip) archive, it looks truncated")

        retention.write_owner_record(file_id, owner, digest.hexdigest(), upload_dir)
        logger.info("upload_accepted", file_id=file_id, filename=safe_name, size=total)
        try:
            task = await asyncio.wait_for(
                asyncio.to_thread(scan_file_task.delay, file_id, file_path, safe_name,
                                  file.content_type or "application/octet-stream", owner),
                timeout=QUEUE_TIMEOUT,
            )
        except Exception as exc:
            logger.error("queue_unavailable", error=type(exc).__name__)
            raise HTTPException(status_code=503, detail="Scan queue unavailable, try again later")
    except HTTPException:
        _remove_quietly(file_path, record_path)
        raise
    except OSError as exc:
        _remove_quietly(file_path, record_path)
        logger.error("upload_store_failed", error=type(exc).__name__, no_space=_no_space(exc))
        raise HTTPException(status_code=507 if _no_space(exc) else 500,
                            detail="Not enough storage space" if _no_space(exc) else "Could not store upload")
    except BaseException:
        # Client went away, the task was cancelled or anything else unexpected
        _remove_quietly(file_path, record_path)
        raise

    try:
        retention.attach_job(file_id, str(task.id), upload_dir)
    except (OSError, ValueError):
        logger.warning("job_owner_not_recorded", file_id=file_id)
    audit.log_event("upload", principal, owner, size=total)
    return ScanResponse(job_id=task.id, status="queued", message="Scan queued")


async def _job_owner(job_id: str) -> Optional[str]:
    """Owner of a job. Mongo knows it once the worker started, the upload record before that."""
    mongo_failed = False
    try:
        doc = await asyncio.wait_for(
            asyncio.to_thread(dashboard.get_db().scans.find_one, {"job_id": job_id}, {"_id": 0, "user_id": 1}),
            timeout=BACKEND_TIMEOUT)
        if doc:
            return doc.get("user_id")
    except Exception as exc:
        mongo_failed = True
        logger.warning("job_owner_lookup_failed", error=type(exc).__name__)
    owner = await asyncio.to_thread(retention.job_owner, job_id)
    if owner is None and mongo_failed:
        raise HTTPException(status_code=503, detail="Scan database unavailable")
    return owner


def _read_result(job_id: str):
    result = celery_app.AsyncResult(job_id)
    status = result.status
    if not result.ready():
        return status, None
    value = result.result
    return status, ({"error": "Scan failed"} if isinstance(value, BaseException) else value)


@app.get("/scan/{job_id}")
async def get_scan_status(job_id: str, principal: Principal = Depends(verify_api_key)):
    if not dashboard.JOB_ID_PATTERN.fullmatch(job_id):
        raise not_found()
    if not principal.is_admin:
        # Someone else's job answers exactly like an unknown one
        owner = await _job_owner(job_id)
        if owner is None or not principal.can_access(owner):
            raise not_found()
    try:
        status, result = await asyncio.wait_for(asyncio.to_thread(_read_result, job_id), timeout=BACKEND_TIMEOUT)
    except Exception as exc:
        logger.error("result_backend_unavailable", error=type(exc).__name__)
        raise HTTPException(status_code=503, detail="Result backend unavailable")
    return {"job_id": job_id, "status": status, "result": result}

@app.get("/health")
async def health():
    return {"status": "healthy"}

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)