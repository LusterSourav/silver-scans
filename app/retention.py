"""Owner records, secure deletion and retention purge. No celery import so it is easy to test."""
import hashlib
import hmac
import json
import os
import re
import time
from typing import Optional

import structlog

from app.config import settings
from app.security_utils import ensure_under

logger = structlog.get_logger()

USER_ID_PATTERN = re.compile(r"^[A-Za-z0-9_.@-]{1,64}$")
ARTIFACT_PREFIXES = ("apktool_", "jadx_", "flutter_re_", "ghidra_")
_CHUNK = 1024 * 1024


def valid_user_id(user_id: str) -> bool:
    # fullmatch, because "$" would also accept a trailing newline
    return isinstance(user_id, str) and bool(USER_ID_PATTERN.fullmatch(user_id))


def pseudonym(user_id: str) -> str:
    """Keyed hash of an id, safe to store in audit entries. Needs SECRET_KEY to reverse by guessing."""
    digest = hmac.new(settings.secret_key.encode(), user_id.encode(), hashlib.sha256).hexdigest()
    return "anon_" + digest[:16]


def secure_delete(path: str) -> bool:
    """Overwrite a regular file with zeros, flush, then unlink. Symlinks are only unlinked."""
    try:
        if os.path.islink(path) or not os.path.isfile(path):
            if os.path.islink(path):
                os.unlink(path)
                return True
            return False
        size = os.path.getsize(path)
        with open(path, "r+b", buffering=0) as f:
            remaining = size
            zeros = b"\0" * min(_CHUNK, max(size, 1))
            while remaining > 0:
                n = min(len(zeros), remaining)
                f.write(zeros[:n])
                remaining -= n
            f.flush()
            os.fsync(f.fileno())
        os.unlink(path)
        return True
    except OSError as exc:
        logger.warning("secure_delete_failed", error=type(exc).__name__)
        return False


def secure_delete_tree(path: str) -> int:
    """Securely delete every file under a directory, then remove the directory."""
    if os.path.islink(path) or os.path.isfile(path):
        return 1 if secure_delete(path) else 0
    count = 0
    for root, dirs, files in os.walk(path, topdown=False):
        for name in files:
            if secure_delete(os.path.join(root, name)):
                count += 1
        for name in dirs:
            full = os.path.join(root, name)
            try:
                os.unlink(full) if os.path.islink(full) else os.rmdir(full)
            except OSError:
                pass
    try:
        os.rmdir(path)
    except OSError:
        pass
    return count


def _record_path(file_id: str, upload_dir: Optional[str] = None) -> str:
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", file_id or ""):
        raise ValueError("bad file id")
    return os.path.join(upload_dir or settings.upload_dir, f"{file_id}.json")


def write_owner_record(file_id: str, owner: str, sha256: str, upload_dir: Optional[str] = None) -> None:
    """Store who owns an upload next to the file. Written with 0600 permissions."""
    record = {"file_id": file_id, "owner": owner, "sha256": sha256, "created_at": int(time.time())}
    # O_EXCL, so a duplicate id can never overwrite another owner's record
    fd = os.open(_record_path(file_id, upload_dir), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f)


def attach_job(file_id: str, job_id: str, upload_dir: Optional[str] = None) -> None:
    """Remember which scan job belongs to an upload, so a job can be tied to its owner before Mongo has it."""
    path = _record_path(file_id, upload_dir)
    with open(path) as f:
        record = json.load(f)
    record["job_id"] = job_id
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump(record, f)
    os.replace(tmp, path)


def job_owner(job_id: str, upload_dir: Optional[str] = None) -> Optional[str]:
    """Owner recorded for a job id in the upload records, or None."""
    root = upload_dir or settings.upload_dir
    if not os.path.isdir(root):
        return None
    for name in os.listdir(root):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(root, name)) as f:
                rec = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("job_id") == job_id:
            return rec.get("owner")
    return None


def list_owner_records(owner: str, upload_dir: Optional[str] = None) -> list:
    root = upload_dir or settings.upload_dir
    if not os.path.isdir(root):
        return []
    found = []
    for name in os.listdir(root):
        if not name.endswith(".json"):
            continue
        try:
            with open(os.path.join(root, name)) as f:
                rec = json.load(f)
        except (OSError, ValueError):
            continue
        if isinstance(rec, dict) and rec.get("owner") == owner:
            found.append(rec)
    return found


def delete_sample(file_id: str, upload_dir: Optional[str] = None) -> int:
    """Securely delete one upload with its owner record and decompiler output. Returns files removed."""
    _record_path(file_id, upload_dir)  # raises ValueError on a malformed id
    root = upload_dir or settings.upload_dir
    removed = 0
    for name in (f"{file_id}.apk", f"{file_id}.json"):
        full = os.path.join(root, name)
        if os.path.lexists(full) and secure_delete(full):
            removed += 1
    removed += purge_artifacts(file_id=file_id)
    return removed


def purge_artifacts(file_id: Optional[str] = None, max_age_days: int = 0) -> int:
    """Delete decompiler output. Match one file id, or everything older than max_age_days."""
    if file_id is not None:
        _record_path(file_id)  # raises ValueError on a malformed id
    root = settings.artifact_dir
    if not os.path.isdir(root):
        return 0
    cutoff = time.time() - max_age_days * 86400
    removed = 0
    for name in os.listdir(root):
        if not name.startswith(ARTIFACT_PREFIXES):
            continue
        if file_id is not None and file_id not in name:
            continue
        full = os.path.join(root, name)
        try:
            if file_id is None and os.lstat(full).st_mtime > cutoff:
                continue
            ensure_under(full, root)
        except (OSError, ValueError):
            continue
        removed += secure_delete_tree(full)
    return removed


def delete_user_uploads(owner: str, upload_dir: Optional[str] = None) -> int:
    removed = 0
    for rec in list_owner_records(owner, upload_dir):
        try:
            removed += delete_sample(rec["file_id"], upload_dir)
        except (ValueError, KeyError):
            continue
    return removed


def purge_expired_files(upload_dir: Optional[str] = None, days: Optional[int] = None) -> int:
    """Securely delete uploads, owner records and artifacts older than the retention period."""
    days = settings.retention_days if days is None else days
    if days <= 0:
        return 0
    root = upload_dir or settings.upload_dir
    cutoff = time.time() - days * 86400
    removed = 0
    if os.path.isdir(root):
        for name in os.listdir(root):
            full = os.path.join(root, name)
            try:
                if os.lstat(full).st_mtime < cutoff and os.path.isfile(full):
                    removed += 1 if secure_delete(full) else 0
            except OSError:
                continue
    removed += purge_artifacts(max_age_days=days)
    return removed
