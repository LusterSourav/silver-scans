import asyncio

from app.config import settings
from pymongo import MongoClient
from datetime import datetime
import structlog

from app.retention import pseudonym

logger = structlog.get_logger()

_db = None


def get_db():
    """Connect on first use with a short timeout, so import never fails when Mongo is down."""
    global _db
    if _db is None:
        _db = MongoClient(
            settings.mongo_url, serverSelectionTimeoutMS=2000, connectTimeoutMS=2000, socketTimeoutMS=10000,
        )[settings.mongo_db]
    return _db


async def get_user_log_count(user_id: str) -> int:
    """Get log count for a user"""
    return await asyncio.to_thread(get_db().audit_logs.count_documents, {"user_id": user_id})

async def anonymize_user_logs(user_id: str) -> int:
    """Anonymize logs for a user (replace the id with a keyed hash)"""
    result = await asyncio.to_thread(
        get_db().audit_logs.update_many,
        {"user_id": user_id},
        {"$set": {"user_id": pseudonym(user_id), "anonymized": True, "anonymized_at": datetime.utcnow()}},
    )
    return result.modified_count

async def log_deletion(deletion_log: dict):
    """Log a deletion for the audit trail. Only a keyed hash of the user id is stored."""
    entry = {
        "user": pseudonym(str(deletion_log.get("user_id", ""))),
        "requested_at": deletion_log.get("requested_at"),
        "timestamp": datetime.utcnow(),
        "deleted_items": deletion_log.get("deleted_items", []),
    }
    await asyncio.to_thread(get_db().deletion_logs.insert_one, entry)



def log_event(action: str, principal=None, subject: str = "", outcome: str = "ok", **fields) -> None:
    """Write a security audit event to the log. The subject is stored only as a keyed hash.

    Callers pass the Principal from app.auth. Only a short hash of the API key is logged,
    never the key. Fields are plain values such as counts, never file names or data.
    """
    logger.info(
        "audit_event", action=action, outcome=outcome,
        key_id=getattr(principal, "key_id", "none"),
        bound_owner=pseudonym(principal.owner) if getattr(principal, "owner", None) else None,
        subject=pseudonym(subject) if subject else None, **fields,
    )
