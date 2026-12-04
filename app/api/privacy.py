import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field, field_validator
from typing import Optional
from datetime import datetime

from app import audit
from app.auth import Principal, require_owner_access, verify_api_key
from app.config import settings
from app.retention import valid_user_id, list_owner_records, pseudonym

# An owner bound key may only touch its own owner's data. Any other user_id answers 404.
router = APIRouter(prefix="/privacy", tags=["privacy"], dependencies=[Depends(verify_api_key)])

def _check_user_id(user_id: str) -> str:
    if not valid_user_id(user_id):
        raise ValueError("user_id must be 1 to 64 letters, digits or . _ @ -")
    return user_id


class DataExportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: str
    check_user_id = field_validator("user_id")(_check_user_id)
    include_scans: bool = True
    include_logs: bool = False

class DataDeletionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")
    user_id: str
    check_user_id = field_validator("user_id")(_check_user_id)
    confirm: bool = False
    reason: Optional[str] = Field(None, max_length=500)

class DataExportResponse(BaseModel):
    user_id: str
    exported_at: str
    scan_count: int
    file_count: int
    log_entries: int

@router.post("/export", response_model=DataExportResponse)
async def export_user_data(request: DataExportRequest, principal: Principal = Depends(verify_api_key)):
    """GDPR Article 20, the right to data portability"""
    require_owner_access(principal, request.user_id)
    from app.tasks import get_user_scans
    from app.storage import get_user_file_count
    from app.audit import get_user_log_count
    
    audit.log_event("privacy_export", principal, request.user_id, include_scans=request.include_scans,
                    include_logs=request.include_logs)
    scans = await get_user_scans(request.user_id) if request.include_scans else []
    file_count = await get_user_file_count(request.user_id)
    log_count = await get_user_log_count(request.user_id) if request.include_logs else 0
    
    uploads = [
        {"file_id": r.get("file_id"), "sha256": r.get("sha256"), "created_at": r.get("created_at")}
        for r in list_owner_records(request.user_id, settings.upload_dir)
    ]
    export_data = {
        "user_id": request.user_id,
        "exported_at": datetime.utcnow().isoformat(),
        "scans": scans,
        "uploads": uploads,
        "summary": {
            "scan_count": len(scans),
            "file_count": file_count,
            "log_entries": log_count
        }
    }
    
    from fastapi.responses import JSONResponse
    from fastapi.encoders import jsonable_encoder
    return JSONResponse(
        content=jsonable_encoder(export_data),
        headers={
            "Content-Disposition": f'attachment; filename="user_data_{re.sub(r"[^A-Za-z0-9]", "", request.user_id)[:32] or "export"}.json"'
        }
    )

@router.post("/delete")
async def delete_user_data(request: DataDeletionRequest, principal: Principal = Depends(verify_api_key)):
    """GDPR Article 17, the right to erasure"""
    require_owner_access(principal, request.user_id)
    if not request.confirm:
        raise HTTPException(400, "Confirmation required")
    audit.log_event("privacy_delete_requested", principal, request.user_id)
    
    # The reason is free text and may hold personal data, so it is never stored
    deletion_log = {
        "user_id": request.user_id,
        "requested_at": datetime.utcnow().isoformat(),
        "deleted_items": []
    }
    
    from app.tasks import delete_user_scans
    from app.storage import delete_user_files
    from app.audit import anonymize_user_logs
    from app.audit import log_deletion
    
    deleted = await delete_user_scans(request.user_id)
    deletion_log["deleted_items"].append({"type": "scans", "count": deleted})
    
    deleted = await delete_user_files(request.user_id)
    deletion_log["deleted_items"].append({"type": "files", "count": deleted})
    
    await anonymize_user_logs(request.user_id)
    deletion_log["deleted_items"].append({"type": "logs", "action": "anonymized"})
    
    # The intel service stores indicators only, never user ids, so nothing to erase there
    deletion_log["deleted_items"].append({"type": "threat_intel", "action": "none held"})
    
    await log_deletion(deletion_log)
    audit.log_event("privacy_delete_done", principal, request.user_id,
                    items=[i.get("count", i.get("action")) for i in deletion_log["deleted_items"]])
    
    # Do not echo the raw id back, only the keyed hash that the audit trail holds
    response_log = {k: v for k, v in deletion_log.items() if k != "user_id"}
    response_log["user"] = pseudonym(request.user_id)
    return {"status": "completed", "details": response_log}

@router.get("/inventory/{user_id}")
async def get_data_inventory(user_id: str, principal: Principal = Depends(verify_api_key)):
    """Show what data we hold for a user"""
    if not valid_user_id(user_id):
        raise HTTPException(400, "Invalid user_id")
    require_owner_access(principal, user_id)
    from app.tasks import get_scan_count
    from app.storage import get_user_file_count
    from app.audit import get_user_log_count
    
    return {
        "user_id": user_id,
        "scan_count": await get_scan_count(user_id),
        "file_count": await get_user_file_count(user_id),
        "log_entries": await get_user_log_count(user_id),
        "retention_policy": (
            f"Scans: {settings.scan_retention_days} days, Logs: {settings.audit_retention_days} days, "
            f"Files: {'deleted after scan' if settings.delete_after_scan else 'kept'}, "
            f"purged after {settings.retention_days} days"
        )
    }