"""Upload storage helpers. Ownership comes from the owner record written at upload time."""
from app import retention
from app.config import settings


async def get_user_file_count(user_id: str) -> int:
    """Count uploads still on disk that belong to this user."""
    import os
    count = 0
    for rec in retention.list_owner_records(user_id, settings.upload_dir):
        if os.path.exists(os.path.join(settings.upload_dir, f"{rec.get('file_id')}.apk")):
            count += 1
    return count


async def delete_user_files(user_id: str) -> int:
    """Securely delete every upload that belongs to this user."""
    return retention.delete_user_uploads(user_id, settings.upload_dir)
