import os

from celery import Celery
from app.config import settings
from app.log_filters import configure_logging

configure_logging()


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default


# Hard limit kills the pool process. The soft limit comes first so the task can write a failed
# scan document and delete the sample. Every scanner step has its own shorter budget (app/tasks.py).
SCAN_HARD_TIME_LIMIT = _env_int("SCAN_HARD_TIME_LIMIT", 3600)
SCAN_SOFT_TIME_LIMIT = min(_env_int("SCAN_SOFT_TIME_LIMIT", 3300), SCAN_HARD_TIME_LIMIT - 60)

celery_app = Celery("forensics_scanner")

celery_app.conf.update(
    broker_url=settings.redis_url,
    result_backend=settings.redis_url,
    # JSON only. Workers refuse pickle or any other content type, so a forged broker message
    # cannot execute code (Celery security guide, "Serializers").
    task_serializer="json",
    accept_content=["json"],
    result_serializer="json",
    event_serializer="json",
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    task_soft_time_limit=SCAN_SOFT_TIME_LIMIT,
    task_time_limit=SCAN_HARD_TIME_LIMIT,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    task_reject_on_worker_lost=True,
    # Recycle pool processes so leaks from androguard, MVT and the JSON reports do not pile up
    worker_max_tasks_per_child=_env_int("WORKER_MAX_TASKS_PER_CHILD", 10),
    worker_max_memory_per_child=_env_int("WORKER_MAX_MEMORY_KB", 1536000),
    # Results are also stored in MongoDB, so Redis only needs them for a short time
    result_expires=_env_int("RESULT_EXPIRES_SECONDS", 86400),
    # With Redis and acks_late an unacknowledged task is redelivered after the visibility timeout,
    # which defaults to 1 hour. Keep it above the hard limit so a slow scan is not run twice.
    broker_transport_options={"visibility_timeout": SCAN_HARD_TIME_LIMIT * 2},
    broker_connection_retry_on_startup=True,
    beat_schedule={
        "purge-expired-data": {
            "task": "app.tasks.purge_expired",
            "schedule": 6 * 3600.0,
        },
        "refresh-mvt-indicators": {
            "task": "app.tasks.refresh_mvt_iocs",
            "schedule": 24 * 3600.0,
        },
        # Scans left as started by a worker that stopped mid scan become failed with a clear message
        "recover-stale-scans": {
            "task": "app.tasks.recover_stale_scans",
            "schedule": 600.0,
        },
    },
)

celery_app.autodiscover_tasks(["app.tasks"])
