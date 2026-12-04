"""Test defaults. Auth fails closed in production, tests opt in to open dev mode."""
import os

os.environ.setdefault("ALLOW_OPEN_DEV", "true")
# Each test sets its own fake services, so the shared probe cache is off in tests
os.environ.setdefault("DASHBOARD_CACHE_SECONDS", "0")

try:
    import celery  # noqa: F401
except ImportError:
    # test_tasks needs the real celery, the other tests stub the task layer
    collect_ignore = ["test_tasks.py"]
