"""Test defaults. Auth fails closed in production, tests opt in to open dev mode."""
import os

os.environ.setdefault("ALLOW_OPEN_DEV", "true")
# Tests must not depend on a local .env. A fixed key lets the startup check pass everywhere, including CI.
os.environ.setdefault("SECRET_KEY", "unit-test-only-secret-key-0123456789abcdef")
# Each test sets its own fake services, so the shared probe cache is off in tests
os.environ.setdefault("DASHBOARD_CACHE_SECONDS", "0")

try:
    import celery  # noqa: F401
except ImportError:
    # test_tasks needs the real celery, the other tests stub the task layer
    collect_ignore = ["test_tasks.py"]
