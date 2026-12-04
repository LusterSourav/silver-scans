"""Test defaults. Auth fails closed in production, tests opt in to open dev mode."""
import os

os.environ.setdefault("ALLOW_OPEN_DEV", "true")
