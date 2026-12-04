"""Logs must never carry an API key, token, or password."""
import io
import logging

from living_intel import log_redact


def _capture(monkeypatch, message, *args):
    monkeypatch.setenv("URLHAUS_API_KEY", "abcd1234secretvalue")
    monkeypatch.setenv("LIVING_INTEL_API_KEY", "li-key-0987654321")
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    log_redact.install([handler])
    logger = logging.getLogger("redact-test")
    logger.addHandler(handler)
    logger.setLevel(logging.DEBUG)
    try:
        logger.warning(message, *args)
    finally:
        logger.removeHandler(handler)
    return stream.getvalue()


def test_env_secret_values_are_masked(monkeypatch):
    out = _capture(monkeypatch, "headers %s", {"Auth-Key": "abcd1234secretvalue", "X": "li-key-0987654321"})
    assert "abcd1234secretvalue" not in out and "li-key-0987654321" not in out
    assert log_redact.REDACTED in out


def test_common_secret_shapes_are_masked(monkeypatch):
    out = _capture(monkeypatch, "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload url=https://user:hunter22@misp/x?apikey=QWERTY12345")
    for leaked in ("eyJhbGciOiJIUzI1NiJ9", "hunter22", "QWERTY12345"):
        assert leaked not in out


def test_live_feeds_never_logs_headers():
    from pathlib import Path
    src = (Path(__file__).parent / "live_feeds.py").read_text()
    assert "HEADERS=" not in src and "dict(headers)" not in src
