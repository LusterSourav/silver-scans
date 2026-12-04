"""Small helpers for filename sanitising and path validation."""
import os
import re

_SAFE_NAME = re.compile(r"[^A-Za-z0-9._ -]")


def sanitize_filename(name, default: str = "upload.apk", max_len: int = 100) -> str:
    """Return a printable, path free version of a client supplied file name."""
    base = os.path.basename((name or "").replace("\\", "/"))
    base = _SAFE_NAME.sub("_", base).strip(" .")
    if not base:
        return default
    if len(base) > max_len:
        stem, ext = os.path.splitext(base)
        if len(ext) >= max_len:
            # An absurd extension. Cut hard, the .apk check then rejects the name.
            return base[:max_len]
        base = stem[: max_len - len(ext)] + ext
    return base


def ensure_under(path: str, root: str) -> str:
    """Resolve path and require it to stay inside root. Returns the real path."""
    real = os.path.realpath(path)
    real_root = os.path.realpath(root)
    if os.path.commonpath([real, real_root]) != real_root:
        raise ValueError("path escapes allowed directory")
    return real
