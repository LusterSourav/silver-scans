"""Safety helpers for handling untrusted APKs and running external analysis tools.

Nothing here imports celery, the tool integrations or the app settings, so it is cheap to import and
easy to test. Limits can be tuned with environment variables (see _env_int).
"""
import asyncio
import os
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
import zipfile
from contextlib import contextmanager
from typing import Iterator, List, Optional


def _env_int(name: str, default: int) -> int:
    try:
        value = int(os.environ.get(name, default))
        return value if value > 0 else default
    except (TypeError, ValueError):
        return default


# ZIP limits. A real APK has a few thousand entries and rarely exceeds a few hundred MB unpacked.
MAX_ZIP_ENTRIES = _env_int("SCAN_MAX_ZIP_ENTRIES", 20000)
MAX_ZIP_TOTAL_BYTES = _env_int("SCAN_MAX_UNCOMPRESSED_MB", 1024) * 1024 * 1024
MAX_ZIP_ENTRY_BYTES = _env_int("SCAN_MAX_ENTRY_MB", 128) * 1024 * 1024
MAX_COMPRESSION_RATIO = _env_int("SCAN_MAX_COMPRESSION_RATIO", 200)
_RATIO_FLOOR = 1024 * 1024  # small entries may legitimately compress very well
MAX_DEX_FILES = 16

# Subprocess limits
MAX_TOOL_OUTPUT = _env_int("SCAN_MAX_TOOL_OUTPUT_KB", 1024) * 1024
MAX_TOOL_DIR_BYTES = _env_int("SCAN_MAX_TOOL_DIR_MB", 2048) * 1024 * 1024
JAVA_TOOL_OPTIONS = os.environ.get("SCAN_JAVA_OPTS", "-Xmx1536m")

_DEX_NAME = re.compile(r"\.dex$", re.IGNORECASE)


class UnsafeArchive(Exception):
    """The archive breaks a safety limit or is malformed."""


# ---------------------------------------------------------------- zip handling

def _bad_name(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name or name.startswith("/"):
        return True
    parts = name.split("/")
    return ".." in parts or (len(name) > 1 and name[1] == ":")


def inspect_zip(zf: zipfile.ZipFile) -> List[zipfile.ZipInfo]:
    """Validate a zip central directory and return its entries.

    Raises UnsafeArchive on too many entries, a declared total or per entry size over the limit,
    an extreme compression ratio, or duplicate names (a parser confusion trick, because different
    tools pick different copies). Entries with traversal names, symlinks or encryption are still
    returned, so callers must check entry_skip_reason() before reading one.
    """
    infos = zf.infolist()
    if len(infos) > MAX_ZIP_ENTRIES:
        raise UnsafeArchive(f"too many entries ({len(infos)})")
    seen = set()
    total = 0
    for info in infos:
        if info.filename in seen:
            raise UnsafeArchive("duplicate entry names")
        seen.add(info.filename)
        total += info.file_size
        if total > MAX_ZIP_TOTAL_BYTES:
            raise UnsafeArchive("declared uncompressed size too large")
        if info.file_size > MAX_ZIP_ENTRY_BYTES:
            raise UnsafeArchive("entry too large")
        if (info.file_size > _RATIO_FLOOR
                and info.file_size > max(info.compress_size, 1) * MAX_COMPRESSION_RATIO):
            raise UnsafeArchive("suspicious compression ratio")
    return infos


def entry_skip_reason(info: zipfile.ZipInfo) -> Optional[str]:
    """Why an entry must not be read or written, or None when it is fine."""
    if info.flag_bits & 0x1:
        return "encrypted"
    if _bad_name(info.filename):
        return "unsafe name"
    mode = info.external_attr >> 16
    if mode and stat.S_ISLNK(mode):
        return "symlink"
    return None


def read_entry_limited(zf: zipfile.ZipFile, info: zipfile.ZipInfo, dest_path: str,
                       max_bytes: Optional[int] = None) -> int:
    """Stream one entry to dest_path and stop if it produces more than max_bytes.

    The header size can lie, so the bytes are counted while reading. Returns the bytes written.
    """
    limit = min(max_bytes or MAX_ZIP_ENTRY_BYTES, MAX_ZIP_ENTRY_BYTES)
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(dest_path, flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as out, zf.open(info) as src:
            while True:
                chunk = src.read(1024 * 1024)
                if not chunk:
                    break
                written += len(chunk)
                if written > limit:
                    raise UnsafeArchive("entry expanded beyond its limit")
                out.write(chunk)
    except BaseException:
        try:
            os.unlink(dest_path)
        except OSError:
            pass
        raise
    return written


def extract_dex_files(apk_path: str, dest_dir: str, max_files: int = MAX_DEX_FILES) -> List[str]:
    """Copy the DEX entries of an APK into dest_dir under generated names (dex_0.dex, ...).

    Entry names never reach the file system, which rules out zip slip. A total budget across all
    DEX files applies on top of the per entry limit. Raises UnsafeArchive or zipfile.BadZipFile.
    """
    out: List[str] = []
    budget = MAX_ZIP_TOTAL_BYTES
    with zipfile.ZipFile(apk_path, "r") as zf:
        for info in inspect_zip(zf):
            if len(out) >= max_files:
                break
            if info.is_dir() or not _DEX_NAME.search(info.filename):
                continue
            if entry_skip_reason(info):
                continue
            path = os.path.join(dest_dir, f"dex_{len(out)}.dex")
            budget -= read_entry_limited(zf, info, path, max_bytes=budget)
            out.append(path)
    return out


def list_apk_names(apk_path: str) -> List[str]:
    """Entry names of a validated APK. Raises UnsafeArchive or zipfile.BadZipFile."""
    with zipfile.ZipFile(apk_path, "r") as zf:
        return [i.filename for i in inspect_zip(zf)]


# ------------------------------------------------------------ temp directories

@contextmanager
def private_workdir(prefix: str, base: Optional[str] = None) -> Iterator[str]:
    """A unique 0700 directory that is always removed, also when the body raises."""
    path = tempfile.mkdtemp(prefix=f"{prefix}_", dir=base)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)


def dir_size(path: str) -> int:
    total = 0
    for root, _dirs, files in os.walk(path):
        for name in files:
            try:
                total += os.lstat(os.path.join(root, name)).st_size
            except OSError:
                pass
    return total


def tool_env(extra: Optional[dict] = None) -> dict:
    """Environment for child tools. Secrets of this process are not passed on."""
    keep = ("PATH", "HOME", "LANG", "LC_ALL", "JAVA_HOME", "GHIDRA_JAVA_HOME", "TMPDIR", "MVT_STIX2")
    env = {k: v for k, v in os.environ.items() if k in keep}
    env["JAVA_TOOL_OPTIONS"] = JAVA_TOOL_OPTIONS
    env.update(extra or {})
    return env


# ------------------------------------------------------------------ subprocess

def kill_group(pid: int) -> None:
    """SIGKILL a whole process group, which is the child and everything it started."""
    try:
        os.killpg(os.getpgid(pid), signal.SIGKILL)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pid, signal.SIGKILL)
        except OSError:
            pass


def _drain(stream, sink: list, cap: int) -> None:
    kept = 0
    while True:
        chunk = stream.read(65536)
        if not chunk:
            break
        if kept < cap:
            sink.append(chunk[: cap - kept])
            kept += len(chunk[: cap - kept])
    stream.close()


def run_limited(cmd: List[str], timeout: float, cwd: Optional[str] = None, env: Optional[dict] = None,
                max_output: int = MAX_TOOL_OUTPUT, watch_dir: Optional[str] = None,
                max_dir_bytes: int = MAX_TOOL_DIR_BYTES) -> subprocess.CompletedProcess:
    """Run a command without a shell, in its own process group, with a wall clock timeout.

    Output beyond max_output is dropped. When watch_dir grows beyond max_dir_bytes the group is
    killed. The result has timed_out and killed_reason attributes. Never raises on tool failure.
    """
    proc = subprocess.Popen(
        [str(c) for c in cmd], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        cwd=cwd, env=env if env is not None else tool_env(), start_new_session=True, shell=False)
    out: list = []
    err: list = []
    threads = [threading.Thread(target=_drain, args=(proc.stdout, out, max_output), daemon=True),
               threading.Thread(target=_drain, args=(proc.stderr, err, max_output), daemon=True)]
    for t in threads:
        t.start()
    deadline = time.monotonic() + timeout
    reason = None
    try:
        while proc.poll() is None:
            now = time.monotonic()
            if now >= deadline:
                reason = "timeout"
                break
            if watch_dir and dir_size(watch_dir) > max_dir_bytes:
                reason = "disk_limit"
                break
            time.sleep(min(0.5, max(deadline - now, 0.01)))
    finally:
        # Also kills children that outlived the leader, right after exit while the pgid is still ours
        kill_group(proc.pid)
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:  # pragma: no cover
            pass
        for t in threads:
            t.join(timeout=5)
    result = subprocess.CompletedProcess(
        cmd, proc.returncode if proc.returncode is not None else -9,
        b"".join(out).decode("utf-8", "replace"), b"".join(err).decode("utf-8", "replace"))
    result.timed_out = reason == "timeout"
    result.killed_reason = reason
    return result


class SafeProcess:
    """Drop in for asyncio.subprocess.Process that caps output and kills the process group.

    communicate() kills the whole group when it is cancelled (asyncio.wait_for does that on a
    timeout) or fails, so a timed out tool and its children never keep running.
    """

    def __init__(self, proc, max_output: int):
        self._proc = proc
        self._cap = max_output

    @property
    def returncode(self):
        return self._proc.returncode

    @property
    def pid(self):
        return self._proc.pid

    def kill(self):
        kill_group(self._proc.pid)

    async def _read(self, stream) -> bytes:
        if stream is None:
            return b""
        buf, kept = [], 0
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            if kept < self._cap:
                part = chunk[: self._cap - kept]
                buf.append(part)
                kept += len(part)
        return b"".join(buf)

    async def communicate(self, input: Optional[bytes] = None):
        try:
            if self._proc.stdin is not None:
                try:
                    if input is not None:
                        self._proc.stdin.write(input)
                        await self._proc.stdin.drain()
                finally:
                    self._proc.stdin.close()
            out, err = await asyncio.gather(self._read(self._proc.stdout), self._read(self._proc.stderr))
            await self._proc.wait()
            return out, err
        except BaseException:
            kill_group(self._proc.pid)
            try:
                await asyncio.shield(asyncio.wait_for(self._proc.wait(), timeout=5))
            except BaseException:
                pass
            raise


async def safe_exec(*cmd, max_output: int = MAX_TOOL_OUTPUT, **kwargs) -> SafeProcess:
    """asyncio.create_subprocess_exec with a new session and bounded output. Never uses a shell."""
    if kwargs.get("stdin") is None:
        kwargs["stdin"] = asyncio.subprocess.DEVNULL
    kwargs.setdefault("stdout", asyncio.subprocess.PIPE)
    kwargs.setdefault("stderr", asyncio.subprocess.PIPE)
    kwargs["start_new_session"] = True
    proc = await asyncio.create_subprocess_exec(*[str(c) for c in cmd], **kwargs)
    return SafeProcess(proc, max_output)
