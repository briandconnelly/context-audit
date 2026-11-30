"""Owner-only state directory: keyed digests, a locked event log, and counters.

The directory must be a real directory owned by the user, not a symlink. Every file in it
is opened with O_NOFOLLOW and O_NONBLOCK and checked as a regular file on the open
descriptor, and temporary files are created exclusively under unique names, so a link or
special file planted in the directory is refused, never followed or blocked on.
"""

from __future__ import annotations

import fcntl
import hashlib
import hmac
import json
import os
import secrets
import stat
from collections.abc import Generator, Mapping
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path

COUNTER_NAMES = (
    "calls_requested",
    "results_delivered",
    "fully_scanned",
    "partly_scanned",
    "not_scanned",
    "nested_results",
    "metadata_items",
)
PI_COUNTERS = frozenset({"nested_results", "metadata_items"})
HOSTS = ("claude", "codex", "pi")
EVENTS_CAP_BYTES = 5 * 1024 * 1024
DIGEST_LEN = 16


class StateError(Exception):
    """The state directory cannot be created, read, or written."""


def state_dir(env: Mapping[str, str] | None = None) -> Path:
    """Resolve the state directory without creating it."""
    env = os.environ if env is None else env
    if home := env.get("CONTEXT_AUDIT_HOME"):
        return Path(home)
    if xdg := env.get("XDG_STATE_HOME"):
        return Path(xdg) / "context-audit"
    base = Path(env["HOME"]) if env.get("HOME") else Path.home()
    return base / ".local" / "state" / "context-audit"


def ensure_state(root: Path) -> Path:
    """Create root with mode 0700 (parents too) and return it. Raises StateError when root
    is a symlink, not a directory, or not owned by the user."""
    try:
        root.mkdir(mode=0o700, parents=True, exist_ok=True)
        info = os.lstat(root)
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise StateError(f"state directory {root} is not a directory (or is a symlink)")
        if info.st_uid != os.getuid():
            raise StateError(f"state directory {root} is not owned by this user")
        if stat.S_IMODE(info.st_mode) != 0o700:
            os.chmod(root, 0o700, follow_symlinks=False)
    except OSError as e:
        raise StateError(f"cannot create state directory {root}: {e.strerror}") from e
    return root


def _open(path: Path, flags: int, mode: int = 0o600) -> int:
    """Open a state file without following a symlink or blocking on a special file;
    raises OSError, or StateError when it is not a regular file."""
    fd = os.open(path, flags | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, mode)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise StateError(f"{path} is not a regular file")
    except BaseException:
        os.close(fd)
        raise
    return fd


def _read_bytes(path: Path) -> bytes:
    fd = _open(path, os.O_RDONLY)
    with os.fdopen(fd, "rb") as f:
        return f.read()


def _write_new(root: Path, stem: str, data: bytes, target: Path) -> None:
    """Write data to an exclusively created, uniquely named file, then rename it over
    target."""
    tmp = root / f"{stem}.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp, target)
    finally:
        tmp.unlink(missing_ok=True)


@contextmanager
def _locked(root: Path) -> Generator[None]:
    try:
        fd = _open(root / "lock", os.O_WRONLY | os.O_CREAT)
    except OSError as e:
        raise StateError(f"cannot write state directory {root}: {e.strerror}") from e
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        yield
    except OSError as e:
        raise StateError(f"cannot write state directory {root}: {e.strerror}") from e
    finally:
        os.close(fd)


def _key(root: Path) -> bytes:
    path = root / "key"
    try:
        key = _read_bytes(path)
    except FileNotFoundError:
        with _locked(root):
            for stale in root.glob("key.*.tmp"):
                stale.unlink(missing_ok=True)
            if not os.path.lexists(path):
                # Write the whole key under a temporary name, then rename it into place
                # (no hard links needed), so a reader outside the lock never sees an
                # empty or partial key. Creators are serialized by the lock.
                _write_new(root, "key", secrets.token_bytes(32), path)
            key = _read_bytes(path)
    except OSError as e:
        raise StateError(f"cannot read key in {root}: {e.strerror}") from e
    if len(key) != 32:
        raise StateError(f"key in {root} is not 32 bytes")
    return key


def span_digest(root: Path, text: str) -> str:
    """Keyed digest of text: HMAC-SHA256 hex, first 16 characters."""
    mac = hmac.new(_key(root), text.encode("utf-8", "surrogatepass"), hashlib.sha256)
    return mac.hexdigest()[:DIGEST_LEN]


def _trim(path: Path, root: Path) -> int:
    data = _read_bytes(path)
    keep = data[len(data) - EVENTS_CAP_BYTES // 2 :]
    nl = keep.find(b"\n")
    keep = keep[nl + 1 :] if nl != -1 else b""
    _write_new(root, "events.jsonl", keep, path)
    return len(keep)


def _mark_trimmed(root: Path) -> None:
    stamp = (datetime.now(UTC).isoformat() + "\n").encode()
    _write_new(root, "trimmed", stamp, root / "trimmed")


def _event_line(record: dict) -> bytes:
    return (json.dumps(record, ensure_ascii=True, separators=(",", ":")) + "\n").encode()


def _append(path: Path, data: bytes) -> tuple[int, int]:
    fd = _open(path, os.O_RDWR | os.O_CREAT | os.O_APPEND)
    try:
        size = os.fstat(fd).st_size
        # A killed writer can leave a partial last line. Isolate it from the next batch.
        prefix = b"\n" if size and os.pread(fd, 1, size - 1) != b"\n" else b""
        written = os.write(fd, prefix + data)
        return size + written, max(0, written - len(prefix))
    finally:
        os.close(fd)


def append_event(root: Path, record: dict) -> None:
    """Append one JSON line to events.jsonl under the lock; trim at the size cap."""
    line = _event_line(record)
    path = root / "events.jsonl"
    with _locked(root):
        try:
            size, written = _append(path, line)
            if written != len(line):
                raise StateError(f"short event write in {root}")
            if size >= EVENTS_CAP_BYTES:
                _trim(path, root)
                _mark_trimmed(root)
        except OSError as e:
            raise StateError(f"cannot write events in {root}: {e.strerror}") from e


def _validate_counts(host: str | None, counts: Mapping[str, int]) -> None:
    unknown = set(counts) - set(COUNTER_NAMES)
    if unknown:
        raise ValueError(f"unknown counter(s): {', '.join(sorted(unknown))}")
    if host is not None and host not in HOSTS:
        raise ValueError("unknown observation host")


def _bump(root: Path, host: str | None, counts: Mapping[str, int]) -> None:
    totals, by_host = _read_counter_data(root)
    for name, n in counts.items():
        totals[name] = totals.get(name, 0) + n
        if host is not None and (host == "pi" or name not in PI_COUNTERS):
            scoped = by_host.setdefault(host, {})
            scoped[name] = scoped.get(name, 0) + n
    data = {**totals, "by_host": by_host}
    _write_new(root, "counters.json", json.dumps(data).encode(), root / "counters.json")


def bump(root: Path, *, host: str | None = None, **counts: int) -> None:
    """Add counts to counters.json under the lock."""
    _validate_counts(host, counts)
    with _locked(root):
        try:
            _bump(root, host, counts)
        except OSError as e:
            raise StateError(f"cannot write counters in {root}: {e.strerror}") from e


def record_result(root: Path, records: list[dict], *, host: str | None, **counts: int) -> set[str]:
    """Append observation records and then update their counters under one writer lock.

    This is not atomic against process termination: a kill during the append may leave
    partial records, and a kill after the append may leave records without their count.
    Counters advance only after every record has been appended and survived trimming.
    Return the finding IDs written and retained, even if the counter update fails.
    """
    _validate_counts(host, counts)
    lines = [_event_line(record) for record in records]
    data = b"".join(lines)
    written = retained_from = 0
    try:
        with _locked(root):
            if data:
                path = root / "events.jsonl"
                size, written = _append(path, data)
                if written == len(data) and size >= EVENTS_CAP_BYTES:
                    retained_from = len(data) - _trim(path, root)
                    _mark_trimmed(root)
            if written == len(data) and retained_from <= 0:
                _bump(root, host, counts)
    except (OSError, StateError):
        pass  # The warning can still refer to any findings already on record.
    recorded: set[str] = set()
    offset = 0
    for record, line in zip(records, lines, strict=True):
        fid = record.get("finding_id")
        if isinstance(fid, str) and offset >= retained_from and offset + len(line) <= written:
            recorded.add(fid)
        offset += len(line)
    return recorded


def read_events(root: Path) -> list[dict]:
    """Return every whole JSON object line; skip lines that do not parse."""
    return read_events_counted(root)[0]


def read_events_counted(root: Path) -> tuple[list[dict], int]:
    """Every whole JSON object line, and how many non-blank lines were rejected
    (did not parse, or parsed to something other than an object)."""
    try:
        raw = _read_bytes(root / "events.jsonl")
    except FileNotFoundError:
        return [], 0
    except OSError as e:
        raise StateError(f"cannot read events in {root}: {e.strerror}") from e
    events = []
    rejected = 0
    for line in raw.splitlines():
        if not line.strip():
            continue
        try:
            obj = json.loads(line)
        except (ValueError, RecursionError):
            rejected += 1
            continue
        if isinstance(obj, dict):
            events.append(obj)
        else:
            rejected += 1
    return events, rejected


def _counter_values(data: object, *, pi: bool) -> dict[str, int]:
    if not isinstance(data, dict):
        return {}
    return {
        name: value
        for name, value in data.items()
        if name in COUNTER_NAMES
        and (pi or name not in PI_COUNTERS)
        and isinstance(value, int)
        and not isinstance(value, bool)
        and value >= 0
    }


def _read_counter_data(root: Path) -> tuple[dict[str, int], dict[str, dict[str, int]]]:
    try:
        data = json.loads(_read_bytes(root / "counters.json").decode("utf-8", "replace"))
    except (FileNotFoundError, ValueError, RecursionError):
        return {}, {}
    except OSError as e:
        raise StateError(f"cannot read counters in {root}: {e.strerror}") from e
    if not isinstance(data, dict):
        return {}, {}
    scoped = data.get("by_host")
    by_host = {
        host: _counter_values(scoped[host], pi=host == "pi")
        for host in HOSTS
        if isinstance(scoped, dict) and host in scoped and isinstance(scoped[host], dict)
    }
    totals = {k: v for k, v in data.items() if k in COUNTER_NAMES and isinstance(v, int)}
    return totals, by_host


def read_counters(root: Path) -> dict[str, int]:
    """Return the aggregate counters; an absent or broken file reads as empty."""
    return _read_counter_data(root)[0]


def read_host_counters(root: Path, host: str) -> tuple[dict[str, int], bool]:
    """Return the selected host's counters and whether any counts are unattributed."""
    totals, by_host = _read_counter_data(root)
    unattributed = any(
        total > sum(scoped.get(name, 0) for scoped in by_host.values())
        for name, total in totals.items()
    )
    return by_host.get(host, {}), unattributed
