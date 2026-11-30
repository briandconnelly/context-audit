"""Coverage receipts: what the probe showed the packaged hooks doing on one harness build.

The probe writes ``receipts.json`` into the state directory; `status` and `scan` read it.
A receipt names its host (Claude Code or pi). It counts only when it matches the installed
version of that host, this plugin's version, and the digest of this build's runtime files
(`build_digest`), and only for the frontend and the permission mode (Claude Code) or MCP
exposure (pi) it was taken in; every other behaviour, including one whose receipt came from
another build, is reported ``unverified``.

A receipt written before receipts named a host has no ``host`` key and keeps its version under
``claude_version``; it reads as a Claude Code receipt.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import secrets
import select
import signal
import stat
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from context_audit.report import (
    CAPABILITY_BEHAVIOURS,
    FRONTENDS,
    PERMISSION_MODES,
    PI_CAPABILITY_BEHAVIOURS,
    PI_EXPOSURES,
    PI_FRONTENDS,
    VERSION_UNKNOWN,
    pi_unverified_entry,
    unverified_entry,
)

__all__ = [
    "VERSION_UNKNOWN", "Receipt", "build_digest", "capability", "read_receipts", "write_receipts",
]  # fmt: skip

RECEIPT_STATUSES = ("shown", "not_shown", "inconclusive")
HOSTS = ("claude", "pi")
# When receipts for one behaviour, frontend and mode disagree, the least favourable wins.
_WORST_FIRST = ("not_shown", "inconclusive", "shown")
MAX_BYTES = 1024 * 1024
_VERSION = re.compile(r"^(\d+(?:\.\d+)+)(?: \(Claude Code\))?$")
_PI_VERSION = re.compile(r"^(\d+(?:\.\d+)+)$")
VERSION_TIMEOUT = 2.0
VERSION_MAX_BYTES = 200


@dataclass(frozen=True)
class Receipt:
    behaviour: str  # one of the host's behaviours (CAPABILITY_BEHAVIOURS, PI_CAPABILITY_BEHAVIOURS)
    status: str  # one of RECEIPT_STATUSES
    host_version: str  # the version of the host the receipt was taken on
    plugin_version: str
    frontend: str  # one of FRONTENDS (claude) or PI_FRONTENDS (pi)
    mode: str  # a permission mode (claude, PERMISSION_MODES) or MCP exposure (pi, PI_EXPOSURES)
    build: str  # build_digest() of the plugin the receipt was taken on
    host: str = "claude"  # one of HOSTS


# Per host: its behaviours, frontends, modes, and the key its mode is stored under.
_SCHEMA = {
    "claude": (CAPABILITY_BEHAVIOURS, FRONTENDS, PERMISSION_MODES, "permission_mode"),
    "pi": (PI_CAPABILITY_BEHAVIOURS, PI_FRONTENDS, PI_EXPOSURES, "exposure"),
}
_COMMON = ("behaviour", "status", "plugin_version", "frontend", "build")
_LEGACY_KEYS = frozenset({*_COMMON, "claude_version", "permission_mode"})


def _keys(host: str) -> frozenset[str]:
    return frozenset({*_COMMON, "host", "host_version", _SCHEMA[host][3]})


# The plugin's runtime files, which a receipt's build digest covers. In a repository or
# release tree they sit beside the package; a wheel carries hooks/ and bin/ inside the
# package under _runtime/ (see pyproject.toml), the pi extension and package.json included.
_PACKAGE = Path(__file__).resolve().parent


def _runtime_files(top: Path) -> list[tuple[str, Path]]:
    package = top / "context_audit"
    beside = (top / "hooks" / "hooks.json").is_file()
    extra = top if beside else package / "_runtime"
    files = [(f"context_audit/{p.name}", p) for p in package.glob("*.py")]
    files.append(("hooks/hooks.json", extra / "hooks" / "hooks.json"))
    bin_dir = extra / "bin"
    if bin_dir.is_dir():
        files += [(f"bin/{p.name}", p) for p in bin_dir.iterdir() if p.is_file()]
    files.append(("package.json", extra / "package.json"))
    ext_dir = extra / "extensions"
    ts = sorted(ext_dir.glob("*.ts")) if ext_dir.is_dir() else []
    files += [(f"extensions/{p.name}", p) for p in ts]
    if not ts:
        files.append(("extensions/context-audit.ts", ext_dir / "context-audit.ts"))
    return sorted(files)


def build_digest(top: Path | None = None) -> str:
    """SHA-256 (first 16 hex characters) over the runtime files' names and contents:
    context_audit/*.py, hooks/hooks.json, bin/*, the pi manifest package.json, and the pi
    extensions extensions/*.ts. A missing file is hashed as missing (with no extension,
    extensions/context-audit.ts is hashed as missing)."""
    h = hashlib.sha256()
    for name, path in _runtime_files(top or _PACKAGE.parent):
        try:
            data = path.read_bytes()
        except OSError:
            data = None
        h.update(name.encode() + b"\0")
        h.update(b"-\0" if data is None else str(len(data)).encode() + b"\0" + data)
    return h.hexdigest()[:16]


def _valid(r: Receipt) -> bool:
    if r.host not in _SCHEMA:
        return False
    behaviours, frontends, modes, _ = _SCHEMA[r.host]
    keys = ("behaviour", "status", "host_version", "plugin_version", "frontend", "mode", "build")
    return (
        all(isinstance(getattr(r, k), str) for k in keys)
        and r.behaviour in behaviours
        and r.status in RECEIPT_STATUSES
        and r.frontend in frontends
        and r.mode in modes
    )


def _to_json(r: Receipt) -> dict:
    return {
        "host": r.host,
        "behaviour": r.behaviour,
        "status": r.status,
        "host_version": r.host_version,
        "plugin_version": r.plugin_version,
        "frontend": r.frontend,
        _SCHEMA[r.host][3]: r.mode,
        "build": r.build,
    }


def _from_json(item: object) -> Receipt | None:
    if not isinstance(item, dict):
        return None
    keys = frozenset(item)
    if keys == _LEGACY_KEYS:
        host, version, mode = "claude", item["claude_version"], item["permission_mode"]
    else:
        host = item.get("host")
        if not isinstance(host, str) or host not in _SCHEMA or keys != _keys(host):
            return None
        version, mode = item["host_version"], item[_SCHEMA[host][3]]
    r = Receipt(item["behaviour"], item["status"], version, item["plugin_version"],
                item["frontend"], mode, item["build"], host)  # fmt: skip
    return r if _valid(r) else None


def receipt_from_json(item: object) -> Receipt | None:
    """One receipts.json record as a validated Receipt, or None when it is not one."""
    return _from_json(item)


def write_receipts(root: Path, receipts: list[Receipt]) -> None:
    """Replace root/receipts.json, owner-only."""
    bad = [r for r in receipts if not _valid(r)]
    if bad:
        raise ValueError(f"invalid receipt(s): {bad}")
    path = root / "receipts.json"
    tmp = root / f"receipts.json.{secrets.token_hex(8)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"receipts": [_to_json(r) for r in receipts]}, f, indent=1)
        os.replace(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def _read_bytes(path: Path) -> bytes | None:
    """A regular, non-symlinked file of at most MAX_BYTES, else None."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_BYTES:
            return None
        data = os.read(fd, MAX_BYTES + 1)
    finally:
        os.close(fd)
    return data if len(data) <= MAX_BYTES else None


def read_receipts(root: Path) -> list[Receipt]:
    """Every well-formed receipt in root/receipts.json, for any host; any failure reads as
    none."""
    try:
        raw = _read_bytes(root / "receipts.json")
        if raw is None:
            return []
        data = json.loads(raw.decode("utf-8"))
        items = data.get("receipts") if isinstance(data, dict) else None
        out = []
        for item in items if isinstance(items, list) else []:
            r = _from_json(item)
            if r is not None:
                out.append(r)
        return out
    except Exception:  # noqa: BLE001 - a hostile or broken file reads as no receipts
        return []


def capability(
    root: Path,
    host_version: str | None,
    plugin_version: str,
    build: str | None = None,
    *,
    host: str = "claude",
) -> list[dict]:
    """One entry per behaviour of ``host`` and (frontend, permission mode or exposure) with a
    matching receipt of that host, and an unverified entry for each behaviour with none.
    `build` defaults to this build's digest. A Claude Code entry names its
    ``permission_mode``, a pi entry its ``exposure``."""
    build = build_digest() if build is None else build
    behaviours, _, _, mode_key = _SCHEMA[host]
    found: dict[tuple[str, str, str], str] = {}
    if host_version is not None:
        for r in read_receipts(root):
            if r.host != host:
                continue
            if r.host_version != host_version or r.plugin_version != plugin_version:
                continue
            if r.build != build:
                continue
            key = (r.behaviour, r.frontend, r.mode)
            found[key] = min(found.get(key, "shown"), r.status, key=_WORST_FIRST.index)
    out: list[dict] = []
    for b in behaviours:
        here = sorted(k for k in found if k[0] == b)
        if not here:
            out.append(pi_unverified_entry(b) if host == "pi" else unverified_entry(b))
        for key in here:
            out.append({"behaviour": b, "status": found[key], "frontend": key[1], mode_key: key[2]})
    return out


def parse_claude_version(stdout: str) -> str | None:
    m = _VERSION.match(stdout.strip())
    return m.group(1) if m else None


def _read_capped(proc: subprocess.Popen[bytes], deadline: float) -> bytes | None:
    """Standard output up to EOF, or None past the deadline or VERSION_MAX_BYTES."""
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    out = b""
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            return None
        chunk = os.read(fd, VERSION_MAX_BYTES + 1 - len(out))
        if not chunk:
            return out
        out += chunk
        if len(out) > VERSION_MAX_BYTES:
            return None


def parse_pi_version(stdout: str) -> str | None:
    m = _PI_VERSION.match(stdout.strip())
    return m.group(1) if m else None


def installed_claude_version() -> str | None:
    """`claude --version`, or None on any failure. For the CLI only, never the hook.

    Reads at most VERSION_MAX_BYTES of standard output within VERSION_TIMEOUT seconds."""
    out = _bounded_stdout(["claude", "--version"])
    return None if out is None else parse_claude_version(out)


def installed_pi_version() -> str | None:
    """`pi --version`, or None on any failure, bounded as installed_claude_version is. For the
    CLI only, never the hook or the extension.

    pi does startup work in its working and agent directories on some versions, so it runs in
    a fresh temporary directory, which is also its home, temp and agent directory, with only
    PATH passed on from the caller's environment."""
    import tempfile

    try:
        with tempfile.TemporaryDirectory(prefix="context-audit-pi-") as tmp:
            env = {"PATH": os.environ.get("PATH", ""), "HOME": tmp, "TMPDIR": tmp,
                   "PI_CODING_AGENT_DIR": os.path.join(tmp, "agent"), "PI_OFFLINE": "1",
                   "PI_TELEMETRY": "0"}  # fmt: skip
            out = _bounded_stdout(["pi", "--version"], cwd=tmp, env=env)
    except OSError:
        return None
    return None if out is None else parse_pi_version(out)


def _bounded_stdout(
    argv: list[str], *, cwd: str | None = None, env: dict[str, str] | None = None
) -> str | None:
    """argv's standard output when it exits 0 within VERSION_TIMEOUT seconds having printed at
    most VERSION_MAX_BYTES, else None."""
    deadline = time.monotonic() + VERSION_TIMEOUT
    try:
        proc = subprocess.Popen(
            argv,
            cwd=cwd,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    try:
        out = _read_capped(proc, deadline)
        code = None
        if out is not None:
            code = proc.wait(timeout=max(0.01, deadline - time.monotonic()))
    except (OSError, ValueError, subprocess.SubprocessError):
        return None
    finally:
        if proc.poll() is None:
            with contextlib.suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
            with contextlib.suppress(subprocess.SubprocessError):
                proc.wait(timeout=1)
        if proc.stdout is not None:
            proc.stdout.close()
    if out is None or code != 0:
        return None
    return out.decode("utf-8", "replace")
