"""Acquire a pinned GitHub archive by supervising the fetch worker.

This process never touches the network and never parses a remote archive. It starts one
`fetch_worker.py` child, hands it one JSON request, and believes it only after end of file
on its stdout and a zero exit, and only when the reply has exactly the documented shape.
Everything else is a fixed failure status. One monotonic deadline covers writing the
request, reading the reply and waiting for exit. On every path the pipes are closed and the
child is reaped; on every path but an accepted reply its whole process group is killed.

With `--plugin`, it then reads the unpacked tree's two marketplace manifests (JSON, each
under a byte cap, through the same no-follow handle the scan uses) to choose the subpath;
only a fixed reason or a validated subpath comes out of that.
"""

from __future__ import annotations

import json
import os
import select
import signal
import subprocess
import sys
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from . import marketplace, stages
from .candidate import CandidateError, Root, RunBudget
from .marketplace import SelectionError
from .report import FETCH_STATUSES
from .state import StateError
from .target import GITHUB_API, GITHUB_ARCHIVE, SHA, Target, subpath_text

WORKER_SECONDS = 120.0
REPLY_MAX_BYTES = 4096
SELECT_SECONDS = 10.0

_WORKER = Path(__file__).resolve().with_name("fetch_worker.py")
_ENV_KEYS = ("SSL_CERT_FILE", "SSL_CERT_DIR")
_REPLY_KEYS = {"status", "commit", "skipped"}
_SKIP_KEYS = frozenset({"link", "special", "too-large", "manifest-dropped"})
_STAGING_ERRORS = (stages.StageError, StateError, OSError)


@dataclass(frozen=True)
class Acquired:
    status: str  # a member of report.FETCH_STATUSES
    commit: str | None
    candidate_id: str | None
    skipped: dict[str, int]
    generation: str | None = None  # the generation of the stage this run published
    selection_error: str | None = None  # why --plugin selected nothing; no stage then


def acquire(target: Target, state_root: Path, endpoints: tuple[str, str] | None = None) -> Acquired:
    """Fetch and unpack `target` in the worker, and publish it as a candidate stage.

    `endpoints` (API origin, archive origin) exists for tests. The caller passes a state root
    that `state.ensure_state` has checked."""
    api, archive = (GITHUB_API, GITHUB_ARCHIVE) if endpoints is None else endpoints
    try:
        temp = stages.temp_tree(state_root)
    except _STAGING_ERRORS:
        return Acquired("staging-failed", None, None, {})
    published = False
    try:
        reply = _supervise(_request(target, temp, api, archive), temp.parent)
        if isinstance(reply, str):
            return Acquired(reply, None, None, {})
        status, commit, skipped = reply["status"], reply["commit"], dict(reply["skipped"])
        # Not a skip of its own: the member is already counted under its kind.
        manifest_dropped = skipped.pop("manifest-dropped", 0) > 0
        if status != "ok":
            return Acquired(status, commit, None, skipped)
        subpath = subpath_text(target)
        if target.plugin is not None:
            if manifest_dropped:
                return Acquired("ok", commit, None, skipped, selection_error="bad-manifest")
            try:
                subpath, declared = _select(temp, target.plugin)
            except SelectionError as e:
                return Acquired("ok", commit, None, skipped, selection_error=e.reason)
            if declared:
                skipped = {**skipped, "unsupported-declaration": declared}
        candidate_id = stages.url_id(target.owner, target.repo, commit, subpath)
        try:
            generation = stages.publish(
                state_root,
                candidate_id,
                temp,
                commit=commit,
                subpath=subpath,
                skipped=skipped,
            )
        except _STAGING_ERRORS:
            return Acquired("staging-failed", commit, None, skipped)
        published = True
        return Acquired("ok", commit, candidate_id, skipped, generation)
    finally:
        if not published:
            with suppress(*_STAGING_ERRORS):
                stages.discard(temp)


def _select(tree: Path, plugin: str) -> tuple[str, int]:
    """The subpath of `plugin` in the unpacked tree, as `stages` takes it, and the count of
    component fields its marketplace entries declare. A selected path is only a name here:
    the scan opens it from the stage one component at a time, without following links."""
    try:
        with Root(tree, RunBudget(deadline=time.monotonic() + SELECT_SECONDS)) as root:
            subpath, declared = marketplace.select(root, plugin)
    except CandidateError:
        raise SelectionError("bad-manifest") from None
    return ("" if subpath is None else subpath.as_posix()), declared


def _request(target: Target, dest: Path, api: str, archive: str) -> bytes:
    request = {
        "owner": target.owner,
        "repo": target.repo,
        "ref": target.ref,
        "dest": str(dest),
        "api": api,
        "archive": archive,
    }
    return json.dumps(request, ensure_ascii=True).encode("ascii")


def _supervise(request: bytes, cwd: Path) -> dict | str:
    """The worker's accepted reply, or a failure status."""
    deadline = time.monotonic() + WORKER_SECONDS
    env = {key: os.environ[key] for key in _ENV_KEYS if key in os.environ}
    try:
        proc = subprocess.Popen(
            [sys.executable, "-I", str(_WORKER)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
            cwd=cwd,
            env=env,
        )
    except (OSError, ValueError, subprocess.SubprocessError):
        return "worker-failed"
    accepted = False
    try:
        failure = _write(proc, request, deadline)
        if failure is not None:
            return failure
        out = _read(proc, deadline)
        if isinstance(out, str):
            return out
        code = _exit_code(proc.pid, deadline)
        if code is None:
            return "timeout"
        reply = _validate(out) if code == 0 else None
        if reply is None:
            return "worker-failed"
        accepted = True
        return reply
    except (OSError, ValueError, subprocess.SubprocessError):
        return "worker-failed"
    finally:
        for pipe in (proc.stdin, proc.stdout):
            if pipe is not None:
                with suppress(OSError):
                    pipe.close()
        if not accepted:
            # The leader is not yet reaped, so its pid still names the group, and the
            # kill reaches descendants that outlive it.
            with suppress(OSError):
                os.killpg(proc.pid, signal.SIGKILL)
        with suppress(subprocess.SubprocessError, OSError):
            proc.wait(timeout=5)


def _write(proc: subprocess.Popen[bytes], request: bytes, deadline: float) -> str | None:
    """Write the whole request to a non-blocking stdin, then close it."""
    assert proc.stdin is not None
    fd = proc.stdin.fileno()
    os.set_blocking(fd, False)
    view = memoryview(request)
    while view:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([], [fd], [], left)[1]:
            return "timeout"
        try:
            view = view[os.write(fd, view) :]
        except BlockingIOError:
            continue
        except BrokenPipeError:
            return "worker-failed"
    proc.stdin.close()
    return None


def _read(proc: subprocess.Popen[bytes], deadline: float) -> bytes | str:
    """Standard output up to end of file, or a failure status."""
    assert proc.stdout is not None
    fd = proc.stdout.fileno()
    out = b""
    while True:
        left = deadline - time.monotonic()
        if left <= 0 or not select.select([fd], [], [], left)[0]:
            return "timeout"
        chunk = os.read(fd, REPLY_MAX_BYTES + 1 - len(out))
        if not chunk:
            return out
        out += chunk
        if len(out) > REPLY_MAX_BYTES:
            return "worker-failed"


def _exit_code(pid: int, deadline: float) -> int | None:
    """The leader's exit code (-1 if it did not exit normally), or None past the deadline.

    Waits without reaping, so the pid keeps naming the process group for a later kill."""
    while True:
        info = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        if info is not None and info.si_pid == pid:
            return info.si_status if info.si_code == os.CLD_EXITED else -1
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        time.sleep(min(0.01, left))


def _unique(pairs: list[tuple[str, object]]) -> dict:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate key")
    return result


def _validate(out: bytes) -> dict | None:
    """The reply when it is exactly one object of the documented shape, else None."""
    try:
        reply = json.loads(out, object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        return None
    if not isinstance(reply, dict) or reply.keys() != _REPLY_KEYS:
        return None
    status, commit, skipped = reply["status"], reply["commit"], reply["skipped"]
    if not isinstance(status, str) or status not in FETCH_STATUSES:
        return None
    if commit is None:
        if status == "ok":
            return None
    elif not isinstance(commit, str) or not SHA.fullmatch(commit):
        return None
    if not isinstance(skipped, dict) or not all(
        key in _SKIP_KEYS and type(count) is int and count >= 0 for key, count in skipped.items()
    ):
        return None
    return reply
