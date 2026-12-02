"""The fetch worker: resolve, download and unpack one pinned GitHub archive.

Runs only as ``python -I <absolute path to this file>``, started by `context_audit.acquire`.
It reads one JSON request object from stdin and writes exactly one JSON line to stdout,
``{"status": ..., "commit": ..., "skipped": {...}}``, then exits 0. It writes nothing else
to either stream: nothing the remote sent and nothing from the archive leaves this process
except as the files unpacked into the request's destination.
"""

from __future__ import annotations

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import json
import os

_KEYS = {"owner", "repo", "ref", "dest", "api", "archive"}


class _BadRequest(Exception):
    pass


def _parse(raw: bytes) -> dict:
    request = json.loads(raw)
    if not isinstance(request, dict) or request.keys() != _KEYS:
        raise _BadRequest
    if not all(isinstance(request[k], str) for k in ("owner", "repo", "dest", "api", "archive")):
        raise _BadRequest
    if request["ref"] is not None and not isinstance(request["ref"], str):
        raise _BadRequest
    if not os.path.isabs(request["dest"]) or "\0" in request["dest"]:
        raise _BadRequest
    return request


def run(raw: bytes) -> dict:
    """The reply for one raw request. Never raises an ordinary exception."""
    commit: str | None = None
    try:
        from contextlib import closing

        from context_audit.fetch import Endpoints, FetchError, open_archive, resolve_commit
        from context_audit.target import Target, check_parts
        from context_audit.unpack import UnpackError, unpack

        try:
            request = _parse(raw)
            check_parts(request["owner"], request["repo"], request["ref"])
            target = Target(request["owner"], request["repo"], request["ref"], None)
            endpoints = Endpoints(request["api"], request["archive"])
            commit = resolve_commit(target, endpoints)
            with closing(open_archive(target, commit, endpoints)) as stream:
                unpacked = unpack(stream, Path(request["dest"]))
        except (FetchError, UnpackError) as error:
            return {"status": error.status, "commit": commit, "skipped": {}}
        return {"status": "ok", "commit": commit, "skipped": dict(unpacked.skipped)}
    except Exception:
        return {"status": "worker-failed", "commit": None, "skipped": {}}


def main() -> int:
    try:
        reply = run(sys.stdin.buffer.read())
    except BaseException:
        reply = {"status": "worker-failed", "commit": None, "skipped": {}}
    line = json.dumps(reply, ensure_ascii=True, separators=(",", ":")) + "\n"
    try:
        sys.stdout.write(line)
        sys.stdout.flush()
    except BaseException:
        # The parent treats a missing reply as worker-failed; write nothing to stderr.
        os._exit(0)
    return 0


if __name__ == "__main__":
    sys.exit(main())
