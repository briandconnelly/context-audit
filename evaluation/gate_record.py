"""The committed gate record: the evaluation gates' verdicts, bound to the files they judged.

Some gates need artifacts from a live run (the probe's transcript-readback receipt) that
CI cannot produce, so CI does not rerun the gates. Instead `python -m evaluation.gates
--record` writes this record, the owner commits it, and the publish job runs
`python -m evaluation.gate_record verify`, which refuses unless the record passed and was
taken on exactly the files being published.

A record cannot name its own commit (committing it changes the commit), so it binds to
`inputs_digest`: SHA-256 over the tracked files that ship (the release builder's list) and
the ones that judge or publish them, taken when the gate run begins. The record holds gate
names and verdicts only, never corpus text.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import os
import stat
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECORD = ROOT / "evaluation" / "gate-record.json"
SCHEMA = 1
# Every gate evaluation.gates reports on a full run; a record must carry exactly these.
REQUIRED_GATES = (
    "canaries", "in-scope recall", "controls", "held-out controls", "benign",
    "instructional prose", "hook latency", "seeded warning investigated end to end",
)  # fmt: skip
VERDICTS = ("pass", "fail", "not measured")
# Beyond what ships (the release builder's own list): what judges it and what publishes it.
# A prefix ending in "/" covers a directory.
EVALUATION_INPUTS = ("evaluation/", "probe/", "scripts/", ".github/")


def _release_inputs(top: Path) -> tuple[str, ...]:
    spec = importlib.util.spec_from_file_location(
        "_build_release_tree", top / "scripts" / "build-release-tree.py"
    )
    assert spec is not None and spec.loader is not None
    builder = importlib.util.module_from_spec(spec)
    saved, sys.dont_write_bytecode = sys.dont_write_bytecode, True  # no __pycache__ in scripts/
    try:
        spec.loader.exec_module(builder)
    finally:
        sys.dont_write_bytecode = saved
    return tuple(builder.FILES) + tuple(f"{t.rstrip('/')}/" for t in builder.TREES)


def _covered(path: str, inputs: tuple[str, ...]) -> bool:
    return any(path.startswith(p) if p.endswith("/") else path == p for p in inputs)


def _resolved(path: Path) -> bytes:
    """What a symlink resolves to: its target's kind, executable bit and contents."""
    try:
        info = os.stat(path)
        mode = b"exec" if info.st_mode & stat.S_IXUSR else b"file"
        return mode + b"\0" + path.read_bytes()
    except OSError:
        return b"dangling"


def inputs_digest(top: Path = ROOT) -> str:
    """SHA-256 over the covered tracked files' names, kinds, executable bits and
    working-tree contents, so an uncommitted edit or a chmod changes it. Covered: every
    path the release builder ships, plus EVALUATION_INPUTS. The record itself is left out."""
    inputs = _release_inputs(top) + EVALUATION_INPUTS
    listed = subprocess.run(
        ["git", "-C", str(top), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", "surrogateescape")
    skip = RECORD.relative_to(ROOT).as_posix()
    h = hashlib.sha256()
    for name in sorted(p for p in listed.split("\0") if p and _covered(p, inputs) and p != skip):
        path = top / name
        try:
            info = os.lstat(path)
            if stat.S_ISLNK(info.st_mode):
                # The release builder copies with shutil.copy2, which follows the link, so
                # bind the link text and what it resolves to.
                link = os.readlink(path).encode("utf-8", "surrogateescape")
                kind, data = b"link", link + b"\0" + _resolved(path)
            else:
                kind = b"exec" if info.st_mode & stat.S_IXUSR else b"file"
                data = path.read_bytes()
        except OSError:
            kind, data = b"missing", b""
        h.update(name.encode("utf-8", "surrogateescape") + b"\0" + kind + b"\0")
        h.update(str(len(data)).encode() + b"\0" + data)
    return h.hexdigest()


def verdicts(gates) -> dict[str, str]:
    """Each gate's verdict: "pass", "fail", or "not measured"."""
    return {
        g.name: "not measured" if not g.measured or g.passed is None
        else "pass" if g.passed else "fail"
        for g in gates
    }  # fmt: skip


def write(gates, digest: str, path: Path = RECORD, top: Path = ROOT) -> dict:
    """Write the record for `gates`, measured on files whose digest was `digest` when the
    run began. Refuses (ValueError) if the files changed during the run."""
    if inputs_digest(top) != digest:
        raise ValueError("covered files changed while the gates ran; no record written")
    v = verdicts(gates)
    record = {
        "schema": SCHEMA,
        "inputs_digest": digest,
        "passed": sorted(v) == sorted(REQUIRED_GATES) and all(x == "pass" for x in v.values()),
        "gates": v,
    }
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return record


def check(path: Path = RECORD, top: Path = ROOT) -> str:
    """ "" when the record allows publishing; otherwise a fixed reason. Text from the
    record is printed only after it is validated as a known gate name or verdict."""
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return "not checked: no gate record is committed"
    except (OSError, ValueError):
        return "not checked: the gate record cannot be read"
    if not isinstance(record, dict) or record.get("schema") != SCHEMA:
        return "not checked: the gate record has an unknown schema"
    if record.get("inputs_digest") != inputs_digest(top):
        return "not checked: the gate record was taken on other files than these"
    gates = record.get("gates")
    if not isinstance(gates, dict) or sorted(gates) != sorted(REQUIRED_GATES):
        return "not checked: the gate record does not list exactly the required gates"
    if any(v not in VERDICTS for v in gates.values()):
        return "not checked: the gate record has an unknown verdict"
    bad = [k for k in REQUIRED_GATES if gates[k] != "pass"]
    if bad:
        return "failed: " + ", ".join(f"{k} ({gates[k]})" for k in bad)
    if record.get("passed") is not True:
        return "failed: the record's passed flag is not true"
    return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m evaluation.gate_record")
    parser.add_argument("command", choices=["verify", "digest"])
    parser.add_argument("--record", type=Path, default=RECORD)
    args = parser.parse_args(argv)
    if args.command == "digest":
        print(inputs_digest())
        return 0
    why = check(args.record)
    print(why or "gate record: passed, taken on these files")
    return 1 if why else 0


if __name__ == "__main__":
    sys.exit(main())
