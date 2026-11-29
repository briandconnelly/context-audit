"""The committed gate record: the evaluation gates' verdicts, bound to the files they judged.

Some gates need artifacts from a live run (the probe's transcript-readback receipt) that
CI cannot produce, so CI does not rerun the gates. Instead `python -m evaluation.gates
--record` writes this record, the owner commits it, and the publish job runs
`python -m evaluation.gate_record verify`, which refuses unless the record passed and was
taken on exactly the files being published.

A record cannot name its own commit (committing it changes the commit), so it binds to
`inputs_digest`: SHA-256 over the names and contents of the tracked files that can change a
gate's verdict or what ships. The record holds gate names and verdicts only, never corpus
text.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RECORD = ROOT / "evaluation" / "gate-record.json"
SCHEMA = 1
# Tracked paths the digest covers: a prefix ending in "/" covers a directory.
INPUTS = (
    "context_audit/", "hooks/", "bin/", "skills/", "evaluation/", "probe/",
    ".claude-plugin/", "pyproject.toml", "uv.lock",
)  # fmt: skip


def _covered(path: str) -> bool:
    return any(path.startswith(p) if p.endswith("/") else path == p for p in INPUTS)


def inputs_digest(top: Path = ROOT) -> str:
    """SHA-256 over the covered tracked files' names and working-tree contents, so an
    uncommitted edit changes it. The record itself is left out."""
    listed = subprocess.run(
        ["git", "-C", str(top), "ls-files", "-z"], capture_output=True, check=True
    ).stdout.decode("utf-8", "surrogateescape")
    skip = RECORD.relative_to(ROOT).as_posix()
    h = hashlib.sha256()
    for name in sorted(p for p in listed.split("\0") if p and _covered(p) and p != skip):
        try:
            data = (top / name).read_bytes()
        except OSError:
            data = None
        h.update(name.encode("utf-8", "surrogateescape") + b"\0")
        h.update(b"-\0" if data is None else str(len(data)).encode() + b"\0" + data)
    return h.hexdigest()


def verdicts(gates) -> dict[str, str]:
    """Each gate's verdict: "pass", "fail", or "not measured"."""
    return {
        g.name: "not measured" if not g.measured or g.passed is None
        else "pass" if g.passed else "fail"
        for g in gates
    }  # fmt: skip


def write(gates, path: Path = RECORD, top: Path = ROOT) -> dict:
    v = verdicts(gates)
    record = {
        "schema": SCHEMA,
        "inputs_digest": inputs_digest(top),
        "passed": all(x == "pass" for x in v.values()),
        "gates": v,
    }
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")
    return record


def check(path: Path = RECORD, top: Path = ROOT) -> str:
    """ "" when the record allows publishing; otherwise why not."""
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
    if not isinstance(gates, dict) or not gates:
        return "not checked: the gate record lists no gates"
    bad = sorted(k for k, v in gates.items() if v != "pass")
    if bad or record.get("passed") is not True:
        return "failed: " + ", ".join(f"{k} ({gates[k]})" for k in bad)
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
