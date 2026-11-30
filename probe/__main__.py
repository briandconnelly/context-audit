"""Run probe scenarios: ``uv run python -m probe [--only NAME ...] [--out DIR]``."""

from __future__ import annotations

import argparse
import os
import sys
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from context_audit import __version__ as PLUGIN_VERSION
from context_audit.receipts import Receipt, read_receipts, write_receipts
from probe.pty_runner import run_interactive
from probe.report import write_report
from probe.runner import CLAUDE_ARGV0, run_scenario
from probe.sandbox import Sandbox
from probe.scenario import Result, Scenario
from probe.scenarios import ALL_SCENARIOS
from probe.scenarios.interactive import DRIVE, START
from probe.scenarios.packaged import apply_baseline, to_receipts

RESEARCH = Path(__file__).resolve().parent.parent / "docs" / "research"


def claude_version() -> str:
    """The installed version, asked for inside the sandbox like every other run of the CLI."""
    with tempfile.TemporaryDirectory(prefix="ctxa-version-") as tmp:
        done = Sandbox(Path(tmp)).run([CLAUDE_ARGV0, "--version"], cwd=Path(tmp), timeout=30)
    return done.stdout.strip().removesuffix(" (Claude Code)") or "unknown"


def _run(scenario: Scenario, out: Path) -> Result:
    if scenario.interactive:
        steps, until = DRIVE.get(scenario.name, ([START], None))
        return run_interactive(scenario, steps, out / scenario.name, until=until, timeout=90)
    return run_scenario(scenario, out / scenario.name)


def _save_receipts(home: Path, results: list[Result]) -> Path:
    """Merge this run's receipts into home/receipts.json, replacing older ones it re-probed."""
    new = to_receipts(results, claude_version=claude_version(), plugin_version=PLUGIN_VERSION)
    return _merge_receipts(home, new)


def _merge_receipts(home: Path, new: list[Receipt]) -> Path:
    """Write ``new`` into home/receipts.json, replacing older receipts of the same host,
    behaviour, version, build, frontend and mode, and keeping every other."""

    def key(r: Receipt) -> tuple[str, ...]:
        return (r.host, r.behaviour, r.host_version, r.plugin_version, r.build, r.frontend, r.mode)

    redone = {key(r) for r in new}
    kept = [r for r in read_receipts(home) if key(r) not in redone]
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    write_receipts(home, [*kept, *new])
    return home / "receipts.json"


def _main_pi(args: argparse.Namespace, parser: argparse.ArgumentParser) -> int:
    """The pi scenarios; routing first, and nothing else when it is not shown."""
    from context_audit.receipts import build_digest
    from probe import pi_runner
    from probe.scenarios import pi

    known = set(pi.SCENARIO_NAMES)
    unknown = [name for name in args.only if name not in known]
    if unknown:
        parser.error(f"unknown pi scenario(s): {', '.join(unknown)}")
    if args.report:
        parser.error("--report writes the Claude Code results; it does not take --host pi")
    receipts_home = _receipts_home(args, parser)
    out = (args.out or Path("runs") / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ-pi")).resolve()
    out.mkdir(parents=True, exist_ok=True)
    # Before pi runs at all: the sandbox must be shown to hide the real agent directory.
    hidden, why = pi.isolation_preflight(out / "isolation")
    print(f"pi-isolation: {hidden} - {why}", flush=True)
    if hidden != "shown":
        print("stopping: isolation was not shown; ask the owner before going further", flush=True)
        return 2
    tree = pi_runner.build_tree(out)
    every = pi.scenarios(tree)
    routing = every[0].name
    # Routing always runs: no other result means anything unless pi talks to the stub alone.
    wanted = set(args.only) | {routing} if args.only else set()
    results: list[Result] = []
    for scenario in every:
        if wanted and scenario.name not in wanted:
            continue
        baseline, result = pi.run_with_baseline(scenario, out, tree)
        if baseline is not None:
            print(f"{baseline.name}: {baseline.outcome} - {baseline.reason}", flush=True)
        results.append(result)
        print(f"{result.name}: {result.outcome} - {result.reason}", flush=True)
        if scenario.name == routing and result.outcome != "shown":
            print("stopping: routing was not shown; ask the owner before going further", flush=True)
            return 2
    if receipts_home is not None:
        new = pi.to_receipts(results, every, pi_version=pi_runner.pi_version(),
                             plugin_version=PLUGIN_VERSION, build=build_digest(tree))  # fmt: skip
        print(f"receipts written to {_merge_receipts(receipts_home, new)}", flush=True)
    return 0 if results else 1


def _receipts_home(args: argparse.Namespace, parser: argparse.ArgumentParser) -> Path | None:
    if not args.receipts:
        return None
    if not os.environ.get("CONTEXT_AUDIT_HOME"):
        parser.error(
            "--receipts writes into the state directory named by CONTEXT_AUDIT_HOME, "
            "which is not set; set it to the directory to write receipts.json into"
        )
    return Path(os.environ["CONTEXT_AUDIT_HOME"])


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="probe")
    parser.add_argument("--host", choices=("claude", "pi"), default="claude")
    parser.add_argument("--only", action="append", default=[], metavar="NAME")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--report", action="store_true", help="write docs/research results")
    parser.add_argument(
        "--receipts",
        action="store_true",
        help="write receipts.json for the packaged scenarios into $CONTEXT_AUDIT_HOME",
    )
    args = parser.parse_args(argv)
    if args.host == "pi":
        return _main_pi(args, parser)
    known = {s.name for s in ALL_SCENARIOS}
    unknown = [name for name in args.only if name not in known]
    if unknown:
        parser.error(f"unknown scenario(s): {', '.join(unknown)}")
    if args.report and args.only:
        parser.error("--report needs the full run; it cannot be combined with --only")
    receipts_home: Path | None = None
    if args.receipts:
        if not os.environ.get("CONTEXT_AUDIT_HOME"):
            parser.error(
                "--receipts writes into the state directory named by CONTEXT_AUDIT_HOME, "
                "which is not set; set it to the directory to write receipts.json into"
            )
        receipts_home = Path(os.environ["CONTEXT_AUDIT_HOME"])
    out = args.out or Path("runs") / datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    # Receipts count only when routing to the stub was shown in the same invocation.
    wanted = set(args.only) | ({"routing"} if args.receipts and args.only else set())
    results: list[Result] = []
    for scenario in ALL_SCENARIOS:
        if wanted and scenario.name not in wanted:
            continue
        if scenario.baseline is not None:
            baseline = _run(scenario.baseline, out)
            print(f"{baseline.name}: {baseline.outcome} - {baseline.reason}", flush=True)
            result = apply_baseline(_run(scenario, out), baseline)
        else:
            result = _run(scenario, out)
        results.append(result)
        print(f"{result.name}: {result.outcome} - {result.reason}", flush=True)
        if scenario.name == "routing" and result.outcome != "shown":
            # Nothing else means anything if the CLI is not talking to the stub alone.
            print("stopping: routing was not shown; ask the owner before going further", flush=True)
            return 2
    if receipts_home is not None:
        print(f"receipts written to {_save_receipts(receipts_home, results)}", flush=True)
    if args.report:
        write_report(
            results,
            claude_version=claude_version(),
            out_md=RESEARCH / "2026-11-22-probe-results.md",
            out_json=RESEARCH / "2026-11-22-probe-results.json",
        )
    return 0 if results else 1


if __name__ == "__main__":
    sys.exit(main())
