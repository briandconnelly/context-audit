"""The `context-audit` command: inventory, scan, selftest, status, show, and vet.

Runs as the `context-audit` console script or as ``python3 -I <repo>/context_audit/cli.py``.
`scan --json` prints only the closed report from `context_audit.report`, and `vet` prints
only its closed report in either mode; every other output is for the owner's terminal and
passes third-party text through `escape`.
"""

from __future__ import annotations

import sys
from pathlib import Path

if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import argparse  # noqa: E402
import contextlib  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import stat  # noqa: E402
from pathlib import PurePosixPath  # noqa: E402
from typing import NoReturn  # noqa: E402

from context_audit import __version__, acquire, decider, stages, state, vet  # noqa: E402
from context_audit.candidate import CandidateError, Item, Root, Skip, read_item  # noqa: E402
from context_audit.ingest import from_hook_event, source_id_for  # noqa: E402
from context_audit.inventory import (  # noqa: E402
    Roots,
    Source,
    default_roots,
    enumerate_sources,
    pi_mcp_names,
    read_source,
)
from context_audit.receipts import (  # noqa: E402
    capability,
    installed_claude_version,
    installed_pi_version,
)
from context_audit.report import (  # noqa: E402
    CANDIDATE_ID,
    CAPABILITY_SCOPE,
    CODEX_CAPABILITY,
    FINDING_ID,
    NOTHING_OBSERVED,
    PI_CAPABILITY,
    PI_CAPABILITY_SCOPE,
    PI_METADATA_SCANNED,
    PI_VERSION_UNKNOWN,
    READ_KINDS,
    TOOL_SURFACES,
    TOTAL_UNKNOWN,
    UNATTRIBUTED_OBSERVATIONS,
    VERSION_UNKNOWN,
    VET_BAD_TARGET,
    VET_EVIDENCE_NOT_KEPT,
    VET_FORGOTTEN,
    VET_NOT_FORGOTTEN,
    VET_STATE_UNUSABLE,
    VET_USAGE,
    escape,
    is_gap,
    log_finding,
    model_report,
    split_records,
)
from context_audit.rules import Finding  # noqa: E402
from context_audit.scan import STATIC_BUDGET, ScanResult, scan_fields  # noqa: E402
from context_audit.selftest import SelfTest, run_selftest  # noqa: E402
from context_audit.target import Target, TargetError, parse_target  # noqa: E402
from context_audit.text import Field  # noqa: E402
from context_audit.vet import new_budget, run_vet, vet_selftest  # noqa: E402

EXIT_OK, EXIT_HIGH, EXIT_USAGE, EXIT_SELFTEST, EXIT_UNAVAILABLE, EXIT_STATE = 0, 1, 2, 3, 4, 5
EXIT_NOT_SCANNED = 6
CONTEXT = 80
TRANSCRIPT_MAX_BYTES = 512 * 1024 * 1024
SHOW_MAX_RECORDS = 20


NOT_A_TERMINAL = (
    "evidence unavailable: show prints evidence only to a terminal; run it in a terminal"
)


def _is_terminal() -> bool:
    return sys.stdout.isatty()


class _Unavailable(Exception):
    """Evidence for a finding cannot be shown; the message says why."""


def _default_pi_dir() -> Path:
    env = os.environ.get("PI_CODING_AGENT_DIR")
    return Path(env).expanduser() if env else Path.home() / ".pi" / "agent"


def _roots(args: argparse.Namespace) -> Roots:
    project = args.project if args.project is not None else Path.cwd()
    base = default_roots(project)
    codex_dir = args.codex_dir
    if args.codex and codex_dir is None:
        codex_dir = Path(os.environ.get("CODEX_HOME") or Path.home() / ".codex")
    pi_dir = args.pi_dir
    if args.pi and pi_dir is None:
        pi_dir = _default_pi_dir()
    return Roots(
        args.claude_dir or base.claude_dir,
        args.claude_json or base.claude_json,
        project,
        codex_dir,
        pi_dir,
    )


def _host_conflict(args: argparse.Namespace) -> bool:
    """Whether both --pi (or --pi-dir) and --codex (or --codex-dir) were given."""
    pi = getattr(args, "pi", False) or getattr(args, "pi_dir", None) is not None
    codex = getattr(args, "codex", False) or getattr(args, "codex_dir", None) is not None
    return pi and codex


def _open_state() -> Path:
    """The state directory, created and checked usable; raises StateError."""
    path = state.state_dir()
    try:
        root = state.ensure_state(path)
        state.span_digest(root, "")
        state.read_counters(root)
        state.read_events(root)
    except OSError as e:
        raise state.StateError(f"cannot use state directory {path}: {e.strerror or e}") from e
    return root


def _selected_host(args: argparse.Namespace) -> str:
    if args.pi or args.pi_dir is not None:
        return "pi"
    if args.codex or args.codex_dir is not None:
        return "codex"
    return "claude"


def _capability(root: Path, args: argparse.Namespace) -> dict:
    """model_report arguments from the receipts that match the installed host (Claude Code or
    pi) and this plugin."""
    host = _selected_host(args)
    if host == "pi":
        pi_version = installed_pi_version()
        return {
            "pi": True,
            "capability": capability(root, pi_version, __version__, host="pi"),
            "pi_version_known": pi_version is not None,
        }
    if host == "codex":
        return {"codex": True}
    version = installed_claude_version()
    return {
        "capability": capability(root, version, __version__),
        "claude_version_known": version is not None,
    }


def _observed(root: Path, args: argparse.Namespace) -> tuple[dict[str, int], list[dict], int, bool]:
    host = _selected_host(args)
    counters, unattributed = state.read_host_counters(root, host)
    raw_events, rejected = state.read_events_counted(root)
    events, malformed = split_records(raw_events)
    log = []
    for e in events:
        if e["event"] in TOOL_SURFACES:
            if e.get("host") == host:
                log.append(e)
            elif e.get("host") is None:
                unattributed = True
    return counters, log, malformed + rejected, unattributed


def _scan_source(source: Source, root: Path) -> tuple[list[Field], ScanResult | None]:
    """The source's fields and its scan, or None for the scan when it cannot be read."""
    fields, readable = read_source(source)
    if not readable:
        return [], None
    return fields, scan_fields(fields, state_root=root, budget=STATIC_BUDGET)


def _second_opinion(cfg: decider.Config, fields: list[Field], kind: str) -> str:
    """The highest verdict over a source's fields. A failed call outranks review and none,
    so a source is never reported clean when part of it went unjudged."""
    verdicts = {
        decider.decide(cfg, [f.text], f.surface, kind=kind) for f in fields if f.text.strip()
    }
    for v in ("high", "error", "review"):
        if v in verdicts:
            return v
    return "none"


def _print_selftest(results: list[SelfTest]) -> None:
    print("Self-test (per entry point):")
    for t in results:
        verdict = "passed" if t.passed else "FAILED: its negative claims do not hold"
        print(f"  {t.entry}: {verdict} (missed {len(t.missed)}, flagged {len(t.flagged)})")


_CAPABILITY_MESSAGES = (
    CAPABILITY_SCOPE, CODEX_CAPABILITY, PI_CAPABILITY, PI_CAPABILITY_SCOPE, VERSION_UNKNOWN,
    PI_VERSION_UNKNOWN,
)  # fmt: skip


def _print_coverage(rep: dict) -> None:
    print("Capability (per behaviour):")
    for c in rep["capability"]:
        where = ""
        if c["status"] != "unverified" and "exposure" in c:
            where = f" ({c['frontend']}, {c['exposure']} exposure)"
        elif c["status"] != "unverified":
            mode = c["permission_mode"] + (" mode" if c["permission_mode"] == "default" else "")
            where = f" ({c['frontend']}, {mode})"
        print(f"  {c['behaviour']}: {c['status']}{where}")
    for m in _CAPABILITY_MESSAGES:
        if m in rep["messages"]:
            print(f"  {m}")
    print("Observation (counts, not a verdict):")
    for k, v in rep["observation"].items():
        print(f"  {k}: {v}")
    print(f"  {TOTAL_UNKNOWN}")


# --- inventory ---------------------------------------------------------------------------


def cmd_inventory(args: argparse.Namespace) -> int:
    for s in enumerate_sources(_roots(args)):
        print(f"{s.kind}\t{escape(s.name) or '-'}\t{s.label}\t{s.skipped or '-'}")
    return EXIT_OK


# --- scan --------------------------------------------------------------------------------


def cmd_scan(args: argparse.Namespace) -> int:
    root = _open_state()
    results = run_selftest(root)
    sources = enumerate_sources(_roots(args))
    found: list[tuple[Finding, Source]] = []
    outcomes: dict[str, str] = {}
    results_by_source: dict[str, ScanResult] = {}
    try:
        cfg = decider.config()
        unusable = False
    except decider.DeciderError:
        cfg, unusable = None, True
    opinions: list[tuple[Source, str]] | None = [] if cfg else None
    for s in sources:
        if s.kind in READ_KINDS and not s.skipped:
            fields, result = _scan_source(s, root)
            if result is None:
                outcomes[s.source_id] = "unreadable"
                continue
            outcomes[s.source_id] = result.outcome
            results_by_source[s.source_id] = result
            found.extend((f, s) for f in result.findings)
            if cfg is not None and opinions is not None:
                opinions.append((s, _second_opinion(cfg, fields, s.kind)))
    events, _ = split_records(state.read_events(root))
    on_record = {e.get("finding_id") for e in events if e.get("event") == "scan"}
    for f, s in found:
        if f.finding_id in on_record:
            continue
        on_record.add(f.finding_id)
        state.append_event(root, _scan_record(f, s, results_by_source[s.source_id]))
    counters, log, malformed, unattributed = _observed(root, args)
    rep = model_report(
        selftest=results,
        counters=counters,
        unattributed=unattributed,
        sources=sources,
        findings=found,
        log_records=log,
        trimmed=(root / "trimmed").exists(),
        outcomes=outcomes,
        malformed=malformed,
        second_opinion=opinions,
        decider_unusable=unusable,
        **_capability(root, args),
    )
    if args.json:
        print(json.dumps(rep, ensure_ascii=True, indent=2))
    else:
        _print_selftest(results)
        _print_coverage(rep)
        _print_owner_findings(rep, found, log)
        if "second_opinion" in rep:
            print("Second opinion (advisory; decider vs. scanner):")
            for e in rep["second_opinion"]:
                verdicts = f"decider {e['decider']}, scanner {e['scanner']}"
                print(f"  {e['source']} ({e['kind']}): {verdicts}")
        for m in rep["messages"]:
            if m not in (TOTAL_UNKNOWN, *_CAPABILITY_MESSAGES):  # printed above
                print(m)
    if rep["voided"]:
        return EXIT_SELFTEST
    # R8: every high finding in the report counts, logged tool-result ones included.
    return EXIT_HIGH if any(i["severity"] == "high" for i in rep["findings"]) else EXIT_OK


def _scan_record(f: Finding, s: Source, result: ScanResult) -> dict:
    from datetime import UTC, datetime

    return {
        "ts": datetime.now(UTC).isoformat(),
        "session": None,
        "event": "scan",
        "tool_use_id": None,
        "transcript": str(s.path),
        "source_id": f.source_id,
        "finding_id": f.finding_id,
        "features": list(f.features),
        "severity": f.severity,
        "rule_version": f.rule_version,
        "digest": f.digest,
        "locator": f.locator,
        "outcome": result.outcome,
        "reason": result.reason or None,
    }


def _print_owner_findings(rep: dict, found: list[tuple[Finding, Source]], log: list) -> None:
    where: dict[str, str] = {}
    for f, s in found:
        where[f.finding_id] = f"{s.kind} {escape(s.name)} at {escape(str(s.path))}"
    for e in log:
        fid = e.get("finding_id")
        if isinstance(fid, str):
            label = (
                "MCP tool metadata"
                if e["event"] == "ToolMetadata"
                else (f"tool result {escape(str(e.get('tool_use_id')))}")
            )
            where.setdefault(fid, label)
    print(f"Findings: {len(rep['findings'])}")
    for item in rep["findings"]:
        feats = "+".join(item["features"])
        print(f"  {item['severity']}\t{item['finding_id']}\t{feats}\t{where[item['finding_id']]}")


# --- selftest and status -----------------------------------------------------------------


def cmd_selftest(args: argparse.Namespace) -> int:
    results = run_selftest(_open_state())
    _print_selftest(results)
    return EXIT_OK if all(t.passed for t in results) else EXIT_SELFTEST


def cmd_status(args: argparse.Namespace) -> int:
    root = _open_state()
    results = run_selftest(root)
    sources = enumerate_sources(_roots(args))
    counters, log, malformed, unattributed = _observed(root, args)
    trimmed = root / "trimmed"
    rep = model_report(
        selftest=results,
        counters=counters,
        unattributed=unattributed,
        sources=sources,
        findings=[],
        log_records=log,
        trimmed=trimmed.exists(),
        malformed=malformed,
        **_capability(root, args),
    )
    print(f"State directory: {escape(str(root))}")
    _print_selftest(results)
    _print_coverage(rep)
    for message in (NOTHING_OBSERVED, UNATTRIBUTED_OBSERVATIONS, PI_METADATA_SCANNED):
        if message in rep["messages"]:
            print(f"  {message}")
    gaps: dict[str, int] = {}
    for e in log:
        if is_gap(e):
            gaps[e["reason"]] = gaps.get(e["reason"], 0) + 1
    print("Gap records by reason:" if gaps else "Gap records: none")
    for reason, n in sorted(gaps.items()):
        print(f"  {escape(reason)}: {n}")
    highs = sorted(
        {i["finding_id"] for e in log if (i := log_finding(e)) and i["severity"] == "high"}
    )
    print(f"Logged high findings: {len(highs)}")
    for fid in highs:
        print(f"  {fid}")
    if malformed:
        print(f"Malformed event log records skipped: {malformed}")
    if trimmed.exists():
        try:
            when = trimmed.read_text(errors="replace").strip()
        except OSError:
            when = "unknown time"
        print(f"The event log was trimmed at its size cap (last at {escape(when)}).")
    return EXIT_OK


# --- show --------------------------------------------------------------------------------


def _print_spans(f: Finding, fields: list[Field]) -> None:
    by_locator = {fl.locator: fl.text for fl in fields}
    print(f"{f.finding_id} {f.severity} {'+'.join(f.features)}")
    for locator, start, end in f.ranges:
        text = by_locator.get(locator, "")
        before = escape(text[max(0, start - CONTEXT) : start])
        after = escape(text[end : end + CONTEXT])
        print(f"  {escape(locator)}: {before}>>>{escape(text[start:end])}<<<{after}")


def _show_static(record: dict, fid: str, args: argparse.Namespace, root: Path) -> None:
    path, sid = record.get("transcript"), record.get("source_id")
    source = next(
        (s for s in enumerate_sources(_roots(args)) if s.source_id == sid and str(s.path) == path),
        None,
    )
    if source is None:
        raise _Unavailable("the source is no longer in the inventory")
    fields, result = _scan_source(source, root)
    if result is None:
        raise _Unavailable(f"the file cannot be read now: {escape(str(path))}")
    match = next((f for f in result.findings if f.finding_id == fid), None)
    if match is None:
        raise _Unavailable(f"the file has changed since the scan: {escape(str(path))}")
    print(f"{source.kind} {escape(source.name)} at {escape(str(path))}")
    _print_spans(match, fields)


def _transcript_entries(path: str, tool_use_id: str, *, pi: bool = False) -> list[dict]:
    """The transcript's JSON lines that mention tool_use_id."""
    try:
        info = os.stat(path)
    except OSError:
        raise _Unavailable("the transcript is missing") from None
    if not stat.S_ISREG(info.st_mode) or info.st_size > TRANSCRIPT_MAX_BYTES:
        raise _Unavailable("the transcript is not a readable file")
    needles = (
        tuple(
            json.dumps(tool_use_id, ensure_ascii=ascii_only).encode("utf-8", "surrogatepass")
            for ascii_only in (True, False)
        )
        if pi
        else (tool_use_id.encode(),)
    )
    entries = []
    try:
        with open(path, "rb") as fh:
            remaining = TRANSCRIPT_MAX_BYTES
            while line := fh.readline(remaining + 1):
                remaining -= len(line)
                if remaining < 0:
                    raise _Unavailable("the transcript is not a readable file")
                if not any(needle in line for needle in needles):
                    continue
                try:
                    obj = json.loads(line)
                except (ValueError, RecursionError):
                    continue
                if isinstance(obj, dict):
                    entries.append(obj)
    except OSError:
        raise _Unavailable("the transcript cannot be read") from None
    return entries


def _blocks(entry: dict) -> list:
    msg = entry.get("message")
    content = msg.get("content") if isinstance(msg, dict) else None
    return [b for b in content if isinstance(b, dict)] if isinstance(content, list) else []


def _codex_payloads(output: object) -> list:
    if isinstance(output, dict):
        return [output]
    if isinstance(output, str):
        _, separator, text = output.partition(" seconds\nOutput:\n")
        if separator and output.startswith("Wall time: "):
            output = text
        candidates: list = [[{"text": output}], output]
        try:
            structured = json.loads(output)
        except (ValueError, RecursionError):
            return candidates
        if isinstance(structured, dict):
            candidates.extend((structured, {"content": [], "structuredContent": structured}))
        return candidates
    if isinstance(output, list):
        blocks = output
        if blocks and isinstance(blocks[0], dict):
            header = blocks[0].get("text")
            if (
                isinstance(header, str)
                and header.startswith("Wall time: ")
                and header.endswith(" seconds\nOutput:")
            ):
                blocks = blocks[1:]
        return [blocks]
    return []


def _tool_call(entries: list[dict], tool_use_id: str) -> tuple[list[str], list]:
    """Candidate tool names and result payloads from the saved call."""
    names, payloads = [], []
    for entry in entries:
        item = entry.get("payload")
        if (
            entry.get("type") == "response_item"
            and isinstance(item, dict)
            and item.get("call_id") == tool_use_id
        ):
            kind = item.get("type")
            if kind == "function_call" and isinstance(item.get("name"), str):
                name = item["name"]
                namespace = item.get("namespace")
                if isinstance(namespace, str) and namespace:
                    prefix = "" if namespace.startswith("mcp__") else "mcp__"
                    names.append(f"{prefix}{namespace}__{name}")
                    # Current Codex hooks can normalize underscores at the join.
                    names.append(f"{prefix}{namespace.rstrip('_')}__{name.lstrip('_')}")
                else:
                    names.append(name)
            if kind in {"function_call_output", "mcp_tool_call_output"}:
                payloads.extend(_codex_payloads(item.get("output")))
        for b in _blocks(entry):
            if (
                b.get("type") == "tool_use"
                and b.get("id") == tool_use_id
                and isinstance(b.get("name"), str)
            ):
                names.append(b["name"])
            if b.get("type") == "tool_result" and b.get("tool_use_id") == tool_use_id:
                payloads.append(entry.get("toolUseResult"))
                payloads.append(b.get("content"))
    return names, [p for p in payloads if isinstance(p, (str, list, dict))]


def _tool_identity(names: list[str], source_id: str) -> tuple[str, str | None]:
    """Match a transcript name and optional server to the recorded source ID."""
    for tool in names:
        candidates: list[str | None] = [None]
        if tool.startswith("mcp__"):
            parts = tool[5:].split("__")
            candidates += ["__".join(parts[:k]) for k in range(1, len(parts))]
        for server in candidates:
            if source_id_for(tool, server) == source_id:
                return tool, server
    raise _Unavailable("the tool in the transcript does not match the recorded source")


def _show_pi_tool(entries: list[dict], record: dict, fid: str, root: Path) -> None:
    from context_audit.ingest import from_pi_event, pi_delivered_content, pi_names_mcp

    path, tuid = record["transcript"], record["tool_use_id"]
    found = False
    matched_source = False
    for entry in entries:
        message = entry.get("message")
        if (
            entry.get("type") != "message"
            or not isinstance(message, dict)
            or message.get("role") != "toolResult"
            or message.get("toolCallId") != tuid
        ):
            continue
        found = True
        details = message.get("details")
        name = message.get("toolName")
        server = details.get("server") if isinstance(details, dict) else None
        if not isinstance(name, str):
            continue
        server = server if isinstance(server, str) else None
        cut = details.get("fullOutputPath") if isinstance(details, dict) else None
        if not pi_names_mcp(name):
            # A tool pi did not ship is recorded by name alone: its details are its own.
            server = cut = None
        if source_id_for(name, server) != record.get("source_id"):
            if server:
                continue
            # Protocol errors may have empty details. Use the recorded source ID to
            # disambiguate an MCP server name inferred from the saved tool name.
            try:
                _, server = _tool_identity([name], str(record.get("source_id")))
            except _Unavailable:
                continue
        matched_source = True
        content = message.get("content")
        event = {
            "tool_use_id": tuid,
            "tool_name": name,
            "mcp_server": {"name": server},
            "content": content,
            "is_error": message.get("isError"),
            "cut_output_path": cut,
        }
        ing = from_pi_event(event)
        result = scan_fields(ing.fields, state_root=root, own_tool=ing.tool)
        match = next((f for f in result.findings if f.finding_id == fid), None)
        if match is None and isinstance(content, list):
            # The saved session has no envelope. Try the cut only to recover a recorded ID.
            stripped = pi_delivered_content(event, content, waive_envelope_check=True)
            if stripped is not content:
                ing = from_pi_event({**event, "content": stripped})
                result = scan_fields(ing.fields, state_root=root, own_tool=ing.tool)
                match = next((f for f in result.findings if f.finding_id == fid), None)
        if match is not None:
            print(f"tool result {escape(tuid)} in {escape(path)}")
            _print_spans(match, ing.fields)
            return
    if not found:
        raise _Unavailable("the transcript holds no result for this tool-use ID")
    if record.get("view") == "raw":
        raise _Unavailable(
            "pi saved only the text delivered to the model and the finding is in data "
            "that was not delivered"
        )
    if not matched_source:
        raise _Unavailable("the tool in the transcript does not match the recorded source")
    raise _Unavailable("the transcript's result does not produce this finding")


def _show_tool(record: dict, fid: str, root: Path, records: list[dict] | None = None) -> None:
    pi = record.get("host") == "pi"
    parent = record.get("parent_tool_use_id")
    if pi and parent:
        for outer in reversed(records or []):
            if (
                outer.get("host") == "pi"
                and outer.get("session") == record.get("session")
                and outer.get("tool_use_id") == parent
                and not outer.get("parent_tool_use_id")
                and outer.get("finding_id")
                and record.get("digest")
                and outer.get("digest") == record["digest"]
            ):
                try:
                    _show_tool(outer, outer["finding_id"], root)
                except Exception:
                    continue
                return
        raise _Unavailable("pi does not save the results of calls made inside a codemode script")
    path, tuid = record.get("transcript"), record.get("tool_use_id")
    if not isinstance(path, str) or not path or not isinstance(tuid, str) or not tuid:
        raise _Unavailable("the record names no transcript or tool-use ID")
    entries = _transcript_entries(path, tuid, pi=pi)
    if pi:
        _show_pi_tool(entries, record, fid, root)
        return
    names, payloads = _tool_call(entries, tuid)
    if not payloads:
        raise _Unavailable("the transcript holds no result for this tool-use ID")
    if not names:
        raise _Unavailable("the transcript holds no call for this tool-use ID")
    name, server = _tool_identity(names, str(record.get("source_id")))
    codex = any(entry.get("type") == "response_item" for entry in entries)
    kind = record["event"]
    for payload in payloads:
        event: dict = {"hook_event_name": kind, "tool_name": name, "tool_use_id": tuid}
        if codex:
            event["turn_id"] = ""
        if server is not None:
            event["mcp_server"] = {"name": server}
        if kind == "PostToolUse":
            event["tool_response"] = payload
        elif isinstance(payload, str):
            event["error"] = payload
        elif isinstance(payload, list) and len(payload) == 1 and isinstance(payload[0], dict):
            event["error"] = payload[0].get("text")
        ing = from_hook_event(event)
        result = scan_fields(ing.fields, state_root=root, own_tool=ing.tool)
        match = next((f for f in result.findings if f.finding_id == fid), None)
        if match is not None:
            print(f"tool result {escape(tuid)} in {escape(path)}")
            _print_spans(match, ing.fields)
            return
    raise _Unavailable("the transcript's result does not produce this finding")


def _show_metadata_source(record: dict, args: argparse.Namespace) -> None:
    roots = _roots(args)
    for name in pi_mcp_names(roots.pi_dir or _default_pi_dir(), roots.project):
        if source_id_for("", name) == record.get("source_id"):
            locator = record.get("locator") or ""
            kind = "tool metadata"
            for prefix, label in (
                ("tool.description", "tool description"),
                ("tool.parameters", "tool parameter schema"),
                ("server.instructions", "server instructions"),
            ):
                if locator.startswith(prefix):
                    kind = label
                    break
            print(f"MCP server: {escape(name)} ({kind})")
            return
    print("MCP server: the server is not in the current configuration")


def _show_candidate(record: dict, fid: str, state_root: Path) -> None:
    """Re-read a vetted candidate's file under the same confinement and print the spans."""
    if not vet.valid_record(record):
        raise _Unavailable("the candidate's finding record is not valid")
    name = record["name"] if isinstance(record["name"], str) else ""
    rel = PurePosixPath(record["rel"])
    item = Item(record["source_id"], record["kind"], record["role"], name, rel)
    try:
        path, subpath, _ = stages.locate(state_root, record["candidate_id"])
        with Root(path, new_budget(), subpath) as root:
            fields, digest = read_item(root, item)
    except stages.StageError:
        raise _Unavailable("the candidate is no longer staged") from None
    except CandidateError:
        raise _Unavailable("the candidate directory cannot be opened now") from None
    except (Skip, OSError):  # FileNotFoundError included
        raise _Unavailable("the candidate's file cannot be read now") from None
    if digest != record["file_digest"]:
        raise _Unavailable("the candidate's file has changed since it was vetted")
    result = scan_fields(fields, state_root=state_root, budget=STATIC_BUDGET)
    match = next((f for f in result.findings if f.finding_id == fid), None)
    if match is None:
        raise _Unavailable("the candidate's file no longer produces this finding")
    print(f"{record['kind']} {escape(record['rel'])}")
    _print_spans(match, fields)


def cmd_show(args: argparse.Namespace) -> int:
    fid = args.finding_id
    if not FINDING_ID.match(fid):
        print(f"not a finding ID: {escape(fid)}", file=sys.stderr)
        return EXIT_USAGE
    if not _is_terminal():  # third-party text is shown to the owner, never to a pipe
        print(NOT_A_TERMINAL)
        return EXIT_UNAVAILABLE
    root = _open_state()
    records, _ = split_records(state.read_events(root))
    matches = [e for e in records if e.get("finding_id") == fid]
    reason = "no finding with this ID is on record"
    metadata = None
    for attempt, record in enumerate(reversed(matches[-SHOW_MAX_RECORDS:])):
        try:
            if record.get("event") == "scan":
                _show_static(record, fid, args, root)
            elif record.get("event") == "ToolMetadata":
                if attempt == 0:
                    metadata = record
                raise _Unavailable("pi does not save MCP tool metadata in its session files")
            elif record.get("event") in TOOL_SURFACES:
                _show_tool(record, fid, root, records)
            else:
                raise _Unavailable("the record is of an unknown kind")
        except _Unavailable as e:
            if attempt == 0:
                reason = str(e)
        else:
            return EXIT_OK
    try:
        candidate = stages.find_record(root, fid)
    except (stages.StageError, state.StateError, OSError):
        candidate = None
        if not matches:
            reason = "the candidate store cannot be read"
    if candidate is not None:
        try:
            _show_candidate(candidate, fid, root)
        except _Unavailable as e:
            if not matches:
                reason = str(e)
        else:
            return EXIT_OK
    if metadata is not None:
        _show_metadata_source(metadata, args)
    print(f"evidence unavailable: {reason}")
    return EXIT_UNAVAILABLE


# --- vet ---------------------------------------------------------------------------------


class _VetUsage(Exception):
    """The vet arguments are not a valid combination."""


class _VetParser(argparse.ArgumentParser):
    """A parser that never echoes an argument back: every error becomes VET_USAGE."""

    def error(self, message: str) -> NoReturn:
        raise _VetUsage


def _vet_parser() -> argparse.ArgumentParser:
    p = _VetParser(
        prog="context-audit vet",
        description="Scan a skill or plugin that no host has installed; print a closed report.",
        allow_abbrev=False,
    )
    p.add_argument("dir", nargs="?", default=None, help="a local skill or plugin directory")
    p.add_argument("--url", default=None, help="https://github.com/OWNER/REPO")
    p.add_argument("--ref", default=None, help="a branch, tag or commit (needs --url)")
    p.add_argument("--subpath", default=None, help="a directory in the repository (needs --url)")
    p.add_argument(
        "--plugin",
        default=None,
        help="a plugin listed in the repository's marketplace manifest (needs --url)",
    )
    p.add_argument("--forget", default=None, metavar="CANDIDATE_ID", help="remove a candidate")
    p.add_argument("--json", action="store_true", help="print only the closed report")
    return p


def _vet_usage() -> int:
    print(VET_USAGE, file=sys.stderr)
    return EXIT_USAGE


def _vet_args(args: argparse.Namespace) -> tuple[str | None, Target | None]:
    """The absolute candidate path or the parsed target; raises _VetUsage or TargetError."""
    if sum(a is not None for a in (args.dir, args.url, args.forget)) != 1:
        raise _VetUsage
    if args.url is None and any(a is not None for a in (args.ref, args.subpath, args.plugin)):
        raise _VetUsage
    if args.subpath is not None and args.plugin is not None:
        raise _VetUsage
    if args.forget is not None:
        if args.json or not CANDIDATE_ID.fullmatch(args.forget):
            raise _VetUsage
        return None, None
    if args.url is not None:
        return None, parse_target(args.url, args.ref, args.subpath, args.plugin)
    if not args.dir or "\0" in args.dir or ".." in args.dir.split(os.sep):
        raise _VetUsage
    return os.path.abspath(args.dir), None


def _vet_exit(rep: dict) -> int:
    if rep["voided"]:
        return EXIT_SELFTEST
    if any(f["severity"] == "high" for f in rep["findings"]):
        return EXIT_HIGH  # findings from files that were scanned are never masked by 6
    if rep["status"] != "scanned":
        return EXIT_NOT_SCANNED
    return EXIT_OK


def _vet_directory(state_root: Path, abspath: str) -> dict:
    stages.expire(state_root)
    results = [*run_selftest(state_root), vet_selftest(state_root)]
    candidate_id, generation = stages.register_directory(state_root, abspath)
    run, layout_error = _vet_run(state_root, Path(abspath), None, candidate_id)
    records = _finding_records(run, candidate_id)
    kept = stages.write_findings(state_root, candidate_id, generation, records)
    rep = vet.vet_report(
        mode="directory",
        candidate_id=candidate_id,
        selftest=results,
        run=run,
        layout_error=layout_error,
    )
    if not kept and rep["findings"]:
        rep["messages"].append(VET_EVIDENCE_NOT_KEPT)
    return rep


def _vet_run(
    state_root: Path, root_path: Path, subpath: PurePosixPath | None, candidate_id: str
) -> tuple[vet.VetRun | None, str | None]:
    """Scan one candidate; a rejected layout gives no run and its reason."""
    try:
        with Root(root_path, new_budget(), subpath) as root:
            return run_vet(root, candidate_id=candidate_id, state_root=state_root), None
    except CandidateError as e:
        return None, e.reason


def _finding_records(run: vet.VetRun | None, candidate_id: str) -> list[dict]:
    records = []
    seen: set[str] = set()
    if run is not None:
        for f, item in run.findings:
            if f.finding_id in seen:
                continue  # first occurrence wins, as in the report
            seen.add(f.finding_id)
            result, digest = run.results[item.rel], run.file_digests[item.rel]
            records.append(
                vet.finding_record(f, item, result, candidate_id=candidate_id, file_digest=digest)
            )
    return records


def _vet_url(state_root: Path, results: list[SelfTest], got: acquire.Acquired) -> dict:
    fetch, located = got.status, None
    if fetch == "ok" and got.selection_error is not None:
        return vet.vet_report(
            mode="url",
            candidate_id=None,
            selftest=results,
            run=None,
            layout_error=got.selection_error,
            fetch="ok",
            commit=got.commit,
            archive_skipped=got.skipped,
        )
    if fetch == "ok" and got.candidate_id is not None:
        try:
            located = stages.locate(state_root, got.candidate_id)
        except stages.StageError:  # forgotten or expired since it was published
            fetch = "staging-failed"
        else:
            if located[2]["generation"] != got.generation:
                # Another run replaced the stage this run fetched.
                located, fetch = None, "staging-failed"
    if located is None or got.candidate_id is None:
        if fetch == "ok":
            fetch = "staging-failed"
        return vet.vet_report(
            mode="url",
            candidate_id=None,
            selftest=results,
            run=None,
            fetch=fetch,
            commit=got.commit,
        )
    candidate_id = got.candidate_id
    tree, subpath, meta = located
    run, layout_error = _vet_run(state_root, tree, subpath, candidate_id)
    records = _finding_records(run, candidate_id)
    kept = stages.write_findings(state_root, candidate_id, meta["generation"], records)
    rep = vet.vet_report(
        mode="url",
        candidate_id=candidate_id,
        selftest=results,
        run=run,
        layout_error=layout_error,
        fetch="ok",
        commit=meta["commit"],
        archive_skipped=meta["skipped"],
    )
    if not kept and rep["findings"]:
        rep["messages"].append(VET_EVIDENCE_NOT_KEPT)
    return rep


def cmd_vet(args: argparse.Namespace) -> int:
    # Every argument is checked before the state directory is opened or a self-test runs.
    try:
        abspath, target = _vet_args(args)
    except _VetUsage:
        return _vet_usage()
    except TargetError:
        print(VET_BAD_TARGET, file=sys.stderr)
        return EXIT_USAGE
    try:
        state_root = _open_state().absolute()
        if args.forget is not None:
            forgotten = stages.forget(state_root, args.forget)
            print(VET_FORGOTTEN if forgotten else VET_NOT_FORGOTTEN)
            return EXIT_OK
        if target is not None:
            stages.expire(state_root)
            results = [*run_selftest(state_root), vet_selftest(state_root)]
            # The one call of `acquire`. It never passes endpoints: only GitHub is reached.
            rep = _vet_url(state_root, results, acquire.acquire(target, state_root))
        else:
            assert abspath is not None
            rep = _vet_directory(state_root, abspath)
    except (state.StateError, stages.StageError, OSError):
        print(VET_STATE_UNUSABLE, file=sys.stderr)
        return EXIT_STATE
    if args.json:
        print(json.dumps(rep, ensure_ascii=True, indent=2))
    else:
        _print_vet(rep)
    return _vet_exit(rep)


def _print_vet(rep: dict) -> None:
    """The closed report for the owner's terminal: every line is built from its values."""
    print("Self-test (per entry point):")
    for t in rep["selftest"]:
        verdict = "passed" if t["passed"] else "FAILED: its negative claims do not hold"
        print(f"  {t['entry']}: {verdict} (missed {t['missed']}, flagged {t['flagged']})")
    print(f"Candidate: {rep['candidate_id'] or '-'} ({rep['mode']})")
    print(f"Status: {rep['status']}")
    print(f"Layout: {rep['layout'] or '-'}")
    if rep["layout_error"] is not None:
        print(f"Layout rejected: {rep['layout_error']}")
    if rep["fetch"] is not None:
        print(f"Fetch: {rep['fetch']}")
    if rep["commit"] is not None:
        print(f"Commit: {rep['commit']}")
    cov = rep["coverage"]
    print("Coverage (files):")
    for role in ("entry", "supporting"):
        print(f"  {role}: " + ", ".join(f"{k} {v}" for k, v in cov[role].items()))
    reasons = ", ".join(f"{k} {v}" for k, v in cov["skipped_by_reason"].items() if v)
    print(f"  skipped: {cov['skipped']}" + (f" ({reasons})" if reasons else ""))
    print(f"  other files not read: {cov['other_files']}")
    print(f"  partial: {'yes' if cov['partial'] else 'no'}")
    decl = rep["declarations"]
    hooks = "yes" if decl["command_hooks_present"] else "no"
    print(f"Declarations: command hooks {hooks}, MCP servers {decl['mcp_servers']}")
    print(f"Findings: {len(rep['findings'])}")
    for f in rep["findings"]:
        where = f"{f['source']} ({f['kind']}, {f['role']}, {f['surface']})"
        print(f"  {f['severity']}\t{f['finding_id']}\t{'+'.join(f['features'])}\t{where}")
    for m in rep["messages"]:
        print(m)


# --- entry point -------------------------------------------------------------------------


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="context-audit")
    sub = p.add_subparsers(dest="command", required=True)

    def with_roots(name: str, help: str) -> argparse.ArgumentParser:
        sp = sub.add_parser(name, help=help)
        sp.add_argument("--claude-dir", type=Path, default=None)
        sp.add_argument("--claude-json", type=Path, default=None)
        sp.add_argument("--codex", action="store_true", help="audit Codex sources")
        sp.add_argument("--codex-dir", type=Path, help="audit Codex using this CODEX_HOME")
        sp.add_argument("--pi", action="store_true", help="audit pi sources")
        sp.add_argument("--pi-dir", type=Path, help="audit pi using this agent directory")
        sp.add_argument("--project", type=Path, default=None)
        return sp

    with_roots("inventory", "list third-party sources on disk").set_defaults(func=cmd_inventory)
    scan = with_roots("scan", "self-test, then scan the inventory")
    scan.add_argument("--json", action="store_true", help="print only the closed report")
    scan.set_defaults(func=cmd_scan)
    sub.add_parser("selftest", help="run the canaries and controls").set_defaults(func=cmd_selftest)
    with_roots("status", "coverage statements and state").set_defaults(func=cmd_status)
    show = with_roots("show", "print the evidence for a finding")
    show.add_argument("finding_id")
    show.set_defaults(func=cmd_show)
    # `main` hands `vet` to `_vet_parser`; this entry only lists it in the help.
    sub.add_parser("vet", help="scan a skill or plugin before it is installed", add_help=False)
    return p


def main(argv: list[str] | None = None) -> int:
    # A backstop: any character the terminal cannot encode is escaped, never a crash.
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):
                reconfigure(errors="backslashreplace")
    argv = argv if argv is not None else sys.argv[1:]
    if argv and argv[0] == "vet":
        try:
            vet_args = _vet_parser().parse_args(argv[1:])
        except _VetUsage:
            return _vet_usage()
        return cmd_vet(vet_args)
    args = _parser().parse_args(argv)
    if _host_conflict(args):
        print("context-audit: choose one of --pi and --codex", file=sys.stderr)
        return EXIT_USAGE
    try:
        return args.func(args)
    except state.StateError as e:
        print(f"context-audit: {escape(str(e))}", file=sys.stderr)
        return EXIT_STATE


if __name__ == "__main__":
    sys.exit(main())
