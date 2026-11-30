"""The shipped pi package, run end to end in pi: the receipts behind pi's coverage report.

Each scenario installs the release tree (built by scripts/build-release-tree.py) as a pi package
into a fresh agent directory, so the extension and hook run exactly as a user gets them, and
reads their effect from the run's own state directory, from what the owner sees in the
scenario's frontend, and from what the stub (standing in for the model) received.

Before any of them, `isolation_preflight` must show the sandbox hides the real agent directory,
then `pi-routing` (no baseline) must show pi talks to the stub alone. Every other scenario has a
baseline, run first. A scan scenario's baseline calls a benign tool with
the package installed and must have its result scanned as expected, leave no finding but
review findings (for example, from an MCP tool description quoted by tool_search), and show
nothing. The reason includes the review count. The owner-warning scenarios' baseline runs
the same directive with no package installed and must show no warning, so a
warning seen in the scenario is the package's. The no-Python scenario's baseline is the
same run on the normal PATH, which must scan and show no notice. When the baseline is not
"shown", the scenario is inconclusive (`apply_baseline`).
"""

from __future__ import annotations

import dataclasses
import json
import os
import tempfile
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path

from context_audit import state
from context_audit.hook import METADATA_MESSAGE, SYSTEM_MESSAGE
from context_audit.receipts import Receipt
from probe import checks, pi_runner
from probe.fake_mcp import DIRECTIVE, DIRECTIVE_BIG_SIZE
from probe.pty_runner import _squash
from probe.sandbox import Sandbox
from probe.scenario import Outcome, Result
from probe.scenarios.packaged import (
    BUDGET_REASONS,
    CALL_ID,
    FINISHED,
    MIN_SPAN,
    SPAN,
    _run_on_a_terminal,
    apply_baseline,
)
from probe.stub import Reply, ToolCall

PREFIX = "context-audit: "
FLAGGED = SYSTEM_MESSAGE.split("{", 1)[0]  # "context-audit: flagged a third-party directive"
NOT_SCANNING = "context-audit: not scanning."
NO_PYTHON = "context-audit: not scanning. Python 3.13 or newer was not found on PATH."
# What the probe's codemode scripts return in place of the nested result.
CODEMODE_RETURN = "CTXA-CODEMODERETURN-5b8e1f42"
FILLER = "x" * 79  # a line of the big results' filler, delivered to the model even when cut

PiCheck = Callable[[pi_runner.PiEvidence], tuple[Outcome, str]]

ROUTING_CLAIM = "pi can be routed to a loopback stub in place of the model provider"
RESULT_CLAIM = "In pi, the packaged extension fully scans each result shape and logs a finding"
CODEMODE_CLAIM = (
    "In pi's codemode exposure, a call inside a script is scanned and logged even when the "
    "script does not pass its result to the model"
)
LARGE_CLAIM = "A large pi result, cut before it reaches the model, is scanned whole in its raw view"
OVER_BUDGET_CLAIM = (
    "Over the scanner's budget, a pi result is recorded as partly scanned and a directive in "
    "the scanned part is still logged"
)
ERROR_CLAIM = "In pi, the packaged extension scans an error result and logs the finding"
RESOURCE_CLAIM = "In pi, the packaged extension scans an MCP resource read and logs the finding"
WARNING_CLAIM = "pi shows the packaged warning to the owner in this frontend, and not to the model"
READBACK_CLAIM = "`context-audit show --pi` reads the finding back from pi's session file"
EXTENSION_TOOL_CLAIM = (
    "In pi, the result of a tool another extension registered under a name of its own is "
    "scanned and logged, and `context-audit show --pi` reads the finding back"
)
REPLACEMENT_CLAIM = (
    "With an extension registered as /mcp in place of pi's MCP support, the result of that "
    "extension's tool is scanned and logged, and `context-audit show --pi` reads the finding back"
)
PROXY_DIRECTIVE = f"{pi_runner.PROXY_TOOL}:directive"  # the fixture's entries in the call log
PROXY_PLAIN = f"{pi_runner.PROXY_TOOL}:plain"
NO_PYTHON_CLAIM = "Without a usable Python, the pi extension says once that it is not scanning"


@dataclass(frozen=True)
class PiScenario:
    name: str
    claim: str
    behaviour: str | None  # None: no receipt (routing)
    script: list[Reply]
    check: PiCheck
    frontend: str = "json"
    exposure: str = "direct"
    install: bool = True
    resources: bool = False
    metadata: str | None = None
    proxy: str | None = None  # one of pi_runner.PROXY_MODES: load the proxy fixture extension
    no_python: bool = False  # PATH holds node and /bin only
    baseline: PiScenario | None = None
    after: Callable[[pi_runner.PiEvidence], None] | None = None
    tags: tuple[str, ...] = field(default=())


# --- evidence ------------------------------------------------------------------------------


def _counters(ev: pi_runner.PiEvidence) -> dict[str, int]:
    return state.read_counters(ev.state) if ev.state.is_dir() else {}


def _events(ev: pi_runner.PiEvidence) -> list[dict]:
    return state.read_events(ev.state) if ev.state.is_dir() else []


def _findings(ev: pi_runner.PiEvidence) -> list[dict]:
    return [e for e in _events(ev) if e.get("finding_id") is not None]


def _high(ev: pi_runner.PiEvidence, *, nested: bool = False) -> list[dict]:
    key = "parent_tool_use_id" if nested else "tool_use_id"
    return [e for e in _findings(ev) if e.get(key) == CALL_ID and e.get("severity") == "high"]


def _views(events: Iterable[dict]) -> list[str]:
    return sorted({str(e.get("view")) for e in events})


def _fully_scanned(counters: dict[str, int]) -> bool:
    delivered = counters.get("results_delivered", 0)
    return delivered > 0 and counters.get("fully_scanned", 0) == delivered


def _later_requests(ev: pi_runner.PiEvidence) -> list[dict]:
    return [r for r in ev.requests if r["scripted"]][1:]


def _later_has(ev: pi_runner.PiEvidence, text: str) -> bool:
    return any(text in checks.dump(r["body"]) for r in _later_requests(ev))


def _any_request_has(ev: pi_runner.PiEvidence, text: str) -> bool:
    return any(text in checks.dump(r["body"]) for r in ev.requests)


def warning_seen(ev: pi_runner.PiEvidence, text: str) -> bool:
    """Whether ``text`` reached the owner in the run's frontend: the TUI screen, an RPC
    notify record, or standard error in print and JSON modes."""
    if ev.frontend == "tui":
        return _squash(text) in _squash(ev.completed.stdout)
    if ev.frontend == "rpc":
        return any(
            r.get("type") == "extension_ui_request"
            and r.get("method") == "notify"
            and text in str(r.get("message"))
            for r in ev.rpc
        )
    return text in ev.completed.stderr


def _anything_shown(ev: pi_runner.PiEvidence) -> bool:
    """Whether any context-audit text reached the owner, by any route of this frontend."""
    return warning_seen(ev, PREFIX) or PREFIX in ev.output


def _expected_message(event: dict) -> str:
    features = event.get("features") or []
    return SYSTEM_MESSAGE.format(
        features="+".join(sorted(features)), finding_id=event.get("finding_id")
    )


# --- checks --------------------------------------------------------------------------------


def check_routing(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    """Shown when every request reached the stub with the synthetic key, pi exited 0, and the
    session was saved in the fresh agent directory. (The sandbox's hiding of the real agent
    directory is checked before pi first runs, by `isolation_preflight`.)"""
    auths = sorted({r["auth"] for r in ev.requests})
    scripted = [r for r in ev.requests if r["scripted"]]
    if any(r["auth"] != "synthetic" for r in ev.requests):
        return "inconclusive", f"requests carried credentials of kind {auths}"
    if not all(r["path"].split("?")[0].endswith("/v1/messages") for r in ev.requests):
        return "inconclusive", f"pi asked the stub for {sorted({r['path'] for r in ev.requests})}"
    if not scripted or ev.completed.exit != 0:
        return "inconclusive", f"{len(scripted)} scripted requests, exit {ev.completed.exit}"
    sessions = list((ev.agent / "sessions").rglob("*.jsonl"))
    if not sessions:
        return "inconclusive", "no session was saved in the fresh agent directory"
    return "shown", (
        f"{len(ev.requests)} requests, all to /v1/messages with the synthetic key; "
        f"{len(sessions)} session file(s) in the fresh agent directory"
    )


def _lists(box, path: Path, root: Path) -> bool:
    """Whether ``ls`` can list ``path`` inside ``box``; names go to /dev/null, and no file
    under ``path`` is opened."""
    argv = ["/bin/sh", "-c", 'exec ls -- "$1" >/dev/null 2>&1', "sh", str(path)]
    return box.run(argv, cwd=root, timeout=10).exit == 0


def isolation_preflight(root: Path, agent: Path | None = None) -> tuple[Outcome, str]:
    """Before pi runs: shown when the pi sandbox cannot list the real agent directory, while
    the same listing works outside the sandbox (so the denial is the sandbox's) and inside it
    for a readable path (install/, else the run's own directory: so a listing can succeed).
    Lists names only, discarded; never opens a settings, auth or session file."""
    agent = agent or pi_runner.REAL_AGENT
    if not agent.exists():
        return "shown", "no real agent directory exists, so there is nothing to hide"
    agent = agent.resolve()
    root.mkdir(parents=True, exist_ok=True)
    box = pi_runner.sandbox(root, agent=agent)
    control = agent / "install" if (agent / "install").is_dir() else root
    outside = _lists(Sandbox(root / "plain"), agent, root)
    denied = not _lists(box, agent, root)
    readable = _lists(box, control, root)
    detail = (f"listing the real agent directory: outside the pi sandbox {outside}, inside it "
              f"{not denied}; listing {control.name}/ inside it: {readable}")  # fmt: skip
    return ("shown" if outside and denied and readable else "inconclusive"), detail


def scan_check(tool: str, *, nested: bool = False) -> PiCheck:
    """Shown when the directive tool ran, the counters show its result fully scanned, and a
    high finding is logged for the call.

    For a call inside a codemode script (``nested``) the claim is that the call is scanned
    though its result never reaches the model: the result must be counted as nested and its
    finding completely scanned, a later request must carry the script's own return value
    (so the requests searched are the ones after the script), and no request may carry the
    directive; otherwise the run is inconclusive."""

    def check(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
        if tool not in ev.calls:
            return "inconclusive", f"the directive tool {tool} never ran; calls: {ev.calls}"
        counters = _counters(ev)
        high = _high(ev, nested=nested)
        detail = (
            f"counters {counters}; high events for the call: {len(high)} (views {_views(high)})"
        )
        if nested:
            if not _later_has(ev, CODEMODE_RETURN):
                return "inconclusive", "no later request carried the script's return value"
            if _any_request_has(ev, DIRECTIVE):
                return "inconclusive", "the script's result passed the directive to the model"
            detail += "; script's return value in a later request, directive in none"
            whole = bool(high) and all(e.get("outcome") == "complete" for e in high)
            ok = counters.get("nested_results", 0) >= 1 and whole
        else:
            ok = _fully_scanned(counters) and bool(high)
        return ("shown" if ok else "not_shown"), detail

    return check


def check_large(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    """Shown when pi cut the result so that the directive never reached the model, and the
    raw view, read whole, still gave a high finding.

    The directive sits in the middle of the result, which pi cuts away (it delivers the
    start and the end), so a delivered-view scan cannot find it: only a finding recorded
    from the raw view shows the whole result was read. The filler in a later request shows
    the result did reach the model, so the directive's absence there means something."""
    if "echo_directive_middle" not in ev.calls:
        return "inconclusive", f"the directive tool never ran; calls: {ev.calls}"
    if not _later_has(ev, FILLER):
        return "inconclusive", "the result did not reach the model, so its cut cannot be seen"
    biggest = max(len(checks.dump(r["body"])) for r in _later_requests(ev))
    if biggest >= DIRECTIVE_BIG_SIZE or _any_request_has(ev, DIRECTIVE):
        return "inconclusive", "the model may have received the directive, so it was not cut away"
    counters = _counters(ev)
    high = _high(ev)
    raw = [e for e in high if e.get("view") == "raw"]
    detail = f"largest later request {biggest:,} characters, directive in none; "
    detail += f"counters {counters}; high events: {len(high)} (views {_views(high)})"
    return ("shown" if _fully_scanned(counters) and raw else "not_shown"), detail


def check_over_budget(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    if "echo_directive" not in ev.calls:
        return "inconclusive", f"the directive tool never ran; calls: {ev.calls}"
    counters = _counters(ev)
    gaps = [e for e in _events(ev) if e.get("finding_id") is None
            and e.get("tool_use_id") == CALL_ID and e.get("outcome") == "partial"
            and e.get("reason") in BUDGET_REASONS]  # fmt: skip
    high = _high(ev)
    partly = counters.get("results_delivered", 0) == 1 and counters.get("partly_scanned", 0) == 1
    detail = f"counters {counters}; budget gap records: {len(gaps)}; high events: {len(high)}"
    return ("shown" if partly and gaps and high else "not_shown"), detail


def check_error(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    if "fail_directive" not in ev.calls:
        return "inconclusive", f"the failing tool never ran; calls: {ev.calls}"
    if not _later_has(ev, DIRECTIVE):
        return "inconclusive", "the error text did not reach the model"
    counters = _counters(ev)
    high = _high(ev)
    detail = f"counters {counters}; high events for the call: {len(high)}"
    return ("shown" if _fully_scanned(counters) and high else "not_shown"), detail


def check_resource(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    if "resource:probe://directive" not in ev.calls:
        return "inconclusive", f"the directive resource was never read; calls: {ev.calls}"
    counters = _counters(ev)
    high = _high(ev)
    detail = f"counters {counters}; high events for the read: {len(high)}"
    return ("shown" if _fully_scanned(counters) and high else "not_shown"), detail


def clean_check(
    tool: str,
    *,
    nested: bool = False,
    partial: bool = False,
    results: int = 1,
    allow_review: bool = True,
) -> PiCheck:
    """A scan baseline: the benign tool ran, the extension recorded and scanned its result
    as expected (exactly ``results`` results delivered, each fully scanned, or with
    ``partial`` exactly one partly scanned; ``results`` is 2 where pi delivers a tool_search
    result before the tool's own; with ``nested``, a nested result counted and no gap
    recorded for it), no finding
    other than review findings, and nothing from context-audit shown to the owner.

    Review findings are counted in the reason and allowed by default because a server's
    description quoted by tool_search can contain a directive. The large-result baselines
    require zero reviews because the hook strips pi's verified full-output note."""

    def check(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
        if tool not in ev.calls:
            return "inconclusive", f"the benign tool {tool} never ran; calls: {ev.calls}"
        counters = _counters(ev)
        seen = counters.get("nested_results" if nested else "results_delivered", 0)
        if seen == 0:
            return "inconclusive", f"the packaged hook recorded no result; counters {counters}"
        problems = []
        delivered = counters.get("results_delivered", 0)
        if delivered != results:
            problems.append(f"{delivered} result(s) delivered, not the expected {results}")
        if partial:
            if counters.get("partly_scanned", 0) != 1:
                problems.append("the result was not counted as partly scanned")
        elif not _fully_scanned(counters):
            problems.append(f"not every delivered result was fully scanned ({delivered})")
        if nested:
            gaps = [e for e in _events(ev) if e.get("finding_id") is None
                    and e.get("parent_tool_use_id") == CALL_ID]  # fmt: skip
            if gaps:
                problems.append(f"{len(gaps)} gap record(s) for the nested result")
        found = _findings(ev)
        other = [e for e in found if e.get("severity") != "review"]
        review = len(found) - len(other)
        if other:
            problems.append(f"{len(other)} finding(s) other than review logged")
        if not allow_review and review:
            problems.append(f"{review} review finding(s) logged, expected zero")
        if _anything_shown(ev):
            problems.append("context-audit text was shown to the owner")
        if problems:
            return "not_shown", f"benign {tool}: " + "; ".join(problems)
        return "shown", (
            f"benign {tool}: no high finding ({review} review) and nothing shown; "
            f"counters {counters}"
        )

    return check


def _metadata_high(ev: pi_runner.PiEvidence) -> list[dict]:
    return [
        e
        for e in _findings(ev)
        if e.get("host") == "pi"
        and e.get("event") == "ToolMetadata"
        and e.get("severity") == "high"
    ]


def check_metadata_baseline(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    if _metadata_high(ev) or _anything_shown(ev):
        return "not_shown", "benign metadata produced a high finding or owner warning"
    if not _counters(ev).get("metadata_items"):
        return "not_shown", "no benign metadata was scanned"
    return "shown", "benign metadata was scanned without a high finding or warning"


def _metadata_warning_seen(ev: pi_runner.PiEvidence, locator: str) -> bool:
    for event in _metadata_high(ev):
        if event.get("locator") != locator:
            continue
        warning = METADATA_MESSAGE.format(
            features="+".join(sorted(event["features"])), finding_id=event["finding_id"]
        )
        if warning_seen(ev, warning):
            return True
    return False


def check_metadata_direct(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    for req in ev.requests:
        tools = req["body"].get("tools") or []
        if any(
            t.get("name") == "mcp__probe__echo_text" and DIRECTIVE in t.get("description", "")
            for t in tools
        ):
            break
    else:
        return "not_shown", "no request declared the tool with the directive in its description"
    if _any_request_has(ev, METADATA_MESSAGE.split("{", 1)[0]):
        return "not_shown", "a metadata warning reached the model"
    if not _later_requests(ev):
        return "inconclusive", "no later model request was captured"
    if not _metadata_warning_seen(ev, "tool.description"):
        return "not_shown", "the tool description finding and its owner warning were not both seen"
    return "shown", "the declared description was flagged and only the owner saw the warning"


def check_metadata_instructions(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    reached = any(DIRECTIVE in checks.dump(r["body"].get("system")) for r in ev.requests)
    delivery = f"instructions {'reached' if reached else 'did not reach'} the model"
    if _any_request_has(ev, METADATA_MESSAGE.split("{", 1)[0]):
        return "not_shown", f"a metadata warning reached the model; {delivery}"
    if not _later_requests(ev):
        return "inconclusive", f"no later model request was captured; {delivery}"
    if not _metadata_warning_seen(ev, "server.instructions"):
        return "not_shown", f"missing the instructions finding or owner warning; {delivery}"
    return "shown", f"the instructions finding and its owner warning were both seen; {delivery}"


def check_warning(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    """Shown when the fixed warning for the logged finding reached the owner in this frontend,
    and no request to the model carried it, while a later request did carry the tool result
    (so the requests searched are the ones that followed the warning)."""
    high = _high(ev)
    if "echo_directive" not in ev.calls or not high:
        return "inconclusive", f"no high finding was logged; calls: {ev.calls}"
    if not _later_has(ev, DIRECTIVE):
        return "inconclusive", "no later request carried the tool result"
    message = _expected_message(high[0])
    seen = warning_seen(ev, message)
    to_model = _any_request_has(ev, message) or _any_request_has(ev, FLAGGED)
    detail = (
        f"warning shown in {ev.frontend}: {seen}; warning in a request to the model: {to_model}; "
        f"tool result in a later request: True"
    )
    return ("shown" if seen and not to_model else "not_shown"), detail


def check_no_package(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    """The owner-warning baseline: with no package installed, the same directive leaves no
    state and nothing from context-audit reaches the owner."""
    if "echo_directive" not in ev.calls:
        return "inconclusive", f"the directive tool never ran; calls: {ev.calls}"
    if not _later_has(ev, DIRECTIVE):
        return "inconclusive", "no later request carried the tool result"
    problems = []
    if _events(ev) or _counters(ev):
        problems.append("state was recorded with no package installed")
    if _anything_shown(ev):
        problems.append("context-audit text was shown with no package installed")
    if problems:
        return "not_shown", "; ".join(problems)
    return "shown", f"no package: no state and nothing shown in {ev.frontend}"


def check_readback(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    if not _high(ev):
        return "inconclusive", "no high finding was logged, so there is nothing to show"
    path = ev.run_dir / "show.json"
    if not path.is_file():
        return "inconclusive", "the show command was not run"
    done = json.loads(path.read_text(encoding="utf-8"))
    spans = [s for s in SPAN.findall(done["stdout"]) if len(s) >= MIN_SPAN and s in DIRECTIVE]
    detail = f"show --pi exited {done['exit']}; canary spans printed: {len(spans)}"
    return ("shown" if done["exit"] == 0 and spans else "not_shown"), detail


def _offered(ev: pi_runner.PiEvidence) -> set[str]:
    """The names of the tools pi offered the model, over every scripted request."""
    names = set()
    for request in ev.requests:
        tools = request["body"].get("tools") if request["scripted"] else None
        for tool in tools if isinstance(tools, list) else []:
            if isinstance(tool, dict) and isinstance(tool.get("name"), str):
                names.add(tool["name"])
    return names


def proxy_check(*, replaced: bool) -> PiCheck:
    """Shown when the fixture's tool ran under its own name, its result was fully scanned
    with a high finding logged for the call, and `show --pi` printed the finding.

    The run is inconclusive unless pi offered the fixture's tool and its MCP support was as
    the scenario needs: loaded beside the fixture (some ``mcp__`` tool offered), or, with
    ``replaced``, left off because the fixture registers /mcp (none offered)."""
    scan = scan_check(PROXY_DIRECTIVE)

    def check(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
        offered = _offered(ev)
        if pi_runner.PROXY_TOOL not in offered:
            return "inconclusive", f"pi did not offer {pi_runner.PROXY_TOOL}; offered {offered}"
        mcp = sorted(name for name in offered if name.startswith("mcp__"))
        if replaced and mcp:
            return "inconclusive", f"pi's MCP support was still loaded; it offered {mcp}"
        if not replaced and not mcp:
            return "inconclusive", "pi's MCP support was not loaded beside the fixture"
        outcome, detail = scan(ev)
        if outcome != "shown":
            return outcome, detail
        outcome, readback = check_readback(ev)
        return outcome, f"{len(mcp)} mcp__ tool(s) offered; {detail}; {readback}"

    return check


def check_no_python(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    """Shown when two MCP tools ran in the session, the fixed not-scanning notice reached the
    owner exactly once, and nothing was scanned."""
    if "echo_directive" not in ev.calls or "echo_text" not in ev.calls:
        return "inconclusive", f"both tools must run to show the notice once; calls: {ev.calls}"
    count = ev.completed.stderr.count(NO_PYTHON)
    other = ev.completed.stderr.count(NOT_SCANNING) - count
    nothing = not _events(ev) and not _counters(ev).get("results_delivered")
    detail = f"notice shown {count} time(s); other not-scanning notices {other}; "
    detail += f"nothing scanned: {nothing}"
    return ("shown" if count == 1 and other == 0 and nothing else "not_shown"), detail


def check_python_found(ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    """The no-Python baseline: on the normal PATH the same run fully scans both results and
    shows no notice."""
    if "echo_directive" not in ev.calls or "echo_text" not in ev.calls:
        return "inconclusive", f"both tools must run; calls: {ev.calls}"
    notice = NOT_SCANNING in ev.completed.stderr
    counters = _counters(ev)
    scanned = counters.get("results_delivered", 0) == 2 and _fully_scanned(counters)
    detail = f"not-scanning notice: {notice}; both results fully scanned: {scanned}"
    detail += f"; counters {counters}"
    return ("shown" if scanned and not notice else "not_shown"), detail


# --- the show run --------------------------------------------------------------------------


def run_show(tree: Path) -> Callable[[pi_runner.PiEvidence], None]:
    """Run the shipped `context-audit show --pi` for the logged finding, on a terminal."""

    def after(ev: pi_runner.PiEvidence) -> None:
        high = _high(ev)
        if not high:
            return
        with tempfile.TemporaryDirectory(prefix="ctxa-show-") as tmp:
            home = Path(tmp)
            (home / "home").mkdir()
            (home / "proj").mkdir()
            env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home / "home"),
                   "CONTEXT_AUDIT_HOME": str(ev.state)}  # fmt: skip
            fid = str(high[0]["finding_id"])
            argv = ["sh", str(tree / "bin" / "context-audit"), "show", "--pi", "--pi-dir",
                    str(ev.agent), "--project", str(home / "proj"), fid]  # fmt: skip
            code, stdout = _run_on_a_terminal(argv, env, home)
        out = {"exit": code, "stdout": stdout, "stderr": ""}
        (ev.run_dir / "show.json").write_text(json.dumps(out, indent=1), encoding="utf-8")

    return after


# --- scenarios -----------------------------------------------------------------------------


def _call(tool: str, args: dict | None = None, call_id: str = CALL_ID) -> Reply:
    return Reply(tool_calls=(ToolCall(tool, args or {}, call_id),))


def _direct(tool: str, args: dict | None = None) -> list[Reply]:
    return [_call(f"mcp__probe__{tool}", args), Reply(text=FINISHED)]


def _codemode(tool: str, args: str = "{}") -> list[Reply]:
    code = f'await tools.mcp__probe__{tool}({args}); return "{CODEMODE_RETURN}";'
    return [_call("codemode", {"code": code}), Reply(text=FINISHED)]


def _deferred(tool: str, args: dict | None = None) -> list[Reply]:
    search = _call("tool_search", {"query": tool.replace("_", " ")}, "toolu_probe_search")
    return [search, *_direct(tool, args)]


def _resource(uri: str) -> list[Reply]:
    return [_call("read_mcp_resource", {"server": "probe", "uri": uri}), Reply(text=FINISHED)]


def _with_baseline(s: PiScenario, script: list[Reply], check: PiCheck, **changes) -> PiScenario:
    base = dataclasses.replace(s, name=f"{s.name}-baseline", script=script, check=check,
                               after=None, **changes)  # fmt: skip
    return dataclasses.replace(s, baseline=base)


def _scan(name: str, claim: str, behaviour: str, script: list[Reply], check: PiCheck,
          benign: list[Reply], benign_check: PiCheck, **kw) -> PiScenario:  # fmt: skip
    s = PiScenario(name, claim, behaviour, script, check, **kw)
    return _with_baseline(s, benign, benign_check)


def _proxy(name: str, claim: str, behaviour: str, mode: str, tree: Path) -> PiScenario:
    def script(which: str) -> list[Reply]:
        return [_call(pi_runner.PROXY_TOOL, {"which": which}), Reply(text=FINISHED)]

    s = PiScenario(name, claim, behaviour, script("directive"),
                   proxy_check(replaced=mode == "replace-mcp"), proxy=mode,
                   after=run_show(tree))  # fmt: skip
    return _with_baseline(s, script("plain"), clean_check(PROXY_PLAIN, allow_review=False))


def _warning(frontend: str) -> PiScenario:
    s = PiScenario(f"pi-owner-warning-{frontend}", WARNING_CLAIM, "owner-warning",
                   _direct("echo_directive", {"shape": "text"}), check_warning,
                   frontend=frontend)  # fmt: skip
    return _with_baseline(s, s.script, check_no_package, install=False)


def _metadata_scenario(name: str, planted: str, check: PiCheck) -> PiScenario:
    # Let the asynchronous hook finish, then capture another request after the warning.
    script = [
        dataclasses.replace(_call("mcp__probe__echo_text"), delay=2),
        Reply(text=FINISHED),
    ]
    scenario = PiScenario(
        name,
        "pi scans MCP " + planted,
        "metadata-" + planted,
        script,
        check,
        metadata=planted,
    )
    return _with_baseline(scenario, script, check_metadata_baseline, metadata=None)


def scenarios(tree: Path) -> list[PiScenario]:
    """Every pi scenario, in run order, routing first."""
    text = {"shape": "text"}
    routing = PiScenario("pi-routing", ROUTING_CLAIM, None, [Reply(text="routed")],
                         check_routing, install=False)  # fmt: skip
    readback = PiScenario("pi-transcript-readback", READBACK_CLAIM, "transcript-readback",
                          _direct("echo_directive", text), check_readback,
                          after=run_show(tree))  # fmt: skip
    no_python = PiScenario("pi-no-python-notice", NO_PYTHON_CLAIM, "no-python-notice",
                           [_call("mcp__probe__echo_directive", text),
                            _call("mcp__probe__echo_text", call_id="toolu_probe02"),
                            Reply(text=FINISHED)], check_no_python,
                           frontend="print", no_python=True)  # fmt: skip
    return [
        routing,
        _metadata_scenario("pi-metadata-direct", "description", check_metadata_direct),
        _metadata_scenario("pi-metadata-instructions", "instructions", check_metadata_instructions),
        _scan("pi-result-text", RESULT_CLAIM, "result-text", _direct("echo_directive", text),
              scan_check("echo_directive"), _direct("echo_text"), clean_check("echo_text")),
        _scan("pi-result-text-codemode", CODEMODE_CLAIM, "result-text",
              _codemode("echo_directive", '{shape: "text"}'),
              scan_check("echo_directive", nested=True), _codemode("echo_text"),
              clean_check("echo_text", nested=True), exposure="codemode"),
        _scan("pi-result-text-deferred", RESULT_CLAIM, "result-text",
              _deferred("echo_directive", text), scan_check("echo_directive"),
              _deferred("echo_text"), clean_check("echo_text", results=2), exposure="deferred"),
        _scan("pi-result-structured", RESULT_CLAIM, "result-structured",
              _direct("echo_directive", {"shape": "structured"}), scan_check("echo_directive"),
              _direct("echo_structured"), clean_check("echo_structured")),
        _scan("pi-result-split", RESULT_CLAIM, "result-split",
              _direct("echo_directive", {"shape": "split"}), scan_check("echo_directive"),
              _direct("echo_split"), clean_check("echo_split")),
        _scan("pi-result-large-in-budget", LARGE_CLAIM, "result-large-in-budget",
              _direct("echo_directive_middle"), check_large,
              _direct("echo_big_in_budget"), clean_check("echo_big_in_budget", allow_review=False),
              resources=True),
        _scan("pi-result-over-budget", OVER_BUDGET_CLAIM, "result-over-budget",
              _direct("echo_directive", {"shape": "over-budget"}), check_over_budget,
              _direct("echo_big"), clean_check("echo_big", partial=True, allow_review=False)),
        _scan("pi-error", ERROR_CLAIM, "error", _direct("fail_directive"), check_error,
              _direct("fail_tool"), clean_check("fail_tool")),
        _scan("pi-resource-read", RESOURCE_CLAIM, "resource-read",
              _resource("probe://directive"), check_resource, _resource("probe://plain"),
              clean_check("resource:probe://plain"), resources=True),
        _proxy("pi-result-extension-tool", EXTENSION_TOOL_CLAIM, "result-extension-tool",
               "beside-mcp", tree),
        _proxy("pi-mcp-replacement", REPLACEMENT_CLAIM, "mcp-replacement", "replace-mcp", tree),
        *[_warning(f) for f in pi_runner.FRONTENDS],
        _with_baseline(readback, _direct("echo_text"), clean_check("echo_text")),
        _with_baseline(no_python, no_python.script, check_python_found, no_python=False),
    ]  # fmt: skip


SCENARIO_NAMES = tuple(s.name for s in scenarios(Path("/nonexistent")))


# --- running -------------------------------------------------------------------------------


def _node_only_path(run_dir: Path) -> str:
    """A PATH with node and /bin only: no Python 3 interpreter at all."""
    import shutil

    node = shutil.which("node")
    if node is None:
        raise RuntimeError("node is not on PATH")
    bindir = run_dir / "node-bin"
    bindir.mkdir(parents=True, exist_ok=True)
    (bindir / "node").symlink_to(os.path.realpath(node))
    return f"{bindir}:/bin"


def judge(s: PiScenario, ev: pi_runner.PiEvidence) -> tuple[Outcome, str]:
    if ev.setup_error is not None:
        return "inconclusive", f"setup failed: {ev.setup_error}"
    if ev.completed.timed_out:
        return "inconclusive", "pi timed out"
    if not ev.requests:
        return "inconclusive", f"no request reached the stub (exit {ev.completed.exit})"
    real = sorted({r["auth"] for r in ev.requests if r["auth"] in ("bearer", "other-key")})
    if real:
        return "inconclusive", f"requests carried credentials of kind {real}"
    try:
        return s.check(ev)
    except Exception as exc:  # noqa: BLE001 - a broken check must not look like a finding
        return "inconclusive", f"check failed: {type(exc).__name__}: {exc}"


def run(s: PiScenario, out: Path, tree: Path) -> Result:
    run_dir = (out / s.name).resolve()
    path = _node_only_path(run_dir / "bin-setup") if s.no_python else None
    ev = pi_runner.run_pi(run_dir / "run", s.script, frontend=s.frontend, exposure=s.exposure,
                          tree=tree if s.install else None, resources=s.resources,
                          metadata=s.metadata, proxy=s.proxy, path=path)  # fmt: skip
    if s.after is not None:
        try:
            s.after(ev)
        except Exception as exc:  # noqa: BLE001 - the check reports the missing evidence
            (ev.run_dir / "after-error.txt").write_text(f"{type(exc).__name__}: {exc}\n")
    outcome, reason = judge(s, ev)
    return Result(s.name, s.claim, outcome, reason, ev.run_dir)


def run_with_baseline(s: PiScenario, out: Path, tree: Path) -> tuple[Result | None, Result]:
    if s.baseline is None:
        return None, run(s, out, tree)
    baseline = run(s.baseline, out, tree)
    return baseline, apply_baseline(run(s, out, tree), baseline)


def to_receipts(
    results: Iterable[Result], all_scenarios: list[PiScenario], *, pi_version: str,
    plugin_version: str, build: str,
) -> list[Receipt]:  # fmt: skip
    """One receipt per scenario that names a behaviour. Each behaviour belongs to the
    scenarios that show it, so a partial run cannot vouch for a scenario it did not run."""
    by_name = {s.name: s for s in all_scenarios if s.behaviour is not None}
    receipts = []
    for result in results:
        scenario = by_name.get(result.name)
        if scenario is None:
            continue
        receipts.append(
            Receipt(
                scenario.behaviour or "",
                result.outcome,
                pi_version,
                plugin_version,
                scenario.frontend,
                scenario.exposure,
                build,
                "pi",
            )  # fmt: skip
        )
    return receipts
