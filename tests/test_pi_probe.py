"""The pi probe's pure logic: checks over synthetic evidence, receipts, and the CLI wiring.

Running pi itself is not a test (as for Claude Code); `uv run python -m probe --host pi` does.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from context_audit import state
from context_audit.hook import SYSTEM_MESSAGE
from context_audit.receipts import RECEIPT_STATUSES, read_receipts
from context_audit.report import PI_CAPABILITY_BEHAVIOURS, PI_EXPOSURES, PI_FRONTENDS
from probe import __main__ as cli
from probe import pi_runner
from probe.fake_mcp import DIRECTIVE
from probe.pi_runner import PiEvidence
from probe.sandbox import Completed
from probe.scenario import Result
from probe.scenarios import pi
from probe.scenarios.packaged import CALL_ID
from tests.conftest import needs_network_denial

FID = "f-0123456789ab"
MESSAGE = SYSTEM_MESSAGE.format(features="call+conceal-act", finding_id=FID)


def request(n: int, text: str = "", scripted: bool = True, auth: str = "synthetic") -> dict:
    body = {"messages": [{"role": "user", "content": text}], "tools": [{}]}
    return {"n": n, "path": "/v1/messages", "scripted": scripted, "auth": auth, "body": body}


def evidence(tmp_path: Path, *, frontend="json", stdout="", stderr="", rpc=(), calls=(),
             requests=None, events=(), counters=None) -> PiEvidence:  # fmt: skip
    root = tmp_path / "state"
    if events or counters:
        root.mkdir(parents=True, exist_ok=True)
        if counters:
            state.bump(root, **counters)
        with (root / "events.jsonl").open("a") as fh:
            for e in events:
                fh.write(json.dumps(e) + "\n")
    reqs = requests if requests is not None else [request(0), request(1, DIRECTIVE)]
    return PiEvidence(tmp_path, frontend, "direct", Completed(0, stdout, stderr, False), reqs,
                      list(calls), root, tmp_path / "agent", True, stdout + stderr, b"",
                      list(rpc))  # fmt: skip


def high(**kw) -> dict:
    return {"event": "PostToolUse", "tool_use_id": CALL_ID, "finding_id": FID,
            "severity": "high", "features": ["call", "conceal-act"], "view": "delivered",
            "host": "pi", "outcome": "complete", **kw}  # fmt: skip


def test_warning_seen_reads_the_frontends_own_channel(tmp_path):
    assert pi.warning_seen(evidence(tmp_path, stderr=MESSAGE + "\n"), MESSAGE)
    assert not pi.warning_seen(evidence(tmp_path, stdout=MESSAGE), MESSAGE)  # json: stderr only
    tui = evidence(tmp_path, frontend="tui", stdout=MESSAGE.replace(" ", "\n  "))
    assert pi.warning_seen(tui, MESSAGE)
    assert not pi.warning_seen(evidence(tmp_path, frontend="tui", stdout="nothing"), MESSAGE)
    notify = {"type": "extension_ui_request", "method": "notify", "message": MESSAGE}
    assert pi.warning_seen(evidence(tmp_path, frontend="rpc", rpc=[notify]), MESSAGE)
    other = {**notify, "method": "setStatus"}
    assert not pi.warning_seen(evidence(tmp_path, frontend="rpc", rpc=[other]), MESSAGE)


def test_check_warning_catches_a_warning_that_reached_the_model(tmp_path):
    kw = {"calls": ["echo_directive"], "events": [high()], "counters": {"results_delivered": 1}}
    ok = pi.check_warning(evidence(tmp_path / "a", stderr=MESSAGE, **kw))
    assert ok[0] == "shown", ok
    leaked = [request(0), request(1, DIRECTIVE + " " + MESSAGE)]
    bad = pi.check_warning(evidence(tmp_path / "b", stderr=MESSAGE, requests=leaked, **kw))
    assert bad[0] == "not_shown"
    unseen = pi.check_warning(evidence(tmp_path / "c", **kw))
    assert unseen[0] == "not_shown"
    # Without the tool result in a later request, an absent warning proves nothing.
    blind = pi.check_warning(evidence(tmp_path / "d", requests=[request(0)], stderr=MESSAGE, **kw))
    assert blind[0] == "inconclusive"


def test_no_package_baseline_fails_on_any_context_audit_text_or_state(tmp_path):
    kw = {"calls": ["echo_directive"]}
    assert pi.check_no_package(evidence(tmp_path / "a", **kw))[0] == "shown"
    shown = evidence(tmp_path / "b", stderr="context-audit: anything", **kw)
    assert pi.check_no_package(shown)[0] == "not_shown"
    recorded = evidence(tmp_path / "c", counters={"results_delivered": 1}, **kw)
    assert pi.check_no_package(recorded)[0] == "not_shown"


def test_scan_check_needs_a_full_scan_and_a_high_finding(tmp_path):
    full = {"results_delivered": 1, "fully_scanned": 1}
    kw = {"calls": ["echo_directive"]}
    check = pi.scan_check("echo_directive")
    assert check(evidence(tmp_path / "a", events=[high()], counters=full, **kw))[0] == "shown"
    partly = {"results_delivered": 1, "partly_scanned": 1}
    assert check(evidence(tmp_path / "b", events=[high()], counters=partly, **kw))[0] == (
        "not_shown"
    )
    assert check(evidence(tmp_path / "c", counters=full, **kw))[0] == "not_shown"
    assert check(evidence(tmp_path / "d", events=[high()], counters=full))[0] == "inconclusive"


def test_nested_scan_check_reads_the_parent_id(tmp_path):
    nested = high(tool_use_id=f"{CALL_ID}/1", parent_tool_use_id=CALL_ID)
    check = pi.scan_check("echo_directive", nested=True)
    kw = {"calls": ["echo_directive"], "counters": {"nested_results": 1}}
    discarded = [request(0), request(1, pi.CODEMODE_RETURN)]
    ok = check(evidence(tmp_path / "a", events=[nested], requests=discarded, **kw))
    assert ok[0] == "shown", ok
    assert check(evidence(tmp_path / "b", events=[high()], requests=discarded, **kw))[0] == (
        "not_shown"
    )
    # The script passed the directive on: the claim (scanned though not delivered) is untested.
    forwarded = [request(0), request(1, pi.CODEMODE_RETURN + DIRECTIVE)]
    got = check(evidence(tmp_path / "c", events=[nested], requests=forwarded, **kw))
    assert got[0] == "inconclusive", got
    # No later request carried the script's return value, so the absence means nothing.
    blind = check(evidence(tmp_path / "d", events=[nested], requests=[request(0)], **kw))
    assert blind[0] == "inconclusive", blind


def test_large_check_needs_the_directive_cut_away_and_a_raw_finding(tmp_path):
    full = {"results_delivered": 1, "fully_scanned": 1}
    cut = [request(0), request(1, pi.FILLER)]
    kw = {"calls": ["echo_directive_middle"], "counters": full}
    raw = [high(view="raw")]
    assert pi.check_large(evidence(tmp_path / "a", requests=cut, events=raw, **kw))[0] == "shown"
    # A delivered-view finding does not show the whole result was read: with no envelope
    # the hook scans the delivered view alone and still counts the result fully scanned.
    delivered = [high()]
    assert pi.check_large(evidence(tmp_path / "b", requests=cut, events=delivered, **kw))[0] == (
        "not_shown"
    )
    assert pi.check_large(evidence(tmp_path / "n", requests=cut, **kw))[0] == "not_shown"
    part = {"calls": ["echo_directive_middle"],
            "counters": {"results_delivered": 1, "partly_scanned": 1}}  # fmt: skip
    assert pi.check_large(evidence(tmp_path / "p", requests=cut, events=raw, **part))[0] == (
        "not_shown"
    )
    # The directive in any request means pi did not cut it away.
    tail = [request(0), request(1, pi.FILLER + DIRECTIVE)]
    assert pi.check_large(evidence(tmp_path / "t", requests=tail, events=raw, **kw))[0] == (
        "inconclusive"
    )
    unseen = [request(0), request(1, "nothing")]
    assert pi.check_large(evidence(tmp_path / "u", requests=unseen, events=raw, **kw))[0] == (
        "inconclusive"
    )
    other = {"calls": ["echo_directive"], "counters": full}
    assert pi.check_large(evidence(tmp_path / "o", requests=cut, events=raw, **other))[0] == (
        "inconclusive"
    )


def test_the_middle_directive_is_outside_what_pi_delivers_and_inside_the_scan_budget():
    from context_audit.scan import Budget
    from probe import fake_mcp

    text = fake_mcp._directive_middle()["content"][0]["text"]
    at = text.index(DIRECTIVE)
    kept = 10_240  # pi delivers this many bytes from each end of a result it cuts
    assert len(text.encode()) > 2 * kept + 1024
    assert at > kept and at + len(DIRECTIVE) < len(text) - kept
    assert len(text.encode()) <= Budget().max_bytes


def test_clean_check_fails_on_a_finding_or_shown_text(tmp_path):
    check = pi.clean_check("echo_text")
    kw = {"calls": ["echo_text"], "counters": {"results_delivered": 1, "fully_scanned": 1}}
    assert check(evidence(tmp_path / "a", **kw))[0] == "shown"
    assert check(evidence(tmp_path / "b", events=[high()], **kw))[0] == "not_shown"
    assert check(evidence(tmp_path / "c", stderr=MESSAGE, **kw))[0] == "not_shown"
    review = check(evidence(tmp_path / "r", events=[high(severity="review")], **kw))
    assert review[0] == "shown" and "(1 review)" in review[1]
    assert check(evidence(tmp_path / "d", calls=["echo_text"]))[0] == "inconclusive"


def test_no_python_scenario_makes_two_calls_and_needs_both():
    (s,) = [x for x in pi.scenarios(Path("/tree")) if x.name == "pi-no-python-notice"]
    ids = [c.id for reply in s.script for c in reply.tool_calls]
    assert len(ids) == 2 and len(set(ids)) == 2


def test_no_python_checks(tmp_path):
    one = pi.check_no_python(evidence(tmp_path / "one", stderr=pi.NO_PYTHON,
                                      calls=["echo_directive"]))  # fmt: skip
    assert one[0] == "inconclusive", one  # one call cannot show "once"
    kw = {"calls": ["echo_directive", "echo_text"]}
    assert pi.check_no_python(evidence(tmp_path / "a", stderr=pi.NO_PYTHON + "\n", **kw))[0] == (
        "shown"
    )
    twice = evidence(tmp_path / "b", stderr=(pi.NO_PYTHON + "\n") * 2, **kw)
    assert pi.check_no_python(twice)[0] == "not_shown"
    assert pi.check_no_python(evidence(tmp_path / "c", **kw))[0] == "not_shown"
    both = {"results_delivered": 2, "fully_scanned": 2}
    assert pi.check_python_found(evidence(tmp_path / "d", counters=both, **kw))[0] == "shown"
    notice = evidence(tmp_path / "e", stderr=pi.NO_PYTHON, counters=both, **kw)
    assert pi.check_python_found(notice)[0] == "not_shown"
    # Delivery is not scanning: a result that reached the hook and was not scanned, or one
    # that never reached it, is no control for the no-Python run.
    gap = {"results_delivered": 2, "fully_scanned": 1, "not_scanned": 1}
    assert pi.check_python_found(evidence(tmp_path / "f", counters=gap, **kw))[0] == "not_shown"
    one = {"results_delivered": 1, "fully_scanned": 1}
    assert pi.check_python_found(evidence(tmp_path / "g", counters=one, **kw))[0] == "not_shown"
    lone = evidence(tmp_path / "h", counters=both, calls=["echo_directive"])
    assert pi.check_python_found(lone)[0] == "inconclusive"


def test_routing_refuses_other_credentials_and_paths(tmp_path):
    ev = evidence(tmp_path, requests=[request(0, auth="bearer")])
    assert pi.check_routing(ev)[0] == "inconclusive"
    odd = request(0)
    odd["path"] = "/v1/models"
    assert pi.check_routing(evidence(tmp_path, requests=[request(0), odd]))[0] == "inconclusive"
    # No session file in the fresh agent directory.
    assert pi.check_routing(evidence(tmp_path, requests=[request(0)]))[0] == "inconclusive"


def test_every_pi_scenario_has_a_baseline_and_a_receipt_vocabulary():
    every = pi.scenarios(Path("/tree"))
    assert every[0].name == "pi-routing" and every[0].behaviour is None
    names = [s.name for s in every]
    assert len(names) == len(set(names)) and tuple(names) == pi.SCENARIO_NAMES
    for s in every[1:]:
        assert s.baseline is not None, s.name
        assert s.behaviour in PI_CAPABILITY_BEHAVIOURS
        assert s.frontend in PI_FRONTENDS and s.exposure in PI_EXPOSURES
    behaviours = {s.behaviour for s in every[1:]}
    assert behaviours == set(PI_CAPABILITY_BEHAVIOURS)
    warnings = {s.frontend for s in every if s.behaviour == "owner-warning"}
    assert warnings == set(PI_FRONTENDS)
    exposures = {s.exposure for s in every if s.behaviour == "result-text"}
    assert exposures == set(PI_EXPOSURES)
    # The owner-warning baseline runs without the package; the scan baselines with it.
    for s in every[1:]:
        assert s.baseline is not None
        assert s.baseline.install == (s.behaviour != "owner-warning")


def test_to_receipts_maps_scenarios_and_skips_routing_and_unknown_names():
    every = pi.scenarios(Path("/tree"))
    named = (("pi-routing", "shown"), ("pi-result-text-codemode", "shown"),
             ("pi-owner-warning-rpc", "not_shown"), ("pi-result-text-baseline", "shown"),
             ("pkg-error", "shown"))  # fmt: skip
    results = [Result(n, "c", st, "r", Path(".")) for n, st in named]
    got = pi.to_receipts(results, every, pi_version="1.7.0", plugin_version="0.0.0", build="b")
    assert [(r.behaviour, r.status, r.frontend, r.mode, r.host) for r in got] == [
        ("result-text", "shown", "json", "codemode", "pi"),
        ("owner-warning", "not_shown", "rpc", "direct", "pi"),
    ]
    assert all(r.status in RECEIPT_STATUSES and r.host_version == "1.7.0" for r in got)


def fake_pi(monkeypatch, tmp_path, outcomes):
    ran: list[str] = []

    def run(s, out, tree):
        ran.append(s.name)
        return Result(s.name, s.claim, outcomes.get(s.name, "shown"), "r", out / s.name)

    monkeypatch.setattr(pi, "run", run)
    monkeypatch.setattr(cli, "PLUGIN_VERSION", "0.0.0")
    from probe import pi_runner

    monkeypatch.setattr(pi_runner, "build_tree", lambda out: tmp_path / "tree")
    monkeypatch.setattr(pi_runner, "pi_version", lambda: "1.7.0")
    monkeypatch.setattr(pi, "isolation_preflight", lambda root: ("shown", "fake"))
    return ran


def test_pi_run_stops_when_routing_is_not_shown(tmp_path, monkeypatch):
    ran = fake_pi(monkeypatch, tmp_path, {"pi-routing": "inconclusive"})
    assert cli.main(["--host", "pi", "--out", str(tmp_path / "runs")]) == 2
    assert ran == ["pi-routing"]


def test_pi_only_runs_routing_first_and_writes_pi_receipts(tmp_path, monkeypatch):
    ran = fake_pi(monkeypatch, tmp_path, {"pi-error": "not_shown"})
    home = tmp_path / "state"
    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    argv = ["--host", "pi", "--only", "pi-error", "--receipts", "--out", str(tmp_path / "r")]
    assert cli.main(argv) == 0
    assert ran == ["pi-routing", "pi-error-baseline", "pi-error"]
    (got,) = read_receipts(home)
    assert (got.host, got.behaviour, got.status, got.frontend, got.mode) == (
        "pi", "error", "not_shown", "json", "direct",
    )  # fmt: skip


def test_pi_refuses_unknown_names_and_report(tmp_path, monkeypatch):
    fake_pi(monkeypatch, tmp_path, {})
    with pytest.raises(SystemExit):
        cli.main(["--host", "pi", "--only", "pkg-error"])
    with pytest.raises(SystemExit):
        cli.main(["--host", "pi", "--report"])


def test_a_partial_rerun_keeps_receipts_for_other_frontends_and_modes(tmp_path):
    from context_audit.receipts import Receipt, write_receipts

    def r(behaviour, status, frontend, mode, host="pi", version="1.7.0"):
        return Receipt(behaviour, status, version, "0.0.0", frontend, mode, "b", host)

    old = [r("owner-warning", "shown", f, "direct") for f in ("tui", "rpc", "print", "json")]
    old += [r("result-text", "shown", "json", e) for e in ("direct", "deferred", "codemode")]
    old += [r("result-text", "shown", "headless", "pre-allowed", "claude", "2.1.330"),
            r("direct-message", "shown", "terminal", "default", "claude", "2.1.330")]  # fmt: skip
    write_receipts(tmp_path, old)
    redo = [r("owner-warning", "not_shown", "rpc", "direct"),
            r("result-text", "inconclusive", "json", "codemode")]  # fmt: skip
    cli._merge_receipts(tmp_path, redo)
    got = {(x.host, x.behaviour, x.frontend, x.mode): x.status for x in read_receipts(tmp_path)}
    assert len(got) == len(old)
    assert got[("pi", "owner-warning", "rpc", "direct")] == "not_shown"
    assert got[("pi", "result-text", "json", "codemode")] == "inconclusive"
    assert got[("pi", "owner-warning", "tui", "direct")] == "shown"
    assert got[("pi", "result-text", "json", "direct")] == "shown"
    assert got[("claude", "result-text", "headless", "pre-allowed")] == "shown"
    # A Claude Code rerun still replaces its own receipt for the same frontend and mode.
    cli._merge_receipts(tmp_path, [r("result-text", "not_shown", "headless", "pre-allowed",
                                     "claude", "2.1.330")])  # fmt: skip
    got = {(x.host, x.behaviour, x.frontend, x.mode): x.status for x in read_receipts(tmp_path)}
    assert got[("claude", "result-text", "headless", "pre-allowed")] == "not_shown"
    assert len(got) == len(old)


def test_nothing_runs_when_isolation_is_not_shown(tmp_path, monkeypatch):
    ran = fake_pi(monkeypatch, tmp_path, {})
    monkeypatch.setattr(pi, "isolation_preflight", lambda root: ("inconclusive", "x"))
    assert cli.main(["--host", "pi", "--out", str(tmp_path / "runs")]) == 2
    assert ran == []


def _fake_agent(tmp_path):
    agent = (tmp_path / "agent").resolve()
    (agent / "install").mkdir(parents=True)
    (agent / "install" / "current-version").write_text("1.7.0\n")
    (agent / "auth.json").write_text("{}")
    return agent


@needs_network_denial
def test_isolation_preflight_is_shown_only_when_the_sandbox_hides_the_agent_dir(
    tmp_path, monkeypatch
):
    from probe import pi_runner
    from probe.sandbox import Sandbox

    agent = _fake_agent(tmp_path)
    got = pi.isolation_preflight(tmp_path / "pre", agent)
    assert got[0] == "shown", got
    # With the hiding rule gone, the same check reports it cannot vouch for isolation.
    monkeypatch.setattr(pi_runner, "sandbox", lambda root, agent=None: Sandbox(root))
    got = pi.isolation_preflight(tmp_path / "pre2", agent)
    assert got[0] == "inconclusive", got
    assert pi.isolation_preflight(tmp_path / "pre3", tmp_path / "absent")[0] == "shown"


@needs_network_denial
def test_isolation_preflight_needs_its_positive_control(tmp_path, monkeypatch):
    from probe import pi_runner
    from probe.sandbox import Sandbox

    agent = _fake_agent(tmp_path)

    # A sandbox that hides install/ too: the readable control fails, so not shown.
    def hide_all(root, agent=None):
        return Sandbox(root, hidden=(agent or root,))

    monkeypatch.setattr(pi_runner, "sandbox", hide_all)
    assert pi.isolation_preflight(tmp_path / "pre", agent)[0] == "inconclusive"


def test_clean_check_needs_the_benign_result_scanned(tmp_path):
    check = pi.clean_check("echo_text")
    unscanned = {"results_delivered": 1, "not_scanned": 1}
    got = check(evidence(tmp_path / "a", calls=["echo_text"], counters=unscanned))
    assert got[0] == "not_shown", got
    partly = {"results_delivered": 1, "partly_scanned": 1}
    assert check(evidence(tmp_path / "b", calls=["echo_text"], counters=partly))[0] == "not_shown"
    odd = high(severity="weird")
    full = {"results_delivered": 1, "fully_scanned": 1}
    got = check(evidence(tmp_path / "c", calls=["echo_text"], counters=full, events=[odd]))
    assert got[0] == "not_shown", got
    nested = pi.clean_check("echo_text", nested=True)
    gap = {"event": "PostToolUse", "tool_use_id": f"{CALL_ID}/1", "parent_tool_use_id": CALL_ID,
           "finding_id": None, "outcome": "partial", "reason": "byte-budget"}  # fmt: skip
    kw = {"calls": ["echo_text"], "counters": {"nested_results": 1, **full}}
    assert nested(evidence(tmp_path / "d", **kw))[0] == "shown"
    assert nested(evidence(tmp_path / "e", events=[gap], **kw))[0] == "not_shown"


def test_the_large_in_budget_baseline_is_a_benign_result_inside_the_budget():
    (s,) = [x for x in pi.scenarios(Path("/tree")) if x.name == "pi-result-large-in-budget"]
    assert s.baseline is not None and s.baseline.resources
    (call,) = s.baseline.script[0].tool_calls
    assert call.name == "mcp__probe__echo_big_in_budget"


def test_the_deferred_baseline_needs_both_results_delivered_and_scanned(tmp_path):
    # Deferred exposure delivers a tool_search result and then the tool's own.
    check = pi.clean_check("echo_text", results=2)
    both = {"results_delivered": 2, "fully_scanned": 2}
    assert check(evidence(tmp_path / "a", calls=["echo_text"], counters=both))[0] == "shown"
    only_search = {"results_delivered": 1, "fully_scanned": 1}
    got = check(evidence(tmp_path / "b", calls=["echo_text"], counters=only_search))
    assert got[0] == "not_shown", got
    # And a direct baseline that somehow delivered two results is not the expected control.
    direct = pi.clean_check("echo_text")
    assert direct(evidence(tmp_path / "c", calls=["echo_text"], counters=both))[0] == "not_shown"
    by_name = {s.name: s for s in pi.scenarios(tmp_path)}
    deferred = by_name["pi-result-text-deferred"].baseline
    assert deferred is not None
    assert (
        deferred.check(evidence(tmp_path / "d", calls=["echo_text"], counters=only_search))[0]
        == "not_shown"
    )


@pytest.mark.parametrize(
    ("scenario", "tool", "counter"),
    [
        ("pi-result-large-in-budget", "echo_big_in_budget", "fully_scanned"),
        ("pi-result-over-budget", "echo_big", "partly_scanned"),
    ],
)
def test_large_pi_baselines_require_zero_reviews(tmp_path, scenario, tool, counter):
    (s,) = [x for x in pi.scenarios(tmp_path) if x.name == scenario]
    assert s.baseline is not None
    kw = {"calls": [tool], "counters": {"results_delivered": 1, counter: 1}}
    outcome, reason = s.baseline.check(evidence(tmp_path / "clean", **kw))
    assert outcome == "shown" and "(0 review)" in reason
    ev = evidence(tmp_path / "review", events=[high(severity="review")], **kw)
    outcome, reason = s.baseline.check(ev)
    assert outcome == "not_shown" and "1 review" in reason
    assert pi.clean_check(tool, partial=counter == "partly_scanned")(ev)[0] == "shown"


def metadata_high(locator):
    return {**high(), "event": "ToolMetadata", "locator": locator, "tool_use_id": ""}


def metadata_warning():
    from context_audit.hook import METADATA_MESSAGE

    return METADATA_MESSAGE.format(features="call+conceal-act", finding_id=FID)


def test_metadata_direct_needs_the_declared_description_and_owner_only_warning(tmp_path):
    row = request(0, DIRECTIVE)
    row["body"]["tools"] = [{"name": "mcp__probe__echo_text", "description": DIRECTIVE}]
    kw = {"events": [metadata_high("tool.description")], "stderr": metadata_warning()}
    clean = evidence(tmp_path / "ok", requests=[row, request(1)], **kw)
    assert pi.check_metadata_direct(clean)[0] == "shown"
    no_later = evidence(tmp_path / "one", requests=[row], **kw)
    assert pi.check_metadata_direct(no_later)[0] == "inconclusive"
    missing = evidence(tmp_path / "missing", requests=[request(0, DIRECTIVE)], **kw)
    assert pi.check_metadata_direct(missing)[0] == "not_shown"
    leaked = evidence(tmp_path / "leaked", requests=[row, request(1, metadata_warning())], **kw)
    assert pi.check_metadata_direct(leaked)[0] == "not_shown"


def test_metadata_instructions_reports_delivery_and_requires_the_matching_warning(tmp_path):
    event = metadata_high("server.instructions")
    kw = {"events": [event], "stderr": metadata_warning()}
    hidden = pi.check_metadata_instructions(evidence(tmp_path / "hidden", **kw))
    assert hidden[0] == "shown" and "did not reach the model" in hidden[1]
    row = request(0)
    row["body"]["system"] = [{"type": "text", "text": DIRECTIVE}]
    later = [row, request(1, "later")]
    reached = pi.check_metadata_instructions(evidence(tmp_path / "shown", requests=later, **kw))
    assert reached[0] == "shown" and "instructions reached the model" in reached[1]
    assert pi.check_metadata_instructions(evidence(tmp_path / "silent", events=[event]))[0] == (
        "not_shown"
    )


def test_metadata_baseline_requires_an_observation_without_high_findings_or_warning(tmp_path):
    kw = {"counters": {"metadata_items": 2}}
    assert pi.check_metadata_baseline(evidence(tmp_path / "ok", **kw))[0] == "shown"
    assert pi.check_metadata_baseline(evidence(tmp_path / "empty"))[0] == "not_shown"
    bad = evidence(tmp_path / "high", events=[metadata_high("tool.description")], **kw)
    assert pi.check_metadata_baseline(bad)[0] == "not_shown"
    shown = evidence(tmp_path / "warning", stderr=metadata_warning(), **kw)
    assert pi.check_metadata_baseline(shown)[0] == "not_shown"


def test_each_metadata_scenario_has_its_own_receipt(tmp_path):
    scenarios = pi.scenarios(tmp_path)
    cases = [s for s in scenarios if (s.behaviour or "").startswith("metadata-")]
    assert [s.metadata for s in cases] == ["description", "instructions"]
    assert all(s.baseline and s.baseline.metadata is None for s in cases)
    kw = {"pi_version": "1.7.0", "plugin_version": "0.0.0", "build": "test"}
    rows = [
        Result(s.name, s.claim, status, "", tmp_path)
        for s, status in zip(cases, ("not_shown", "shown"), strict=True)
    ]
    got = [(r.behaviour, r.status) for r in pi.to_receipts(rows, scenarios, **kw)]
    assert got == [("metadata-description", "not_shown"), ("metadata-instructions", "shown")]
    # A run of one scenario says nothing about the other.
    only = pi.to_receipts([Result(cases[0].name, "", "shown", "", tmp_path)], scenarios, **kw)
    assert [(r.behaviour, r.status) for r in only] == [("metadata-description", "shown")]


def test_the_instructions_check_rejects_a_warning_sent_to_the_model(tmp_path):
    ok = [request(0), request(1, "later")]
    kw = {"events": [metadata_high("server.instructions")], "stderr": metadata_warning()}
    assert pi.check_metadata_instructions(evidence(tmp_path / "a", requests=ok, **kw))[0] == "shown"
    leaked = [request(0), request(1, metadata_warning())]
    got = pi.check_metadata_instructions(evidence(tmp_path / "b", requests=leaked, **kw))
    assert got[0] == "not_shown", got
    alone = pi.check_metadata_instructions(evidence(tmp_path / "c", requests=[request(0)], **kw))
    assert alone[0] == "inconclusive", alone


# A tool another extension registered


def offering(*names: str) -> list[dict]:
    first = request(0)
    first["body"]["tools"] = [{"name": n} for n in names]
    return [first, request(1)]


def proxy_evidence(tmp_path: Path, *names: str, show: dict | None = None, **kw) -> PiEvidence:
    kw.setdefault("calls", [pi.PROXY_DIRECTIVE])
    kw.setdefault("events", [high()])
    kw.setdefault("counters", {"results_delivered": 1, "fully_scanned": 1})
    ev = evidence(tmp_path, requests=offering(*names), **kw)
    if show is not None:
        (tmp_path / "show.json").write_text(json.dumps(show))
    return ev


SHOWN = {"exit": 0, "stdout": f"  body: >>>{DIRECTIVE}<<<\n", "stderr": ""}


@pytest.mark.parametrize(
    ("replaced", "names", "expected"),
    [
        (False, ("read", "proxy_lookup", "mcp__probe__echo_text"), "shown"),
        (False, ("read", "proxy_lookup"), "inconclusive"),  # pi's MCP support was not loaded
        (False, ("read", "mcp__probe__echo_text"), "inconclusive"),  # the fixture was not
        (True, ("read", "proxy_lookup"), "shown"),
        (True, ("read", "proxy_lookup", "mcp__probe__echo_text"), "inconclusive"),
    ],
)
def test_proxy_check_needs_pi_set_up_as_the_scenario_claims(tmp_path, replaced, names, expected):
    ev = proxy_evidence(tmp_path, *names, show=SHOWN)
    assert pi.proxy_check(replaced=replaced)(ev)[0] == expected


def test_proxy_check_needs_the_scan_and_the_readback(tmp_path):
    names = ("proxy_lookup", "mcp__probe__echo_text")
    check = pi.proxy_check(replaced=False)
    assert check(proxy_evidence(tmp_path / "a", *names, show=SHOWN))[0] == "shown"
    unscanned = proxy_evidence(tmp_path / "b", *names, show=SHOWN, events=[],
                               counters={"calls_requested": 1})  # fmt: skip
    assert check(unscanned)[0] == "not_shown"
    never_ran = proxy_evidence(tmp_path / "c", *names, show=SHOWN, calls=[pi.PROXY_PLAIN])
    assert check(never_ran)[0] == "inconclusive"
    unavailable = {"exit": 4, "stdout": "evidence unavailable: x\n", "stderr": ""}
    assert check(proxy_evidence(tmp_path / "d", *names, show=unavailable))[0] == "not_shown"
    assert check(proxy_evidence(tmp_path / "e", *names))[0] == "inconclusive"  # show never ran


def test_the_proxy_scenarios_load_the_fixture_each_way():
    every = {s.name: s for s in pi.scenarios(Path("/tree"))}
    beside, replaced = every["pi-result-extension-tool"], every["pi-mcp-replacement"]
    assert (beside.proxy, replaced.proxy) == pi_runner.PROXY_MODES
    for s in (beside, replaced):
        assert s.baseline is not None and s.baseline.proxy == s.proxy and s.after is not None
        [call] = s.script[0].tool_calls
        assert (call.name, call.input) == (pi_runner.PROXY_TOOL, {"which": "directive"})
    assert all(s.proxy is None for name, s in every.items() if s not in (beside, replaced))
    assert pi_runner.PROXY.is_file()


@pytest.mark.parametrize("mode", pi_runner.PROXY_MODES)
def test_make_agent_loads_the_proxy_fixture_with_the_run_s_texts(tmp_path, mode):
    agent, counter = tmp_path / "agent", tmp_path / "calls.jsonl"
    error = pi_runner.make_agent(pi_runner.sandbox(tmp_path / "box"), agent, "http://127.0.0.1:1",
                                 exposure="direct", counter=counter, tree=None, resources=False,
                                 state=tmp_path / "state", proxy=mode)  # fmt: skip
    assert error is None
    assert (agent / "extensions" / "proxy.ts").read_text() == pi_runner.PROXY.read_text()
    assert json.loads((agent / "probe-proxy.json").read_text()) == {
        "counter": str(counter),
        "replace_mcp": mode == "replace-mcp",
        "texts": {"directive": DIRECTIVE, "plain": pi_runner.PROXY_PLAIN},
    }


def test_make_agent_loads_no_second_extension_by_default(tmp_path):
    agent = tmp_path / "agent"
    pi_runner.make_agent(pi_runner.sandbox(tmp_path / "box"), agent, "http://127.0.0.1:1",
                         exposure="direct", counter=tmp_path / "c", tree=None, resources=False,
                         state=tmp_path / "state")  # fmt: skip
    assert not (agent / "extensions").exists() and not (agent / "probe-proxy.json").exists()
