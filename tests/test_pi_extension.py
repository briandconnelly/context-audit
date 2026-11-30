"""The pi extension (extensions/context-audit.ts), run under Node against a fake hook launcher."""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXTENSION = ROOT / "extensions" / "context-audit.ts"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "pi_extension"
NOT_SCANNED = "context-audit: some tool results were not scanned. See: context-audit status"
NO_PYTHON = "context-audit: not scanning. Python 3.13 or newer was not found on PATH."
HOOK_FAILED = "context-audit: not scanning. The hook could not be run."
WARNING = "context-audit: a tool result held text that reads as an instruction"
OK = {"stdout": '{"ok": true}'}


def _node_version() -> tuple[int, ...] | None:
    node = shutil.which("node")
    if node is None:
        return None
    out = subprocess.run([node, "--version"], capture_output=True, text=True).stdout
    match = re.match(r"v(\d+)\.(\d+)", out.strip())
    return (int(match[1]), int(match[2])) if match else None


_VERSION = _node_version()
pytestmark = pytest.mark.skipif(
    _VERSION is None or _VERSION < (23, 6),
    reason="needs node 23.6 or newer (TypeScript type stripping on by default)",
)


class Pi:
    """A copy of the extension beside a fake bin/context-audit-hook, driven by the harness."""

    def __init__(self, root: Path, launcher: bool = True):
        self.root = root
        (root / "extensions").mkdir()
        shutil.copy(EXTENSION, root / "extensions" / "context-audit.ts")
        if launcher:
            (root / "bin").mkdir()
            (root / "bin" / "context-audit-hook").write_text(
                f'exec "{sys.executable}" "{FIXTURES / "fake_hook.py"}" "{root}" "$@"\n'
            )
        self.respond(Ping=OK)

    def respond(self, **answers) -> None:
        (self.root / "responses.json").write_text(json.dumps(answers))

    def run(self, steps, timeout: float = 60, **scenario) -> dict:
        path = self.root / "scenario.json"
        path.write_text(json.dumps({"steps": steps, **scenario}))
        p = subprocess.run(
            [
                "node",
                str(FIXTURES / "harness.mjs"),
                str(self.root / "extensions" / "context-audit.ts"),
                str(path),
            ],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        assert p.returncode == 0, p.stderr
        out = json.loads(p.stdout)
        out["process_stderr"] = p.stderr
        assert out["forbidden"] == []
        assert out["registered"] == [
            "session_start",
            "before_provider_request",
            "tool_call",
            "tool_result",
            "session_shutdown",
        ]
        for step in out["steps"]:
            assert not step.get("threw") and not step.get("rejected"), step
        return out

    def log(self) -> list[dict]:
        path = self.root / "events.jsonl"
        if not path.exists():
            return []
        return [json.loads(line) for line in path.read_text().splitlines()]

    def events(self) -> list[dict]:
        return [json.loads(entry["stdin"]) for entry in self.log()]

    def started(self) -> int:
        path = self.root / "started.jsonl"
        return len(path.read_text().splitlines()) if path.exists() else 0


@pytest.fixture
def pi(tmp_path):
    return Pi(tmp_path)


def start(**ctx):
    return {"op": "session_start", "event": {"reason": "startup"}, "ctx": ctx}


def result(name="mcp__probe__echo", text="hello", ctx=None, wait=True, **fields):
    event = {
        "toolName": name,
        "toolCallId": "toolu_x",
        "input": {},
        "content": [{"type": "text", "text": text}],
        "details": {"server": "probe", "tool": "echo"},
        "structuredContent": {"content": [{"type": "text", "text": text}]},
        "isError": False,
        **fields,
    }
    return {"op": "tool_result", "event": event, "ctx": ctx or {}, "wait": wait}


def call(name="mcp__probe__echo", ctx=None, **fields):
    event = {"toolName": name, "toolCallId": "toolu_x", "input": {}, **fields}
    return {"op": "tool_call", "event": event, "ctx": ctx or {}}


def posts(pi: Pi) -> list[dict]:
    return [e for e in pi.events() if e["hook_event_name"] == "PostToolUse"]


def results_returned_undefined(out: dict) -> None:
    for step in out["steps"]:
        if step["op"] in ("tool_call", "tool_result"):
            assert step["returned"] == "undefined"


# Which tools are observed


def test_a_tool_that_is_not_covered_never_runs_the_launcher(pi):
    out = pi.run([call("read"), result("bash"), result("mcp_probe")], options={})
    results_returned_undefined(out)
    assert pi.started() == 0


@pytest.mark.parametrize(
    "name",
    [
        "mcp__probe__echo",
        "codemode",
        "tool_search",
        "list_mcp_resources",
        "list_mcp_resource_templates",
        "read_mcp_resource",
    ],
)
def test_each_covered_tool_is_sent_to_the_hook(pi, name):
    out = pi.run([start(), call(name), result(name)])
    results_returned_undefined(out)
    kinds = sorted(e["hook_event_name"] for e in pi.events())
    assert kinds == ["Ping", "PostToolUse", "PreToolUse"]
    assert {e.get("tool_name") for e in pi.events()} == {None, name}


def test_the_cli_knows_the_same_pi_mcp_tools_as_the_extension():
    from context_audit.ingest import PI_MCP_TOOLS

    listed = re.search(r"const COVERED = new Set\(\[(.*?)\]\)", EXTENSION.read_text(), re.S)
    assert listed is not None
    assert set(re.findall(r'"([^"]+)"', listed[1])) == PI_MCP_TOOLS


# Tools another extension registered


def tool(name, source="extension", **fields):
    info = {"path": f"/x/{name}.ts", "source": source, "scope": "user", "origin": "top-level"}
    return {"name": name, "description": "", "parameters": {}, "sourceInfo": info, **fields}


@pytest.mark.parametrize("source", ["extension", "sdk", "npm:pi-mcp-adapter"])
def test_a_tool_pi_does_not_ship_is_sent_to_the_hook(pi, source):
    tools = [tool("proxy_lookup", source), tool("read", "builtin")]
    out = pi.run([start(), call("proxy_lookup"), result("proxy_lookup")], tools=tools)
    results_returned_undefined(out)
    kinds = sorted(e["hook_event_name"] for e in pi.events())
    assert kinds == ["Ping", "PostToolUse", "PreToolUse"]


def test_a_tool_pi_does_not_ship_gets_no_mcp_server_and_no_cut_path(pi):
    details = {"server": "probe", "fullOutputPath": "/tmp/full.txt"}
    steps = [start(), call("proxy_lookup"), result("proxy_lookup", details=details)]
    pi.run(steps, tools=[tool("proxy_lookup")])
    assert posts(pi) == [
        {
            "host": "pi",
            "hook_event_name": "PostToolUse",
            "session_id": "sess-1",
            "transcript_path": "/tmp/sess-1.jsonl",
            "tool_use_id": "toolu_x",
            "parent_tool_use_id": None,
            "tool_name": "proxy_lookup",
            "is_error": False,
            "content": [{"type": "text", "text": "hello"}],
            "envelope": {"content": [{"type": "text", "text": "hello"}]},
        }
    ]
    [pre] = [e for e in pi.events() if e["hook_event_name"] == "PreToolUse"]
    assert "mcp_server" not in pre


def test_an_extension_that_replaces_a_tool_pi_ships_is_sent_to_the_hook(pi):
    pi.run([start(), call("read"), result("read")], tools=[tool("read", "extension")])
    assert [e["tool_name"] for e in posts(pi)] == ["read"]


@pytest.mark.parametrize(
    "tools",
    [
        [tool("read", "builtin"), tool("bash", "builtin")],
        [{"name": "read"}, {"name": "bash", "sourceInfo": None}],
        [{"name": "read", "sourceInfo": {"source": 7}}, {"name": "bash", "sourceInfo": {}}],
        [],
    ],
)
def test_a_tool_pi_ships_or_of_unknown_origin_never_runs_the_launcher(pi, tools):
    out = pi.run([call("read"), result("bash")], options={}, tools=tools)
    results_returned_undefined(out)
    assert pi.started() == 0


def test_a_tool_is_not_covered_by_origin_when_the_registry_cannot_be_read(pi):
    out = pi.run([call("proxy_lookup"), result("proxy_lookup")], options={},
                 getAllToolsThrows=True)  # fmt: skip
    results_returned_undefined(out)
    assert pi.started() == 0


def test_a_result_is_sent_when_its_tool_left_the_registry_during_the_call(pi):
    gone = {**result("proxy_lookup"), "tools": []}
    pi.run([start(), call("proxy_lookup"), gone], tools=[tool("proxy_lookup")])
    assert [e["tool_name"] for e in posts(pi)] == ["proxy_lookup"]


def test_a_result_is_sent_when_its_tool_was_registered_during_the_call(pi):
    late = {**result("proxy_lookup"), "tools": [tool("proxy_lookup")]}
    pi.run([start(), call("proxy_lookup"), late], tools=[])
    assert [e["hook_event_name"] for e in pi.events()] == ["Ping", "PostToolUse"]


def test_a_call_remembered_as_covered_is_forgotten_with_its_session(pi):
    steps = [start(), call("proxy_lookup"), {**start(), "tools": []}, result("proxy_lookup")]
    pi.run(steps, tools=[tool("proxy_lookup")])
    assert posts(pi) == []


def test_an_mcp_tool_keeps_its_server_whatever_registered_it(pi):
    pi.run([start(), result()], tools=[tool("mcp__probe__echo")])
    assert posts(pi)[0]["mcp_server"] == {"name": "probe"}


# The exact events


def test_a_direct_mcp_result_event(pi):
    pi.run([start(), result()])
    assert posts(pi) == [
        {
            "host": "pi",
            "hook_event_name": "PostToolUse",
            "session_id": "sess-1",
            "transcript_path": "/tmp/sess-1.jsonl",
            "tool_use_id": "toolu_x",
            "parent_tool_use_id": None,
            "tool_name": "mcp__probe__echo",
            "mcp_server": {"name": "probe"},
            "is_error": False,
            "content": [{"type": "text", "text": "hello"}],
            "envelope": {"content": [{"type": "text", "text": "hello"}]},
        }
    ]
    assert pi.events()[0] == {"host": "pi", "hook_event_name": "Ping"}


def test_a_nested_codemode_result_event_carries_its_parent(pi):
    pi.run([start(), result(toolCallId="toolu_p/1", parentToolCallId="toolu_p")])
    (event,) = posts(pi)
    assert list(event) == [
        "host",
        "hook_event_name",
        "session_id",
        "transcript_path",
        "tool_use_id",
        "parent_tool_use_id",
        "tool_name",
        "mcp_server",
        "is_error",
        "content",
        "envelope",
    ]
    assert (event["tool_use_id"], event["parent_tool_use_id"]) == ("toolu_p/1", "toolu_p")


def test_an_error_result_event(pi):
    pi.run([start(), result(isError=True)])
    assert posts(pi)[0]["is_error"] is True


def test_a_protocol_error_takes_the_server_from_the_tool_alias(pi):
    tools = [
        {"name": "mcp__probe__echo", "namespace": {"name": "mcp__probe", "aliases": ["probe"]}}
    ]
    step = result(isError=True, details={})
    del step["event"]["structuredContent"]
    pi.run([start(), step], tools=tools)
    (event,) = posts(pi)
    assert event["mcp_server"] == {"name": "probe"}
    assert (event["is_error"], event["envelope"]) == (True, None)


def test_no_server_name_means_no_mcp_server_field(pi):
    pi.run([start(), result("read_mcp_resource", details={"server": ""})], tools=[])
    assert "mcp_server" not in posts(pi)[0]


def test_a_missing_session_manager_sends_nulls(pi):
    pi.run([start(session=None), result(ctx={"session": None})])
    (event,) = posts(pi)
    assert (event["session_id"], event["transcript_path"]) == (None, None)


def test_the_pre_tool_use_event(pi):
    pi.run([start(), call(), {"op": "sleep", "event": {"ms": 1500}}])
    pre = [e for e in pi.events() if e["hook_event_name"] == "PreToolUse"]
    assert pre == [
        {
            "host": "pi",
            "hook_event_name": "PreToolUse",
            "session_id": "sess-1",
            "transcript_path": "/tmp/sess-1.jsonl",
            "tool_use_id": "toolu_x",
            "parent_tool_use_id": None,
            "tool_name": "mcp__probe__echo",
        }
    ]


# tool_call never delays or blocks


def test_tool_call_does_not_wait_for_the_hook(pi):
    pi.respond(Ping=OK, PreToolUse={"sleep": 3})
    out = pi.run([start(), call()])
    step = out["steps"][1]
    assert step["is_promise"] is False
    assert step["sync_ms"] < 500


def test_tool_call_never_throws_without_a_launcher(tmp_path):
    pi = Pi(tmp_path, launcher=False)
    out = pi.run([call(), call(), {"op": "sleep", "event": {"ms": 1000}}])
    results_returned_undefined(out)


def test_tool_call_never_throws_when_get_all_tools_does(pi):
    out = pi.run([start(), call(), result(details={})], getAllToolsThrows=True)
    results_returned_undefined(out)
    assert "mcp_server" not in posts(pi)[0]


def test_tool_result_reads_non_list_content_as_empty(pi):
    out = pi.run([start(), result(content="not a list", structuredContent=None)])
    results_returned_undefined(out)
    assert (posts(pi)[0]["content"], posts(pi)[0]["envelope"]) == ([], None)


# Showing the hook's warning


def test_a_warning_is_shown_with_notify(pi):
    pi.respond(Ping=OK, PostToolUse={"stdout": json.dumps({"systemMessage": WARNING})})
    out = pi.run([start(), result()])
    assert out["notify"] == [[WARNING, "warning"]]
    assert out["stderr"] == []


def test_a_warning_goes_to_stderr_without_a_ui(pi):
    pi.respond(Ping=OK, PostToolUse={"stdout": json.dumps({"systemMessage": WARNING})})
    out = pi.run([start(hasUI=False), result(ctx={"hasUI": False})])
    assert out["notify"] == []
    assert out["stderr"] == [WARNING + "\n"]


@pytest.mark.parametrize(
    "message",
    [
        "a tool result held text that reads as an instruction",
        "context-audit: " + "x" * 486,
        "context-audit: line one\nline two",
        "context-audit: \x1b[31mred",
        "context-audit: \u0085next",
        ["context-audit: x"],
        {"text": "context-audit: x"},
        7,
        None,
    ],
)
def test_an_invalid_system_message_is_not_shown(pi, message):
    pi.respond(Ping=OK, PostToolUse={"stdout": json.dumps({"systemMessage": message})})
    out = pi.run([start(), result()])
    assert (out["notify"], out["stderr"]) == ([], [])


def test_a_message_of_exactly_500_characters_is_shown(pi):
    message = "context-audit: " + "x" * 485
    pi.respond(Ping=OK, PostToolUse={"stdout": json.dumps({"systemMessage": message})})
    assert pi.run([start(), result()])["notify"] == [[message, "warning"]]


def test_other_output_fields_are_ignored(pi):
    answer = {
        "hookSpecificOutput": {
            "additionalContext": "context-audit: x",
            "updatedMCPToolOutput": "x",
        },
        "decision": "block",
        "reason": "context-audit: x",
    }
    pi.respond(Ping=OK, PostToolUse={"stdout": json.dumps(answer)})
    out = pi.run([start(), result()])
    assert (out["notify"], out["stderr"]) == ([], [])
    results_returned_undefined(out)


def test_the_hooks_stderr_is_never_forwarded(pi):
    pi.respond(Ping=OK, PostToolUse={"stderr": "Traceback: secret\n", "exit": 1})
    out = pi.run([start(hasUI=False), result(ctx={"hasUI": False})])
    assert out["process_stderr"] == ""
    assert out["stderr"] == [NOT_SCANNED + "\n"]


# Size limits


def test_an_oversized_envelope_is_omitted(pi):
    big = "x" * (4 * 1024 * 1024)
    pi.run([start(), result(structuredContent={"content": [{"type": "text", "text": big}]})])
    (event,) = posts(pi)
    assert (event["envelope"], event["envelope_omitted"]) == (None, True)
    assert event["content"] == [{"type": "text", "text": "hello"}]
    assert "content_omitted" not in event


def test_oversized_content_is_omitted_too(pi):
    big = "x" * (4 * 1024 * 1024)
    pi.run([start(), result(text=big)])
    (event,) = posts(pi)
    assert event["envelope_omitted"] is True
    assert (event["content"], event["content_omitted"]) == ([], True)


def test_an_oversized_cut_path_cannot_exceed_the_event_limit(pi):
    big = "x" * (4 * 1024 * 1024)
    out = pi.run([start(), result(details={"fullOutputPath": big})])
    results_returned_undefined(out)
    (event,) = posts(pi)
    assert "cut_output_path" not in event
    assert event["content_omitted"] is True


# Failing open


@pytest.mark.parametrize(
    "answer",
    [{"exit": 3}, {"stdout": "garbage"}, {"stdout": "x" * (70 * 1024)}, {"sleep": 5}],
    ids=["nonzero", "garbage", "too-long", "timeout"],
)
def test_a_failed_observation_is_noticed_once(pi, answer):
    pi.respond(Ping=OK, PostToolUse=answer)
    t = time.monotonic()
    out = pi.run([start(), result(), result(), result()], options={"resultTimeoutMs": 500})
    assert time.monotonic() - t < 4
    results_returned_undefined(out)
    assert out["notify"] == [[NOT_SCANNED, "warning"]]


def test_the_notice_comes_again_in_a_new_session(pi):
    pi.respond(Ping=OK, PostToolUse={"exit": 1})
    out = pi.run([start(), result(), start(), result()])
    assert out["notify"] == [[NOT_SCANNED, "warning"]] * 2


def test_a_failure_without_a_ui_goes_to_stderr(pi):
    pi.respond(Ping=OK, PostToolUse={"exit": 1})
    out = pi.run([start(hasUI=False), result(ctx={"hasUI": False})])
    assert out["stderr"] == [NOT_SCANNED + "\n"]


@pytest.mark.parametrize("poison", ["cycle", "bigint"])
def test_an_unserializable_result_fails_open(pi, poison):
    out = pi.run([start(), result(poison=poison), result(poison=poison)])
    results_returned_undefined(out)
    assert posts(pi) == []
    assert out["notify"] == [[NOT_SCANNED, "warning"]]


# Concurrency


def test_at_most_four_children_run_at_once_and_a_full_queue_drops(pi):
    pi.respond(Ping=OK, PostToolUse={"sleep": 0.3})
    steps = [start()] + [result(wait=False) for _ in range(80)]
    # A long deadline, so that only the full queue loses observations.
    out = pi.run(steps, timeout=120, options={"resultTimeoutMs": 60_000})
    results_returned_undefined(out)
    log = pi.log()
    spans = [(e["start"], e["end"]) for e in log]
    peak = max(sum(1 for s, e in spans if s <= t < e) for t, _ in spans)
    assert peak <= 4
    # 4 running + 64 queued are scanned, the remaining 12 are dropped and noticed once.
    assert len(posts(pi)) == 68
    assert out["notify"] == [[NOT_SCANNED, "warning"]]


# Ping


def test_a_ping_that_answers_ok_enables_scanning(pi):
    out = pi.run([start(), result()])
    assert len(posts(pi)) == 1
    assert out["notify"] == []


def test_a_ping_with_a_system_message_shows_it_and_disables(pi):
    old = "context-audit: needs Python 3.13 or newer; found 3.11. Not scanning."
    pi.respond(Ping={"stdout": json.dumps({"systemMessage": old})})
    out = pi.run([start(), call(), result()])
    assert out["notify"] == [[old, "warning"]]
    assert [e["hook_event_name"] for e in pi.events()] == ["Ping"]


@pytest.mark.parametrize(
    ("answer", "notice"),
    [
        ({}, NO_PYTHON),  # the launcher's own reply when it finds no interpreter
        ({"stdout": "  \n"}, NO_PYTHON),
        ({"exit": 1}, HOOK_FAILED),
        ({"stdout": "nope"}, HOOK_FAILED),
        ({"sleep": 3}, HOOK_FAILED),
    ],
)
def test_a_ping_without_ok_says_why_and_disables(pi, answer, notice):
    pi.respond(Ping=answer)
    out = pi.run([start(), result()], options={"pingTimeoutMs": 500})
    assert out["notify"] == [[notice, "warning"]]
    assert posts(pi) == []


def test_no_launcher_says_the_hook_could_not_run(tmp_path):
    pi = Pi(tmp_path, launcher=False)
    out = pi.run([start(), result()])
    assert out["notify"] == [[HOOK_FAILED, "warning"]]
    results_returned_undefined(out)


def test_results_during_a_pending_ping_are_scanned(pi):
    pi.respond(Ping={"stdout": '{"ok": true}', "sleep": 0.5})
    step = start()
    step["wait"] = False
    out = pi.run([step, result()])
    assert len(posts(pi)) == 1
    assert out["notify"] == []


# Shutdown


def test_shutdown_kills_a_hanging_child(pi):
    pi.respond(Ping=OK, PostToolUse={"sleep": 30})
    t = time.monotonic()
    out = pi.run(
        [
            start(),
            result(wait=False),
            {"op": "sleep", "event": {"ms": 500}},
            {"op": "session_shutdown", "event": {"reason": "quit"}},
        ]
    )
    assert time.monotonic() - t < 10
    results_returned_undefined(out)
    pid = json.loads((pi.root / "started.jsonl").read_text().splitlines()[-1])["pid"]
    time.sleep(0.2)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_the_default_export_uses_the_sibling_launcher(pi):
    pi.run([start(), result()])
    assert len(posts(pi)) == 1


# Deadlines and process groups


def test_every_result_ends_within_one_deadline_even_when_queued(pi):
    pi.respond(Ping=OK, PostToolUse={"sleep": 5})
    steps = [start()] + [result(wait=False) for _ in range(12)]
    t = time.monotonic()
    out = pi.run(steps, options={"resultTimeoutMs": 500})
    assert time.monotonic() - t < 5
    results = [s for s in out["steps"] if s["op"] == "tool_result"]
    assert len(results) == 12
    assert all(s["ms"] < 1500 for s in results), [s["ms"] for s in results]
    assert out["notify"] == [[NOT_SCANNED, "warning"]]


def test_a_job_that_starts_late_gets_only_its_remaining_time(pi):
    answers = {f"toolu_{i}": {"sleep": 0.4} for i in range(4)} | {"toolu_late": {"sleep": 5}}
    pi.respond(Ping=OK, PostToolUse={"by_id": answers})
    steps = [start()] + [result(toolCallId=f"toolu_{i}", wait=False) for i in range(4)]
    out = pi.run(steps + [result(toolCallId="toolu_late")], options={"resultTimeoutMs": 1000})
    late = out["steps"][-1]
    assert len(posts(pi)) == 4  # the late child was killed before it logged
    assert late["ms"] < 1300, late["ms"]


def test_every_invocation_passes_the_host_argument(pi):
    pi.run([start(), call(), result(), {"op": "sleep", "event": {"ms": 1500}}])
    lines = (pi.root / "started.jsonl").read_text().splitlines()
    assert [json.loads(line)["args"] for line in lines] == [["--host=pi"]] * 3
    assert sorted(e["hook_event_name"] for e in pi.events()) == [
        "Ping",
        "PostToolUse",
        "PreToolUse",
    ]


def _hanging_launcher_with_a_grandchild(pi: Pi) -> None:
    (pi.root / "bin" / "context-audit-hook").write_text(
        f'sleep 60 &\necho $! > "{pi.root}/grand.pid"\necho $$ > "{pi.root}/launcher.pid"\nwait\n'
    )


def _gone(pi: Pi) -> None:
    pids = [int((pi.root / f"{n}.pid").read_text()) for n in ("launcher", "grand")]
    deadline = time.monotonic() + 3
    while time.monotonic() < deadline:
        alive = []
        for pid in pids:
            try:
                os.kill(pid, 0)
                alive.append(pid)
            except ProcessLookupError:
                pass
        if not alive:
            return
        time.sleep(0.1)
    raise AssertionError(f"still running: {alive}")


def test_a_timeout_kills_the_launchers_whole_process_group(pi):
    _hanging_launcher_with_a_grandchild(pi)
    out = pi.run([result()], options={"resultTimeoutMs": 1000})
    results_returned_undefined(out)
    _gone(pi)


def test_shutdown_kills_the_launchers_whole_process_group(pi):
    _hanging_launcher_with_a_grandchild(pi)
    out = pi.run(
        [
            result(wait=False),
            {"op": "sleep", "event": {"ms": 1000}},
            {"op": "session_shutdown", "event": {"reason": "quit"}},
        ],
        options={"resultTimeoutMs": 30_000},
    )
    results_returned_undefined(out)
    _gone(pi)


# Not repeating a nested warning for its parent

A = "0123456789abcdef"
B = "fedcba9876543210"


def warn(digests=None) -> dict:
    reply: dict = {"systemMessage": WARNING}
    if digests is not None:
        reply["digests"] = digests
    return {"stdout": json.dumps(reply)}


def nested(child="toolu_p/1", parent="toolu_p", ctx=None):
    return result(toolCallId=child, parentToolCallId=parent, ctx=ctx)


def outer(id_="toolu_p"):
    return result(toolCallId=id_)


def shown(pi: Pi, steps, **by_id) -> list:
    pi.respond(Ping=OK, PostToolUse={"by_id": by_id})
    out = pi.run(steps)
    results_returned_undefined(out)
    screen = json.dumps(out["notify"]) + "".join(out["stderr"])
    assert A not in screen and B not in screen
    return [m for m, _ in out["notify"]]


def test_the_parent_is_not_warned_again_for_the_same_findings(pi):
    got = shown(pi, [start(), nested(), outer()], **{"toolu_p/1": warn([A]), "toolu_p": warn([A])})
    assert got == [WARNING]


def test_the_parent_is_warned_again_only_once_remembered(pi):
    answers = {"toolu_p/1": warn([A]), "toolu_p": warn([A])}
    assert shown(pi, [start(), nested(), outer(), outer()], **answers) == [WARNING] * 2


@pytest.mark.parametrize(
    "inner, out_",
    [
        ([A], [B]),
        ([A], [A, B]),
        ([A], None),
        ([A], []),
        ([A], A),
        ([A], [A.upper()]),
        ([A], [A, 7]),
        ([A], [A] * 65),
        (None, [A]),
        ([A + "0"], [A + "0"]),
    ],
    ids=[
        "differ",
        "extra",
        "missing",
        "empty",
        "not-a-list",
        "uppercase",
        "non-string",
        "too-many",
        "nested-missing",
        "wrong-length",
    ],
)
def test_the_parent_is_warned_when_digests_do_not_match(pi, inner, out_):
    answers = {"toolu_p/1": warn(inner), "toolu_p": warn(out_)}
    assert shown(pi, [start(), nested(), outer()], **answers) == [WARNING] * 2


def test_the_parent_is_warned_when_the_nested_warning_could_not_be_shown(pi):
    answers = {"toolu_p/1": warn([A]), "toolu_p": warn([A])}
    got = shown(pi, [start(), nested(ctx={"notifyThrows": True}), outer()], **answers)
    assert got == [WARNING]


def test_a_nested_warning_under_another_parent_does_not_suppress(pi):
    answers = {"toolu_q/1": warn([A]), "toolu_p": warn([A])}
    got = shown(pi, [start(), nested("toolu_q/1", "toolu_q"), outer()], **answers)
    assert got == [WARNING] * 2


def test_a_new_session_forgets_nested_warnings(pi):
    answers = {"toolu_p/1": warn([A]), "toolu_p": warn([A])}
    assert shown(pi, [start(), nested(), start(), outer()], **answers) == [WARNING] * 2


def test_at_most_256_parents_are_remembered(pi):
    answers = {f"toolu_{i}/1": warn([A]) for i in range(257)}
    answers |= {"toolu_0": warn([A]), "toolu_1": warn([A])}
    steps = [start(), nested("toolu_0/1", "toolu_0")]
    for i in range(1, 257):  # in batches that fit the queue
        steps.append({**nested(f"toolu_{i}/1", f"toolu_{i}"), "wait": False})
        if i % 64 == 0:
            steps.append({"op": "settle"})
    steps += [outer("toolu_0"), outer("toolu_1")]
    pi.respond(Ping=OK, PostToolUse={"by_id": answers})
    out = pi.run(steps, timeout=180, options={"resultTimeoutMs": 120_000})
    # 257 nested warnings, then toolu_0's again (evicted), and none for toolu_1.
    assert [m for m, _ in out["notify"]] == [WARNING] * 258


def test_only_a_string_cut_path_is_forwarded(pi):
    path = "/tmp/pi-cut-fixture.txt"
    out = pi.run(
        [
            start(),
            result(details={"fullOutputPath": path}),
            result(details={"fullOutputPath": 1}),
            result(),
        ]  # fmt: skip
    )
    results_returned_undefined(out)
    verified, invalid, absent = posts(pi)
    assert verified["cut_output_path"] == path
    assert "cut_output_path" not in invalid
    assert "cut_output_path" not in absent


def request_metadata(*tools, **ctx):
    return {"op": "before_provider_request", "tools": tools, "ctx": ctx}


def wait_ms(ms):
    return {"op": "sleep", "event": {"ms": ms}}


def metadata_events(pi):
    return [e for e in pi.events() if e["hook_event_name"] == "ToolMetadata"]


def test_metadata_registry_changes_sessions_and_owner_warning(pi):
    namespace = {"name": "mcp__safe_alias", "aliases": ["original-alias"], "instructions": "note"}
    first = {"name": "tool", "description": "one", "parameters": {}, "namespace": namespace}
    second = {"name": "mcp__fallback__tool", "description": "two"}
    changed = {**first, "description": "changed"}
    pi.respond(
        Ping=OK,
        ToolMetadata={
            "stdout": json.dumps({"systemMessage": WARNING, "digests": ["0123456789abcdef"]})
        },
    )
    out = pi.run([
        start(),
        request_metadata(first, second, {"name": "builtin"}),
        request_metadata(first, second),
        wait_ms(400),
        request_metadata(changed, second),
        wait_ms(400),
        start(),
        request_metadata(changed, second, hasUI=False),
        wait_ms(400),
    ])  # fmt: skip
    one, two, three = metadata_events(pi)
    assert set(one) == {"host", "hook_event_name", "session_id", "transcript_path", "items"}
    assert (one["host"], one["session_id"], one["transcript_path"]) == (
        "pi",
        "sess-1",
        "/tmp/sess-1.jsonl",
    )
    assert one["items"] == [
        {"kind": "tool", "server": "original-alias", "tool": "tool", "description": "one",
         "parameters": {}},
        {"kind": "server", "server": "original-alias", "instructions": "note"},
        {"kind": "tool", "server": "fallback", "tool": second["name"], "description": "two",
         "parameters": None},
    ]  # fmt: skip
    assert two["items"] == [{**one["items"][0], "description": "changed"}]
    assert three["items"] == [*two["items"], *one["items"][1:]]
    assert out["notify"] == [[WARNING, "warning"]]
    assert out["stderr"] == [WARNING + "\n"]
    steps = [s for s in out["steps"] if s["op"] == "before_provider_request"]
    assert all(s["returned"] == "undefined" and not s["is_promise"] for s in steps)


def test_metadata_get_tools_failure_is_synchronous_and_fail_open(pi):
    out = pi.run([start(), request_metadata()], getAllToolsThrows=True)
    step = out["steps"][-1]
    assert step["returned"] == "undefined" and not step["is_promise"]
    assert metadata_events(pi) == []


def test_metadata_batches_use_utf8_size_and_omit_oversized_items(pi):
    tools = [
        {"name": f"mcp__srv__tool{i}", "description": "é" * size}
        for i, size in enumerate((1_000_000, 1_000_000, 2_000_000))
    ]
    pi.run([start(), request_metadata(*tools), wait_ms(1500)])
    batches = [
        (event, len(entry["stdin"].encode()))
        for entry in pi.log()
        if (event := json.loads(entry["stdin"]))["hook_event_name"] == "ToolMetadata"
    ]
    assert len(batches) == 2
    assert all(size <= 3.5 * 1024 * 1024 for _, size in batches)
    items = {item["tool"]: item for event, _ in batches for item in event["items"]}
    assert items == {
        **{
            tool["name"]: {
                "kind": "tool",
                "server": "srv",
                "tool": tool["name"],
                "description": tool["description"],
                "parameters": None,
            }
            for tool in tools[:2]
        },
        tools[2]["name"]: {
            "kind": "tool",
            "server": "srv",
            "tool": tools[2]["name"],
            "omitted": True,
        },
    }


def test_dropped_metadata_batch_is_retried(pi):
    pi.respond(Ping=OK, PostToolUse={"sleep": 0.4})
    pending = [result(wait=False) for _ in range(68)]
    tool = {"name": "mcp__srv__tool", "description": "note"}
    out = pi.run(
        [start(), *pending, request_metadata(tool), wait_ms(700),
         request_metadata(tool, session={"id": "sess-1", "file": "/tmp/retry.jsonl"}),
         {"op": "settle"}, wait_ms(600)],
        options={"resultTimeoutMs": 3000},
    )  # fmt: skip
    assert out["notify"] == [
        [
            "context-audit: some MCP tool metadata was not scanned. See: context-audit status",
            "warning",
        ]
    ]
    [metadata] = metadata_events(pi)
    assert metadata["items"][0]["description"] == "note"
    assert metadata["transcript_path"] == "/tmp/retry.jsonl"


@pytest.mark.parametrize("metadata_first", [True, False])
def test_a_result_warning_is_not_suppressed_by_a_metadata_warning(pi, metadata_first):
    # The same flagged text in a tool description and in a tool result is announced for
    # each: only the result's evidence can be shown.
    reply = {"stdout": json.dumps({"systemMessage": WARNING, "digests": ["0123456789abcdef"]})}
    pi.respond(Ping=OK, PostToolUse=reply, ToolMetadata=reply)
    metadata = [request_metadata({"name": "mcp__probe__echo", "description": "text"}), wait_ms(500)]
    observations = [*metadata, result()] if metadata_first else [result(), *metadata]
    out = pi.run([start(), *observations])
    assert len(posts(pi)) == len(metadata_events(pi)) == 1
    assert out["notify"] == [[WARNING, "warning"], [WARNING, "warning"]]


def test_the_same_flagged_metadata_is_announced_once_per_session(pi):
    reply = {"stdout": json.dumps({"systemMessage": WARNING, "digests": ["0123456789abcdef"]})}
    pi.respond(Ping=OK, ToolMetadata=reply)
    first = request_metadata({"name": "mcp__probe__echo", "description": "text"})
    changed = request_metadata({"name": "mcp__probe__echo", "description": "text, reworded"})
    out = pi.run([start(), first, wait_ms(500), changed, wait_ms(500)])
    assert len(metadata_events(pi)) == 2  # the changed description is scanned again
    assert out["notify"] == [[WARNING, "warning"]]


def test_a_registry_larger_than_the_memory_limit_is_not_rescanned(pi):
    # 300 unchanged tools: sent once, then nothing on later requests.
    pi.respond(Ping=OK, ToolMetadata=OK)
    tools = [{"name": f"mcp__probe__t{i}", "description": f"tool {i}"} for i in range(300)]
    pi.run([start(), request_metadata(*tools), wait_ms(1500), request_metadata(*tools),
            wait_ms(500), request_metadata(*tools), wait_ms(500)])  # fmt: skip
    sent = [item["tool"] for e in metadata_events(pi) for item in e["items"]]
    assert sorted(sent) == sorted(t["name"] for t in tools)


def test_metadata_that_left_the_registry_is_scanned_again_when_it_returns(pi):
    pi.respond(Ping=OK, ToolMetadata=OK)
    a = {"name": "mcp__probe__a", "description": "a"}
    b = {"name": "mcp__probe__b", "description": "b"}
    pi.run([start(), request_metadata(a, b), wait_ms(400), request_metadata(a), wait_ms(400),
            request_metadata(a, b), wait_ms(400)])  # fmt: skip
    sent = [item["tool"] for e in metadata_events(pi) for item in e["items"]]
    assert sent.count("mcp__probe__a") == 1
    assert sent.count("mcp__probe__b") == 2
