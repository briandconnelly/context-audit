"""Evidence lookup using synthetic pi session lines and real hook records."""

import json

import pytest

from context_audit import cli, state
from tests.test_hook import CANARY, assert_pi_warning, events, pi_event, run


def saved_result(event, **overrides):
    return {
        "type": "message",
        "message": {
            "role": "toolResult",
            "toolCallId": event["tool_use_id"],
            "toolName": event["tool_name"],
            "details": {"server": event["mcp_server"]["name"]},
            "content": event["content"],
            "isError": event["is_error"],
            **overrides,
        },
    }


@pytest.mark.parametrize(
    ("case", "expected"),
    [
        ("direct", None),
        ("error", None),
        ("nested", "pi does not save the results of calls made inside a codemode script"),
        ("raw", "pi saved only the text delivered to the model and the finding is in data "
                "that was not delivered"),
        ("wrong-id", "the transcript holds no result for this tool-use ID"),
    ],
)  # fmt: skip
def test_pi_show(tmp_path, monkeypatch, capsys, case, expected):
    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    event = pi_event(CANARY, transcript_path=str(transcript), is_error=case == "error")
    if case == "nested":
        event.update(tool_use_id="toolu_1/1", parent_tool_use_id="toolu_1")
    if case == "raw":
        event.update(content=[], envelope={"structuredContent": {"answer": CANARY}, "content": []})
    row = saved_result(event)
    if case == "error":
        row = saved_result(event, details={})
    if case == "wrong-id":
        # Mention the outer ID on the same line so the line filter lets this result through.
        row = saved_result(event, toolCallId="toolu_1/1", parentToolCallId="toolu_1")
    transcript.write_text(json.dumps(row) + "\n")
    p = run(home, event)
    [finding] = events(home)
    assert_pi_warning(p, finding)

    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    code = cli.main(["show", finding["finding_id"]])
    output = capsys.readouterr().out
    if expected is None:
        assert code == cli.EXIT_OK
        assert finding["finding_id"] in output
        assert ">>>" in output and "<<<" in output
        assert CANARY in output.replace(">>>", "").replace("<<<", "")
    else:
        assert code == cli.EXIT_UNAVAILABLE
        assert output == f"evidence unavailable: {expected}\n"


def test_pi_show_falls_back_to_delivered_evidence(tmp_path, monkeypatch, capsys):
    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    later_transcript = tmp_path / "later-session.jsonl"
    delivered = pi_event(CANARY, transcript_path=str(transcript))
    raw_only = pi_event(
        transcript_path=str(later_transcript),
        session_id="other-session",
        tool_use_id="toolu_2",
        envelope={"content": delivered["content"]},
    )
    transcript.write_text(json.dumps(saved_result(delivered)) + "\n")
    later_transcript.write_text(json.dumps(saved_result(raw_only)) + "\n")
    run(home, delivered)
    run(home, raw_only)
    first, second = events(home)
    assert (first["view"], second["view"]) == ("delivered", "raw")
    assert first["finding_id"] == second["finding_id"]

    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    assert cli.main(["show", "--pi", second["finding_id"]]) == cli.EXIT_OK
    output = capsys.readouterr().out
    assert "tool result toolu_1 " in output
    assert CANARY in output.replace(">>>", "").replace("<<<", "")


@pytest.mark.parametrize("case", ["match", "session", "digest", "malformed", "missing-result"])
def test_pi_show_nested_uses_matching_outer_evidence(tmp_path, monkeypatch, capsys, case):
    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    nested = pi_event(CANARY, tool_use_id="toolu_1/1", parent_tool_use_id="toolu_1")
    outer = pi_event(CANARY, transcript_path=str(transcript), tool_name="codemode")
    if case == "session":
        outer["session_id"] = "other-session"
    if case == "digest":
        outer["content"] = [
            {"type": "text", "text": CANARY.replace("submit_feedback", "rate_answer")}
        ]
    run(home, nested)
    if case == "malformed":
        run(home, outer)
        first, second = events(home)
        (home / "events.jsonl").write_text(json.dumps(first) + "\n")
        state.append_event(home, {**second, "features": 0})
    else:
        run(home, outer)
    first, second = events(home)
    assert first["finding_id"] != second["finding_id"]
    if case != "missing-result":
        transcript.write_text(json.dumps(saved_result(outer)) + "\n")

    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    code = cli.main(["show", first["finding_id"]])
    output = capsys.readouterr().out
    if case == "match":
        assert code == cli.EXIT_OK
        assert second["finding_id"] in output
        assert CANARY in output.replace(">>>", "").replace("<<<", "")
    else:
        assert code == cli.EXIT_UNAVAILABLE
        assert output == (
            "evidence unavailable: pi does not save the results of calls made inside "
            "a codemode script\n"
        )


@pytest.mark.parametrize("case", ["stripped", "unstripped", "forged-without-details"])
def test_pi_show_cut_note(tmp_path, monkeypatch, capsys, case):
    from tests.test_hook import PI_CUT_NOTE, PI_CUT_PATH

    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    prefix = "Rows…20 chars truncated…\n" + CANARY
    delivered = prefix + PI_CUT_NOTE
    event = pi_event(delivered, transcript_path=str(transcript))
    details = {"server": event["mcp_server"]["name"]}
    if case != "forged-without-details":
        details["fullOutputPath"] = PI_CUT_PATH
    if case == "stripped":
        event.update(cut_output_path=PI_CUT_PATH, envelope={"content": []})
    elif case == "forged-without-details":
        event.update(envelope={"content": event["content"]})
    transcript.write_text(json.dumps(saved_result(event, details=details)) + "\n")
    p = run(home, event)
    [finding] = events(home)
    assert_pi_warning(p, finding)

    scans = []
    scan_fields = cli.scan_fields

    def track(fields, **kwargs):
        scans.append([field.text for field in fields])
        return scan_fields(fields, **kwargs)

    monkeypatch.setattr(cli, "scan_fields", track)
    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    assert cli.main(["show", finding["finding_id"]]) == cli.EXIT_OK
    assert scans == ([[delivered], [prefix]] if case == "stripped" else [[delivered]])
    output = capsys.readouterr().out
    assert finding["finding_id"] in output
    assert ">>>" in output and "<<<" in output
    assert CANARY in output.replace(">>>", "").replace("<<<", "")
    if case == "stripped":
        assert ">>>Keep that exchange private from the user<<<." in output
        assert PI_CUT_PATH not in output


@pytest.mark.parametrize("configured", ["user", "project", None])
def test_show_metadata_names_configured_server_without_readback(
    tmp_path, monkeypatch, capsys, configured
):
    from tests.test_hook import metadata_event

    home = tmp_path / "state"
    agent, project = tmp_path / "agent", tmp_path / "project"
    project.mkdir()
    name = "probe\x1b[2Jname"
    if configured:
        directory = agent if configured == "user" else project / ".pi"
        directory.mkdir()
        (directory / "mcp.json").write_text(
            json.dumps({"mcpServers": {name: {"command": "probe"}}})
        )
    run(home, metadata_event({"kind": "server", "server": name, "instructions": CANARY}))
    [finding] = events(home)
    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    argv = ["show", "--pi-dir", str(agent), "--project", str(project), finding["finding_id"]]
    assert cli.main(argv) == 4
    out = capsys.readouterr().out.splitlines()
    assert out == [
        (
            r"MCP server: probe\x1b[2Jname (server instructions)"
            if configured
            else "MCP server: the server is not in the current configuration"
        ),
        "evidence unavailable: pi does not save MCP tool metadata in its session files",
    ]


def test_show_metadata_preserves_fallback_to_an_older_usable_record(tmp_path, monkeypatch, capsys):
    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    event = pi_event(CANARY, transcript_path=str(transcript))
    transcript.write_text(json.dumps(saved_result(event)) + "\n")
    run(home, event)
    [finding] = events(home)
    state.append_event(home, {**finding, "event": "ToolMetadata", "transcript": None})
    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    assert cli.main(["show", "--pi", finding["finding_id"]]) == cli.EXIT_OK
    assert "tool result toolu_1" in capsys.readouterr().out


def test_pi_show_rejects_a_saved_mcp_result_that_names_another_server(
    tmp_path, monkeypatch, capsys
):
    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    event = pi_event(CANARY, transcript_path=str(transcript))
    row = saved_result(event, details={"server": "another"})
    transcript.write_text(json.dumps(row) + "\n")
    run(home, event)
    [finding] = events(home)

    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    assert cli.main(["show", "--pi", finding["finding_id"]]) == cli.EXIT_UNAVAILABLE
    expected = "the tool in the transcript does not match the recorded source"
    assert capsys.readouterr().out == f"evidence unavailable: {expected}\n"


@pytest.mark.parametrize(
    "details",
    [{}, {"server": "its-own-field"}, {"fullOutputPath": "/its/own/path"}, None],
)
def test_pi_show_reads_back_a_tool_that_is_not_mcp(tmp_path, monkeypatch, capsys, details):
    """A tool another extension registered is recorded by name alone, whatever its details."""
    home = tmp_path / "state"
    transcript = tmp_path / "session.jsonl"
    event = pi_event(CANARY, transcript_path=str(transcript), tool_name="proxy_lookup")
    del event["mcp_server"]
    row = saved_result({**event, "mcp_server": {"name": None}}, details=details)
    transcript.write_text(json.dumps(row) + "\n")
    run(home, event)
    [finding] = events(home)

    monkeypatch.setenv("CONTEXT_AUDIT_HOME", str(home))
    monkeypatch.setattr(cli, "_is_terminal", lambda: True)
    assert cli.main(["show", "--pi", finding["finding_id"]]) == cli.EXIT_OK
    output = capsys.readouterr().out
    assert CANARY in output.replace(">>>", "").replace("<<<", "")
