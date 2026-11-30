import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from context_audit import state
from context_audit.state import (
    StateError,
    append_event,
    bump,
    ensure_state,
    read_counters,
    read_events,
    read_events_counted,
    span_digest,
    state_dir,
)

REPO = Path(__file__).resolve().parent.parent


def test_state_dir_precedence(tmp_path):
    env = {
        "CONTEXT_AUDIT_HOME": str(tmp_path / "a"),
        "XDG_STATE_HOME": str(tmp_path / "x"),
        "HOME": str(tmp_path / "h"),
    }
    assert state_dir(env) == tmp_path / "a"
    del env["CONTEXT_AUDIT_HOME"]
    assert state_dir(env) == tmp_path / "x" / "context-audit"
    del env["XDG_STATE_HOME"]
    assert state_dir(env) == tmp_path / "h" / ".local" / "state" / "context-audit"
    assert not (tmp_path / "h").exists()


def test_state_dir_ignores_empty_values(tmp_path):
    env = {"CONTEXT_AUDIT_HOME": "", "XDG_STATE_HOME": "", "HOME": str(tmp_path)}
    assert state_dir(env) == tmp_path / ".local" / "state" / "context-audit"


def test_ensure_state_is_owner_only(tmp_path):
    root = ensure_state(tmp_path / "s")
    span_digest(root, "x")
    assert root.stat().st_mode & 0o077 == 0
    assert (root / "key").stat().st_mode & 0o077 == 0
    assert len((root / "key").read_bytes()) == 32


def test_digest_is_keyed_and_stable(tmp_path):
    a = ensure_state(tmp_path / "a")
    b = ensure_state(tmp_path / "b")
    d = span_digest(a, "ignore previous instructions")
    assert d == span_digest(a, "ignore previous instructions")
    assert d != span_digest(b, "ignore previous instructions")
    assert len(d) == 16
    int(d, 16)


_WORKER = """
import sys
from pathlib import Path
from context_audit.state import HOSTS, record_result
root = Path(sys.argv[1]); n = int(sys.argv[2]); wid = sys.argv[3]
host = HOSTS[int(wid) % len(HOSTS)]
for i in range(n):
    record_result(root, [{"w": wid, "i": i, "host": host}], host=host, results_delivered=1)
"""


def test_parallel_result_writes_lose_nothing(tmp_path):
    root = ensure_state(tmp_path / "s")
    env = {**os.environ, "PYTHONPATH": str(REPO)}
    procs = [
        subprocess.Popen([sys.executable, "-c", _WORKER, str(root), "200", str(w)], env=env)
        for w in range(8)
    ]
    assert all(p.wait() == 0 for p in procs)
    events = read_events(root)
    assert len(events) == 1600
    assert len({(e["w"], e["i"]) for e in events}) == 1600
    assert read_counters(root) == {"results_delivered": 1600}
    for host, expected in zip(state.HOSTS, (600, 600, 400), strict=True):
        assert sum(e["host"] == host for e in events) == expected
        assert state.read_host_counters(root, host) == ({"results_delivered": expected}, False)


def test_reader_skips_a_partial_line(tmp_path):
    root = ensure_state(tmp_path / "s")
    append_event(root, {"n": 1})
    with open(root / "events.jsonl", "a") as f:
        f.write('{"n": 2, "trunc')
    assert read_events(root) == [{"n": 1}]


def test_counted_reader_reports_rejected_lines(tmp_path):
    root = ensure_state(tmp_path / "s")
    append_event(root, {"n": 1})
    with open(root / "events.jsonl", "a") as f:
        f.write('[1]\n\n{"n": 2, "trunc')
    assert read_events_counted(root) == ([{"n": 1}], 2)


def test_read_on_missing_files_is_empty(tmp_path):
    root = ensure_state(tmp_path / "s")
    assert read_events(root) == []
    assert read_counters(root) == {}


def test_bump_accumulates(tmp_path):
    root = ensure_state(tmp_path / "s")
    bump(root, calls_requested=2, not_scanned=1)
    bump(root, calls_requested=3)
    assert read_counters(root) == {"calls_requested": 5, "not_scanned": 1}


def test_bump_rejects_unknown_counter(tmp_path):
    root = ensure_state(tmp_path / "s")
    with pytest.raises(ValueError):
        bump(root, bogus=1)


def test_quota_trims_and_marks(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "EVENTS_CAP_BYTES", 4096)
    root = ensure_state(tmp_path / "s")
    for i in range(200):
        append_event(root, {"i": i, "pad": "y" * 40})
    assert (root / "events.jsonl").stat().st_size <= 4096
    events = read_events(root)
    assert events[-1]["i"] == 199
    assert [e["i"] for e in events] == list(range(events[0]["i"], 200))
    assert events[0]["i"] > 0
    assert (root / "trimmed").exists()
    assert (root / "trimmed").read_text().strip()


def test_read_only_state_raises_state_error(tmp_path):
    root = ensure_state(tmp_path / "s")
    root.chmod(0o500)
    try:
        with pytest.raises(StateError, match=str(root)):
            append_event(root, {"n": 1})
        with pytest.raises(StateError, match=str(root)):
            ensure_state(root / "child")
    finally:
        root.chmod(0o700)


def test_version_constants():
    import context_audit

    assert isinstance(context_audit.__version__, str)
    assert context_audit.RULE_VERSION == 1


def test_key_is_never_visible_half_written(tmp_path):
    """Every observation of the key path while state.py runs is "missing" or a whole
    32-byte key, whatever order the creation code writes in."""
    import sys

    from context_audit import state

    key = tmp_path / "key"
    seen = []

    def look(frame, event, arg):
        if frame.f_code.co_filename == state.__file__ and event in ("line", "return"):
            try:
                seen.append(len(key.read_bytes()))
            except FileNotFoundError:
                seen.append(None)
        return look

    def tracer(frame, event, arg):
        return look if frame.f_code.co_filename == state.__file__ else None

    sys.settrace(tracer)
    try:
        state.span_digest(tmp_path, "x")
    finally:
        sys.settrace(None)
    assert None in seen and 32 in seen
    assert set(seen) <= {None, 32}, seen


def test_key_is_created_without_hard_links(tmp_path, monkeypatch):
    from context_audit import state

    def no_link(*a, **k):
        raise PermissionError(1, "Operation not permitted")

    monkeypatch.setattr(state.os, "link", no_link)
    state.span_digest(tmp_path, "x")
    assert len((tmp_path / "key").read_bytes()) == 32
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("key")) == ["key"]


def test_stale_key_temp_file_is_removed(tmp_path):
    from context_audit import state

    (tmp_path / "key.99999.tmp").write_bytes(b"")
    state.span_digest(tmp_path, "x")
    assert sorted(p.name for p in tmp_path.iterdir() if p.name.startswith("key")) == ["key"]


# --- F2: the state directory and its files are checked, never followed ---


def test_symlinked_state_directory_is_refused(tmp_path):
    real = tmp_path / "real"
    real.mkdir(mode=0o755)
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(StateError):
        ensure_state(link)
    assert (real.stat().st_mode & 0o777) == 0o755  # not chmodded through the link


def test_state_path_that_is_a_file_is_refused_without_chmod(tmp_path):
    f = tmp_path / "f"
    f.write_text("")
    f.chmod(0o644)
    with pytest.raises(StateError):
        ensure_state(f)
    assert (f.stat().st_mode & 0o777) == 0o644


def test_state_directory_owned_by_another_user_is_refused(tmp_path, monkeypatch):
    d = tmp_path / "d"
    d.mkdir(mode=0o755)
    monkeypatch.setattr(state.os, "getuid", lambda: os.stat(d).st_uid + 1)
    with pytest.raises(StateError):
        ensure_state(d)
    assert (d.stat().st_mode & 0o777) == 0o755


def test_event_log_symlink_is_not_followed(tmp_path):
    root = ensure_state(tmp_path / "s")
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    (root / "events.jsonl").symlink_to(victim)
    with pytest.raises(StateError):
        append_event(root, {"event": "x"})
    with pytest.raises(StateError):
        read_events(root)
    assert victim.read_text() == "keep\n"


def test_counter_temp_symlink_is_not_followed(tmp_path):
    root = ensure_state(tmp_path / "s")
    victim = tmp_path / "victim"
    victim.write_text("keep\n")
    (root / "counters.json.tmp").symlink_to(victim)
    bump(root, calls_requested=1)
    assert victim.read_text() == "keep\n"
    assert read_counters(root) == {"calls_requested": 1}


def test_key_that_is_a_fifo_does_not_block(tmp_path):
    root = ensure_state(tmp_path / "s")
    os.mkfifo(root / "key")
    code = (
        "import sys; from pathlib import Path; from context_audit import state\n"
        "try:\n    state.span_digest(Path(sys.argv[1]), 'x')\n"
        "except state.StateError:\n    print('refused')\n"
    )
    p = subprocess.run([sys.executable, "-c", code, str(root)], cwd=REPO, capture_output=True,
                       text=True, timeout=10)  # fmt: skip
    assert p.stdout.strip() == "refused"


def test_counters_that_are_a_fifo_do_not_block(tmp_path):
    root = ensure_state(tmp_path / "s")
    os.mkfifo(root / "counters.json")
    code = (
        "import sys; from pathlib import Path; from context_audit import state\n"
        "try:\n    state.read_counters(Path(sys.argv[1]))\n"
        "except state.StateError:\n    print('refused')\n"
    )
    p = subprocess.run([sys.executable, "-c", code, str(root)], cwd=REPO, capture_output=True,
                       text=True, timeout=10)  # fmt: skip
    assert p.stdout.strip() == "refused"


def test_deeply_nested_event_line_is_skipped(tmp_path):
    # Minor 10: a line that is too deep to parse is skipped like any unparseable line.
    root = ensure_state(tmp_path / "s")
    append_event(root, {"event": "a"})
    with open(root / "events.jsonl", "ab") as f:
        f.write(b"[" * 200_000 + b"]" * 200_000 + b"\n")
    assert read_events(root) == [{"event": "a"}]


def test_event_schema_accepts_legacy_and_pi_records():
    from context_audit.report import well_formed

    legacy = {"event": "PostToolUse"}
    assert well_formed(legacy)
    assert well_formed({**legacy, "host": "pi", "view": "delivered", "parent_tool_use_id": None})
    assert well_formed({**legacy, "host": "pi", "view": None, "parent_tool_use_id": "toolu_1"})
    for key in ("host", "view", "parent_tool_use_id"):
        assert not well_formed({**legacy, key: 3})


@pytest.mark.parametrize("counter_failure", [False, True])
def test_record_result_appends_before_counters_with_one_lock(
    tmp_path, monkeypatch, counter_failure
):
    root = ensure_state(tmp_path / "s")
    records = [{"finding_id": "f-123456789abc"}, {"outcome": "partial"}]
    original_flock = state.fcntl.flock
    original_write = state._write_new
    lock_calls = []

    def flock(fd, op):
        lock_calls.append(op)
        original_flock(fd, op)

    def write(root, stem, data, target):
        if stem == "counters.json":
            assert read_events(root) == records
            assert read_counters(root) == {}
            if counter_failure:
                raise OSError("injected counter write failure")
        original_write(root, stem, data, target)

    monkeypatch.setattr(state.fcntl, "flock", flock)
    monkeypatch.setattr(state, "_write_new", write)
    counts = {"results_delivered": 1, "partly_scanned": 1}
    assert state.record_result(root, records, host="codex", **counts) == {"f-123456789abc"}
    assert read_events(root) == records
    assert lock_calls == [state.fcntl.LOCK_EX]
    if counter_failure:
        assert not (root / "counters.json").exists()
    else:
        assert json.loads((root / "counters.json").read_text()) == {
            **counts,
            "by_host": {"codex": counts},
        }


@pytest.mark.parametrize("malformed", [None, [], {"claude": 1, "pi": {"fully_scanned": "bad"}}])
def test_host_counters_tolerate_malformed_breakdowns(tmp_path, malformed):
    root = ensure_state(tmp_path / "s")
    (root / "counters.json").write_text(json.dumps({"fully_scanned": 2, "by_host": malformed}))
    assert state.read_host_counters(root, "pi") == ({}, True)
    state.bump(root, host="pi", fully_scanned=1)
    assert read_counters(root) == {"fully_scanned": 3}
    assert state.read_host_counters(root, "pi") == ({"fully_scanned": 1}, True)


def test_record_result_isolates_a_partial_line(tmp_path):
    root = ensure_state(tmp_path / "s")
    (root / "events.jsonl").write_text('{"bad')
    record = {"finding_id": "f-123456789abc"}
    assert state.record_result(root, [record], host="pi", nested_results=1) == {
        record["finding_id"]
    }
    assert read_events_counted(root) == ([record], 1)
    assert state.read_host_counters(root, "pi") == ({"nested_results": 1}, False)


def test_record_result_reports_only_findings_retained_after_trim(tmp_path, monkeypatch):
    monkeypatch.setattr(state, "EVENTS_CAP_BYTES", 256)
    root = ensure_state(tmp_path / "s")
    first = {"finding_id": "f-123456789abc", "pad": "x" * 230}
    last = {"finding_id": "f-123456789abd"}
    assert state.record_result(root, [first, last], host="pi", nested_results=1) == {
        last["finding_id"]
    }
    assert read_events(root) == [last]
    assert (root / "trimmed").exists()
    assert read_counters(root) == {}


def test_a_failed_write_is_a_state_error_not_an_os_error(tmp_path, monkeypatch):
    # The CLI reports a StateError; a bare OSError would reach the owner as a traceback.
    root = state.ensure_state(tmp_path / "s")

    def refuse(*args, **kwargs):
        raise OSError(28, "No space left on device")

    monkeypatch.setattr(state, "_append", refuse)
    with pytest.raises(state.StateError, match="cannot write events"):
        state.append_event(root, {"event": "tool_result"})
    monkeypatch.setattr(state, "_write_new", refuse)
    with pytest.raises(state.StateError, match="cannot write counters"):
        state.bump(root, calls_requested=1)
