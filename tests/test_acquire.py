import contextlib
import gzip
import json
import os
import signal
import socket
import subprocess
import sys
import textwrap
import time
from dataclasses import replace
from pathlib import Path, PurePosixPath

import pytest

from context_audit import acquire, stages, state
from context_audit.target import Target
from tests.loopback_github import LoopbackGitHub
from tests.tar_build import entry, github_archive, header

COMMIT = "c" * 40
NOWHERE = ("http://127.0.0.1:1", "http://127.0.0.1:1")
TARGET = Target("Owner", "Repo", None, None)
WORKER = Path(acquire.__file__).with_name("fetch_worker.py")
FILES = {"SKILL.md": b"---\nname: demo\n---\nbody\n", "notes.md": b"text\n"}


@pytest.fixture
def root(tmp_path):
    return state.ensure_state(tmp_path / "state")


@pytest.fixture
def github():
    with LoopbackGitHub(COMMIT, github_archive(FILES)) as server:
        yield server, (server.api, server.archive)


def _temps(root):
    store = root / "candidates"
    return sorted(p.name for p in store.iterdir() if p.name.startswith(".tmp-"))


def _stages(root):
    return sorted(p.name for p in (root / "candidates").iterdir() if p.name.startswith("c-"))


def _fake(tmp_path, monkeypatch, body: str) -> Path:
    script = tmp_path / "fake_worker.py"
    script.write_text(textwrap.dedent(body))
    monkeypatch.setattr(acquire, "_WORKER", script)
    return script


def _gone(pid: int, seconds: float = 3.0) -> bool:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        time.sleep(0.02)
    return False


def _reap_leftover(pid: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.kill(pid, signal.SIGKILL)


def _ok_reply(**overrides) -> str:
    reply = {"status": "ok", "commit": COMMIT, "skipped": {}}
    reply.update(overrides)
    return json.dumps(reply)


def test_ok_publishes_stage_and_returns_commit(root, github):
    server, endpoints = github
    result = acquire.acquire(TARGET, root, endpoints)
    assert result.status == "ok"
    assert result.commit == COMMIT
    assert result.candidate_id == stages.url_id("Owner", "Repo", COMMIT, "")
    assert result.skipped == {}
    assert result.candidate_id is not None
    tree, subpath, meta = stages.locate(root, result.candidate_id)
    assert subpath is None and meta["commit"] == COMMIT
    assert (tree / "SKILL.md").read_bytes() == FILES["SKILL.md"]
    assert _temps(root) == []


def test_subpath_is_part_of_the_candidate_id(root, github):
    _, endpoints = github
    target = Target("Owner", "Repo", None, PurePosixPath("skills/a"))
    result = acquire.acquire(target, root, endpoints)
    assert result.candidate_id == stages.url_id("Owner", "Repo", COMMIT, "skills/a")


def test_same_commit_twice_replaces_stage_with_fresh_extraction(root, github):
    _, endpoints = github
    first = acquire.acquire(TARGET, root, endpoints)
    assert first.candidate_id is not None
    generation = stages.locate(root, first.candidate_id)[2]["generation"]
    second = acquire.acquire(TARGET, root, endpoints)
    assert replace(second, generation=None) == replace(first, generation=None)
    assert second.generation is not None and second.generation != first.generation
    assert _stages(root) == [first.candidate_id]
    assert stages.locate(root, first.candidate_id)[2]["generation"] != generation
    assert _temps(root) == []


def _oversized_archive() -> bytes:
    size = 51 * 1024 * 1024
    tar = header("w/big", size) + b"\0" * size
    return gzip.compress(tar, compresslevel=0)


@pytest.mark.parametrize(
    ("case", "status"),
    [
        ("404", "not-found"),
        ("429", "rate-limited"),
        ("refused", "transport-failed"),
        ("malformed", "archive-malformed"),
        ("oversized", "too-large"),
    ],
)
def test_worker_statuses_pass_through(root, github, case, status):
    server, endpoints = github
    if case == "404":
        server.overrides["resolve"] = {"status": 404}
    elif case == "429":
        server.overrides["resolve"] = {"status": 429}
    elif case == "refused":
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        endpoints = (f"http://127.0.0.1:{port}", f"http://127.0.0.1:{port}")
    elif case == "malformed":
        server.archive_bytes = gzip.compress(b"not a tar archive" * 64)
    else:
        server.archive_bytes = _oversized_archive()
    result = acquire.acquire(TARGET, root, endpoints)
    assert result.status == status
    assert result.candidate_id is None
    assert result.skipped == {}
    assert _stages(root) == []
    assert _temps(root) == []


def test_blocked_request_write_times_out(root, tmp_path, monkeypatch):
    pid_file = tmp_path / "pid"
    _fake(
        tmp_path,
        monkeypatch,
        f"""
        import os, time
        open({str(pid_file)!r}, "w").write(str(os.getpid()))
        time.sleep(30)
        """,
    )
    monkeypatch.setattr(acquire, "WORKER_SECONDS", 1.0)
    monkeypatch.setattr(acquire, "_request", lambda *args: b" " * (4 * 1024 * 1024))
    started = time.monotonic()
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert time.monotonic() - started < 5
    assert result.status == "timeout"
    assert _gone(int(pid_file.read_text()))
    assert _temps(root) == []


def test_descendant_holding_stdout_after_leader_exit_is_killed(root, tmp_path, monkeypatch):
    pid_file = tmp_path / "pid"
    _fake(
        tmp_path,
        monkeypatch,
        f"""
        import subprocess, sys
        sys.stdin.read()
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        open({str(pid_file)!r}, "w").write(str(child.pid))
        print({_ok_reply()!r}, flush=True)
        """,
    )
    monkeypatch.setattr(acquire, "WORKER_SECONDS", 1.0)
    try:
        result = acquire.acquire(TARGET, root, NOWHERE)
        assert result.status == "timeout"
        assert _gone(int(pid_file.read_text()))
    finally:
        _reap_leftover(int(pid_file.read_text()))
    assert _temps(root) == []


def test_temp_tree_failure_is_staging_failed(root, monkeypatch):
    def fail(state_root):
        raise stages.StageError("no store")

    def no_process(*args, **kwargs):
        raise AssertionError("worker started")

    monkeypatch.setattr(stages, "temp_tree", fail)
    monkeypatch.setattr(subprocess, "Popen", no_process)
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result == acquire.Acquired("staging-failed", None, None, {})


def _reply_worker(tmp_path, monkeypatch, reply: str, *, after: str = "") -> None:
    _fake(
        tmp_path,
        monkeypatch,
        f"""
        import sys, time
        sys.stdin.read()
        sys.stdout.write({reply!r})
        sys.stdout.flush()
        {after}
        """,
    )


def test_boolean_skip_count_is_worker_failed(root, tmp_path, monkeypatch):
    _reply_worker(tmp_path, monkeypatch, _ok_reply(skipped={"link": True}) + "\n")
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result.status == "worker-failed"
    assert _stages(root) == [] and _temps(root) == []


def test_timeout_kills_the_process_group_and_leaves_no_temp(root, tmp_path, monkeypatch):
    pid_file = tmp_path / "pid"
    _fake(
        tmp_path,
        monkeypatch,
        f"""
        import json, subprocess, sys, urllib.request
        request = json.loads(sys.stdin.read())
        child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
        open({str(pid_file)!r}, "w").write(str(child.pid))
        urllib.request.urlopen(request["api"] + "/repos/Owner/Repo/commits/HEAD", timeout=30)
        """,
    )
    monkeypatch.setattr(acquire, "WORKER_SECONDS", 1.0)
    with socket.socket() as listener:
        # Accepts connections into the backlog and never answers.
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        origin = f"http://127.0.0.1:{listener.getsockname()[1]}"
        started = time.monotonic()
        result = acquire.acquire(TARGET, root, (origin, origin))
        elapsed = time.monotonic() - started
    try:
        assert result.status == "timeout"
        assert elapsed < 5
        assert _gone(int(pid_file.read_text()))
    finally:
        _reap_leftover(int(pid_file.read_text()))
    assert _temps(root) == []


def test_real_worker_timeout_against_a_silent_server(root, github, monkeypatch):
    server, endpoints = github
    server.overrides["resolve"] = {"delay": 10}
    monkeypatch.setattr(acquire, "WORKER_SECONDS", 1.0)
    started = time.monotonic()
    assert acquire.acquire(TARGET, root, endpoints).status == "timeout"
    assert time.monotonic() - started < 5
    assert _temps(root) == []


def test_excess_output_is_worker_failed(root, tmp_path, monkeypatch):
    _reply_worker(tmp_path, monkeypatch, " " * acquire.REPLY_MAX_BYTES + _ok_reply())
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result.status == "worker-failed"
    assert _temps(root) == []


def test_valid_reply_then_hang_is_timeout(root, tmp_path, monkeypatch):
    _reply_worker(tmp_path, monkeypatch, _ok_reply() + "\n", after="time.sleep(30)")
    monkeypatch.setattr(acquire, "WORKER_SECONDS", 1.0)
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result.status == "timeout"
    assert _stages(root) == [] and _temps(root) == []


def test_valid_ok_reply_then_nonzero_exit_is_worker_failed(root, tmp_path, monkeypatch):
    _reply_worker(tmp_path, monkeypatch, _ok_reply() + "\n", after="sys.exit(3)")
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result.status == "worker-failed"
    assert _stages(root) == [] and _temps(root) == []


@pytest.mark.parametrize(
    "reply",
    [
        "not json\n",
        _ok_reply(extra=1) + "\n",
        _ok_reply(commit=None) + "\n",
        _ok_reply(skipped={"link": -1}) + "\n",
        _ok_reply(skipped={"other": 1}) + "\n",
    ],
    ids=["not-json", "extra-key", "ok-without-commit", "negative-skip", "unknown-skip"],
)
def test_garbage_and_wrong_shape_replies_are_worker_failed(root, tmp_path, monkeypatch, reply):
    _reply_worker(tmp_path, monkeypatch, reply)
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result == acquire.Acquired("worker-failed", None, None, {})
    assert _stages(root) == [] and _temps(root) == []


def test_well_formed_failure_reply_is_accepted(root, tmp_path, monkeypatch):
    reply = json.dumps({"status": "too-large", "commit": COMMIT, "skipped": {"link": 2}})
    _reply_worker(tmp_path, monkeypatch, reply + "\n")
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result == acquire.Acquired("too-large", COMMIT, None, {"link": 2})
    assert _temps(root) == []


def test_spawn_failure_is_worker_failed(root, monkeypatch):
    def fail(*args, **kwargs):
        raise OSError("cannot start")

    monkeypatch.setattr(subprocess, "Popen", fail)
    result = acquire.acquire(TARGET, root, NOWHERE)
    assert result == acquire.Acquired("worker-failed", None, None, {})
    assert _temps(root) == []


def test_publish_failure_is_staging_failed_and_keeps_earlier_stage(root, github, monkeypatch):
    _, endpoints = github
    earlier = acquire.acquire(TARGET, root, endpoints)
    assert earlier.status == "ok" and earlier.candidate_id is not None

    def fail(*args, **kwargs):
        raise OSError("rename failed")

    monkeypatch.setattr(stages, "_insert", fail)
    target = Target("Owner", "Repo", None, PurePosixPath("SKILL.md"))
    result = acquire.acquire(target, root, endpoints)
    assert result.status == "staging-failed"
    assert result.candidate_id is None
    assert _stages(root) == [earlier.candidate_id]
    assert (stages.locate(root, earlier.candidate_id)[0] / "notes.md").is_file()
    assert _temps(root) == []


def _run_worker(stdin: bytes) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        [sys.executable, "-I", str(WORKER)], input=stdin, capture_output=True, timeout=30, env={}
    )


@pytest.mark.parametrize(
    "request_object",
    [
        b"",
        b"not json",
        b"[]",
        json.dumps({"owner": "Owner", "repo": "Repo", "ref": None, "dest": "/x"}).encode(),
        json.dumps(
            {
                "owner": "Owner",
                "repo": "Repo",
                "ref": None,
                "dest": "relative",
                "api": "http://127.0.0.1:1",
                "archive": "http://127.0.0.1:1",
            }
        ).encode(),
        json.dumps(
            {
                "owner": "../x",
                "repo": "Repo",
                "ref": None,
                "dest": "/x",
                "api": "http://127.0.0.1:1",
                "archive": "http://127.0.0.1:1",
            }
        ).encode(),
        json.dumps(
            {
                "owner": "Owner",
                "repo": "Repo",
                "ref": 7,
                "dest": "/x",
                "api": "http://127.0.0.1:1",
                "archive": "http://127.0.0.1:1",
                "extra": 1,
            }
        ).encode(),
    ],
    ids=["empty", "not-json", "array", "missing-keys", "relative-dest", "bad-owner", "extra-key"],
)
def test_worker_rejects_bad_request_object(request_object):
    done = _run_worker(request_object)
    assert done.returncode == 0
    assert done.stderr == b""
    assert json.loads(done.stdout) == {"status": "worker-failed", "commit": None, "skipped": {}}
    assert done.stdout.count(b"\n") == 1


def test_worker_environment_is_minimal(root, tmp_path, monkeypatch):
    keys_file = tmp_path / "keys"
    _fake(
        tmp_path,
        monkeypatch,
        f"""
        import json, os, sys
        sys.stdin.read()
        open({str(keys_file)!r}, "w").write(json.dumps(sorted(os.environ)))
        print({_ok_reply(status="not-found", commit=None)!r})
        """,
    )
    monkeypatch.setenv("SSL_CERT_FILE", "/nonexistent/cert.pem")
    monkeypatch.delenv("SSL_CERT_DIR", raising=False)
    monkeypatch.setenv("CONTEXT_AUDIT_SECRET_MARKER", "1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    assert acquire.acquire(TARGET, root, NOWHERE).status == "not-found"
    # The interpreter and the platform add LC_CTYPE and __CF_USER_TEXT_ENCODING themselves.
    keys = set(json.loads(keys_file.read_text())) - {"LC_CTYPE", "__CF_USER_TEXT_ENCODING"}
    assert keys == {"SSL_CERT_FILE"}


def test_worker_runs_in_the_temp_parent(root, tmp_path, monkeypatch):
    cwd_file = tmp_path / "cwd"
    _fake(
        tmp_path,
        monkeypatch,
        f"""
        import json, os, sys
        request = json.loads(sys.stdin.read())
        open({str(cwd_file)!r}, "w").write(json.dumps([os.getcwd(), sorted(request)]))
        print({_ok_reply(status="not-found", commit=None)!r})
        """,
    )
    acquire.acquire(TARGET, root, NOWHERE)
    cwd, keys = json.loads(cwd_file.read_text())
    assert Path(cwd).name.startswith(".tmp-")
    assert Path(cwd).parent == (root / "candidates").resolve()
    assert keys == ["api", "archive", "dest", "owner", "ref", "repo"]


MARKER = "zqxmarker"


def test_worker_writes_nothing_else(root, github, capfd):
    server, endpoints = github
    server.overrides["resolve"] = {"status": 500, "body": MARKER.encode() * 10}
    failed = acquire.acquire(TARGET, root, endpoints)
    assert failed.status == "transport-failed"

    server.overrides.clear()
    server.archive_bytes = github_archive({f"{MARKER}.md": b"x", "SKILL.md": b"y"})
    ok = acquire.acquire(TARGET, root, endpoints)
    assert ok.status == "ok"
    out, err = capfd.readouterr()
    assert out == "" and err == ""
    assert MARKER not in repr(failed) + repr(ok)


def test_worker_reply_is_one_line_of_exact_shape(root, github, tmp_path):
    server, endpoints = github
    server.archive_bytes = gzip.compress(
        entry("w/", typeflag=b"5")
        + entry("w/a.md", b"x")
        + entry("w/l", typeflag=b"2")
        + b"\0" * 1024  # fmt: skip
    )
    dest = tmp_path / "dest"
    dest.mkdir()
    request = {
        "owner": "Owner",
        "repo": "Repo",
        "ref": None,
        "dest": str(dest),
        "api": endpoints[0],
        "archive": endpoints[1],
    }
    done = _run_worker(json.dumps(request).encode())
    assert done.returncode == 0 and done.stderr == b""
    assert done.stdout.endswith(b"\n") and done.stdout.count(b"\n") == 1
    assert json.loads(done.stdout) == {"status": "ok", "commit": COMMIT, "skipped": {"link": 1}}
    assert (dest / "a.md").read_bytes() == b"x"
