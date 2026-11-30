"""Run pi in the probe sandbox, against the loopback stub, with the shipped package installed.

Every run gets a fresh agent directory (``PI_CODING_AGENT_DIR``) and a fresh
``CONTEXT_AUDIT_HOME`` inside its run directory. The sandbox denies outbound network traffic
except loopback, and hides the real pi agent directory except the code pi runs from
(``install/`` and ``bin/``), so no real settings, sessions or credentials are read or written.
The model provider is a ``models.json`` entry pointing at the stub with the synthetic key.
"""

from __future__ import annotations

import contextlib
import fcntl
import json
import os
import pty
import select
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from probe.pty_runner import strip_ansi
from probe.runner import fresh_dir, isolated_workdir
from probe.sandbox import SYNTHETIC_KEY, Completed, Sandbox
from probe.stub import Reply, Stub

REPO = Path(__file__).resolve().parent.parent
SERVER = Path(__file__).resolve().parent / "fake_mcp.py"
PROXY = Path(__file__).resolve().parent / "pi_extensions" / "proxy.ts"
PROXY_TOOL = "proxy_lookup"
PROXY_PLAIN = "Results: 3 rows."
# How a run loads the proxy fixture: beside pi's MCP support, or in place of it.
PROXY_MODES = ("beside-mcp", "replace-mcp")
BUILDER = REPO / "scripts" / "build-release-tree.py"
PROMPT = "run the probe"
MODEL = "probe/probe-model"
FRONTENDS = ("tui", "rpc", "print", "json")
EXPOSURES = ("codemode", "deferred", "direct")
REAL_AGENT = Path.home() / ".pi" / "agent"


def pi_launcher() -> str:
    found = shutil.which("pi")
    if found is None:
        raise RuntimeError("pi is not on PATH")
    # Resolved, so pi's launcher script need not follow a symlink with readlink, which a run
    # with a PATH of node and /bin only (no Python) does not have.
    return os.path.realpath(found)


def sandbox(root: Path, *, agent: Path | None = None) -> Sandbox:
    """The probe sandbox, with the real agent directory (``agent``, for tests) hidden except
    pi's own code."""
    agent = agent or REAL_AGENT
    agent = agent.resolve() if agent.exists() else agent
    readable = tuple(p for p in (agent / "install", agent / "bin") if p.exists())
    hidden = (agent,) if agent.exists() else ()
    return Sandbox(root, hidden=hidden, readable=readable if hidden else ())


def pi_version() -> str:
    """The installed version, asked for inside the sandbox like every other run of pi."""
    with tempfile.TemporaryDirectory(prefix="ctxa-pi-version-") as tmp:
        box = sandbox(Path(tmp))
        env = {"PI_CODING_AGENT_DIR": str(Path(tmp) / "agent"), "PI_OFFLINE": "1"}
        done = box.run([pi_launcher(), "--version"], cwd=Path(tmp), timeout=30, extra_env=env)
    return done.stdout.strip() or "unknown"


def build_tree(out: Path) -> Path:
    """The release tree a user installs, built by the release builder into ``out``."""
    tree = out / "release-tree"
    subprocess.run([sys.executable, str(BUILDER), str(tree)], check=True, capture_output=True)
    return tree


@dataclass(frozen=True)
class PiEvidence:
    run_dir: Path
    frontend: str
    exposure: str
    completed: Completed
    requests: list[dict[str, Any]]
    calls: list[str]
    state: Path
    agent: Path
    installed: bool
    # What the owner sees: stdout and stderr (print, json), RPC stdout, or the TUI screen.
    output: str = ""
    raw: bytes = b""
    rpc: list[dict[str, Any]] = field(default_factory=list)
    setup_error: str | None = None


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    out = []
    for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
        with contextlib.suppress(ValueError):
            value = json.loads(line)
            if isinstance(value, dict):
                out.append(value)
    return out


def _env(agent: Path, state: Path, extra: dict[str, str]) -> dict[str, str]:
    return {
        "PI_CODING_AGENT_DIR": str(agent),
        "PI_OFFLINE": "1",
        "PI_TELEMETRY": "0",
        "CONTEXT_AUDIT_HOME": str(state),
        **extra,
    }


def make_agent(
    box: Sandbox,
    agent: Path,
    stub_url: str,
    *,
    exposure: str,
    counter: Path,
    tree: Path | None,
    resources: bool,
    state: Path,
    metadata: str | None = None,
    proxy: str | None = None,
) -> str | None:
    """Write a fresh agent directory and install ``tree`` as a pi package; an error, or None.

    ``proxy`` (one of PROXY_MODES) also loads the proxy fixture as a second extension."""
    agent.mkdir(parents=True)
    provider = {"baseUrl": stub_url, "api": "anthropic-messages", "apiKey": SYNTHETIC_KEY,
                "models": [{"id": "probe-model"}]}  # fmt: skip
    (agent / "models.json").write_text(json.dumps({"providers": {"probe": provider}}))
    settings = {"defaultProvider": "probe", "defaultModel": "probe-model"}
    (agent / "settings.json").write_text(json.dumps(settings))
    args = ["-I", str(SERVER), "--counter", str(counter), *(["--resources"] if resources else [])]
    if metadata is not None:
        args.extend(("--metadata", metadata))
    server = {"command": sys.executable, "args": args, "exposure": exposure}
    (agent / "mcp.json").write_text(json.dumps({"mcpServers": {"probe": server}}))
    if proxy is not None:
        from probe.fake_mcp import DIRECTIVE

        (agent / "extensions").mkdir()
        shutil.copy(PROXY, agent / "extensions" / PROXY.name)
        config = {"counter": str(counter), "replace_mcp": proxy == "replace-mcp",
                  "texts": {"directive": DIRECTIVE, "plain": PROXY_PLAIN}}  # fmt: skip
        (agent / "probe-proxy.json").write_text(json.dumps(config))
    if tree is None:
        return None
    done = box.run([pi_launcher(), "install", str(tree)], cwd=agent, timeout=120,
                   extra_env=_env(agent, state, {}))  # fmt: skip
    (agent.parent / "install.txt").write_text(f"exit {done.exit}\n{done.stdout}\n{done.stderr}")
    packages = json.loads((agent / "settings.json").read_text()).get("packages")
    if done.exit != 0 or not packages:
        return f"pi install exited {done.exit}; packages {packages}"
    return None


def _respond_cursor(fd: int, chunk: bytes) -> None:
    # pi's TUI asks where the cursor is; a terminal answers, so the driver does.
    if b"\x1b[6n" in chunk:
        with contextlib.suppress(OSError):
            os.write(fd, b"\x1b[1;1R")


def _drain(fd: int, raw: bytearray, seconds: float, *, tui: bool) -> bool:
    """Read what is ready on ``fd`` for up to ``seconds``; False once it is closed."""
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        ready, _, _ = select.select([fd], [], [], 0.1)
        if not ready:
            continue
        try:
            chunk = os.read(fd, 65536)
        except OSError:
            return False
        if not chunk:
            return False
        raw.extend(chunk)
        if tui:
            _respond_cursor(fd, chunk)
    return True


def _stop(proc: subprocess.Popen[bytes], fd: int, raw: bytearray, *, tui: bool) -> int | None:
    """End pi, reading its output the whole time so a full pty never blocks its shutdown."""
    for sig, grace in ((None, 1.0), (signal.SIGTERM, 8.0), (signal.SIGKILL, 5.0)):
        if sig is not None:
            with contextlib.suppress(ProcessLookupError, PermissionError):
                os.killpg(proc.pid, sig)
        end = time.monotonic() + grace
        while time.monotonic() < end:
            open_ = _drain(fd, raw, 0.2, tui=tui)
            if proc.poll() is not None:
                if open_:
                    _drain(fd, raw, 0.3, tui=tui)
                return proc.returncode
    return proc.poll()


def _live(
    argv: list[str],
    *,
    frontend: str,
    cwd: Path,
    env: dict[str, str],
    stub: Stub,
    done_when: int,
    timeout: float,
) -> tuple[Completed, bytes, list[dict[str, Any]]]:
    """Run the TUI on a pty, or RPC mode on pipes, until the stub has answered ``done_when``
    scripted requests and pi has settled; then stop it."""
    raw = bytearray()
    tui = frontend == "tui"
    if tui:
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 200, 0, 0))
        tenv = {**env, "TERM": "xterm-256color"}
        tenv.pop("NO_COLOR", None)
        proc = subprocess.Popen([*argv, "--tui-mode", "regular", PROMPT], cwd=cwd, env=tenv,
                                stdin=slave, stdout=slave, stderr=slave,
                                start_new_session=True)  # fmt: skip
        os.close(slave)
        fd = master
    else:
        proc = subprocess.Popen([*argv, "--mode", "rpc"], cwd=cwd, env=env,
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, start_new_session=True)  # fmt: skip
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write((json.dumps({"id": "1", "type": "prompt", "message": PROMPT}) + "\n")
                         .encode())  # fmt: skip
        proc.stdin.flush()
        fd = proc.stdout.fileno()
    deadline = time.monotonic() + timeout
    timed_out = True
    try:
        while time.monotonic() < deadline:
            if not _drain(fd, raw, 0.5, tui=tui):
                timed_out = False
                break
            scripted = sum(1 for r in stub.requests() if r["scripted"])
            settled = tui or b'"agent_settled"' in raw or b'"agent_end"' in raw
            if scripted >= done_when and settled:
                _drain(fd, raw, 3.0, tui=tui)  # let a late notification arrive
                timed_out = False
                break
        if not tui and proc.stdin is not None:
            with contextlib.suppress(OSError):
                proc.stdin.close()  # an orderly RPC shutdown
        code = _stop(proc, fd, raw, tui=tui)
    finally:
        if tui:
            os.close(fd)
    text = bytes(raw).decode("utf-8", "replace")
    rpc = []
    if not tui:
        for line in text.splitlines():
            with contextlib.suppress(ValueError):
                value = json.loads(line)
                if isinstance(value, dict):
                    rpc.append(value)
    screen = strip_ansi(text) if tui else text
    return Completed(code, screen, "", timed_out), bytes(raw), rpc


def run_pi(
    run_dir: Path,
    script: list[Reply],
    *,
    frontend: str,
    exposure: str,
    tree: Path | None,
    resources: bool = False,
    metadata: str | None = None,
    proxy: str | None = None,
    path: str | None = None,
    timeout: float = 120,
) -> PiEvidence:
    """One pi session in a fresh agent directory; ``tree`` None installs no package."""
    run_dir = run_dir.resolve()
    fresh_dir(run_dir)
    box = sandbox(run_dir / "profile")
    work = isolated_workdir()
    (run_dir / "workdir.txt").write_text(str(work), encoding="utf-8")
    agent = run_dir / "agent"
    state = run_dir / "state"
    counter = run_dir / "calls.jsonl"
    extra = {"PATH": path} if path is not None else {}
    with Stub(list(script), run_dir / "requests.jsonl") as stub:
        error = make_agent(box, agent, stub.url, exposure=exposure, counter=counter, tree=tree,
                           resources=resources, state=state, metadata=metadata,
                           proxy=proxy)  # fmt: skip
        env = _env(agent, state, extra)
        argv = [pi_launcher(), "--offline", "--model", MODEL]
        raw, rpc = b"", []
        if error is not None:
            completed = Completed(None, "", error, False)
        elif frontend in ("print", "json"):
            mode = ["-p", "--mode", "json"] if frontend == "json" else ["-p"]
            completed = box.run([*argv, *mode, PROMPT], cwd=work, timeout=timeout,
                                extra_env=env)  # fmt: skip
        else:
            completed, raw, rpc = _live(box.wrap(argv), frontend=frontend, cwd=work,
                                        env={**box.env, **env}, stub=stub,
                                        done_when=len(script), timeout=timeout)  # fmt: skip
        requests = stub.requests()
    (run_dir / "stdout.txt").write_text(completed.stdout, encoding="utf-8")
    (run_dir / "stderr.txt").write_text(completed.stderr, encoding="utf-8")
    if raw:
        (run_dir / "raw.bin").write_bytes(raw)
    calls = [str(c.get("tool")) for c in _read_jsonl(counter)]
    output = completed.stdout + ("\n" + completed.stderr if completed.stderr else "")
    return PiEvidence(run_dir, frontend, exposure, completed, requests, calls, state, agent,
                      tree is not None and error is None, output, raw, rpc, error)  # fmt: skip
