import json
from pathlib import Path

import pytest

from context_audit import receipts
from context_audit.receipts import Receipt, capability, read_receipts, write_receipts
from context_audit.report import CAPABILITY_BEHAVIOURS


def receipt(
    behaviour="result-text",
    status="shown",
    cv="2.1.330",
    pv="0.0.0",
    frontend="headless",
    mode="pre-allowed",
    build=None,
) -> Receipt:
    # R5 (final fix wave): a receipt names the digest of the runtime files it was taken on.
    return Receipt(behaviour, status, cv, pv, frontend, mode, build or receipts.build_digest())


def by_name(caps):
    return {c["behaviour"]: c for c in caps}


UNVERIFIED = {"status": "unverified", "frontend": "none", "permission_mode": "none"}


def test_capability_is_unverified_without_a_matching_receipt(tmp_path):
    caps = capability(tmp_path, "2.1.330", "0.0.0")
    assert [c["behaviour"] for c in caps] == list(CAPABILITY_BEHAVIOURS)
    assert all({k: c[k] for k in UNVERIFIED} == UNVERIFIED for c in caps)
    assert all(set(c) == {"behaviour", "status", "frontend", "permission_mode"} for c in caps)
    write_receipts(tmp_path, [receipt(cv="2.1.329")])
    assert by_name(capability(tmp_path, "2.1.330", "0.0.0"))["result-text"]["status"] == (
        "unverified"
    )


def test_capability_matches_on_both_versions(tmp_path):
    write_receipts(
        tmp_path,
        [receipt(), receipt("error", "not_shown"), receipt("result-over-budget", pv="0.0.1")],
    )
    caps = by_name(capability(tmp_path, "2.1.330", "0.0.0"))
    assert caps["result-text"] == {
        "behaviour": "result-text",
        "status": "shown",
        "frontend": "headless",
        "permission_mode": "pre-allowed",
    }
    assert caps["error"]["status"] == "not_shown"
    assert caps["result-over-budget"]["status"] == "unverified"
    later = by_name(capability(tmp_path, "2.1.330", "0.0.1"))
    assert later["result-over-budget"]["status"] == "shown"


def test_unknown_claude_version_makes_everything_unverified(tmp_path):
    write_receipts(tmp_path, [receipt()])
    caps = capability(tmp_path, None, "0.0.0")
    assert all({k: c[k] for k in UNVERIFIED} == UNVERIFIED for c in caps)


def test_write_then_read_round_trips_and_file_is_owner_only(tmp_path):
    write_receipts(tmp_path, [receipt(), receipt("notification", "inconclusive")])
    path = tmp_path / "receipts.json"
    assert path.stat().st_mode & 0o777 == 0o600
    assert read_receipts(tmp_path) == [receipt(), receipt("notification", "inconclusive")]


@pytest.mark.parametrize(
    "content",
    [
        "not json",
        "[]",
        json.dumps({"receipts": [{"behaviour": "result-text"}]}),
        json.dumps({"receipts": [{**receipts._to_json(receipt()), "behaviour": "made-up"}]}),
        json.dumps({"receipts": [{**receipts._to_json(receipt()), "status": "unverified"}]}),
        json.dumps({"receipts": [{**receipts._to_json(receipt()), "host": "codex"}]}),
        json.dumps({"receipts": [{**receipts._to_json(receipt()), "exposure": "direct"}]}),
        json.dumps({"receipts": [{**receipts._to_json(receipt()), "host_version": 2}]}),
    ],
)
def test_malformed_receipts_are_ignored(tmp_path, content):
    (tmp_path / "receipts.json").write_text(content)
    assert {c["status"] for c in capability(tmp_path, "2.1.330", "0.0.0")} == {"unverified"}


@pytest.mark.parametrize(
    "bad", [receipt("made-up"), receipt(frontend="web"), receipt(mode="auto"), receipt(mode="none")]
)
def test_write_rejects_values_outside_the_vocabularies(tmp_path, bad):
    with pytest.raises(ValueError):
        write_receipts(tmp_path, [bad])


def test_capability_has_one_entry_per_frontend_and_mode(tmp_path):
    write_receipts(
        tmp_path,
        [receipt("direct-message", frontend="terminal", mode="default"),
         receipt("direct-message", "not_shown")],
    )  # fmt: skip
    got = [
        c for c in capability(tmp_path, "2.1.330", "0.0.0") if c["behaviour"] == "direct-message"
    ]
    assert [(c["frontend"], c["permission_mode"], c["status"]) for c in got] == [
        ("headless", "pre-allowed", "not_shown"),
        ("terminal", "default", "shown"),
    ]


@pytest.mark.parametrize("other", ["not_shown", "inconclusive"])
def test_disagreeing_duplicates_never_report_shown(tmp_path, other):
    write_receipts(tmp_path, [receipt(), receipt(status=other), receipt()])
    assert by_name(capability(tmp_path, "2.1.330", "0.0.0"))["result-text"]["status"] == other


def test_stale_temporary_file_is_left_alone(tmp_path):
    # R5 (final fix wave): writes use an exclusively created, uniquely named temp file, so a
    # file at the old fixed temp name is neither reused nor followed.
    victim = tmp_path / "victim"
    victim.write_text("keep")
    (tmp_path / "receipts.json.tmp").symlink_to(victim)
    write_receipts(tmp_path, [receipt()])
    assert read_receipts(tmp_path) == [receipt()]
    assert victim.read_text() == "keep"
    assert not [p for p in tmp_path.iterdir() if p.name.endswith(".tmp") and not p.is_symlink()]


def test_a_receipt_from_another_build_is_unverified(tmp_path):
    write_receipts(tmp_path, [receipt(build="0" * 16)])
    assert _all_unverified(tmp_path)
    write_receipts(tmp_path, [receipt()])
    assert not _all_unverified(tmp_path)


def test_build_digest_covers_the_runtime_files(tmp_path):
    import shutil
    from pathlib import Path

    repo = Path(receipts.__file__).resolve().parent.parent
    copy = tmp_path / "plugin"
    shutil.copytree(repo / "context_audit", copy / "context_audit",
                    ignore=shutil.ignore_patterns("__pycache__"))  # fmt: skip
    shutil.copytree(repo / "hooks", copy / "hooks")
    shutil.copytree(repo / "bin", copy / "bin")
    shutil.copytree(repo / "extensions", copy / "extensions")
    shutil.copy(repo / "package.json", copy / "package.json")
    assert receipts.build_digest(copy) == receipts.build_digest()
    for rel in ("context_audit/scan.py", "hooks/hooks.json", "bin/context-audit-hook",
                "extensions/context-audit.ts", "package.json"):  # fmt: skip
        path = copy / rel
        original = path.read_bytes()
        path.write_bytes(original + b"\n")
        assert receipts.build_digest(copy) != receipts.build_digest(), rel
        path.write_bytes(original)


def _all_unverified(tmp_path):
    return {c["status"] for c in capability(tmp_path, "2.1.330", "0.0.0")} == {"unverified"}


def test_deeply_nested_receipts_do_not_crash(tmp_path):
    (tmp_path / "receipts.json").write_text("[" * 100_000)
    assert _all_unverified(tmp_path)


def test_oversized_receipts_are_refused(tmp_path):
    write_receipts(tmp_path, [receipt()])
    path = tmp_path / "receipts.json"
    path.write_text(path.read_text() + " " * (receipts.MAX_BYTES + 1))
    assert _all_unverified(tmp_path)


def test_symlinked_receipts_are_refused(tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    write_receipts(other, [receipt()])
    (tmp_path / "receipts.json").symlink_to(other / "receipts.json")
    assert _all_unverified(tmp_path)


def test_a_fifo_does_not_hang(tmp_path):
    import os

    os.mkfifo(tmp_path / "receipts.json")
    assert _all_unverified(tmp_path)


@pytest.mark.parametrize(
    "stdout,expected",
    [("2.1.330 (Claude Code)\n", "2.1.330"), ("", None), ("garbage\x1b[0m", None)],
)
def test_parse_claude_version(stdout, expected):
    assert receipts.parse_claude_version(stdout) == expected


def test_installed_claude_version_reads_at_most_200_bytes(tmp_path, monkeypatch):
    fake = tmp_path / "claude"
    fake.write_text("#!/bin/sh\nprintf '2.1.330 (Claude Code)'\nyes x | head -c 100000\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    assert receipts.installed_claude_version() is None  # 200 bytes of noise do not parse


def test_installed_claude_version_times_out(tmp_path, monkeypatch):
    import time

    fake = tmp_path / "claude"
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    start = time.monotonic()
    assert receipts.installed_claude_version() is None
    assert time.monotonic() - start < 5


def test_installed_claude_version_parses_a_fake(tmp_path, monkeypatch):
    fake = tmp_path / "claude"
    fake.write_text("#!/bin/sh\necho '2.1.330 (Claude Code)'\necho noise >&2\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    assert receipts.installed_claude_version() == "2.1.330"


def test_installed_claude_version_is_none_when_missing(monkeypatch):
    monkeypatch.setenv("PATH", "/nonexistent")
    assert receipts.installed_claude_version() is None


# --- hosts: pi receipts and legacy Claude Code receipts ------------------------------------


def pi_receipt(behaviour="result-text", status="shown", version="1.7.0", pv="0.0.0",
               frontend="json", exposure="direct", build=None) -> Receipt:  # fmt: skip
    return Receipt(behaviour, status, version, pv, frontend, exposure,
                   build or receipts.build_digest(), "pi")  # fmt: skip


def test_a_legacy_receipt_without_a_host_reads_as_claude_code(tmp_path):
    legacy = {"behaviour": "result-text", "status": "shown", "claude_version": "2.1.330",
              "plugin_version": "0.0.0", "frontend": "headless",
              "permission_mode": "pre-allowed", "build": receipts.build_digest()}  # fmt: skip
    (tmp_path / "receipts.json").write_text(json.dumps({"receipts": [legacy]}))
    assert read_receipts(tmp_path) == [receipt()]
    assert by_name(capability(tmp_path, "2.1.330", "0.0.0"))["result-text"]["status"] == "shown"
    assert {c["status"] for c in capability(tmp_path, "2.1.330", "0.0.0", host="pi")} == {
        "unverified"
    }
    # A legacy receipt with a stray new key is neither shape.
    (tmp_path / "receipts.json").write_text(json.dumps({"receipts": [{**legacy, "host": "pi"}]}))
    assert read_receipts(tmp_path) == []


def test_the_shipped_legacy_receipts_file_still_loads():
    from pathlib import Path

    path = Path(__file__).resolve().parent.parent / "runs" / "final-wave-receipts"
    if not (path / "receipts.json").is_file():
        pytest.skip("no recorded receipts in this checkout")
    got = read_receipts(path)
    assert got and {r.host for r in got} == {"claude"}


def test_new_receipts_are_written_with_their_host(tmp_path):
    write_receipts(tmp_path, [receipt(), pi_receipt()])
    items = json.loads((tmp_path / "receipts.json").read_text())["receipts"]
    assert items[0]["host"] == "claude" and items[0]["permission_mode"] == "pre-allowed"
    assert "exposure" not in items[0] and "claude_version" not in items[0]
    assert items[1]["host"] == "pi" and items[1]["exposure"] == "direct"
    assert items[1]["host_version"] == "1.7.0" and "permission_mode" not in items[1]
    assert read_receipts(tmp_path) == [receipt(), pi_receipt()]


@pytest.mark.parametrize(
    "bad",
    [pi_receipt("direct-message"), pi_receipt("notification"), pi_receipt(frontend="headless"),
     pi_receipt(exposure="pre-allowed"), pi_receipt(exposure="none"),
     receipt("owner-warning"), receipt(frontend="tui"), receipt(mode="direct"),
     Receipt("result-text", "shown", "1", "0.0.0", "json", "direct", "x", "codex")],
)  # fmt: skip
def test_each_host_has_its_own_vocabulary(tmp_path, bad):
    with pytest.raises(ValueError):
        write_receipts(tmp_path, [bad])


def test_pi_capability_matches_host_version_plugin_and_build(tmp_path):
    from context_audit.report import PI_CAPABILITY_BEHAVIOURS

    write_receipts(
        tmp_path,
        [pi_receipt(), pi_receipt("owner-warning", frontend="tui"),
         pi_receipt("owner-warning", "not_shown", frontend="print"),
         pi_receipt("error", version="1.6.1"), pi_receipt("resource-read", build="0" * 16),
         pi_receipt("transcript-readback", pv="9.9.9"),
         receipt("error", cv="1.7.0")],  # a Claude Code receipt never counts for pi
    )  # fmt: skip
    caps = capability(tmp_path, "1.7.0", "0.0.0", host="pi")
    assert [c["behaviour"] for c in caps if c["status"] == "unverified"] == [
        b for b in PI_CAPABILITY_BEHAVIOURS if b not in ("result-text", "owner-warning")
    ]
    assert all(set(c) == {"behaviour", "status", "frontend", "exposure"} for c in caps)
    got = [(c["behaviour"], c["status"], c["frontend"], c["exposure"]) for c in caps
           if c["status"] != "unverified"]  # fmt: skip
    assert got == [
        ("result-text", "shown", "json", "direct"),
        ("owner-warning", "not_shown", "print", "direct"),
        ("owner-warning", "shown", "tui", "direct"),
    ]
    assert {c["status"] for c in capability(tmp_path, None, "0.0.0", host="pi")} == {"unverified"}
    assert {c["frontend"] for c in capability(tmp_path, None, "0.0.0", host="pi")} == {"none"}
    # And a pi receipt never counts for Claude Code, even at the same version string.
    assert by_name(capability(tmp_path, "1.7.0", "0.0.0"))["error"]["status"] == "shown"
    assert by_name(capability(tmp_path, "1.7.0", "0.0.0"))["result-text"]["status"] == (
        "unverified"
    )


def test_pi_capability_is_per_exposure(tmp_path):
    write_receipts(
        tmp_path,
        [
            pi_receipt(exposure="codemode"),
            pi_receipt(exposure="deferred"),
            pi_receipt("result-text", "inconclusive", exposure="direct"),
        ],
    )
    caps = [c for c in capability(tmp_path, "1.7.0", "0.0.0", host="pi")
            if c["behaviour"] == "result-text"]  # fmt: skip
    assert [(c["exposure"], c["status"]) for c in caps] == [
        ("codemode", "shown"), ("deferred", "shown"), ("direct", "inconclusive"),
    ]  # fmt: skip


def test_build_digest_in_a_wheel_layout_matches_the_plugin_directory(tmp_path):
    import shutil
    import tomllib
    from pathlib import Path

    repo = Path(receipts.__file__).resolve().parent.parent
    wheel = tmp_path / "site"
    shutil.copytree(repo / "context_audit", wheel / "context_audit",
                    ignore=shutil.ignore_patterns("__pycache__", "_runtime"))  # fmt: skip
    with (repo / "pyproject.toml").open("rb") as f:
        meta = tomllib.load(f)
    # Lay the wheel out as pyproject.toml's force-include table does.
    for src, dst in meta["tool"]["hatch"]["build"]["targets"]["wheel"]["force-include"].items():
        (wheel / dst).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(repo / src, wheel / dst)
    assert not (wheel / "hooks").exists()
    assert receipts.build_digest(wheel) == receipts.build_digest(repo)
    # The pi files are part of it: a wheel without them has another digest.
    (wheel / "context_audit" / "_runtime" / "extensions" / "context-audit.ts").unlink()
    assert receipts.build_digest(wheel) != receipts.build_digest(repo)


@pytest.mark.parametrize(
    "stdout,expected",
    [("1.7.0\n", "1.7.0"), ("1.7.0 (Claude Code)", None), ("", None), ("v1.7.0", None),
     ("1.7.0\x1b[0m", None)],
)  # fmt: skip
def test_parse_pi_version(stdout, expected):
    assert receipts.parse_pi_version(stdout) == expected


def test_installed_pi_version_is_bounded(tmp_path, monkeypatch):
    import time

    fake = tmp_path / "pi"
    monkeypatch.setenv("PATH", str(tmp_path) + ":/usr/bin:/bin")
    fake.write_text("#!/bin/sh\necho 1.7.0\necho noise >&2\n")
    fake.chmod(0o755)
    assert receipts.installed_pi_version() == "1.7.0"
    fake.write_text("#!/bin/sh\nprintf '1.7.0'\nyes x | head -c 100000\n")
    assert receipts.installed_pi_version() is None
    fake.write_text("#!/bin/sh\necho 1.7.0\nexit 3\n")
    assert receipts.installed_pi_version() is None
    fake.write_text("#!/bin/sh\nexec sleep 30\n")
    start = time.monotonic()
    assert receipts.installed_pi_version() is None
    assert time.monotonic() - start < 5
    monkeypatch.setenv("PATH", "/nonexistent")
    assert receipts.installed_pi_version() is None


def test_installed_pi_version_runs_in_a_neutral_directory_and_environment(tmp_path, monkeypatch):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    seen = tmp_path / "seen"
    fake = bindir / "pi"
    fake.write_text(f"#!/bin/sh\n{{ pwd; env; }} > {seen}\necho 1.7.0\n")
    fake.chmod(0o755)
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.chdir(work)
    monkeypatch.setenv("PATH", f"{bindir}:/usr/bin:/bin")
    monkeypatch.setenv("CTXA_SECRET_TOKEN", "do-not-pass")
    monkeypatch.setenv("PI_CODING_AGENT_DIR", str(tmp_path / "real-agent"))
    assert receipts.installed_pi_version() == "1.7.0"
    lines = seen.read_text().splitlines()
    cwd, env = Path(lines[0]).resolve(), dict(x.split("=", 1) for x in lines[1:] if "=" in x)
    assert cwd != work.resolve() and not cwd.exists()  # a temporary directory, removed after
    assert "CTXA_SECRET_TOKEN" not in env
    assert env["HOME"] != str(Path.home()) and env["PI_CODING_AGENT_DIR"] != str(
        tmp_path / "real-agent"
    )
    assert env["PI_OFFLINE"] == "1"
