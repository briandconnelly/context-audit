import json
import os
import shutil
import subprocess
from types import SimpleNamespace

import pytest

from evaluation import gate_record, gates

REPO = gate_record.ROOT


def gate(name, passed=True, measured=True):
    return SimpleNamespace(name=name, passed=passed, measured=measured)


def all_gates(**override):
    return [gate(n, **override.get(n, {})) for n in gate_record.REQUIRED_GATES]


@pytest.fixture
def repo(tmp_path, monkeypatch):
    # Inside a git hook, GIT_INDEX_FILE, GIT_DIR and friends point at the outer
    # repository; the fixture's git calls must not touch it.
    for var in list(os.environ):
        if var.startswith("GIT_"):
            monkeypatch.delenv(var)
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "scripts").mkdir()
    shutil.copy(REPO / "scripts" / "build-release-tree.py", tmp_path / "scripts")
    for rel, text in {
        "context_audit/a.py": "x = 1\n",
        "bin/hook": "#!/bin/sh\n",
        ".codex-plugin/plugin.json": "{}\n",
        "evaluation/.keep": "",
        "NOTES.md": "not shipped\n",
        ".gitignore": "__pycache__/\n",
    }.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
    os.chmod(tmp_path / "bin" / "hook", 0o755)
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    monkeypatch.setattr(gate_record, "ROOT", tmp_path)
    monkeypatch.setattr(gate_record, "RECORD", tmp_path / "evaluation" / "gate-record.json")
    return tmp_path


def record(repo, gs=None):
    return gate_record.write(gs or all_gates(), gate_record.inputs_digest(repo),
                             gate_record.RECORD, repo)  # fmt: skip


def check(repo):
    return gate_record.check(gate_record.RECORD, repo)


def test_required_gates_match_a_full_report():
    outcomes = {"prose": [], "heldout_in_scope": [], "heldout_control": []}
    names = [g.name for g in gates.build_report(outcomes).gates]
    assert sorted(names) == sorted(gate_record.REQUIRED_GATES)


def test_passing_record_on_these_files_verifies(repo):
    assert record(repo)["passed"] is True
    assert check(repo) == ""


def test_missing_record_is_not_checked(repo):
    assert check(repo).startswith("not checked")


@pytest.mark.parametrize("rel", ["context_audit/a.py", ".codex-plugin/plugin.json",
                                 "scripts/build-release-tree.py"])  # fmt: skip
def test_record_is_bound_to_shipped_and_publishing_files(repo, rel):
    record(repo)
    with open(repo / rel, "a") as f:
        f.write("\n# changed\n")
    assert "other files" in check(repo)


def test_unshipped_file_does_not_invalidate(repo):
    record(repo)
    (repo / "NOTES.md").write_text("changed\n")
    assert check(repo) == ""


def test_loading_the_builder_writes_no_bytecode(repo):
    (repo / ".gitignore").unlink()
    gate_record.inputs_digest(repo)
    assert not (repo / "scripts" / "__pycache__").exists()


def test_symlink_is_bound_to_what_it_resolves_to(repo):
    (repo / "README.md").symlink_to("NOTES.md")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    record(repo)
    (repo / "NOTES.md").write_text("changed\n")  # uncovered itself, but README ships it
    assert "other files" in check(repo)


def test_executable_bit_is_bound(repo):
    record(repo)
    os.chmod(repo / "bin" / "hook", 0o644)
    assert "other files" in check(repo)


def test_files_changed_during_the_run_write_no_record(repo):
    digest = gate_record.inputs_digest(repo)
    (repo / "context_audit" / "a.py").write_text("x = 2\n")
    with pytest.raises(ValueError):
        gate_record.write(all_gates(), digest, gate_record.RECORD, repo)
    assert not gate_record.RECORD.exists()


def test_committing_the_record_does_not_change_the_digest(repo):
    before = gate_record.inputs_digest(repo)
    record(repo)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert gate_record.inputs_digest(repo) == before


@pytest.mark.parametrize("bad", [{"passed": False}, {"measured": False}, {"passed": None}])
def test_failing_or_unmeasured_gate_refuses(repo, bad):
    record(repo, all_gates(**{"hook latency": bad}))
    assert check(repo).startswith("failed: hook latency")


def test_partial_record_refuses(repo):
    record(repo, all_gates()[:-1])
    assert "exactly the required gates" in check(repo)


def test_unknown_names_and_verdicts_are_never_echoed(repo):
    record(repo)
    rec = json.loads(gate_record.RECORD.read_text())
    rec["gates"]["canaries"] = "SECRET TEXT"
    gate_record.RECORD.write_text(json.dumps(rec))
    assert "SECRET" not in check(repo) and check(repo).startswith("not checked")
    rec["gates"]["SECRET NAME"] = rec["gates"].pop("canaries")
    gate_record.RECORD.write_text(json.dumps(rec))
    assert "SECRET" not in check(repo) and check(repo).startswith("not checked")


def test_tampered_passed_flag_refuses(repo):
    record(repo)
    rec = json.loads(gate_record.RECORD.read_text())
    rec["passed"] = False
    gate_record.RECORD.write_text(json.dumps(rec))
    assert check(repo) == "failed: the record's passed flag is not true"


def test_record_holds_only_names_and_verdicts(repo):
    rec = record(repo)
    assert set(rec) == {"schema", "inputs_digest", "passed", "gates"}
    assert set(rec["gates"].values()) == {"pass"}
