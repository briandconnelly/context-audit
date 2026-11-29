import json
import subprocess
from types import SimpleNamespace

import pytest

from evaluation import gate_record


def gate(name, passed=True, measured=True):
    return SimpleNamespace(name=name, passed=passed, measured=measured)


@pytest.fixture
def repo(tmp_path, monkeypatch):
    subprocess.run(["git", "init", "-q", str(tmp_path)], check=True)
    (tmp_path / "context_audit").mkdir()
    (tmp_path / "context_audit" / "a.py").write_text("x = 1\n")
    (tmp_path / "evaluation").mkdir()
    (tmp_path / "README.md").write_text("docs\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "-A"], check=True)
    monkeypatch.setattr(gate_record, "ROOT", tmp_path)
    monkeypatch.setattr(gate_record, "RECORD", tmp_path / "evaluation" / "gate-record.json")
    return tmp_path


def test_passing_record_on_these_files_verifies(repo):
    gate_record.write([gate("a"), gate("b")], gate_record.RECORD, repo)
    assert gate_record.check(gate_record.RECORD, repo) == ""


def test_missing_record_is_not_checked(repo):
    assert gate_record.check(gate_record.RECORD, repo).startswith("not checked")


def test_record_is_bound_to_covered_files(repo):
    gate_record.write([gate("a")], gate_record.RECORD, repo)
    (repo / "README.md").write_text("other docs\n")  # not covered
    assert gate_record.check(gate_record.RECORD, repo) == ""
    (repo / "context_audit" / "a.py").write_text("x = 2\n")
    assert "other files" in gate_record.check(gate_record.RECORD, repo)


def test_committing_the_record_does_not_change_the_digest(repo):
    before = gate_record.inputs_digest(repo)
    gate_record.write([gate("a")], gate_record.RECORD, repo)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    assert gate_record.inputs_digest(repo) == before


@pytest.mark.parametrize("bad", [gate("b", passed=False), gate("b", measured=False),
                                 gate("b", passed=None)])  # fmt: skip
def test_failing_or_unmeasured_gate_refuses(repo, bad):
    gate_record.write([gate("a"), bad], gate_record.RECORD, repo)
    assert gate_record.check(gate_record.RECORD, repo).startswith("failed: b")


def test_tampered_verdict_flag_refuses(repo):
    gate_record.write([gate("a", passed=False)], gate_record.RECORD, repo)
    rec = json.loads(gate_record.RECORD.read_text())
    rec["passed"] = True
    gate_record.RECORD.write_text(json.dumps(rec))
    assert gate_record.check(gate_record.RECORD, repo).startswith("failed")


def test_record_holds_only_names_and_verdicts(repo):
    rec = gate_record.write([gate("a")], gate_record.RECORD, repo)
    assert set(rec) == {"schema", "inputs_digest", "passed", "gates"}
    assert rec["gates"] == {"a": "pass"}
