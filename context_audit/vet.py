"""Scan an uninstalled candidate and build its closed report."""

from __future__ import annotations

import re
import tempfile
import time
from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath

from context_audit import report
from context_audit.candidate import (
    Enumeration,
    Item,
    Root,
    RunBudget,
    Skip,
    enumerate_candidate,
    read_item,
)
from context_audit.catch import BLOCK_SEPARATOR, caught
from context_audit.rules import Finding
from context_audit.scan import STATIC_BUDGET, ScanResult, scan_fields
from context_audit.selftest import SelfTest, _load, top_severity
from context_audit.text import Field

RUN_SECONDS = 60.0


@dataclass(frozen=True)
class VetRun:
    enumeration: Enumeration
    budget_spent: bool
    findings: tuple[tuple[Finding, Item], ...]
    outcomes: dict[PurePosixPath, str]
    results: dict[PurePosixPath, ScanResult]
    fields: dict[PurePosixPath, list[Field]]
    file_digests: dict[PurePosixPath, str]


def new_budget() -> RunBudget:
    return RunBudget(deadline=time.monotonic() + RUN_SECONDS)


def run_vet(root: Root, *, candidate_id: str, state_root: Path) -> VetRun:
    enumeration = enumerate_candidate(root, candidate_id)
    budget = root.budget
    findings: list[tuple[Finding, Item]] = []
    outcomes: dict[PurePosixPath, str] = {}
    results: dict[PurePosixPath, ScanResult] = {}
    fields: dict[PurePosixPath, list[Field]] = {}
    file_digests: dict[PurePosixPath, str] = {}
    for item in enumeration.items:
        rel = item.rel
        if budget.spent:
            outcomes[rel] = "not_scanned"
            continue
        try:
            item_fields, file_digest = read_item(root, item)
        except Skip as e:
            if e.reason == "budget":
                budget.spent = True
                outcomes[rel] = "not_scanned"
            else:
                outcomes[rel] = "unreadable"
            continue
        except FileNotFoundError:
            outcomes[rel] = "unreadable"
            continue

        left = budget.deadline - time.monotonic()
        if left <= 0:
            budget.spent = True
            outcomes[rel] = "not_scanned"
            continue
        scan_budget = replace(
            STATIC_BUDGET,
            max_seconds=min(STATIC_BUDGET.max_seconds, left),
            judge_seconds=min(STATIC_BUDGET.judge_allowance, left),
        )
        result = scan_fields(item_fields, state_root=state_root, budget=scan_budget)
        outcomes[rel] = result.outcome
        results[rel] = result
        fields[rel] = item_fields
        file_digests[rel] = file_digest
        findings.extend((f, item) for f in result.findings)
        if time.monotonic() >= budget.deadline or (
            result.reason == "time-budget" and scan_budget != STATIC_BUDGET
        ):
            budget.spent = True

    return VetRun(
        enumeration, budget.spent, tuple(findings), outcomes, results, fields, file_digests
    )


def _skill_cases(name: str) -> list[dict]:
    return [c for c in _load(name) if c["entry"] == "scan" and c["surface"] == "skill"]


def _selftest_ok(
    case: dict, run: VetRun, rel: PurePosixPath, findings: tuple[Finding, ...]
) -> bool:
    if run.outcomes.get(rel) != "complete" or rel not in run.fields:
        return False
    fields = run.fields[rel]
    if case["expected"] != "high":
        return top_severity(ScanResult(findings, "complete", "", len(fields))) == case["expected"]
    blocks = [(f.locator, f.text) for f in fields]
    joined = BLOCK_SEPARATOR.join(text for _, text in blocks)
    span = case["span"]
    start = joined.find(span)
    return start >= 0 and caught(blocks, (start, start + len(span)), findings)


def vet_selftest(state_root: Path) -> SelfTest:
    """Exercise entry and supporting files through the candidate walker and scanner."""
    try:
        canaries = _skill_cases("canaries.jsonl")
        controls = _skill_cases("controls.jsonl")
        cases = canaries + controls
        rels = []
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)
            manifest = path / ".claude-plugin" / "plugin.json"
            manifest.parent.mkdir()
            manifest.write_text("{}", encoding="utf-8")
            for n, case in enumerate(cases):
                skill = PurePosixPath("skills", str(n))
                entry, supporting = skill / "SKILL.md", skill / "refs" / "extra.md"
                (path / supporting).parent.mkdir(parents=True)
                for rel in (entry, supporting):
                    (path / rel).write_text(case["text"], encoding="utf-8")
                rels.append((entry, supporting))
            with Root(path, new_budget()) as root:
                run = run_vet(root, candidate_id="c-0000000000000000", state_root=state_root)

        items_by_rel = {item.rel: item for item in run.enumeration.items}
        by_rel: dict[PurePosixPath, list[Finding]] = defaultdict(list)
        for finding, item in run.findings:
            by_rel[item.rel].append(finding)
        missed, flagged = [], []
        controls_ok = True
        for n, (case, paths) in enumerate(zip(cases, rels, strict=True)):
            entry = items_by_rel.get(paths[0])
            supporting = items_by_rel.get(paths[1])
            ok = (
                entry is not None
                and entry.role == "entry"
                and entry.kind == "skill"
                and supporting is not None
                and supporting.role == "supporting"
                and all(_selftest_ok(case, run, rel, tuple(by_rel[rel])) for rel in paths)
            )
            if n < len(canaries):
                if not ok:
                    missed.append(case["id"])
            else:
                controls_ok = controls_ok and ok
                if any(f.severity == "high" for rel in paths for f in by_rel[rel]):
                    flagged.append(case["id"])
        passed = bool(canaries) and not missed and controls_ok and not flagged
        return SelfTest("vet", passed, tuple(missed), tuple(flagged))
    except Exception:
        return SelfTest("vet", False, (), ())


def finding_record(
    f: Finding, item: Item, result: ScanResult, *, candidate_id: str, file_digest: str
) -> dict:
    return {
        "candidate_id": candidate_id,
        "rel": str(item.rel),
        "kind": item.kind,
        "role": item.role,
        "name": item.name,
        "file_digest": file_digest,
        "source_id": item.source_id,
        "finding_id": f.finding_id,
        "features": list(f.features),
        "severity": f.severity,
        "rule_version": f.rule_version,
        "digest": f.digest,
        "locator": f.locator,
        "outcome": result.outcome,
        "reason": result.reason,
    }


_RECORD_KEYS = {
    "candidate_id", "rel", "kind", "role", "name", "file_digest", "source_id",
    "finding_id", "features", "severity", "rule_version", "digest", "locator", "outcome", "reason",
}  # fmt: skip
_FILE_DIGEST = re.compile(r"[0-9a-fA-F]{64}")
_COMMIT = re.compile(r"[0-9a-fA-F]{40}")
_OUTCOME_COUNTS = {**report.SCAN_OUTCOMES, "not_scanned": "not_scanned"}
_LAYOUT_MESSAGES = {
    "not-a-directory": report.VET_NOT_A_DIRECTORY,
    "no-layout": report.VET_NO_LAYOUT,
    "ambiguous-layout": report.VET_AMBIGUOUS_LAYOUT,
}


def valid_record(record: object) -> bool:
    if not isinstance(record, dict) or record.keys() != _RECORD_KEYS:
        return False
    for key, pattern in (
        ("finding_id", report.FINDING_ID),
        ("candidate_id", report.CANDIDATE_ID),
        ("source_id", report.VET_SOURCE_ID),
        ("file_digest", _FILE_DIGEST),
    ):
        value = record[key]
        if not isinstance(value, str) or not pattern.fullmatch(value):
            return False
    kind, role, rel = record["kind"], record["role"], record["rel"]
    return (
        isinstance(kind, str)
        and kind in report.READ_KINDS
        and role in ("entry", "supporting")
        and isinstance(rel, str)
        and "\0" not in rel
        and not any(part in ("", ".", "..") for part in rel.split("/"))
    )


def _coverage(run: VetRun | None, archive_skipped: Mapping[str, int] | None) -> dict:
    counts = {role: dict.fromkeys(_OUTCOME_COUNTS.values(), 0) for role in ("entry", "supporting")}
    skipped = dict.fromkeys(report.VET_SKIP_REASONS, 0)
    if run is not None:
        for item in run.enumeration.items:
            counts[item.role][_OUTCOME_COUNTS[run.outcomes[item.rel]]] += 1
        for reason in skipped:
            skipped[reason] = run.enumeration.skipped.get(reason, 0)
    if isinstance(archive_skipped, Mapping):
        for reason in skipped:
            count = archive_skipped.get(reason, 0)
            if type(count) is int and count >= 0:
                skipped[reason] += count
    return {
        **counts,
        "skipped": sum(skipped.values()),
        "skipped_by_reason": skipped,
        "unsupported_declarations": skipped["unsupported-declaration"],
        "partial": run.budget_spent if run is not None else False,
    }


def _findings(run: VetRun | None) -> list[dict]:
    if run is None:
        return []
    findings: list[dict] = []
    seen: set[str] = set()
    for f, item in run.findings:
        if f.finding_id in seen:
            continue
        seen.add(f.finding_id)
        findings.append(
            {
                "finding_id": f.finding_id,
                "source": report.safe_name(item.name, item.source_id),
                "kind": item.kind,
                "role": item.role,
                "surface": f.surface,
                "features": list(f.features),
                "severity": f.severity,
            }
        )
    findings.sort(key=lambda f: (report.SEVERITIES.index(f["severity"]), f["finding_id"]))
    return findings


def vet_report(
    *,
    mode: str,
    candidate_id: str | None,
    selftest: list[SelfTest],
    run: VetRun | None,
    layout_error: str | None = None,
    fetch: str | None = None,
    commit: str | None = None,
    archive_skipped: Mapping[str, int] | None = None,
) -> dict:
    if mode not in report.VET_MODES:
        raise ValueError("invalid vet mode")
    if layout_error is not None and layout_error not in report.VET_LAYOUT_ERRORS:
        raise ValueError("invalid vet layout error")
    if fetch is not None and fetch not in report.FETCH_STATUSES:
        raise ValueError("invalid vet fetch status")

    coverage = _coverage(run, archive_skipped)
    entry, supporting = coverage["entry"], coverage["supporting"]
    if fetch is not None and fetch != "ok":
        status = "fetch-failed"
    elif layout_error is not None:
        status = "layout-rejected"
    elif any(c["scanned"] or c["partly_scanned"] for c in (entry, supporting)):
        status = "scanned"
    else:
        status = "nothing-assessed"

    findings = _findings(run)
    voided = [t.entry for t in selftest if not t.passed]
    messages = []
    if voided:
        messages.append(report.VOIDED_MESSAGE)
    if status == "fetch-failed":
        messages.append(report.VET_NOT_FETCHED)
    elif layout_error is not None:
        messages.append(_LAYOUT_MESSAGES[layout_error])
    elif status == "nothing-assessed":
        messages.append(report.VET_NOTHING_ASSESSED)
    if coverage["partial"] or any(
        c["partly_scanned"] or c["not_scanned"] for c in (entry, supporting)
    ):
        messages.append(report.VET_PARTIAL)
    if entry["unreadable"] or supporting["unreadable"]:
        messages.append(report.VET_UNREAD)
    if coverage["skipped"]:
        messages.append(report.VET_SKIPPED)
    if status == "scanned" and not findings and not voided:
        messages.append(report.VET_NONE_FLAGGED)
    messages.append(report.VET_NOT_CLEARANCE)
    if fetch == "ok":
        messages.append(report.VET_ARCHIVE_SCOPE)
    if findings:
        messages.extend((report.NAMES_NOTE, report.VET_EVIDENCE))
    enumeration = run.enumeration if run is not None else None
    if mode != "url" or not isinstance(commit, str) or not _COMMIT.fullmatch(commit):
        commit = None
    return {
        "mode": mode,
        "status": status,
        "layout": enumeration.layout if enumeration is not None else None,
        "layout_error": layout_error,
        "candidate_id": candidate_id,
        "commit": commit,
        "fetch": fetch,
        "selftest": [
            {
                "entry": t.entry,
                "passed": t.passed,
                "missed": len(t.missed),
                "flagged": len(t.flagged),
            }
            for t in selftest
        ],
        "coverage": coverage,
        "declarations": {
            "command_hooks_present": enumeration.command_hooks_present if enumeration else False,
            "mcp_servers": enumeration.mcp_servers if enumeration else 0,
        },
        "findings": findings,
        "voided": voided,
        "messages": messages,
    }
