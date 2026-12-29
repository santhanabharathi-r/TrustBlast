"""
Tests for trustblast.diff — compute_diff engine.
Uses inline JSON fixture dicts written to tmp_path — no AWS calls.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from trustblast.diff import compute_diff

# ---------------------------------------------------------------------------
# Helpers to build minimal valid scan JSON
# ---------------------------------------------------------------------------

def _make_single_scan(
    arn: str = "arn:aws:iam::123456789012:role/TestRole",
    findings: list[dict] | None = None,
    blast_radius_score: float = 0.0,
    blast_radius_level: str = "",
    scan_started_at: str = "2024-01-01T00:00:00Z",
) -> dict:
    """Minimal FindingSet JSON (from trustblast analyze --output json)."""
    return {
        "run_id": "test-run-id",
        "account_id": "123456789012",
        "analyzed_arn": arn,
        "scan_started_at": scan_started_at,
        "scan_completed_at": scan_started_at,
        "findings": findings or [],
        "total_findings": len(findings or []),
        "has_high_confidence": False,
        "blast_radius_score": blast_radius_score,
        "blast_radius_level": blast_radius_level,
    }


def _make_finding(
    finding_id: str = "abc123",
    pattern_id: str = "PRIVESC_ROLE_ATTACH",
    confidence_score: float = 0.75,
    confidence_level: str = "HIGH",
    title: str = "Role attachment privilege escalation",
    finding_type: str = "PRIVILEGE_ESCALATION",
) -> dict:
    """Minimal Finding JSON."""
    return {
        "finding_id": finding_id,
        "pattern_id": pattern_id,
        "confidence": {
            "score": confidence_score,
            "level": confidence_level,
            "step_confidence_floor": confidence_score,
            "unevaluated_policy_layers": [],
        },
        "title": title,
        "finding_type": finding_type,
        "attack_path": [],
        "assumptions": [],
        "remediation": [],
        "path_length": 2,
    }


def _make_account_scan(
    results: list[dict] | None = None,
    scan_started_at: str = "2024-01-01T00:00:00Z",
) -> dict:
    """Minimal AccountScanResult JSON (from trustblast scan-account --output json)."""
    return {
        "run_id": "test-account-run-id",
        "account_id": "123456789012",
        "scan_started_at": scan_started_at,
        "scan_completed_at": scan_started_at,
        "total_identities_analyzed": len(results or []),
        "identities_with_findings": sum(1 for r in (results or []) if r.get("findings")),
        "scan_complete": True,
        "pattern_file_version": "1.0",
        "incomplete_apis": [],
        "results": results or [],
    }


def _make_identity_result(
    arn: str = "arn:aws:iam::123456789012:role/MyRole",
    name: str = "MyRole",
    findings: list[dict] | None = None,
    blast_radius_score: float = 0.0,
    blast_radius_level: str = "",
) -> dict:
    """Minimal identity result within an AccountScanResult."""
    return {
        "arn": arn,
        "name": name,
        "node_type": "role",
        "finding_count": len(findings or []),
        "highest_confidence": max((f["confidence"]["score"] for f in (findings or [])), default=0.0),
        "blast_radius_score": blast_radius_score,
        "blast_radius_level": blast_radius_level,
        "findings": findings or [],
    }


def _write_json(tmp_path: Path, name: str, data: dict) -> Path:
    p = tmp_path / name
    p.write_text(json.dumps(data))
    return p


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_diff_no_changes(tmp_path):
    """Identical baseline and current → no new/remediated findings."""
    f1 = _make_finding(finding_id="id-001")
    scan = _make_single_scan(findings=[f1])
    b = _write_json(tmp_path, "baseline.json", scan)
    c = _write_json(tmp_path, "current.json", scan)

    diff = compute_diff(b, c)

    assert diff.scan_type == "single"
    assert diff.new_findings == []
    assert diff.remediated_findings == []
    assert diff.has_regressions is False


def test_diff_new_finding(tmp_path):
    """Current has one more finding → appears in new_findings."""
    f1 = _make_finding(finding_id="id-001", pattern_id="PAT_A", confidence_score=0.60, confidence_level="HIGH")
    f2 = _make_finding(finding_id="id-002", pattern_id="PAT_B", confidence_score=0.30, confidence_level="MEDIUM")

    baseline = _make_single_scan(findings=[f1])
    current = _make_single_scan(findings=[f1, f2])

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert len(diff.new_findings) == 1
    assert diff.new_findings[0].finding_id == "id-002"
    assert diff.new_findings[0].pattern_id == "PAT_B"
    assert diff.has_regressions is True
    assert diff.remediated_findings == []


def test_diff_remediated_finding(tmp_path):
    """Baseline has a finding not present in current → appears in remediated_findings."""
    f1 = _make_finding(finding_id="id-001")
    f2 = _make_finding(finding_id="id-002", pattern_id="PAT_GONE")

    baseline = _make_single_scan(findings=[f1, f2])
    current = _make_single_scan(findings=[f1])

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert len(diff.remediated_findings) == 1
    assert diff.remediated_findings[0].finding_id == "id-002"
    assert diff.new_findings == []
    assert diff.has_regressions is False


def test_diff_score_change(tmp_path):
    """blast_radius_score changed by >= 0.1 → appears in score_changes."""
    arn = "arn:aws:iam::123456789012:role/TestRole"
    baseline = _make_single_scan(arn=arn, blast_radius_score=2.0, blast_radius_level="LOW")
    current = _make_single_scan(arn=arn, blast_radius_score=5.5, blast_radius_level="HIGH")

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert len(diff.score_changes) == 1
    sc = diff.score_changes[0]
    assert sc.arn == arn
    assert sc.before_score == 2.0
    assert sc.after_score == 5.5
    assert sc.delta == pytest.approx(3.5, abs=0.01)


def test_diff_no_score_change_below_threshold(tmp_path):
    """Score changes by 0.05 → NOT in score_changes (threshold is 0.1)."""
    arn = "arn:aws:iam::123456789012:role/TestRole"
    baseline = _make_single_scan(arn=arn, blast_radius_score=3.0, blast_radius_level="MEDIUM")
    current = _make_single_scan(arn=arn, blast_radius_score=3.05, blast_radius_level="MEDIUM")

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert diff.score_changes == []


def test_diff_new_identity_account_scan(tmp_path):
    """Account scan: new identity with findings → new_identities."""
    arn_a = "arn:aws:iam::123456789012:role/RoleA"
    arn_b = "arn:aws:iam::123456789012:role/RoleB"
    f_a = _make_finding(finding_id="id-a", pattern_id="PAT_A")
    f_b = _make_finding(finding_id="id-b", pattern_id="PAT_B")

    id_a = _make_identity_result(arn=arn_a, name="RoleA", findings=[f_a])
    id_b = _make_identity_result(arn=arn_b, name="RoleB", findings=[f_b])

    baseline = _make_account_scan(results=[id_a])
    current = _make_account_scan(results=[id_a, id_b])

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert arn_b in diff.new_identities
    assert arn_a not in diff.new_identities
    assert diff.cleared_identities == []


def test_diff_cleared_identity_account_scan(tmp_path):
    """Account scan: identity has no more findings → cleared_identities."""
    arn_a = "arn:aws:iam::123456789012:role/RoleA"
    arn_b = "arn:aws:iam::123456789012:role/RoleB"
    f_a = _make_finding(finding_id="id-a")
    f_b = _make_finding(finding_id="id-b")

    id_a = _make_identity_result(arn=arn_a, name="RoleA", findings=[f_a])
    id_b_with = _make_identity_result(arn=arn_b, name="RoleB", findings=[f_b])
    id_b_clean = _make_identity_result(arn=arn_b, name="RoleB", findings=[])

    baseline = _make_account_scan(results=[id_a, id_b_with])
    current = _make_account_scan(results=[id_a, id_b_clean])

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert arn_b in diff.cleared_identities
    assert arn_a not in diff.cleared_identities
    assert diff.new_identities == []


def test_diff_type_mismatch_raises(tmp_path):
    """Single vs account type → ValueError."""
    single = _make_single_scan()
    account = _make_account_scan()

    b = _write_json(tmp_path, "single.json", single)
    c = _write_json(tmp_path, "account.json", account)

    with pytest.raises(ValueError, match="Scan type mismatch"):
        compute_diff(b, c)


def test_diff_has_regressions_property(tmp_path):
    """New findings → has_regressions=True."""
    f1 = _make_finding(finding_id="id-new")
    baseline = _make_single_scan(findings=[])
    current = _make_single_scan(findings=[f1])

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert diff.has_regressions is True
    assert len(diff.new_findings) == 1


def test_diff_severity_summary(tmp_path):
    """severity_summary is the highest pattern severity among new findings (not the confidence)."""
    # attach_policy is a HIGH-severity pattern; the confidence band plays no part
    f1 = _make_finding(finding_id="id-high", pattern_id="cloudwatch_delete_alarms",
                       confidence_score=0.65, confidence_level="HIGH")
    baseline = _make_single_scan(findings=[])
    current = _make_single_scan(findings=[f1])

    b = _write_json(tmp_path, "baseline.json", baseline)
    c = _write_json(tmp_path, "current.json", current)

    diff = compute_diff(b, c)

    assert diff.severity_summary == "HIGH"
    assert diff.max_new_confidence == pytest.approx(0.65)


# ---- severity is the pattern's, not the confidence's ------------------------------------

def _scan(path, findings):
    import json
    path.write_text(json.dumps({
        "analyzed_arn": "arn:aws:iam::123456789012:role/R", "findings": findings,
        "blast_radius_score": 1.0, "blast_radius_level": "LOW"}))
    return str(path)


def _f(fid, pattern, score):
    return {"finding_id": fid, "pattern_id": pattern, "title": "t", "finding_type": "privilege_escalation",
            "confidence": {"score": score, "level": "LOW" if score < 0.5 else "HIGH"}}


def test_diff_severity_comes_from_the_pattern_not_the_confidence(tmp_path):
    from trustblast.diff import compute_diff
    base = _scan(tmp_path / "a.json", [])
    cur = _scan(tmp_path / "b.json", [_f("1" * 64, "passrole_lambda", 0.1)])   # CRITICAL pattern, low confidence
    d = compute_diff(base, cur)
    assert d.new_findings[0].severity == "CRITICAL" and d.severity_summary == "CRITICAL"


def test_diff_min_severity_filters_by_pattern_severity(tmp_path):
    from trustblast.diff import compute_diff
    base = _scan(tmp_path / "a.json", [])
    cur = _scan(tmp_path / "b.json", [
        _f("1" * 64, "passrole_lambda", 0.9),        # CRITICAL
        _f("2" * 64, "cloudwatch_delete_alarms", 0.9)])   # lower severity, same confidence
    d = compute_diff(base, cur)
    kept = d.at_or_above("critical")
    assert [f.pattern_id for f in kept.new_findings] == ["passrole_lambda"]
    assert d.at_or_above(None) is d and len(d.at_or_above("low").new_findings) == 2


def test_diff_cli_min_severity_applies_to_json_and_exit_code(tmp_path):
    import json

    from click.testing import CliRunner

    from trustblast.cli import main
    base = _scan(tmp_path / "a.json", [])
    cur = _scan(tmp_path / "b.json", [_f("2" * 64, "cloudwatch_delete_alarms", 0.9)])
    res = CliRunner().invoke(main, ["diff", base, cur, "--output", "json", "--min-severity", "critical",
                                    "--fail-on-new"])
    body = json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])
    assert body["summary"]["new_findings"] == 0 and res.exit_code == 0     # filtered out, so no failure
    res = CliRunner().invoke(main, ["diff", base, cur, "--output", "json", "--fail-on-new"])
    assert res.exit_code == 1
