"""
Tests for trustblast.report — HTML report generator.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

import pytest

from trustblast.report import generate_html_report


# ---------------------------------------------------------------------------
# Minimal test data helpers
# ---------------------------------------------------------------------------

def _finding_set_dict(
    analyzed_arn: str = "arn:aws:iam::111111111111:role/test-deploy",
    account_id: str = "111111111111",
    findings: int = 2,
    blast_radius_score: float = 7.5,
    blast_radius_level: str = "HIGH",
) -> dict:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    flist = []
    for i in range(findings):
        flist.append({
            "finding_id": f"aabbccdd{i:04x}" * 4,
            "analyzed_arn": analyzed_arn,
            "pattern_id": f"attach_policy_{i}",
            "title": f"test-deploy -> AdministratorAccess via 1-hop path (pattern: attach_policy_{i})",
            "confidence": {"score": 0.85, "level": "HIGH"},
            "path_length": 1,
            "finding_type": "PRIVILEGE_ESCALATION",
            "narrative": "An attacker with access to test-deploy can escalate to admin.",
            "detected_at": ts,
        })
    return {
        "run_id": "test-run-001",
        "account_id": account_id,
        "analyzed_arn": analyzed_arn,
        "scan_started_at": ts,
        "scan_completed_at": ts,
        "findings": flist,
        "total_findings": findings,
        "suppressed_findings_count": 0,
        "blast_radius_score": blast_radius_score,
        "blast_radius_level": blast_radius_level,
        "pattern_file_version": "v1.0-test",
        "scan_complete": True,
        "identity_metadata": {
            "node_type": "role",
            "name": "test-deploy",
            "is_admin": False,
            "is_service_role": False,
        },
    }


def _account_scan_dict(
    account_id: str = "222222222222",
    total_identities: int = 8,
    identities_with_findings: int = 2,
) -> dict:
    ts = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    results = []
    for i in range(identities_with_findings):
        arn = f"arn:aws:iam::{account_id}:role/role-{i}"
        results.append({
            "arn": arn,
            "name": f"role-{i}",
            "node_type": "role",
            "finding_count": 1,
            "highest_confidence": 0.8,
            "blast_radius_score": 7.0 + i,
            "blast_radius_level": "HIGH",
            "findings": [
                {
                    "finding_id": f"00ff{i:04x}" * 4,
                    "pattern_id": "passrole_lambda",
                    "title": f"role-{i} -> AdministratorAccess via passrole_lambda",
                    "confidence": {"score": 0.8, "level": "HIGH"},
                    "path_length": 2,
                    "finding_type": "PRIVILEGE_ESCALATION",
                    "narrative": "An attacker can escalate via PassRole.",
                    "detected_at": ts,
                    "analyzed_arn": arn,
                }
            ],
        })
    return {
        "run_id": "acct-run-001",
        "account_id": account_id,
        "scan_started_at": ts,
        "scan_completed_at": ts,
        "total_identities_analyzed": total_identities,
        "identities_with_findings": identities_with_findings,
        "results": results,
        "incomplete_apis": [],
        "scan_complete": True,
        "pattern_file_version": "v1.0-test",
    }


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_generate_html_from_finding_set(tmp_path: Path) -> None:
    """Generating from a FindingSet dict produces a valid HTML file with key content."""
    out = tmp_path / "report.html"
    data = _finding_set_dict(findings=2)

    generate_html_report(data, str(out))

    assert out.exists()
    content = out.read_text(encoding="utf-8")

    assert "trustblast" in content
    assert "111111111111" in content           # account ID in header
    assert "test-deploy" in content            # identity name
    assert "Executive Summary" in content
    assert "attach_policy" in content          # pattern name


def test_generate_html_from_account_scan(tmp_path: Path) -> None:
    """Generating from an AccountScanResult dict produces a report with identity table."""
    out = tmp_path / "acct_report.html"
    data = _account_scan_dict(total_identities=8, identities_with_findings=2)

    generate_html_report(data, str(out))

    assert out.exists()
    content = out.read_text(encoding="utf-8")

    assert "trustblast" in content
    assert "222222222222" in content           # account ID
    assert "role-0" in content                 # identity name from results
    assert "Risk Heatmap" in content
    assert "passrole_lambda" in content


def test_report_contains_no_hardcoded_real_data(tmp_path: Path) -> None:
    """
    The report should contain no real internal account IDs, email addresses,
    or role names from the stepchange organization.
    """
    out = tmp_path / "clean_report.html"
    data = _finding_set_dict()

    generate_html_report(data, str(out))
    content = out.read_text(encoding="utf-8")

    # Real stepchange identifiers must NOT appear
    assert "stepchange" not in content.lower()
    assert "santhana" not in content.lower()
    # The account ID used in the test data is synthetic
    assert "111111111111" in content  # proves we rendered the test data, not hardcoded data


def test_report_is_valid_html_structure(tmp_path: Path) -> None:
    """Output must start with <!DOCTYPE html> and end with </html>."""
    out = tmp_path / "struct.html"
    data = _finding_set_dict()

    generate_html_report(data, str(out))
    content = out.read_text(encoding="utf-8").strip()

    assert content.startswith("<!DOCTYPE html>")
    assert content.endswith("</html>")
    assert "<head>" in content
    assert "</head>" in content
    assert "<body>" in content
    assert "</body>" in content
    assert "<style>" in content  # inline CSS present


def test_report_handles_empty_findings(tmp_path: Path) -> None:
    """When there are 0 findings, the report shows a 'no escalation paths' message."""
    out = tmp_path / "empty.html"
    data = _finding_set_dict(findings=0, blast_radius_score=0.0, blast_radius_level="MINIMAL")

    generate_html_report(data, str(out))
    content = out.read_text(encoding="utf-8")

    assert "No escalation paths found" in content or "no escalation paths" in content.lower()
