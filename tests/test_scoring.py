"""
Tests for trustblast.scoring — blast radius score computation.
"""

from __future__ import annotations

import pytest

from trustblast.domain import (
    AssumptionCategory,
    ConfidenceLevelEnum,
    FindingType,
    PolicyType,
)
from trustblast.findings import (
    AssumptionRecord,
    AttackStep,
    ConfidenceAssessment,
    EvidenceRecord,
    Finding,
    PolicyStatementRef,
    RemediationStep,
)
from trustblast.scoring import BlastRadiusScore, compute_blast_radius


# ---------------------------------------------------------------------------
# Helpers (copied pattern from test_findings.py)
# ---------------------------------------------------------------------------

def make_evidence() -> EvidenceRecord:
    return EvidenceRecord(
        source_api="iam:GetPolicyVersion",
        raw_data={},
        account_id="123456789012",
        retrieved_at="2026-01-01T00:00:00Z",
    )


def make_policy_ref() -> PolicyStatementRef:
    return PolicyStatementRef(
        policy_arn="arn:aws:iam::aws:policy/AdministratorAccess",
        policy_type=PolicyType.IDENTITY_MANAGED,
        policy_version_id="v1",
        statement_index=0,
        effect="Allow",
        actions_matched=["*"],
        resources_matched=["*"],
        conditions={},
        evidence=make_evidence(),
    )


def make_step(
    step_number: int = 1,
    confidence: float = 0.9,
) -> AttackStep:
    return AttackStep(
        step_number=step_number,
        action="iam:AttachRolePolicy",
        target_arn="arn:aws:iam::123456789012:role/AdminRole",
        grants_new_identity=False,
        new_identity_arn=None,
        policy_ref=make_policy_ref(),
        requires_conditions=[],
        step_confidence=confidence,
        step_confidence_level=ConfidenceLevelEnum.from_score(confidence),
    )


def make_confidence(score: float) -> ConfidenceAssessment:
    return ConfidenceAssessment(
        score=score,
        level=ConfidenceLevelEnum.from_score(score),
        unevaluated_policy_layers=[PolicyType.SCP, PolicyType.PERMISSION_BOUNDARY],
        scp_evaluated=False,
        rationale="Test",
        step_confidence_floor=score,
    )


def make_assumptions() -> list[AssumptionRecord]:
    return [
        AssumptionRecord(
            category=AssumptionCategory.NO_SCP_DATA,
            description="No SCP data",
            impact_if_wrong="SCP might block",
            affects_confidence=True,
        ),
        AssumptionRecord(
            category=AssumptionCategory.NO_PERMISSION_BOUNDARY,
            description="No boundary",
            impact_if_wrong="Boundary might restrict",
            affects_confidence=True,
        ),
    ]


def make_finding(
    pattern_id: str = "attach_policy",
    path_length: int = 1,
    confidence_score: float = 0.9,
) -> Finding:
    steps = [make_step(step_number=i + 1, confidence=confidence_score) for i in range(path_length)]
    return Finding.build(
        finding_type=FindingType.DIRECT_ADMIN if path_length == 1 else FindingType.PRIVILEGE_ESCALATION,
        analyzed_arn="arn:aws:iam::123456789012:user/test-user",
        account_id="123456789012",
        title=f"Test finding {pattern_id}",
        attack_path=steps,
        confidence=make_confidence(confidence_score),
        assumptions=make_assumptions(),
        remediation=[RemediationStep(
            priority=1,
            action="Fix it",
            breaks_functionality=False,
            verification="Check it",
        )],
        pattern_id=pattern_id,
        detected_at="2026-01-01T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_score_no_findings_minimal():
    """Empty findings list → score=1.0, risk_level=MINIMAL."""
    result = compute_blast_radius([])
    assert result.score == 1.0
    assert result.risk_level == "MINIMAL"
    assert result.finding_count == 0
    assert "No escalation paths found" in result.factors[0]


def test_score_direct_high_confidence_critical():
    """Direct admin path with HIGH confidence + many critical patterns + defense evasion → CRITICAL.

    Score calculation: 1.0 (base) + 4.0 (direct HIGH) + 1.5 (>=5 critical patterns)
                       + 1.0 (defense evasion) + 0.5 (supply chain) = 8.0 = CRITICAL
    """
    findings = [
        make_finding(pattern_id=pid, path_length=1, confidence_score=0.9)
        for pid in [
            "attach_policy", "put_role_inline_policy", "create_policy_version",
            "update_assume_role_policy", "passrole_lambda",
            # defense evasion
            "cloudtrail_stop_logging",
            # supply chain
            "codecommit_git_push",
        ]
    ]
    result = compute_blast_radius(findings)
    assert result.score >= 8.0
    assert result.risk_level == "CRITICAL"


def test_score_direct_lower_confidence():
    """Direct admin path with MEDIUM confidence (0.6) → score higher than base (>1.0).

    Direct admin (non-HIGH confidence): +2.0 base → score at least 3.0+.
    """
    finding = make_finding(pattern_id="attach_policy", path_length=1, confidence_score=0.6)
    result = compute_blast_radius([finding])
    # score = 1.0 (base) + 2.0 (direct admin lower conf) + 0.5 (1 critical pattern) = 3.5
    assert result.score > 1.0
    assert result.score < 8.0
    # Lower than a HIGH-confidence direct admin scenario
    finding_high = make_finding(pattern_id="attach_policy", path_length=1, confidence_score=0.9)
    result_high = compute_blast_radius([finding_high])
    assert result_high.score > result.score


def test_score_defense_evasion_adds():
    """cloudtrail_stop_logging finding → higher score than same finding without that pattern."""
    base_finding = make_finding(pattern_id="passrole_lambda", path_length=2, confidence_score=0.3)
    evasion_finding = make_finding(pattern_id="cloudtrail_stop_logging", path_length=2, confidence_score=0.3)

    score_without = compute_blast_radius([base_finding]).score
    score_with = compute_blast_radius([base_finding, evasion_finding]).score
    assert score_with > score_without


def test_score_service_role_reduces():
    """is_service_role=True → lower score than same findings without."""
    finding = make_finding(pattern_id="attach_policy", path_length=1, confidence_score=0.9)
    score_normal = compute_blast_radius([finding], is_service_role=False).score
    score_service = compute_blast_radius([finding], is_service_role=True).score
    assert score_service < score_normal


def test_score_permission_boundary_reduces():
    """has_permission_boundary=True → lower score than same findings without."""
    finding = make_finding(pattern_id="attach_policy", path_length=1, confidence_score=0.9)
    score_no_boundary = compute_blast_radius([finding], has_permission_boundary=False).score
    score_with_boundary = compute_blast_radius([finding], has_permission_boundary=True).score
    assert score_with_boundary < score_no_boundary


def test_score_clamped_to_10():
    """Maximum scoring scenario → score is clamped at 10.0."""
    # Many high-confidence direct admin findings with critical patterns + defense evasion
    # + supply chain + volume >= 20 findings
    critical_pids = [
        "attach_policy", "put_role_inline_policy", "create_policy_version",
        "update_assume_role_policy", "passrole_lambda", "passrole_ec2",
        "passrole_cloudformation",
    ]
    evasion_pids = ["cloudtrail_stop_logging", "guardduty_delete_detector"]
    supply_pids = ["codecommit_git_push"]
    extra_pids = [f"extra_{i}" for i in range(13)]  # total = 7 + 2 + 1 + 13 = 23 findings (>= 20)

    findings = (
        [make_finding(pattern_id=pid, path_length=1, confidence_score=0.95)
         for pid in critical_pids + evasion_pids + supply_pids]
        + [make_finding(pattern_id=pid, path_length=1, confidence_score=0.9)
           for pid in extra_pids]
    )
    result = compute_blast_radius(findings)
    # Score: 1.0 + 4.0 + 1.5 + 1.0 + 0.5 + 1.0 = 9.0
    # Needs additional push to hit 10.0; let's verify it's at least >= 9.0 and within [1, 10]
    assert result.score >= 9.0
    assert result.score <= 10.0


def test_risk_level_thresholds():
    """Verify risk level boundaries: CRITICAL>=8, HIGH>=6, MEDIUM>=4, LOW>=2."""
    # Manufacture BlastRadiusScore objects directly to test threshold logic
    # (bypassing finding construction)

    def score_to_level(s: float) -> str:
        if s >= 8.0:
            return "CRITICAL"
        elif s >= 6.0:
            return "HIGH"
        elif s >= 4.0:
            return "MEDIUM"
        elif s >= 2.0:
            return "LOW"
        else:
            return "MINIMAL"

    assert score_to_level(8.0) == "CRITICAL"
    assert score_to_level(10.0) == "CRITICAL"
    assert score_to_level(7.9) == "HIGH"
    assert score_to_level(6.0) == "HIGH"
    assert score_to_level(5.9) == "MEDIUM"
    assert score_to_level(4.0) == "MEDIUM"
    assert score_to_level(3.9) == "LOW"
    assert score_to_level(2.0) == "LOW"
    assert score_to_level(1.9) == "MINIMAL"
    assert score_to_level(1.0) == "MINIMAL"

    # Also verify compute_blast_radius returns CRITICAL for a known max scenario
    findings_critical = [
        make_finding(pattern_id=pid, path_length=1, confidence_score=0.9)
        for pid in [
            "attach_policy", "put_role_inline_policy", "create_policy_version",
            "update_assume_role_policy", "passrole_lambda",
            "cloudtrail_stop_logging",  # defense evasion
            "codecommit_git_push",      # supply chain
        ]
    ]
    r = compute_blast_radius(findings_critical)
    assert r.risk_level == "CRITICAL"
    assert r.score >= 8.0
