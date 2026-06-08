"""
Comprehensive tests for trustblast.findings module.
Tests cover all model invariants, validators, and the FindingSet envelope.
"""

from __future__ import annotations

import json
import pytest
from pydantic import ValidationError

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
    FindingSet,
    PolicyStatementRef,
    RemediationStep,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_evidence() -> EvidenceRecord:
    return EvidenceRecord(
        source_api="iam:GetPolicyVersion",
        raw_data={"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
        account_id="123456789012",
        retrieved_at="2026-01-01T00:00:00Z",
    )


def make_policy_ref(policy_arn: str = "arn:aws:iam::aws:policy/AdministratorAccess") -> PolicyStatementRef:
    return PolicyStatementRef(
        policy_arn=policy_arn,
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
    action: str = "iam:AttachRolePolicy",
    target_arn: str = "arn:aws:iam::123456789012:role/TargetRole",
    confidence: float = 0.9,
    grants_new_identity: bool = False,
    new_identity_arn: str | None = None,
) -> AttackStep:
    return AttackStep(
        step_number=step_number,
        action=action,
        target_arn=target_arn,
        grants_new_identity=grants_new_identity,
        new_identity_arn=new_identity_arn,
        policy_ref=make_policy_ref(),
        requires_conditions=[],
        step_confidence=confidence,
        step_confidence_level=ConfidenceLevelEnum.from_score(confidence),
    )


def make_confidence(score: float = 0.9, floor: float | None = None) -> ConfidenceAssessment:
    if floor is None:
        floor = score
    return ConfidenceAssessment(
        score=score,
        level=ConfidenceLevelEnum.from_score(score),
        unevaluated_policy_layers=[PolicyType.SCP, PolicyType.PERMISSION_BOUNDARY],
        scp_evaluated=False,
        rationale="Test rationale",
        step_confidence_floor=floor,
    )


def make_assumptions() -> list[AssumptionRecord]:
    return [
        AssumptionRecord(
            category=AssumptionCategory.NO_SCP_DATA,
            description="No SCP data available",
            impact_if_wrong="SCP might block this path",
            affects_confidence=True,
        ),
        AssumptionRecord(
            category=AssumptionCategory.NO_PERMISSION_BOUNDARY,
            description="No permission boundary evaluated",
            impact_if_wrong="Permission boundary might restrict actions",
            affects_confidence=True,
        ),
    ]


def make_remediation() -> list[RemediationStep]:
    return [
        RemediationStep(
            priority=1,
            action="Remove AdministratorAccess policy",
            breaks_functionality=True,
            verification="Run iam:SimulatePrincipalPolicy and confirm deny",
        )
    ]


def make_finding(
    analyzed_arn: str = "arn:aws:iam::123456789012:user/test-user",
    finding_type: FindingType = FindingType.DIRECT_ADMIN,
    steps: list[AttackStep] | None = None,
    score: float = 0.9,
) -> Finding:
    if steps is None:
        steps = [make_step()]
    confidence = make_confidence(score=score, floor=min(s.step_confidence for s in steps))
    return Finding.build(
        finding_type=finding_type,
        analyzed_arn=analyzed_arn,
        account_id="123456789012",
        title="Test finding",
        attack_path=steps,
        confidence=confidence,
        assumptions=make_assumptions(),
        remediation=make_remediation(),
        pattern_id="test_pattern",
        detected_at="2026-01-01T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# EvidenceRecord tests
# ---------------------------------------------------------------------------

def test_evidence_record_frozen():
    ev = make_evidence()
    with pytest.raises((AttributeError, ValidationError, TypeError)):
        ev.account_id = "999999999999"  # type: ignore[misc]


def test_evidence_record_construction():
    ev = make_evidence()
    assert ev.source_api == "iam:GetPolicyVersion"
    assert ev.account_id == "123456789012"
    assert ev.retrieved_at == "2026-01-01T00:00:00Z"


def test_evidence_record_raw_data_preserved():
    raw = {"key": "value", "nested": {"a": 1}}
    ev = EvidenceRecord(
        source_api="iam:GetPolicy",
        raw_data=raw,
        account_id="123456789012",
        retrieved_at="2026-01-01T00:00:00Z",
    )
    assert ev.raw_data == raw


# ---------------------------------------------------------------------------
# PolicyStatementRef tests
# ---------------------------------------------------------------------------

def test_policy_statement_ref_construction():
    ref = make_policy_ref()
    assert ref.policy_type == PolicyType.IDENTITY_MANAGED
    assert ref.effect == "Allow"
    assert ref.statement_index == 0


def test_policy_statement_ref_inline_arn():
    ref = make_policy_ref("inline:arn:aws:iam::123456789012:role/MyRole/MyPolicy")
    assert ref.policy_arn.startswith("inline:")


def test_policy_statement_ref_frozen():
    ref = make_policy_ref()
    with pytest.raises((AttributeError, TypeError, ValidationError)):
        ref.effect = "Deny"  # type: ignore[misc]


# ---------------------------------------------------------------------------
# AttackStep tests
# ---------------------------------------------------------------------------

def test_attack_step_level_derived_from_score():
    step = make_step(confidence=0.9)
    assert step.step_confidence_level == ConfidenceLevelEnum.HIGH


def test_attack_step_level_medium():
    step = make_step(confidence=0.6)
    assert step.step_confidence_level == ConfidenceLevelEnum.MEDIUM


def test_attack_step_level_low():
    step = make_step(confidence=0.3)
    assert step.step_confidence_level == ConfidenceLevelEnum.LOW


def test_attack_step_level_theoretical():
    step = make_step(confidence=0.1)
    assert step.step_confidence_level == ConfidenceLevelEnum.THEORETICAL


def test_attack_step_level_boundary_high():
    step = make_step(confidence=0.85)
    assert step.step_confidence_level == ConfidenceLevelEnum.HIGH


def test_attack_step_inconsistent_level_raises():
    with pytest.raises(ValidationError):
        AttackStep(
            step_number=1,
            action="iam:AttachRolePolicy",
            target_arn="arn:aws:iam::123456789012:role/TargetRole",
            grants_new_identity=False,
            policy_ref=make_policy_ref(),
            requires_conditions=[],
            step_confidence=0.9,
            step_confidence_level=ConfidenceLevelEnum.LOW,  # Should be HIGH for 0.9
        )


def test_attack_step_grants_new_identity_requires_arn():
    with pytest.raises(ValidationError, match="new_identity_arn required"):
        AttackStep(
            step_number=1,
            action="sts:AssumeRole",
            target_arn="arn:aws:iam::123456789012:role/AdminRole",
            grants_new_identity=True,
            new_identity_arn=None,
            policy_ref=make_policy_ref(),
            requires_conditions=[],
            step_confidence=0.9,
            step_confidence_level=ConfidenceLevelEnum.HIGH,
        )


def test_attack_step_no_new_identity_with_arn_raises():
    with pytest.raises(ValidationError, match="must be None"):
        AttackStep(
            step_number=1,
            action="iam:AttachRolePolicy",
            target_arn="arn:aws:iam::123456789012:role/TargetRole",
            grants_new_identity=False,
            new_identity_arn="arn:aws:iam::123456789012:role/AdminRole",
            policy_ref=make_policy_ref(),
            requires_conditions=[],
            step_confidence=0.9,
            step_confidence_level=ConfidenceLevelEnum.HIGH,
        )


def test_attack_step_with_new_identity():
    step = make_step(
        action="sts:AssumeRole",
        target_arn="arn:aws:iam::123456789012:role/AdminRole",
        grants_new_identity=True,
        new_identity_arn="arn:aws:iam::123456789012:role/AdminRole",
    )
    assert step.grants_new_identity is True
    assert step.new_identity_arn == "arn:aws:iam::123456789012:role/AdminRole"


# ---------------------------------------------------------------------------
# ConfidenceAssessment tests
# ---------------------------------------------------------------------------

def test_confidence_level_high():
    ca = make_confidence(score=0.9)
    assert ca.level == ConfidenceLevelEnum.HIGH


def test_confidence_level_medium():
    ca = make_confidence(score=0.6)
    assert ca.level == ConfidenceLevelEnum.MEDIUM


def test_confidence_level_low():
    ca = make_confidence(score=0.3)
    assert ca.level == ConfidenceLevelEnum.LOW


def test_confidence_level_theoretical():
    ca = make_confidence(score=0.1)
    assert ca.level == ConfidenceLevelEnum.THEORETICAL


def test_confidence_inconsistent_level_raises():
    with pytest.raises(ValidationError, match="inconsistent"):
        ConfidenceAssessment(
            score=0.9,
            level=ConfidenceLevelEnum.LOW,  # wrong for 0.9
            unevaluated_policy_layers=[],
            scp_evaluated=True,
            rationale="test",
            step_confidence_floor=0.9,
        )


def test_confidence_score_exceeds_floor_raises():
    with pytest.raises(ValidationError, match="cannot exceed"):
        ConfidenceAssessment(
            score=0.9,
            level=ConfidenceLevelEnum.HIGH,
            unevaluated_policy_layers=[],
            scp_evaluated=True,
            rationale="test",
            step_confidence_floor=0.8,  # score > floor
        )


def test_confidence_score_equals_floor_ok():
    ca = ConfidenceAssessment(
        score=0.8,
        level=ConfidenceLevelEnum.MEDIUM,
        unevaluated_policy_layers=[],
        scp_evaluated=True,
        rationale="test",
        step_confidence_floor=0.8,
    )
    assert ca.score == 0.8


# ---------------------------------------------------------------------------
# Finding tests
# ---------------------------------------------------------------------------

def test_finding_id_deterministic():
    f1 = make_finding()
    f2 = make_finding()
    assert f1.finding_id == f2.finding_id


def test_finding_id_different_paths():
    f1 = make_finding(steps=[make_step(action="iam:AttachRolePolicy")])
    f2 = make_finding(steps=[make_step(action="iam:CreatePolicyVersion")])
    assert f1.finding_id != f2.finding_id


def test_finding_id_different_arns():
    f1 = make_finding(analyzed_arn="arn:aws:iam::123456789012:user/user-a")
    f2 = make_finding(analyzed_arn="arn:aws:iam::123456789012:user/user-b")
    assert f1.finding_id != f2.finding_id


def test_finding_path_length_matches():
    steps = [make_step(1), make_step(2), make_step(3)]
    f = make_finding(steps=steps, score=0.5)
    assert f.path_length == 3


def test_finding_path_length_mismatch_raises():
    steps = [make_step()]
    confidence = make_confidence(score=0.9, floor=0.9)
    fid = Finding._compute_id("arn:aws:iam::123456789012:user/x", FindingType.DIRECT_ADMIN, steps)
    with pytest.raises(ValidationError, match="path_length"):
        Finding(
            finding_id=fid,
            finding_type=FindingType.DIRECT_ADMIN,
            analyzed_arn="arn:aws:iam::123456789012:user/x",
            account_id="123456789012",
            title="Test",
            path_length=99,  # wrong
            attack_path=steps,
            confidence=confidence,
            assumptions=make_assumptions(),
            remediation=make_remediation(),
            pattern_id="test",
            detected_at="2026-01-01T00:00:00Z",
        )


def test_finding_confidence_exceeds_step_raises():
    step = make_step(confidence=0.5)
    confidence = make_confidence(score=0.9, floor=0.9)  # score > step confidence
    with pytest.raises(ValidationError, match="exceeds"):
        Finding.build(
            finding_type=FindingType.DIRECT_ADMIN,
            analyzed_arn="arn:aws:iam::123456789012:user/x",
            account_id="123456789012",
            title="Test",
            attack_path=[step],
            confidence=confidence,
            assumptions=make_assumptions(),
            remediation=make_remediation(),
            pattern_id="test",
            detected_at="2026-01-01T00:00:00Z",
        )


def test_finding_scp_unevaluated_requires_assumption():
    step = make_step()
    confidence = ConfidenceAssessment(
        score=0.9,
        level=ConfidenceLevelEnum.HIGH,
        unevaluated_policy_layers=[PolicyType.SCP],  # SCP unevaluated
        scp_evaluated=False,
        rationale="test",
        step_confidence_floor=0.9,
    )
    # No NO_SCP_DATA assumption → should raise
    with pytest.raises(ValidationError, match="unevaluated"):
        Finding.build(
            finding_type=FindingType.DIRECT_ADMIN,
            analyzed_arn="arn:aws:iam::123456789012:user/x",
            account_id="123456789012",
            title="Test",
            attack_path=[step],
            confidence=confidence,
            assumptions=[],  # no assumptions
            remediation=make_remediation(),
            pattern_id="test",
            detected_at="2026-01-01T00:00:00Z",
        )


def test_finding_serializes_to_json_and_back():
    f = make_finding()
    data = json.loads(f.model_dump_json())
    f2 = Finding.model_validate(data)
    assert f.finding_id == f2.finding_id
    assert f.finding_type == f2.finding_type
    assert f.analyzed_arn == f2.analyzed_arn


def test_finding_build_convenience():
    f = make_finding()
    assert f.finding_id
    assert len(f.finding_id) == 64  # SHA-256 hex
    assert f.path_length == len(f.attack_path)


# ---------------------------------------------------------------------------
# FindingSet tests
# ---------------------------------------------------------------------------

def test_finding_set_empty():
    fs = FindingSet(
        run_id="run-001",
        account_id="123456789012",
        analyzed_arn="arn:aws:iam::123456789012:user/x",
        scan_started_at="2026-01-01T00:00:00Z",
        scan_completed_at="2026-01-01T00:01:00Z",
        findings=[],
    )
    assert fs.total_findings == 0
    assert fs.has_high_confidence is False
    assert PolicyType.IDENTITY_MANAGED in fs.policy_layers_evaluated


def test_finding_set_total_findings():
    f1 = make_finding()
    f2 = make_finding(analyzed_arn="arn:aws:iam::123456789012:user/test-user",
                      finding_type=FindingType.PRIVILEGE_ESCALATION,
                      steps=[make_step(action="iam:CreatePolicyVersion")])
    fs = FindingSet(
        run_id="run-002",
        account_id="123456789012",
        analyzed_arn="arn:aws:iam::123456789012:user/test-user",
        scan_started_at="2026-01-01T00:00:00Z",
        scan_completed_at="2026-01-01T00:01:00Z",
        findings=[f1, f2],
    )
    assert fs.total_findings == 2


def test_finding_set_has_high_confidence_true():
    f = make_finding(score=0.9)
    fs = FindingSet(
        run_id="run-003",
        account_id="123456789012",
        analyzed_arn="arn:aws:iam::123456789012:user/test-user",
        scan_started_at="2026-01-01T00:00:00Z",
        scan_completed_at="2026-01-01T00:01:00Z",
        findings=[f],
    )
    assert fs.has_high_confidence is True


def test_finding_set_has_high_confidence_false():
    f = make_finding(score=0.1)  # THEORETICAL
    # must adjust confidence and step
    step = make_step(confidence=0.1)
    confidence = ConfidenceAssessment(
        score=0.1,
        level=ConfidenceLevelEnum.THEORETICAL,
        unevaluated_policy_layers=[PolicyType.SCP, PolicyType.PERMISSION_BOUNDARY],
        scp_evaluated=False,
        rationale="test",
        step_confidence_floor=0.1,
    )
    f2 = Finding.build(
        finding_type=FindingType.DIRECT_ADMIN,
        analyzed_arn="arn:aws:iam::123456789012:user/test-user",
        account_id="123456789012",
        title="Low confidence finding",
        attack_path=[step],
        confidence=confidence,
        assumptions=make_assumptions(),
        remediation=make_remediation(),
        pattern_id="test",
        detected_at="2026-01-01T00:00:00Z",
    )
    fs = FindingSet(
        run_id="run-004",
        account_id="123456789012",
        analyzed_arn="arn:aws:iam::123456789012:user/test-user",
        scan_started_at="2026-01-01T00:00:00Z",
        scan_completed_at="2026-01-01T00:01:00Z",
        findings=[f2],
    )
    assert fs.has_high_confidence is False


def test_finding_set_policy_layers_evaluated():
    f = make_finding()
    fs = FindingSet(
        run_id="run-005",
        account_id="123456789012",
        analyzed_arn="arn:aws:iam::123456789012:user/test-user",
        scan_started_at="2026-01-01T00:00:00Z",
        scan_completed_at="2026-01-01T00:01:00Z",
        findings=[f],
    )
    # SCP and PERMISSION_BOUNDARY are unevaluated, so they should not be in evaluated
    assert PolicyType.SCP not in fs.policy_layers_evaluated
    assert PolicyType.PERMISSION_BOUNDARY not in fs.policy_layers_evaluated
    assert PolicyType.IDENTITY_MANAGED in fs.policy_layers_evaluated
