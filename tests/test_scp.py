"""
Tests for trustblast.scp module — SCPEvaluator.
"""

from __future__ import annotations

import json

import pytest

from trustblast.scp import SCPEvaluator, SCPDenyRule, _extract_policy_doc
from trustblast.domain import (
    AssumptionCategory,
    ConfidenceLevelEnum,
    FindingType,
    NodeType,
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


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_finding(
    action: str = "iam:AttachRolePolicy",
    score: float = 0.7,
) -> Finding:
    """Build a minimal valid Finding for testing SCP annotation."""
    analyzed_arn = "arn:aws:iam::123456789012:role/TestRole"
    evidence = EvidenceRecord(
        source_api="iam:GetPolicyVersion",
        raw_data={"Effect": "Allow", "Action": action, "Resource": "*"},
        account_id="123456789012",
        retrieved_at="2024-01-01T00:00:00Z",
    )
    policy_ref = PolicyStatementRef(
        policy_arn="arn:aws:iam::123456789012:policy/TestPolicy",
        policy_type=PolicyType.IDENTITY_MANAGED,
        policy_version_id="v1",
        statement_index=0,
        effect="Allow",
        actions_matched=[action],
        resources_matched=["*"],
        conditions={},
        evidence=evidence,
    )
    step = AttackStep(
        step_number=1,
        action=action,
        target_arn="ADMIN_TERMINAL",
        grants_new_identity=False,
        policy_ref=policy_ref,
        requires_conditions=[],
        step_confidence=score,
        step_confidence_level=ConfidenceLevelEnum.from_score(score),
    )
    confidence = ConfidenceAssessment(
        score=score,
        level=ConfidenceLevelEnum.from_score(score),
        unevaluated_policy_layers=[PolicyType.SCP, PolicyType.PERMISSION_BOUNDARY],
        scp_evaluated=False,
        rationale="test",
        step_confidence_floor=score,
    )
    assumptions = [
        AssumptionRecord(
            category=AssumptionCategory.NO_SCP_DATA,
            description="SCP not evaluated.",
            impact_if_wrong="May be blocked.",
            affects_confidence=True,
        ),
        AssumptionRecord(
            category=AssumptionCategory.NO_PERMISSION_BOUNDARY,
            description="Boundary not evaluated.",
            impact_if_wrong="May be restricted.",
            affects_confidence=True,
        ),
    ]
    remediation = [
        RemediationStep(
            priority=1,
            action="Remove the permission.",
            breaks_functionality=False,
            verification="Verify denied.",
        )
    ]
    return Finding.build(
        finding_type=FindingType.DIRECT_ADMIN,
        analyzed_arn=analyzed_arn,
        account_id="123456789012",
        title="TestRole → ADMIN_TERMINAL via test pattern",
        attack_path=[step],
        confidence=confidence,
        assumptions=assumptions,
        remediation=remediation,
        pattern_id="attach_policy",
        detected_at="2024-01-01T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# test_scp_from_dict
# ---------------------------------------------------------------------------

def test_scp_from_dict():
    """Load a single policy document dict."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": ["iam:AttachRolePolicy", "iam:PutRolePolicy"],
                "Resource": "*",
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    assert len(evaluator._deny_rules) == 1
    rule = evaluator._deny_rules[0]
    assert "iam:attachrolepolicy" in rule.actions
    assert "iam:putrolepolicy" in rule.actions
    assert rule.resources == ["*"]
    assert rule.conditions == {}


# ---------------------------------------------------------------------------
# test_scp_unconditional_deny_blocks
# ---------------------------------------------------------------------------

def test_scp_unconditional_deny_blocks():
    """Unconditional Deny iam:AttachRolePolicy → is_blocked returns True."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "iam:AttachRolePolicy",
                "Resource": "*",
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    unconditional, conditional, keys = evaluator.is_blocked("iam:AttachRolePolicy")
    assert unconditional is True
    assert conditional is False
    assert keys == []


# ---------------------------------------------------------------------------
# test_scp_conditional_deny_not_blocked
# ---------------------------------------------------------------------------

def test_scp_conditional_deny_not_blocked():
    """Deny with condition → not unconditionally blocked but conditionally blocked."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "iam:AttachRolePolicy",
                "Resource": "*",
                "Condition": {
                    "StringNotEquals": {
                        "aws:PrincipalTag/Environment": "prod"
                    }
                },
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    unconditional, conditional, keys = evaluator.is_blocked("iam:AttachRolePolicy")
    assert unconditional is False
    assert conditional is True
    assert "aws:PrincipalTag/Environment" in keys


# ---------------------------------------------------------------------------
# test_scp_wildcard_deny
# ---------------------------------------------------------------------------

def test_scp_wildcard_deny():
    """Deny iam:* → all IAM actions should be unconditionally blocked."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "iam:*",
                "Resource": "*",
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    for action in ["iam:AttachRolePolicy", "iam:PutRolePolicy", "iam:CreateAccessKey",
                   "iam:UpdateAssumeRolePolicy", "iam:PassRole"]:
        unconditional, conditional, _ = evaluator.is_blocked(action)
        assert unconditional is True, f"{action} should be blocked by iam:*"


# ---------------------------------------------------------------------------
# test_scp_annotate_finding_blocked
# ---------------------------------------------------------------------------

def test_scp_annotate_finding_blocked():
    """Finding confidence should drop to THEORETICAL (0.05) when SCP unconditionally blocks."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "iam:AttachRolePolicy",
                "Resource": "*",
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    original = _make_finding(action="iam:AttachRolePolicy", score=0.7)

    annotated = evaluator.annotate_finding(original)
    assert annotated.confidence.score == 0.05
    assert annotated.confidence.level == ConfidenceLevelEnum.THEORETICAL
    assert annotated.confidence.scp_evaluated is True


# ---------------------------------------------------------------------------
# test_scp_annotate_finding_conditional
# ---------------------------------------------------------------------------

def test_scp_annotate_finding_conditional():
    """Conditional deny → confidence reduced but not to THEORETICAL."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "iam:AttachRolePolicy",
                "Resource": "*",
                "Condition": {
                    "StringEquals": {"aws:RequestedRegion": "us-east-1"},
                },
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    original = _make_finding(action="iam:AttachRolePolicy", score=0.7)

    annotated = evaluator.annotate_finding(original)
    assert annotated.confidence.score == 0.4
    assert annotated.confidence.scp_evaluated is True
    assert annotated.confidence.level == ConfidenceLevelEnum.LOW


# ---------------------------------------------------------------------------
# test_scp_from_organizations_format
# ---------------------------------------------------------------------------

def test_scp_from_organizations_format():
    """Parse AWS Organizations export format with 'Content' field."""
    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "iam:CreateUser",
                "Resource": "*",
            }
        ],
    }
    org_format = [
        {
            "PolicySummary": {"Name": "DenyCreateUser", "Id": "p-abc123"},
            "Content": json.dumps(policy_doc),
        }
    ]
    evaluator = SCPEvaluator.from_data(org_format)
    assert len(evaluator._deny_rules) == 1
    unconditional, conditional, _ = evaluator.is_blocked("iam:CreateUser")
    assert unconditional is True


# ---------------------------------------------------------------------------
# test_scp_no_match_passthrough
# ---------------------------------------------------------------------------

def test_scp_no_match_passthrough():
    """SCP that doesn't match the finding's action → finding returned unchanged."""
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Deny",
                "Action": "s3:DeleteBucket",
                "Resource": "*",
            }
        ],
    }
    evaluator = SCPEvaluator.from_data(doc)
    original = _make_finding(action="iam:AttachRolePolicy", score=0.7)
    annotated = evaluator.annotate_finding(original)

    # Should be identical (same finding_id, same confidence)
    assert annotated.finding_id == original.finding_id
    assert annotated.confidence.score == original.confidence.score
    assert annotated.confidence.scp_evaluated == original.confidence.scp_evaluated
