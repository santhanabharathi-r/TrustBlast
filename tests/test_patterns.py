"""Tests for trustblast.patterns module."""

from __future__ import annotations

import pytest
from pathlib import Path

from trustblast.domain import Permission
from trustblast.patterns import (
    EscalationPattern,
    EscalationStep,
    PermissionRequirement,
    _action_matches,
    load_builtin_patterns,
)

BUILTIN_YAML = Path(__file__).parent.parent / "src" / "trustblast" / "data" / "builtin.yaml"


def make_perm(action: str, resource: str = "*", source: str = "test") -> Permission:
    return Permission(action=action, resource=resource, conditions={}, source=source)


# ---------------------------------------------------------------------------
# _action_matches tests
# ---------------------------------------------------------------------------

def test_action_matches_exact():
    assert _action_matches("iam:PassRole", "iam:PassRole")


def test_action_matches_wildcard_permission():
    assert _action_matches("*", "iam:PassRole")


def test_action_matches_wildcard_required():
    assert _action_matches("iam:PassRole", "*")


def test_action_matches_service_wildcard():
    assert _action_matches("iam:*", "iam:PassRole")


def test_action_matches_service_mismatch():
    assert not _action_matches("s3:GetObject", "iam:PassRole")


def test_action_matches_case_insensitive():
    assert _action_matches("IAM:PASSROLE", "iam:passrole")


def test_action_no_match():
    assert not _action_matches("iam:GetUser", "iam:PassRole")


def test_action_matches_glob_pattern():
    # iam:Attach* should match iam:AttachRolePolicy
    assert _action_matches("iam:attach*", "iam:AttachRolePolicy")


# ---------------------------------------------------------------------------
# YAML loading tests
# ---------------------------------------------------------------------------

def test_builtin_yaml_loads_without_error():
    patterns = EscalationPattern.load_yaml(BUILTIN_YAML)
    assert isinstance(patterns, list)
    assert len(patterns) > 0


def test_builtin_pattern_count():
    patterns = EscalationPattern.load_yaml(BUILTIN_YAML)
    assert len(patterns) == 101, (
        f"Expected 101 built-in patterns, got {len(patterns)}: "
        f"{[p.pattern_id for p in patterns]}"
    )


def test_all_patterns_have_complete_fields():
    """Every pattern must have all required fields populated."""
    patterns = EscalationPattern.load_yaml(BUILTIN_YAML)
    required_string_fields = ["pattern_id", "name", "category", "severity", "outcome", "remediation"]
    for p in patterns:
        for field in required_string_fields:
            val = getattr(p, field, None)
            assert val, (
                f"Pattern '{p.pattern_id}' missing or empty field '{field}'"
            )
        assert 0.0 < p.base_confidence <= 1.0, (
            f"Pattern '{p.pattern_id}' has invalid confidence_base={p.base_confidence}"
        )
        assert len(p.steps) >= 1, (
            f"Pattern '{p.pattern_id}' has no steps"
        )
        for step in p.steps:
            assert len(step.requirements) >= 1, (
                f"Pattern '{p.pattern_id}' step {step.step_id} has no required_permissions"
            )
            for req in step.requirements:
                assert req.action, (
                    f"Pattern '{p.pattern_id}' step {step.step_id} has a requirement with empty action"
                )


def test_builtin_patterns_have_required_fields():
    patterns = EscalationPattern.load_yaml(BUILTIN_YAML)
    for p in patterns:
        assert p.pattern_id, f"Pattern missing id"
        assert p.name, f"Pattern {p.pattern_id} missing name"
        assert p.category, f"Pattern {p.pattern_id} missing category"
        assert p.severity in ("CRITICAL", "HIGH", "MEDIUM", "LOW")
        assert 0.0 <= p.base_confidence <= 1.0
        assert len(p.steps) >= 1


def test_load_builtin_patterns_returns_list():
    patterns = load_builtin_patterns()
    assert isinstance(patterns, list)
    assert len(patterns) >= 10


def test_passrole_lambda_pattern_exists():
    patterns = EscalationPattern.load_yaml(BUILTIN_YAML)
    ids = [p.pattern_id for p in patterns]
    assert "passrole_lambda" in ids


def test_create_policy_version_pattern_exists():
    patterns = EscalationPattern.load_yaml(BUILTIN_YAML)
    ids = [p.pattern_id for p in patterns]
    assert "create_policy_version" in ids


# ---------------------------------------------------------------------------
# Pattern matching tests
# ---------------------------------------------------------------------------

def test_pattern_matches_all_requirements_satisfied():
    """passrole_lambda requires iam:PassRole, lambda:CreateFunction, lambda:InvokeFunction"""
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["passrole_lambda"]
    perms = [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
    ]
    assert p.matches(perms) is True


def test_pattern_fails_when_one_requirement_missing():
    """passrole_lambda without lambda:InvokeFunction — step 2 not satisfied"""
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["passrole_lambda"]
    perms = [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        # missing lambda:InvokeFunction
    ]
    assert p.matches(perms) is False


def test_pattern_create_policy_version_matches():
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["create_policy_version"]
    perms = [
        make_perm("iam:CreatePolicyVersion"),
        make_perm("iam:SetDefaultPolicyVersion"),
    ]
    assert p.matches(perms) is True


def test_pattern_create_policy_version_needs_no_set_default():
    """iam:CreatePolicyVersion alone suffices: the API has a SetAsDefault parameter.
    (Found by the IAM-Vulnerable benchmark: privesc1 was missed when this was required.)"""
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["create_policy_version"]
    assert p.matches([make_perm("iam:CreatePolicyVersion")]) is True
    assert p.matches([make_perm("iam:SetDefaultPolicyVersion")]) is False


def test_pattern_set_default_policy_version_standalone():
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["set_default_policy_version"]
    assert p.matches([make_perm("iam:SetDefaultPolicyVersion")]) is True
    assert p.matches([make_perm("iam:CreatePolicyVersion")]) is False


def test_pattern_passrole_ec2_works_with_existing_instance_profile():
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["passrole_ec2"]
    assert p.matches([make_perm("iam:PassRole"), make_perm("ec2:RunInstances")]) is True


def test_pattern_sagemaker_variants_are_distinct():
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    training = [make_perm("iam:PassRole"), make_perm("sagemaker:CreateTrainingJob")]
    processing = [make_perm("iam:PassRole"), make_perm("sagemaker:CreateProcessingJob")]
    assert patterns["passrole_sagemaker"].matches(training) is True
    assert patterns["passrole_sagemaker"].matches(processing) is False
    assert patterns["passrole_sagemaker_processing"].matches(processing) is True
    notebook = [make_perm("iam:PassRole"), make_perm("sagemaker:CreateNotebookInstance"),
                make_perm("sagemaker:CreatePresignedNotebookInstanceUrl")]
    assert patterns["passrole_sagemaker_notebook"].matches(notebook) is True
    assert patterns["passrole_sagemaker_notebook"].matches(notebook[:2]) is False


def test_pattern_lambda_event_source_variant():
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    perms = [make_perm("iam:PassRole"), make_perm("lambda:CreateFunction"),
             make_perm("lambda:CreateEventSourceMapping")]
    assert patterns["passrole_lambda_event_source"].matches(perms) is True
    assert patterns["passrole_lambda"].matches(perms) is False   # no InvokeFunction


def test_pattern_attach_policy_matches_with_wildcard():
    patterns = {p.pattern_id: p for p in load_builtin_patterns()}
    p = patterns["attach_policy"]
    # iam:* should satisfy iam:AttachRolePolicy
    perms = [make_perm("iam:*")]
    assert p.matches(perms) is True


def test_pattern_empty_perms_no_match():
    patterns = load_builtin_patterns()
    for p in patterns:
        assert p.matches([]) is False


def test_permission_requirement_satisfied_by_exact():
    req = PermissionRequirement(action="iam:PassRole", resource_match="*")
    perms = [make_perm("iam:PassRole")]
    assert req.is_satisfied_by(perms) is True


def test_permission_requirement_not_satisfied():
    req = PermissionRequirement(action="iam:PassRole", resource_match="*")
    perms = [make_perm("iam:GetUser")]
    assert req.is_satisfied_by(perms) is False
