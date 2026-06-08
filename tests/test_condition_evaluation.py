"""
Tests for iam:PassedToService condition evaluation (GAP 2).
Verifies that PassRole with PassedToService conditions correctly filters
passrole_* findings to only the relevant service.
"""

from __future__ import annotations

import pytest

from trustblast.collector import (
    _build_escalation_edges,
    _passrole_service_matches_pattern,
)
from trustblast.domain import NodeType, Permission
from trustblast.graph import ADMIN_TERMINAL_ID, IdentityGraph, IdentityNode
from trustblast.patterns import load_builtin_patterns

ACCOUNT_ID = "123456789012"
patterns = load_builtin_patterns()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_perm_with_condition(
    action: str,
    resource: str = "*",
    condition_op: str = "StringEquals",
    passed_to_service: str | list[str] | None = None,
    source: str = "test-policy",
) -> Permission:
    conditions: dict = {}
    raw_statement: dict = {}
    if passed_to_service is not None:
        conditions = {condition_op: {"iam:PassedToService": passed_to_service}}
        raw_statement = {"Condition": conditions}
    return Permission(
        action=action,
        resource=resource,
        conditions=conditions,
        source=source,
        raw_statement=raw_statement,
    )


def make_perm(action: str, resource: str = "*", source: str = "test-policy") -> Permission:
    return Permission(action=action, resource=resource, conditions={}, source=source)


def make_role(name: str, perms: list[Permission]) -> IdentityNode:
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/{name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name=name,
        arn=arn,
        account_id=ACCOUNT_ID,
        effective_permissions=perms,
    )


def build_graph(*nodes: IdentityNode) -> IdentityGraph:
    g = IdentityGraph()
    for node in nodes:
        g.add_node(node)
    _build_escalation_edges(g, patterns)
    return g


def get_escalation_pattern_ids(g: IdentityGraph, node_id: str) -> set[str]:
    return {
        e.matched_pattern_id
        for e in g.get_edges_from(node_id)
        if e.target_node_id == ADMIN_TERMINAL_ID
    }


# ---------------------------------------------------------------------------
# _passrole_service_matches_pattern unit tests
# ---------------------------------------------------------------------------

def test_passed_to_service_lambda_blocks_ec2():
    """PassRole with PassedToService=lambda.amazonaws.com → ec2 pattern incompatible."""
    scope_perms = [
        make_perm_with_condition(
            "iam:PassRole",
            passed_to_service="lambda.amazonaws.com",
        )
    ]
    assert _passrole_service_matches_pattern(scope_perms, "passrole_lambda") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_ec2") is False


def test_passed_to_service_ec2_blocks_lambda():
    """PassRole with PassedToService=ec2.amazonaws.com → lambda pattern incompatible."""
    scope_perms = [
        make_perm_with_condition(
            "iam:PassRole",
            passed_to_service="ec2.amazonaws.com",
        )
    ]
    assert _passrole_service_matches_pattern(scope_perms, "passrole_ec2") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_lambda") is False


def test_no_passed_to_service_fires_all():
    """PassRole with no condition → both lambda and ec2 patterns are compatible."""
    scope_perms = [make_perm("iam:PassRole")]
    assert _passrole_service_matches_pattern(scope_perms, "passrole_lambda") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_ec2") is True


def test_passed_to_service_wildcard_compatible():
    """PassedToService=*.amazonaws.com → all passrole patterns are compatible."""
    scope_perms = [
        make_perm_with_condition(
            "iam:PassRole",
            condition_op="StringLike",
            passed_to_service="*.amazonaws.com",
        )
    ]
    assert _passrole_service_matches_pattern(scope_perms, "passrole_lambda") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_ec2") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_glue") is True


def test_passed_to_service_list_with_lambda():
    """PassedToService=['lambda.amazonaws.com', 'ec2.amazonaws.com'] → both compatible."""
    scope_perms = [
        make_perm_with_condition(
            "iam:PassRole",
            passed_to_service=["lambda.amazonaws.com", "ec2.amazonaws.com"],
        )
    ]
    assert _passrole_service_matches_pattern(scope_perms, "passrole_lambda") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_ec2") is True
    assert _passrole_service_matches_pattern(scope_perms, "passrole_glue") is False


def test_non_passrole_pattern_always_compatible():
    """Non-passrole patterns should always return True (no PassedToService relevance)."""
    scope_perms = [
        make_perm_with_condition(
            "iam:PassRole",
            passed_to_service="lambda.amazonaws.com",
        )
    ]
    # attach_policy is not a passrole pattern
    assert _passrole_service_matches_pattern(scope_perms, "attach_policy") is True
    assert _passrole_service_matches_pattern(scope_perms, "create_policy_version") is True


# ---------------------------------------------------------------------------
# End-to-end graph-level tests
# ---------------------------------------------------------------------------

def test_e2e_passed_to_lambda_blocks_ec2_pattern():
    """
    Role with PassRole+PassedToService=lambda + EC2 and Lambda perms
    → passrole_lambda fires, passrole_ec2 does NOT fire.
    """
    perms = [
        make_perm_with_condition("iam:PassRole", passed_to_service="lambda.amazonaws.com"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
        make_perm("ec2:RunInstances"),
        make_perm("iam:AddRoleToInstanceProfile"),
    ]
    role = make_role("passrole-lambda-only", perms)
    g = build_graph(role)
    pattern_ids = get_escalation_pattern_ids(g, role.arn)
    assert "passrole_lambda" in pattern_ids, "passrole_lambda should fire"
    assert "passrole_ec2" not in pattern_ids, (
        "passrole_ec2 should NOT fire when PassedToService=lambda.amazonaws.com"
    )


def test_e2e_passed_to_ec2_blocks_lambda_pattern():
    """
    Role with PassRole+PassedToService=ec2 + EC2 and Lambda perms
    → passrole_ec2 fires, passrole_lambda does NOT fire.
    """
    perms = [
        make_perm_with_condition("iam:PassRole", passed_to_service="ec2.amazonaws.com"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
        make_perm("ec2:RunInstances"),
        make_perm("iam:AddRoleToInstanceProfile"),
    ]
    role = make_role("passrole-ec2-only", perms)
    g = build_graph(role)
    pattern_ids = get_escalation_pattern_ids(g, role.arn)
    assert "passrole_ec2" in pattern_ids, "passrole_ec2 should fire"
    assert "passrole_lambda" not in pattern_ids, (
        "passrole_lambda should NOT fire when PassedToService=ec2.amazonaws.com"
    )


def test_e2e_no_condition_fires_both_patterns():
    """
    Role with PassRole (no condition) + EC2 and Lambda perms
    → both passrole_lambda and passrole_ec2 fire.
    """
    perms = [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
        make_perm("ec2:RunInstances"),
        make_perm("iam:AddRoleToInstanceProfile"),
    ]
    role = make_role("passrole-no-condition", perms)
    g = build_graph(role)
    pattern_ids = get_escalation_pattern_ids(g, role.arn)
    assert "passrole_lambda" in pattern_ids, "passrole_lambda should fire"
    assert "passrole_ec2" in pattern_ids, "passrole_ec2 should fire"
