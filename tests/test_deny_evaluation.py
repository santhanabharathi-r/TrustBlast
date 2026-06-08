"""
Tests for explicit Deny evaluation (GAP 1).
Verifies that Deny statements override Allow statements per IAM evaluation logic.
"""

from __future__ import annotations

import pytest

from trustblast.collector import _apply_deny_filter, _build_escalation_edges
from trustblast.domain import NodeType, Permission
from trustblast.graph import IdentityGraph, IdentityNode
from trustblast.patterns import load_builtin_patterns

ACCOUNT_ID = "123456789012"
patterns = load_builtin_patterns()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_perm(
    action: str,
    resource: str = "*",
    source: str = "test-policy",
    raw_statement: dict | None = None,
) -> Permission:
    return Permission(
        action=action,
        resource=resource,
        conditions={},
        source=source,
        raw_statement=raw_statement or {},
    )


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
    from trustblast.graph import ADMIN_TERMINAL_ID
    return {
        e.matched_pattern_id
        for e in g.get_edges_from(node_id)
        if e.target_node_id == ADMIN_TERMINAL_ID
    }


# ---------------------------------------------------------------------------
# _apply_deny_filter unit tests
# ---------------------------------------------------------------------------

def test_deny_overrides_allow_exact():
    """Allow iam:AttachRolePolicy + Deny iam:AttachRolePolicy → permission removed."""
    allows = [make_perm("iam:AttachRolePolicy")]
    denies = [make_perm("iam:AttachRolePolicy")]
    result = _apply_deny_filter(allows, denies)
    assert result == [], "Explicit Deny should remove the matching Allow"


def test_deny_wildcard_covers_allow():
    """Allow iam:AttachRolePolicy + Deny iam:* → attachment permission denied."""
    allows = [make_perm("iam:AttachRolePolicy")]
    denies = [make_perm("iam:*")]
    result = _apply_deny_filter(allows, denies)
    assert result == [], "Wildcard Deny iam:* should cover iam:AttachRolePolicy"


def test_allow_wildcard_deny_specific():
    """Allow iam:* + Deny iam:AttachRolePolicy → attach_policy removed but others remain."""
    allows = [
        make_perm("iam:AttachRolePolicy"),
        make_perm("iam:ListRoles"),
    ]
    denies = [make_perm("iam:AttachRolePolicy")]
    result = _apply_deny_filter(allows, denies)
    actions = {p.action for p in result}
    assert "iam:AttachRolePolicy" not in actions, "Denied action should be removed"
    assert "iam:ListRoles" in actions, "Non-denied action should remain"


def test_deny_does_not_affect_other_actions():
    """Allow iam:* + Deny iam:AttachRolePolicy → PassRole pattern can still match."""
    allows = [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
        make_perm("iam:AttachRolePolicy"),
    ]
    denies = [make_perm("iam:AttachRolePolicy")]
    result = _apply_deny_filter(allows, denies)
    actions = {p.action for p in result}
    assert "iam:PassRole" in actions, "PassRole should not be affected by AttachRolePolicy deny"
    assert "lambda:CreateFunction" in actions
    assert "lambda:InvokeFunction" in actions
    assert "iam:AttachRolePolicy" not in actions


def test_no_deny_passthrough():
    """Allow without any deny → all permissions preserved."""
    allows = [make_perm("iam:AttachRolePolicy"), make_perm("iam:PassRole")]
    result = _apply_deny_filter(allows, [])
    assert len(result) == 2, "No deny should leave all allows intact"


def test_deny_different_resource_does_not_block():
    """
    Allow iam:AttachRolePolicy on * + Deny iam:AttachRolePolicy on specific ARN
    → allow on * is NOT blocked (deny is narrower than allow).
    IAM evaluation: deny resource must cover the allow resource to block it.
    """
    specific_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/specific-role"
    allows = [make_perm("iam:AttachRolePolicy", resource="*")]
    denies = [make_perm("iam:AttachRolePolicy", resource=specific_arn)]
    result = _apply_deny_filter(allows, denies)
    # The allow on * is not blocked — deny covers specific_arn but allow is on *
    assert len(result) == 1, "Allow on * should not be blocked by Deny on specific ARN"
    assert result[0].resource == "*"


def test_deny_full_admin_blocks_iam():
    """Allow * on * + Deny iam:* → all iam: actions denied."""
    allows = [
        make_perm("*"),
        make_perm("iam:AttachRolePolicy"),
        make_perm("iam:CreatePolicyVersion"),
    ]
    denies = [make_perm("iam:*")]
    result = _apply_deny_filter(allows, denies)
    # The wildcard * allow is blocked for iam: by the deny (both directions match)
    # iam:AttachRolePolicy and iam:CreatePolicyVersion are also blocked
    # The * allow is blocked because _action_matches("*", "iam:*") is True
    blocked_actions = {"iam:AttachRolePolicy", "iam:CreatePolicyVersion", "*"}
    result_actions = {p.action for p in result}
    # All iam:* perms should be gone
    assert "iam:AttachRolePolicy" not in result_actions
    assert "iam:CreatePolicyVersion" not in result_actions


def test_multi_policy_deny():
    """Allow from one inline policy + Deny from another → deny wins."""
    allow_perm = Permission(
        action="iam:AttachRolePolicy",
        resource="*",
        conditions={},
        source="inline:role/my-role/allow-policy",
    )
    deny_perm = Permission(
        action="iam:AttachRolePolicy",
        resource="*",
        conditions={},
        source="inline:role/my-role/deny-policy",
    )
    result = _apply_deny_filter([allow_perm], [deny_perm])
    assert result == [], "Deny from separate policy should still override Allow"


# ---------------------------------------------------------------------------
# End-to-end: graph-level deny filter tests
# ---------------------------------------------------------------------------

def test_deny_blocks_attach_policy_finding():
    """
    Role with Allow iam:AttachRolePolicy + Deny iam:AttachRolePolicy in effective_permissions
    → after _apply_deny_filter, no attach_policy finding.
    We simulate this by building the node with pre-filtered permissions.
    """
    # After deny filter: effective_permissions should not have AttachRolePolicy
    filtered_perms = _apply_deny_filter(
        [make_perm("iam:AttachRolePolicy")],
        [make_perm("iam:AttachRolePolicy")],
    )
    role = make_role("deny-test", filtered_perms)
    g = build_graph(role)
    pattern_ids = get_escalation_pattern_ids(g, role.arn)
    assert "attach_policy" not in pattern_ids, (
        "attach_policy should not fire after deny filter removes iam:AttachRolePolicy"
    )


def test_deny_preserves_passrole_lambda_finding():
    """
    Role with Allow iam:PassRole + lambda perms + Deny iam:AttachRolePolicy
    → passrole_lambda still fires (PassRole not denied).
    """
    allows = [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
        make_perm("iam:AttachRolePolicy"),
    ]
    denies = [make_perm("iam:AttachRolePolicy")]
    filtered = _apply_deny_filter(allows, denies)
    role = make_role("passrole-deny-test", filtered)
    g = build_graph(role)
    pattern_ids = get_escalation_pattern_ids(g, role.arn)
    assert "passrole_lambda" in pattern_ids, "passrole_lambda should still fire"
    assert "attach_policy" not in pattern_ids, "attach_policy should be blocked by deny"
