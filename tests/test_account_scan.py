"""
Tests for account-wide scanning features:
  - collect_account() via mocked boto3
  - scan_account() via pre-built fixture graphs
  - wildcard sts:AssumeRole on '*' enumeration
"""

from __future__ import annotations

from unittest.mock import MagicMock, patch

import pytest

from trustblast.analyzer import AccountScanResult, IdentityResult, scan_account
from trustblast.collector import _list_all_roles, _list_all_users
from trustblast.domain import ConfidenceLevelEnum, NodeType, Permission
from trustblast.graph import IdentityGraph, IdentityNode, PermissionEdge, ADMIN_TERMINAL_ID
from trustblast.patterns import load_builtin_patterns

ACCOUNT = "123456789012"


def make_role_node(
    role_name: str,
    perms: list[Permission] | None = None,
    account: str = ACCOUNT,
) -> IdentityNode:
    arn = f"arn:aws:iam::{account}:role/{role_name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name=role_name,
        arn=arn,
        account_id=account,
        effective_permissions=perms or [],
    )


def make_user_node(
    user_name: str,
    perms: list[Permission] | None = None,
    account: str = ACCOUNT,
) -> IdentityNode:
    arn = f"arn:aws:iam::{account}:user/{user_name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.USER,
        name=user_name,
        arn=arn,
        account_id=account,
        effective_permissions=perms or [],
    )


def make_policy_node(policy_name: str) -> IdentityNode:
    arn = f"arn:aws:iam::{ACCOUNT}:policy/{policy_name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.MANAGED_POLICY,
        name=policy_name,
        arn=arn,
        account_id=ACCOUNT,
        effective_permissions=[],
    )


# ---------------------------------------------------------------------------
# test_scan_empty_graph
# ---------------------------------------------------------------------------

def test_scan_empty_graph():
    """An account with no user/role nodes yields empty results."""
    graph = IdentityGraph()
    patterns = load_builtin_patterns()

    with patch("trustblast.collector.collect_account") as mock_collect:
        mock_collect.return_value = (graph, [])
        result = scan_account()

    assert isinstance(result, AccountScanResult)
    assert result.total_identities_analyzed == 0
    assert result.identities_with_findings == 0
    assert result.results == []
    assert result.scan_complete is True


# ---------------------------------------------------------------------------
# test_scan_single_admin_role
# ---------------------------------------------------------------------------

def test_scan_single_admin_role():
    """A single admin role produces one IdentityResult."""
    graph = IdentityGraph()
    perm = Permission(action="*", resource="*", conditions={}, source="admin-policy")
    node = make_role_node("AdminRole", perms=[perm])
    graph.add_node(node)
    # Mark it as admin so pathfinder can find it
    graph.mark_admin_terminal(node.node_id)

    with patch("trustblast.collector.collect_account") as mock_collect:
        mock_collect.return_value = (graph, [])
        result = scan_account()

    assert result.total_identities_analyzed == 1
    assert result.identities_with_findings >= 1
    assert len(result.results) >= 1
    assert result.results[0].name == "AdminRole"


# ---------------------------------------------------------------------------
# test_scan_multiple_roles_ranked
# ---------------------------------------------------------------------------

def test_scan_multiple_roles_ranked():
    """Multiple roles are ranked by highest_confidence descending."""
    graph = IdentityGraph()
    patterns = load_builtin_patterns()

    # AdminRole: direct admin — highest confidence
    admin_perm = Permission(action="*", resource="*", conditions={}, source="admin-policy")
    admin_node = make_role_node("AdminRole", perms=[admin_perm])
    graph.add_node(admin_node)
    graph.mark_admin_terminal(admin_node.node_id)

    # EscalationRole: has iam:AttachRolePolicy — medium confidence escalation
    esc_perm = Permission(action="iam:AttachRolePolicy", resource="*", conditions={}, source="esc-policy")
    esc_node = make_role_node("EscalationRole", perms=[esc_perm])
    graph.add_node(esc_node)

    # ReadOnlyRole: no dangerous permissions
    ro_perm = Permission(action="s3:GetObject", resource="*", conditions={}, source="ro-policy")
    ro_node = make_role_node("ReadOnlyRole", perms=[ro_perm])
    graph.add_node(ro_node)

    with patch("trustblast.collector.collect_account") as mock_collect:
        mock_collect.return_value = (graph, [])
        result = scan_account()

    # Results should be sorted by highest_confidence descending
    if len(result.results) >= 2:
        scores = [r.highest_confidence for r in result.results]
        assert scores == sorted(scores, reverse=True), "Results not sorted by confidence"

    # ReadOnlyRole should NOT be in findings
    result_names = {r.name for r in result.results}
    assert "ReadOnlyRole" not in result_names


# ---------------------------------------------------------------------------
# test_scan_excludes_policy_nodes
# ---------------------------------------------------------------------------

def test_scan_excludes_policy_nodes():
    """MANAGED_POLICY nodes are not analyzed as escalation sources."""
    graph = IdentityGraph()

    # Add a MANAGED_POLICY node with admin permissions
    policy_node = make_policy_node("AdminPolicy")
    policy_node = IdentityNode(
        node_id=policy_node.node_id,
        node_type=NodeType.MANAGED_POLICY,
        name="AdminPolicy",
        arn=policy_node.arn,
        account_id=ACCOUNT,
        effective_permissions=[
            Permission(action="*", resource="*", conditions={}, source="")
        ],
    )
    graph.add_node(policy_node)

    with patch("trustblast.collector.collect_account") as mock_collect:
        mock_collect.return_value = (graph, [])
        result = scan_account()

    # No role/user nodes → 0 identities analyzed
    assert result.total_identities_analyzed == 0
    assert result.identities_with_findings == 0


# ---------------------------------------------------------------------------
# test_wildcard_assume_role_collects_target
# ---------------------------------------------------------------------------

def test_wildcard_assume_role_collects_target():
    """
    A role with sts:AssumeRole on '*' should collect target roles whose
    trust policy allows the source to assume them.
    """
    from trustblast.collector import _collect_assume_role_targets, _list_all_roles
    from trustblast.graph import IdentityGraph, IdentityNode, PermissionEdge

    source_arn = f"arn:aws:iam::{ACCOUNT}:role/SourceRole"
    target_arn = f"arn:aws:iam::{ACCOUNT}:role/TargetRole"

    # Trust policy that allows SourceRole to assume TargetRole
    trust_policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": source_arn},
            "Action": "sts:AssumeRole",
        }],
    }

    graph = IdentityGraph()
    source_node = IdentityNode(
        node_id=source_arn,
        node_type=NodeType.ROLE,
        name="SourceRole",
        arn=source_arn,
        account_id=ACCOUNT,
        effective_permissions=[
            Permission(action="sts:AssumeRole", resource="*", conditions={}, source="inline")
        ],
    )
    graph.add_node(source_node)

    # Mock the IAM client
    iam_mock = MagicMock()

    # list_roles paginator returns one role with trust policy
    roles_page = {"Roles": [{
        "Arn": target_arn,
        "RoleName": "TargetRole",
        "AssumeRolePolicyDocument": trust_policy,
    }]}
    paginator_mock = MagicMock()
    paginator_mock.paginate.return_value = [roles_page]
    iam_mock.get_paginator.return_value = paginator_mock

    # _collect_role calls: list_role_policies, list_attached_role_policies, get_role
    iam_mock.get_paginator.side_effect = lambda method: paginator_mock

    def fake_paginator(method):
        p = MagicMock()
        if method == "list_roles":
            p.paginate.return_value = [roles_page]
        elif method == "list_role_policies":
            p.paginate.return_value = [{"PolicyNames": []}]
        elif method == "list_attached_role_policies":
            p.paginate.return_value = [{"AttachedPolicies": []}]
        else:
            p.paginate.return_value = [{}]
        return p

    iam_mock.get_paginator.side_effect = fake_paginator
    iam_mock.get_role.return_value = {
        "Role": {
            "RoleName": "TargetRole",
            "Arn": target_arn,
            "AssumeRolePolicyDocument": trust_policy,
        }
    }

    collected_arns: set[str] = {source_arn}
    from trustblast.patterns import load_builtin_patterns
    patterns = load_builtin_patterns()

    _collect_assume_role_targets(iam_mock, graph, ACCOUNT, collected_arns, patterns)

    # Target role should now be in graph
    assert graph.get_node(target_arn) is not None, "TargetRole was not collected"

    # An ASSUME_ROLE edge should exist from source to target
    edges = graph.get_edges_from(source_arn)
    assume_edges = [e for e in edges if target_arn in e.target_node_id]
    assert len(assume_edges) >= 1, "No ASSUME_ROLE edge created from SourceRole to TargetRole"
