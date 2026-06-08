"""Tests for trustblast.pathfinder module."""

from __future__ import annotations

import pytest

from trustblast.domain import ConfidenceLevelEnum, EdgeType, NodeType, Permission
from trustblast.graph import (
    ADMIN_TERMINAL_ID,
    IdentityGraph,
    IdentityNode,
    PermissionEdge,
)
from trustblast.pathfinder import AdminAccessChecker, AdminCheckResult, PathFinder
from trustblast.patterns import load_builtin_patterns


def make_node(
    node_id: str,
    node_type: NodeType = NodeType.ROLE,
    perms: list[Permission] | None = None,
    policy_arns: list[str] | None = None,
) -> IdentityNode:
    return IdentityNode(
        node_id=node_id,
        node_type=node_type,
        name=node_id.split("/")[-1] if "/" in node_id else node_id,
        arn=node_id,
        account_id="123456789012",
        effective_permissions=perms or [],
        attached_policy_arns=policy_arns or [],
    )


def make_edge(
    src: str,
    dst: str,
    edge_type: EdgeType = EdgeType.ATTACH_POLICY,
    confidence: float = 0.9,
) -> PermissionEdge:
    return PermissionEdge(
        edge_id=f"{src}->{dst}:{edge_type.value}",
        source_node_id=src,
        target_node_id=dst,
        edge_type=edge_type,
        required_actions=["iam:AttachRolePolicy"],
        confidence=confidence,
        confidence_level=ConfidenceLevelEnum.from_score(confidence),
    )


patterns = load_builtin_patterns()


# ---------------------------------------------------------------------------
# AdminAccessChecker tests
# ---------------------------------------------------------------------------

def test_admin_checker_no_perms():
    node = make_node("arn:aws:iam::123456789012:role/LimitedRole")
    checker = AdminAccessChecker()
    result = checker.check(node)
    assert result.is_admin is False
    assert result.evidence == []


def test_admin_checker_wildcard_perm():
    perm = Permission(action="*", resource="*", conditions={}, source="test-policy")
    node = make_node("arn:aws:iam::123456789012:role/AdminRole", perms=[perm])
    checker = AdminAccessChecker()
    result = checker.check(node)
    assert result.is_admin is True
    assert len(result.evidence) > 0


def test_admin_checker_iam_star():
    perm = Permission(action="iam:*", resource="*", conditions={}, source="test-policy")
    node = make_node("arn:aws:iam::123456789012:role/IamAdmin", perms=[perm])
    checker = AdminAccessChecker()
    result = checker.check(node)
    assert result.is_admin is True


def test_admin_checker_administrator_access_policy():
    node = make_node(
        "arn:aws:iam::123456789012:role/PoliciedAdmin",
        policy_arns=["arn:aws:iam::aws:policy/AdministratorAccess"],
    )
    checker = AdminAccessChecker()
    result = checker.check(node)
    assert result.is_admin is True


def test_admin_checker_limited_perms_not_admin():
    perm = Permission(action="s3:GetObject", resource="*", conditions={}, source="test")
    node = make_node("arn:aws:iam::123456789012:role/S3Role", perms=[perm])
    checker = AdminAccessChecker()
    result = checker.check(node)
    assert result.is_admin is False


# ---------------------------------------------------------------------------
# PathFinder tests
# ---------------------------------------------------------------------------

def test_pathfinder_empty_graph():
    g = IdentityGraph()
    pf = PathFinder()
    paths = pf.find_paths("arn:aws:iam::123456789012:role/NoNode", g, patterns)
    assert paths == []


def test_pathfinder_no_paths():
    g = IdentityGraph()
    role = make_node("arn:aws:iam::123456789012:role/Isolated")
    g.add_node(role)
    pf = PathFinder()
    paths = pf.find_paths(role.node_id, g, patterns)
    assert paths == []


def test_pathfinder_direct_admin_wildcard():
    g = IdentityGraph()
    perm = Permission(action="*", resource="*", conditions={}, source="admin-policy")
    role = make_node("arn:aws:iam::123456789012:role/AdminRole", perms=[perm])
    g.add_node(role)
    pf = PathFinder()
    paths = pf.find_paths(role.node_id, g, patterns)
    assert len(paths) >= 1


def test_pathfinder_single_hop():
    g = IdentityGraph()
    user = make_node("arn:aws:iam::123456789012:user/dev", NodeType.USER)
    admin_role = make_node("arn:aws:iam::123456789012:role/Admin")
    g.add_node(user)
    g.add_node(admin_role)
    g.mark_admin_terminal(admin_role.node_id)
    g.add_edge(make_edge(user.node_id, admin_role.node_id, EdgeType.ASSUME_ROLE, 0.9))
    pf = PathFinder()
    paths = pf.find_paths(user.node_id, g, patterns)
    assert any(p.hops == 2 for p in paths)


def test_pathfinder_multi_hop():
    g = IdentityGraph()
    a = "arn:aws:iam::123456789012:user/A"
    b = "arn:aws:iam::123456789012:role/B"
    admin = "arn:aws:iam::123456789012:role/Admin"
    g.add_node(make_node(a, NodeType.USER))
    g.add_node(make_node(b))
    g.add_node(make_node(admin))
    g.mark_admin_terminal(admin)
    g.add_edge(make_edge(a, b, EdgeType.ASSUME_ROLE, 0.8))
    g.add_edge(make_edge(b, admin, EdgeType.ASSUME_ROLE, 0.7))
    pf = PathFinder()
    paths = pf.find_paths(a, g, patterns, max_hops=5)
    assert any(p.hops == 3 for p in paths)


def test_pathfinder_cycle_prevention():
    """A→B→A cycle should not produce infinite loop or bogus paths."""
    g = IdentityGraph()
    a = "arn:aws:iam::123456789012:role/A"
    b = "arn:aws:iam::123456789012:role/B"
    g.add_node(make_node(a))
    g.add_node(make_node(b))
    g.add_edge(make_edge(a, b, EdgeType.ASSUME_ROLE, 0.9))
    g.add_edge(make_edge(b, a, EdgeType.ASSUME_ROLE, 0.9))
    pf = PathFinder()
    paths = pf.find_paths(a, g, patterns, max_hops=10)
    assert paths == []


def test_pathfinder_min_confidence_prune():
    g = IdentityGraph()
    role = "arn:aws:iam::123456789012:role/WeakRole"
    g.add_node(make_node(role))
    edge = PermissionEdge(
        edge_id=f"{role}->ADMIN_TERMINAL:has_policy",
        source_node_id=role,
        target_node_id=ADMIN_TERMINAL_ID,
        edge_type=EdgeType.HAS_POLICY,
        required_actions=["*"],
        confidence=0.05,
        confidence_level=ConfidenceLevelEnum.THEORETICAL,
    )
    g.add_edge(edge)
    pf = PathFinder()
    paths = pf.find_paths(role, g, patterns, min_confidence=0.1)
    assert paths == []


def test_pathfinder_sorted_by_confidence_desc():
    g = IdentityGraph()
    user = "arn:aws:iam::123456789012:user/User"
    admin1 = "arn:aws:iam::123456789012:role/Admin1"
    admin2 = "arn:aws:iam::123456789012:role/Admin2"
    g.add_node(make_node(user, NodeType.USER))
    g.add_node(make_node(admin1))
    g.add_node(make_node(admin2))
    g.mark_admin_terminal(admin1)
    g.mark_admin_terminal(admin2)
    g.add_edge(make_edge(user, admin1, EdgeType.ASSUME_ROLE, 0.9))
    g.add_edge(make_edge(user, admin2, EdgeType.ASSUME_ROLE, 0.5))
    pf = PathFinder()
    paths = pf.find_paths(user, g, patterns)
    if len(paths) >= 2:
        # Higher confidence should come first
        assert paths[0].path_confidence >= paths[1].path_confidence
