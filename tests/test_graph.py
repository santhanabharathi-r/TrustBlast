"""Tests for trustblast.graph module."""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from trustblast.domain import ConfidenceLevelEnum, EdgeType, NodeType, Permission
from trustblast.graph import (
    ADMIN_TERMINAL_ID,
    AttackPath,
    IdentityGraph,
    IdentityNode,
    PermissionEdge,
)


FIXTURES = Path(__file__).parent / "fixtures" / "graphs"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_node(
    node_id: str,
    node_type: NodeType = NodeType.ROLE,
    account_id: str = "123456789012",
    perms: list[Permission] | None = None,
) -> IdentityNode:
    return IdentityNode(
        node_id=node_id,
        node_type=node_type,
        name=node_id.split("/")[-1] if "/" in node_id else node_id,
        arn=node_id,
        account_id=account_id,
        effective_permissions=perms or [],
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


# ---------------------------------------------------------------------------
# Node tests
# ---------------------------------------------------------------------------

def test_admin_terminal_node_exists_at_init():
    g = IdentityGraph()
    node = g.get_node(ADMIN_TERMINAL_ID)
    assert node is not None
    assert node.node_type == NodeType.ADMIN_TERMINAL


def test_add_node():
    g = IdentityGraph()
    role = make_node("arn:aws:iam::123456789012:role/TestRole")
    g.add_node(role)
    assert g.get_node("arn:aws:iam::123456789012:role/TestRole") is not None


def test_add_multiple_nodes():
    g = IdentityGraph()
    for i in range(5):
        g.add_node(make_node(f"arn:aws:iam::123456789012:role/Role{i}"))
    ids = g.node_ids()
    assert len([n for n in ids if n != ADMIN_TERMINAL_ID]) == 5


# ---------------------------------------------------------------------------
# Edge tests
# ---------------------------------------------------------------------------

def test_add_edge():
    g = IdentityGraph()
    role = make_node("arn:aws:iam::123456789012:role/TestRole")
    g.add_node(role)
    edge = make_edge("arn:aws:iam::123456789012:role/TestRole", ADMIN_TERMINAL_ID)
    g.add_edge(edge)
    edges = g.get_edges_from("arn:aws:iam::123456789012:role/TestRole")
    assert len(edges) == 1
    assert edges[0].target_node_id == ADMIN_TERMINAL_ID


def test_reverse_index_populated():
    g = IdentityGraph()
    role = make_node("arn:aws:iam::123456789012:role/TestRole")
    g.add_node(role)
    edge = make_edge("arn:aws:iam::123456789012:role/TestRole", ADMIN_TERMINAL_ID)
    g.add_edge(edge)
    edges_to_admin = g.get_edges_to(ADMIN_TERMINAL_ID)
    assert any(e.source_node_id == "arn:aws:iam::123456789012:role/TestRole"
               for e in edges_to_admin)


# ---------------------------------------------------------------------------
# mark_admin_terminal tests
# ---------------------------------------------------------------------------

def test_mark_admin_terminal_creates_edge():
    g = IdentityGraph()
    role_arn = "arn:aws:iam::123456789012:role/AdminRole"
    g.add_node(make_node(role_arn))
    g.mark_admin_terminal(role_arn, reason="AdministratorAccess attached")
    edges = g.get_edges_from(role_arn)
    assert any(e.target_node_id == ADMIN_TERMINAL_ID for e in edges)


def test_mark_admin_terminal_sets_is_admin():
    g = IdentityGraph()
    role_arn = "arn:aws:iam::123456789012:role/AdminRole"
    g.add_node(make_node(role_arn))
    g.mark_admin_terminal(role_arn)
    node = g.get_node(role_arn)
    assert node is not None
    assert node.is_admin is True


def test_mark_nonexistent_node_no_crash():
    g = IdentityGraph()
    g.mark_admin_terminal("arn:aws:iam::123456789012:role/NoSuchRole")
    # Should not raise


# ---------------------------------------------------------------------------
# find_admin_paths tests
# ---------------------------------------------------------------------------

def test_find_admin_paths_empty_graph():
    g = IdentityGraph()
    paths = g.find_admin_paths("arn:aws:iam::123456789012:role/NoNode")
    assert paths == []


def test_find_admin_paths_direct():
    g = IdentityGraph()
    role_arn = "arn:aws:iam::123456789012:role/AdminRole"
    g.add_node(make_node(role_arn))
    g.mark_admin_terminal(role_arn)
    paths = g.find_admin_paths(role_arn)
    assert len(paths) == 1
    assert paths[0].hops == 1
    assert paths[0].source_arn == role_arn


def test_find_admin_paths_single_hop():
    g = IdentityGraph()
    user_arn = "arn:aws:iam::123456789012:user/dev-user"
    admin_role = "arn:aws:iam::123456789012:role/AdminRole"
    g.add_node(make_node(user_arn, NodeType.USER))
    g.add_node(make_node(admin_role))
    # Admin role connects to ADMIN_TERMINAL
    g.mark_admin_terminal(admin_role)
    # User can assume admin role
    assume_edge = make_edge(user_arn, admin_role, EdgeType.ASSUME_ROLE, 0.9)
    g.add_edge(assume_edge)
    paths = g.find_admin_paths(user_arn)
    assert len(paths) >= 1
    assert any(p.hops == 2 for p in paths)


def test_find_admin_paths_multi_hop():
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
    paths = g.find_admin_paths(a, max_hops=5)
    assert any(p.hops == 3 for p in paths)


def test_find_admin_paths_cycle_prevention():
    """A→B→A should not loop infinitely."""
    g = IdentityGraph()
    a = "arn:aws:iam::123456789012:role/A"
    b = "arn:aws:iam::123456789012:role/B"
    g.add_node(make_node(a))
    g.add_node(make_node(b))
    g.add_edge(make_edge(a, b, EdgeType.ASSUME_ROLE, 0.9))
    g.add_edge(make_edge(b, a, EdgeType.ASSUME_ROLE, 0.9))
    # No path to ADMIN_TERMINAL, but should not hang
    paths = g.find_admin_paths(a, max_hops=10)
    assert paths == []


def test_find_admin_paths_min_confidence_prune():
    g = IdentityGraph()
    role_arn = "arn:aws:iam::123456789012:role/WeakRole"
    g.add_node(make_node(role_arn))
    edge = PermissionEdge(
        edge_id=f"{role_arn}->ADMIN_TERMINAL:has_policy",
        source_node_id=role_arn,
        target_node_id=ADMIN_TERMINAL_ID,
        edge_type=EdgeType.HAS_POLICY,
        required_actions=["*"],
        confidence=0.05,  # very low
        confidence_level=ConfidenceLevelEnum.THEORETICAL,
    )
    g.add_edge(edge)
    # With min_confidence=0.1, this path should be pruned
    paths = g.find_admin_paths(role_arn, min_confidence=0.1)
    assert paths == []


def test_find_admin_paths_weakest_link_confidence():
    g = IdentityGraph()
    a = "arn:aws:iam::123456789012:user/A"
    b = "arn:aws:iam::123456789012:role/B"
    g.add_node(make_node(a, NodeType.USER))
    g.add_node(make_node(b))
    g.mark_admin_terminal(b)
    g.add_edge(make_edge(a, b, EdgeType.ASSUME_ROLE, 0.4))
    paths = g.find_admin_paths(a, min_confidence=0.1)
    # path_confidence should be 0.4 (the weak link), not some higher value
    assert len(paths) >= 1
    assert paths[0].path_confidence <= 0.4


# ---------------------------------------------------------------------------
# Serialization tests
# ---------------------------------------------------------------------------

def test_to_dict_from_dict_roundtrip():
    g = IdentityGraph()
    role_arn = "arn:aws:iam::123456789012:role/TestRole"
    g.add_node(make_node(role_arn))
    g.mark_admin_terminal(role_arn)
    d = g.to_dict()
    g2 = IdentityGraph.from_dict(d)
    assert g2.get_node(role_arn) is not None
    assert len(g2.get_edges_from(role_arn)) >= 1


def test_fixture_simple_role_loads():
    fixture_path = FIXTURES / "simple_role.json"
    with open(fixture_path) as f:
        data = json.load(f)
    g = IdentityGraph.from_dict(data)
    role_arn = "arn:aws:iam::123456789012:role/DevOpsRole"
    assert g.get_node(role_arn) is not None
    paths = g.find_admin_paths(role_arn)
    assert len(paths) >= 1


def test_scp_unresolved_caps_confidence():
    edge = PermissionEdge(
        edge_id="a->b:attach_policy",
        source_node_id="a",
        target_node_id="b",
        edge_type=EdgeType.ATTACH_POLICY,
        required_actions=["iam:AttachRolePolicy"],
        confidence=0.95,
        confidence_level=ConfidenceLevelEnum.HIGH,
        scp_unresolved=True,
    )
    # __post_init__ should cap confidence at 0.7
    assert edge.confidence <= 0.7
