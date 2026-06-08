"""
Tests for trustblast.analyzer module.
Uses pre-built fixture graphs to avoid live AWS calls.
"""

from __future__ import annotations

import json
import pytest
from pathlib import Path

from trustblast.analyzer import analyze_graph
from trustblast.domain import ConfidenceLevelEnum, EdgeType, FindingType, NodeType, Permission
from trustblast.findings import FindingSet
from trustblast.graph import (
    ADMIN_TERMINAL_ID,
    IdentityGraph,
    IdentityNode,
    PermissionEdge,
)
from trustblast.patterns import load_builtin_patterns

FIXTURES = Path(__file__).parent / "fixtures" / "graphs"

patterns = load_builtin_patterns()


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


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_empty_graph_returns_empty_finding_set():
    g = IdentityGraph()
    arn = "arn:aws:iam::123456789012:role/EmptyRole"
    g.add_node(make_node(arn))
    fs = analyze_graph(arn, g, patterns)
    assert isinstance(fs, FindingSet)
    assert fs.total_findings == 0
    assert fs.has_high_confidence is False


def test_admin_node_returns_direct_admin_finding():
    g = IdentityGraph()
    arn = "arn:aws:iam::123456789012:role/AdminRole"
    perm = Permission(action="*", resource="*", conditions={}, source="admin-policy")
    node = make_node(arn, perms=[perm])
    g.add_node(node)
    fs = analyze_graph(arn, g, patterns)
    assert fs.total_findings >= 1
    assert any(f.finding_type == FindingType.DIRECT_ADMIN for f in fs.findings)


def test_escalation_path_returns_privilege_escalation_finding():
    g = IdentityGraph()
    user_arn = "arn:aws:iam::123456789012:user/dev-user"
    admin_role = "arn:aws:iam::123456789012:role/Admin"
    g.add_node(make_node(user_arn, NodeType.USER))
    g.add_node(make_node(admin_role))
    g.mark_admin_terminal(admin_role)
    g.add_edge(make_edge(user_arn, admin_role, EdgeType.ASSUME_ROLE, 0.8))
    fs = analyze_graph(user_arn, g, patterns)
    assert fs.total_findings >= 1
    assert any(f.finding_type == FindingType.PRIVILEGE_ESCALATION for f in fs.findings)


def test_finding_has_valid_structure():
    g = IdentityGraph()
    arn = "arn:aws:iam::123456789012:role/TestRole"
    perm = Permission(action="*", resource="*", conditions={}, source="admin")
    g.add_node(make_node(arn, perms=[perm]))
    fs = analyze_graph(arn, g, patterns)
    if fs.total_findings > 0:
        f = fs.findings[0]
        assert f.finding_id
        assert len(f.finding_id) == 64
        assert f.analyzed_arn == arn
        assert f.path_length == len(f.attack_path)
        assert f.path_length >= 1


def test_finding_confidence_not_exceeds_step():
    """Confidence at finding level must not exceed any step confidence."""
    g = IdentityGraph()
    arn = "arn:aws:iam::123456789012:role/TestRole"
    perm = Permission(action="*", resource="*", conditions={}, source="admin")
    g.add_node(make_node(arn, perms=[perm]))
    fs = analyze_graph(arn, g, patterns)
    for f in fs.findings:
        for step in f.attack_path:
            assert f.confidence.score <= step.step_confidence + 1e-9


def test_finding_set_from_fixture():
    fixture_path = FIXTURES / "simple_role.json"
    with open(fixture_path) as fh:
        data = json.load(fh)
    g = IdentityGraph.from_dict(data)
    arn = "arn:aws:iam::123456789012:role/DevOpsRole"
    fs = analyze_graph(arn, g, patterns)
    assert fs.total_findings >= 1


def test_no_admin_no_escalation_empty():
    """Node with only s3:GetObject should produce no findings."""
    g = IdentityGraph()
    arn = "arn:aws:iam::123456789012:role/S3ReadRole"
    perm = Permission(action="s3:GetObject", resource="arn:aws:s3:::my-bucket/*",
                      conditions={}, source="s3-policy")
    g.add_node(make_node(arn, perms=[perm]))
    fs = analyze_graph(arn, g, patterns)
    assert fs.total_findings == 0


def test_finding_set_metadata():
    g = IdentityGraph()
    arn = "arn:aws:iam::123456789012:role/TestRole"
    g.add_node(make_node(arn))
    fs = analyze_graph(arn, g, patterns)
    assert fs.account_id == "123456789012"
    assert fs.analyzed_arn == arn
    assert fs.run_id
    assert fs.scan_started_at
    assert fs.scan_completed_at
