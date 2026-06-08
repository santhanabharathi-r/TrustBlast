"""
Negative test cases — roles that should produce ZERO findings.
These validate that trustblast does not generate false positives for
common low-privilege permission sets.
"""

from __future__ import annotations

import pytest

from trustblast.analyzer import analyze_graph
from trustblast.collector import _apply_deny_filter, _build_escalation_edges
from trustblast.domain import NodeType, Permission
from trustblast.graph import ADMIN_TERMINAL_ID, IdentityGraph, IdentityNode
from trustblast.patterns import load_builtin_patterns

ACCOUNT_ID = "123456789012"
patterns = load_builtin_patterns()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_perm(action: str, resource: str = "*", source: str = "test-policy") -> Permission:
    return Permission(action=action, resource=resource, conditions={}, source=source)


def make_perm_with_raw(
    action: str,
    resource: str = "*",
    raw_statement: dict | None = None,
) -> Permission:
    return Permission(
        action=action,
        resource=resource,
        conditions={},
        source="test-policy",
        raw_statement=raw_statement or {},
    )


def make_role(
    name: str,
    perms: list[Permission],
    is_admin: bool = False,
) -> IdentityNode:
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/{name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name=name,
        arn=arn,
        account_id=ACCOUNT_ID,
        effective_permissions=perms,
        is_admin=is_admin,
    )


def build_graph_with_escalation(*nodes: IdentityNode) -> IdentityGraph:
    """Build graph, add nodes, run escalation edge builder, mark admin nodes."""
    g = IdentityGraph()
    for node in nodes:
        g.add_node(node)
        if node.is_admin:
            g.mark_admin_terminal(node.node_id)
    _build_escalation_edges(g, patterns)
    return g


def assert_no_findings(role: IdentityNode, extra_nodes: list[IdentityNode] | None = None) -> None:
    all_nodes = [role] + (extra_nodes or [])
    g = build_graph_with_escalation(*all_nodes)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings == 0, (
        f"Expected zero findings for {role.name}, but got {fs.total_findings}: "
        f"{[f.pattern_id for f in fs.findings]}"
    )


# ---------------------------------------------------------------------------
# Negative test cases
# ---------------------------------------------------------------------------

def test_read_only_s3_no_findings():
    """Role with only s3:GetObject and s3:ListBucket should produce no findings."""
    role = make_role("read-only-s3", [
        make_perm("s3:GetObject"),
        make_perm("s3:ListBucket"),
    ])
    assert_no_findings(role)


def test_read_only_ec2_no_findings():
    """Role with only ec2:Describe* permissions should produce no findings."""
    role = make_role("read-only-ec2", [
        make_perm("ec2:DescribeInstances"),
        make_perm("ec2:DescribeSecurityGroups"),
        make_perm("ec2:DescribeVpcs"),
    ])
    assert_no_findings(role)


def test_cloudwatch_logs_no_findings():
    """Role with only CloudWatch Logs permissions should produce no findings."""
    role = make_role("cloudwatch-logs", [
        make_perm("logs:GetLogEvents"),
        make_perm("logs:PutLogEvents"),
        make_perm("logs:CreateLogGroup"),
        make_perm("logs:CreateLogStream"),
    ])
    assert_no_findings(role)


def test_passrole_to_nonadmin_role_no_findings():
    """
    Role with iam:PassRole scoped to a specific non-admin role ARN
    should NOT trigger any passrole_* finding.
    """
    safe_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/safe-execution-role"
    safe_role = make_role("safe-execution-role", [make_perm("s3:GetObject")])

    role = make_role("passrole-scoped", [
        make_perm("iam:PassRole", resource=safe_role_arn),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
    ])
    # safe-role must be in the graph so the resource check works
    assert_no_findings(role, extra_nodes=[safe_role])


def test_passrole_lambda_missing_invoke_no_findings():
    """
    iam:PassRole + lambda:CreateFunction but NO lambda:InvokeFunction
    → passrole_lambda pattern is incomplete, no finding.
    """
    role = make_role("passrole-no-invoke", [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        # missing lambda:InvokeFunction
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    passrole_lambda_findings = [f for f in fs.findings if f.pattern_id == "passrole_lambda"]
    assert len(passrole_lambda_findings) == 0, (
        "passrole_lambda should NOT fire without lambda:InvokeFunction"
    )


def test_passrole_ec2_with_passed_to_lambda_no_ec2_finding():
    """
    PassRole + PassedToService=lambda.amazonaws.com + ec2:RunInstances
    → no passrole_ec2 finding (PassedToService excludes EC2).
    """
    passrole_perm = Permission(
        action="iam:PassRole",
        resource="*",
        conditions={"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
        source="test-policy",
        raw_statement={
            "Effect": "Allow",
            "Action": "iam:PassRole",
            "Resource": "*",
            "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}},
        },
    )
    role = make_role("passrole-lambda-condition", [
        passrole_perm,
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
        make_perm("ec2:RunInstances"),
        make_perm("iam:AddRoleToInstanceProfile"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    ec2_findings = [f for f in fs.findings if f.pattern_id == "passrole_ec2"]
    assert len(ec2_findings) == 0, (
        "passrole_ec2 should NOT fire when PassedToService=lambda.amazonaws.com"
    )


def test_deny_blocks_admin_wildcard():
    """
    Allow * on * + Deny iam:* → no IAM escalation findings
    (iam:* actions are denied, so no IAM escalation patterns match).
    """
    allows = [make_perm("*")]
    denies = [make_perm("iam:*")]
    filtered = _apply_deny_filter(allows, denies)

    role = make_role("deny-iam-star", filtered)
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    iam_findings = [
        f for f in fs.findings
        if any(
            "iam:" in step.action.lower()
            for step in f.attack_path
        )
    ]
    assert len(iam_findings) == 0, (
        f"No IAM escalation findings should exist after Deny iam:*; "
        f"got: {[(f.pattern_id, [s.action for s in f.attack_path]) for f in iam_findings]}"
    )


def test_empty_policy_no_findings():
    """Role with no policies → no findings."""
    role = make_role("empty-role", [])
    assert_no_findings(role)
