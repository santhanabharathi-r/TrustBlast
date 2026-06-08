"""Tests for Part 1B: Service role detection."""

from __future__ import annotations

import pytest

from trustblast.collector import _is_service_role
from trustblast.graph import IdentityGraph, IdentityNode, PermissionEdge, ADMIN_TERMINAL_ID
from trustblast.domain import NodeType, EdgeType, ConfidenceLevelEnum, Permission
from trustblast.analyzer import analyze_graph


def _lambda_trust() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _ec2_trust() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "ec2.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _mixed_trust() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {
                    "Service": "lambda.amazonaws.com",
                    "AWS": "arn:aws:iam::123456789012:role/some-role",
                },
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _wildcard_trust() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "sts:AssumeRole",
            }
        ],
    }


def _account_trust() -> dict:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


# 1. Role with only *.amazonaws.com → is_service_role=True
def test_service_only_trust_policy():
    assert _is_service_role(_lambda_trust()) is True
    assert _is_service_role(_ec2_trust()) is True


# 2. Role with both service and AWS account → is_service_role=False
def test_mixed_trust_policy_not_service():
    assert _is_service_role(_mixed_trust()) is False


# 3. Trust policy with Principal: "*" → is_service_role=False
def test_wildcard_trust_not_service():
    assert _is_service_role(_wildcard_trust()) is False


# 4. Service role findings have service role assumption record
def test_service_role_finding_has_annotation():
    arn = "arn:aws:iam::123456789012:role/my-lambda-role"
    graph = IdentityGraph()

    perms = [Permission(
        action="iam:AttachRolePolicy",
        resource="*",
        conditions={},
        source="test_policy",
        source_api="iam:GetRolePolicy",
        policy_type="identity_managed",
    )]
    node = IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name="my-lambda-role",
        arn=arn,
        account_id="123456789012",
        effective_permissions=perms,
        trust_policy=_lambda_trust(),
        is_service_role=True,
    )
    graph.add_node(node)

    edge = PermissionEdge(
        edge_id=f"{arn}->{ADMIN_TERMINAL_ID}:attach_policy",
        source_node_id=arn,
        target_node_id=ADMIN_TERMINAL_ID,
        edge_type=EdgeType.ATTACH_POLICY,
        required_actions=["iam:AttachRolePolicy"],
        confidence=0.9,
        confidence_level=ConfidenceLevelEnum.HIGH,
        scp_unresolved=False,
        matched_pattern_id="attach_policy",
        evidence_refs=[{
            "action": "iam:AttachRolePolicy",
            "resource": "*",
            "source": "test_policy",
            "source_api": "iam:GetRolePolicy",
            "policy_type": "identity_managed",
            "policy_version_id": "",
            "retrieved_at": "2026-01-01T00:00:00Z",
            "statement_index": 0,
            "raw_statement": {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"},
        }],
    )
    graph.add_edge(edge)

    finding_set = analyze_graph(arn=arn, graph=graph)
    assert len(finding_set.findings) > 0
    finding = finding_set.findings[0]

    # Should have service role assumption
    assumption_descriptions = [a.description for a in finding.assumptions]
    assert any("service role" in d.lower() for d in assumption_descriptions)
    # Title should have [service role] prefix
    assert "[service role]" in finding.title
    # Confidence should be reduced
    assert finding.confidence.score <= 0.9


# 5. Non-service role findings don't have the annotation
def test_human_role_no_annotation():
    arn = "arn:aws:iam::123456789012:role/human-role"
    graph = IdentityGraph()

    perms = [Permission(
        action="iam:AttachRolePolicy",
        resource="*",
        conditions={},
        source="test_policy",
        source_api="iam:GetRolePolicy",
        policy_type="identity_managed",
    )]
    node = IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name="human-role",
        arn=arn,
        account_id="123456789012",
        effective_permissions=perms,
        trust_policy=_account_trust(),
        is_service_role=False,
    )
    graph.add_node(node)

    edge = PermissionEdge(
        edge_id=f"{arn}->{ADMIN_TERMINAL_ID}:attach_policy",
        source_node_id=arn,
        target_node_id=ADMIN_TERMINAL_ID,
        edge_type=EdgeType.ATTACH_POLICY,
        required_actions=["iam:AttachRolePolicy"],
        confidence=0.9,
        confidence_level=ConfidenceLevelEnum.HIGH,
        scp_unresolved=False,
        matched_pattern_id="attach_policy",
        evidence_refs=[{
            "action": "iam:AttachRolePolicy",
            "resource": "*",
            "source": "test_policy",
            "source_api": "iam:GetRolePolicy",
            "policy_type": "identity_managed",
            "policy_version_id": "",
            "retrieved_at": "2026-01-01T00:00:00Z",
            "statement_index": 0,
            "raw_statement": {"Effect": "Allow", "Action": "iam:AttachRolePolicy", "Resource": "*"},
        }],
    )
    graph.add_edge(edge)

    finding_set = analyze_graph(arn=arn, graph=graph)
    assert len(finding_set.findings) > 0
    finding = finding_set.findings[0]

    # Should NOT have service role annotation
    assumption_descriptions = [a.description for a in finding.assumptions]
    assert not any("service role" in d.lower() and "trust policy only allows" in d.lower()
                   for d in assumption_descriptions)
    assert "[service role]" not in finding.title


# 6. Role trusting lambda.amazonaws.com → is_service_role=True
def test_lambda_execution_role_is_service():
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    assert _is_service_role(trust) is True


def test_is_service_role_empty_trust():
    assert _is_service_role({}) is False
    assert _is_service_role({"Statement": []}) is False


def test_is_service_role_deny_only():
    trust = {
        "Statement": [
            {
                "Effect": "Deny",
                "Principal": {"Service": "lambda.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ]
    }
    # Only Deny statements — no Allow principals → False
    assert _is_service_role(trust) is False


def test_is_service_role_multiple_services():
    trust = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": ["lambda.amazonaws.com", "ec2.amazonaws.com"]},
                "Action": "sts:AssumeRole",
            }
        ]
    }
    assert _is_service_role(trust) is True
