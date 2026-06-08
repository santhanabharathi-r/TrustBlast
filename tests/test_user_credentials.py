"""Tests for Part 1A: User credential enrichment."""

from __future__ import annotations

from unittest.mock import MagicMock, patch
from botocore.exceptions import ClientError

import pytest

from trustblast.graph import IdentityNode
from trustblast.domain import NodeType
from trustblast.collector import _enrich_user_credentials
from trustblast.analyzer import analyze_graph, _path_to_finding
from trustblast.graph import IdentityGraph, PermissionEdge
from trustblast.domain import EdgeType, ConfidenceLevelEnum


def _make_user_node(
    arn: str = "arn:aws:iam::123456789012:user/alice",
    **kwargs,
) -> IdentityNode:
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.USER,
        name=arn.split("/")[-1],
        arn=arn,
        account_id="123456789012",
        **kwargs,
    )


def _make_client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": ""}}, "operation")


# 1. IdentityNode for user serializes new credential fields
def test_user_node_has_credential_fields():
    node = _make_user_node(
        has_active_access_key=True,
        access_key_count=2,
        access_key_last_used="2026-01-15T00:00:00+00:00",
        has_login_profile=True,
        password_last_used="2026-01-10T00:00:00+00:00",
        mfa_enabled=False,
        mfa_device_count=0,
    )
    assert node.has_active_access_key is True
    assert node.access_key_count == 2
    assert node.access_key_last_used == "2026-01-15T00:00:00+00:00"
    assert node.has_login_profile is True
    assert node.password_last_used == "2026-01-10T00:00:00+00:00"
    assert node.mfa_enabled is False
    assert node.mfa_device_count == 0


# 2. User with active key gets has_active_access_key=True
def test_active_access_key_flagged():
    iam = MagicMock()
    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Active"},
        ]
    }
    iam.get_access_key_last_used.return_value = {
        "AccessKeyLastUsed": {"LastUsedDate": "2026-01-15T00:00:00+00:00", "ServiceName": "iam"}
    }
    iam.get_login_profile.side_effect = _make_client_error("NoSuchEntity")
    iam.list_mfa_devices.return_value = {"MFADevices": []}

    result = _enrich_user_credentials(iam, "alice")
    assert result["has_active_access_key"] is True
    assert result["access_key_count"] == 1


# 3. Inactive key doesn't set has_active_access_key
def test_inactive_key_not_flagged():
    iam = MagicMock()
    iam.list_access_keys.return_value = {
        "AccessKeyMetadata": [
            {"AccessKeyId": "AKIAIOSFODNN7EXAMPLE", "Status": "Inactive"},
        ]
    }
    iam.get_login_profile.side_effect = _make_client_error("NoSuchEntity")
    iam.list_mfa_devices.return_value = {"MFADevices": []}

    result = _enrich_user_credentials(iam, "alice")
    assert result["has_active_access_key"] is False
    assert result["access_key_count"] == 1


# 4. User with login profile gets has_login_profile=True
def test_login_profile_detected():
    iam = MagicMock()
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}
    iam.get_login_profile.return_value = {"LoginProfile": {"UserName": "alice"}}
    iam.list_mfa_devices.return_value = {"MFADevices": []}

    result = _enrich_user_credentials(iam, "alice")
    assert result["has_login_profile"] is True


# 5. User without login profile gets has_login_profile=False
def test_no_login_profile():
    iam = MagicMock()
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}
    iam.get_login_profile.side_effect = _make_client_error("NoSuchEntity")
    iam.list_mfa_devices.return_value = {"MFADevices": []}

    result = _enrich_user_credentials(iam, "alice")
    assert result["has_login_profile"] is False


# 6. User with MFA device gets mfa_enabled=True
def test_mfa_enabled_detected():
    iam = MagicMock()
    iam.list_access_keys.return_value = {"AccessKeyMetadata": []}
    iam.get_login_profile.side_effect = _make_client_error("NoSuchEntity")
    iam.list_mfa_devices.return_value = {
        "MFADevices": [{"UserName": "alice", "SerialNumber": "arn:aws:iam::123:mfa/alice"}]
    }

    result = _enrich_user_credentials(iam, "alice")
    assert result["mfa_enabled"] is True
    assert result["mfa_device_count"] == 1


# 7. User with no active credentials should have findings noted as requiring re-enablement
def test_user_no_credentials_no_active_paths():
    """User with no access keys and no console password gets an assumption in findings."""
    from trustblast.graph import IdentityGraph, PermissionEdge, ADMIN_TERMINAL_ID
    from trustblast.domain import Permission, EdgeType, ConfidenceLevelEnum

    arn = "arn:aws:iam::123456789012:user/alice"
    graph = IdentityGraph()

    perms = [Permission(
        action="iam:AttachRolePolicy",
        resource="*",
        conditions={},
        source="test_policy",
        source_api="iam:GetUserPolicy",
        policy_type="identity_managed",
    )]
    node = _make_user_node(
        arn=arn,
        effective_permissions=perms,
        has_active_access_key=False,
        has_login_profile=False,
        mfa_enabled=False,
    )
    graph.add_node(node)

    # Add a direct edge to admin terminal to simulate a finding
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
            "source_api": "iam:GetUserPolicy",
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
    # Should have an assumption about no credentials
    assumption_descriptions = [a.description for a in finding.assumptions]
    assert any("no access keys and no console password" in d for d in assumption_descriptions)


# 8. IdentityNode with user fields serializes/deserializes correctly
def test_serialization_roundtrip():
    node = _make_user_node(
        has_active_access_key=True,
        access_key_count=1,
        access_key_last_used="2026-01-15T00:00:00+00:00",
        has_login_profile=True,
        password_last_used="2026-01-10T00:00:00+00:00",
        mfa_enabled=True,
        mfa_device_count=1,
    )
    d = node.to_dict()
    restored = IdentityNode.from_dict(d)

    assert restored.has_active_access_key is True
    assert restored.access_key_count == 1
    assert restored.access_key_last_used == "2026-01-15T00:00:00+00:00"
    assert restored.has_login_profile is True
    assert restored.password_last_used == "2026-01-10T00:00:00+00:00"
    assert restored.mfa_enabled is True
    assert restored.mfa_device_count == 1


def test_serialization_backward_compat():
    """Old snapshots without credential fields deserialize with defaults."""
    d = {
        "node_id": "arn:aws:iam::123456789012:user/alice",
        "node_type": "user",
        "name": "alice",
        "arn": "arn:aws:iam::123456789012:user/alice",
        "account_id": "123456789012",
    }
    node = IdentityNode.from_dict(d)
    assert node.has_active_access_key is False
    assert node.access_key_count == 0
    assert node.mfa_enabled is False
    assert node.is_service_role is False
