"""Tests for permission summary feature (_build_permission_summary)."""

from __future__ import annotations

import pytest

from trustblast.analyzer import _build_permission_summary, _build_identity_metadata
from trustblast.domain import NodeType, Permission
from trustblast.graph import IdentityNode


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _perm(action: str, resource: str = "*") -> Permission:
    return Permission(
        action=action,
        resource=resource,
        conditions={},
        source="test_policy",
        source_api="iam:GetRolePolicy",
        policy_type="identity_managed",
    )


def _make_role_node(perms: list[Permission], name: str = "test-role") -> IdentityNode:
    arn = f"arn:aws:iam::123456789012:role/{name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name=name,
        arn=arn,
        account_id="123456789012",
        effective_permissions=perms,
    )


def _make_user_node(perms: list[Permission], name: str = "test-user") -> IdentityNode:
    arn = f"arn:aws:iam::123456789012:user/{name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.USER,
        name=name,
        arn=arn,
        account_id="123456789012",
        effective_permissions=perms,
    )


# ---------------------------------------------------------------------------
# Test 1: groups by service
# ---------------------------------------------------------------------------

def test_permission_summary_groups_by_service():
    perms = [
        _perm("s3:GetObject"),
        _perm("ec2:DescribeInstances"),
    ]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    assert "s3" in summary["actions_by_service"]
    assert "ec2" in summary["actions_by_service"]
    assert summary["total_service_count"] == 2
    # Each service has one action
    assert len(summary["actions_by_service"]["s3"]) == 1
    assert len(summary["actions_by_service"]["ec2"]) == 1


# ---------------------------------------------------------------------------
# Test 2: writable service detection
# ---------------------------------------------------------------------------

def test_writable_service_detection():
    perms = [
        _perm("s3:PutObject"),
        _perm("ec2:DescribeInstances"),  # read-only
    ]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    assert "s3" in summary["writable_services"]
    # ec2 has only Describe which is read
    assert "ec2" not in summary["writable_services"]


# ---------------------------------------------------------------------------
# Test 3: read-only service is not writable
# ---------------------------------------------------------------------------

def test_read_only_not_writable():
    perms = [
        _perm("s3:GetObject"),
        _perm("s3:ListBucket"),
    ]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    assert "s3" not in summary["writable_services"]


# ---------------------------------------------------------------------------
# Test 4: notable permissions detected
# ---------------------------------------------------------------------------

def test_notable_permissions_detected():
    perms = [
        _perm("secretsmanager:GetSecretValue"),
        _perm("s3:GetObject"),
    ]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    notable_actions = {n["action"] for n in summary["notable_permissions"]}
    assert "secretsmanager:getsecretvalue" in notable_actions
    assert "s3:getobject" in notable_actions


# ---------------------------------------------------------------------------
# Test 5: partial pattern match (has iam:PassRole but not lambda:CreateFunction)
# ---------------------------------------------------------------------------

def test_partial_pattern_match():
    # passrole_lambda requires iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction
    # Give only iam:PassRole — should produce a partial match
    perms = [
        _perm("iam:PassRole"),
    ]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    partial_ids = {p["pattern_id"] for p in summary["partial_pattern_matches"]}
    assert "passrole_lambda" in partial_ids

    # Verify the entry has expected fields
    entry = next(p for p in summary["partial_pattern_matches"] if p["pattern_id"] == "passrole_lambda")
    # pct_complete > 0 means at least one requirement is satisfied
    assert entry["pct_complete"] > 0
    assert entry["pct_complete"] < 100
    assert len(entry["missing_actions"]) > 0


# ---------------------------------------------------------------------------
# Test 6: no partial when full match (full passrole_lambda)
# ---------------------------------------------------------------------------

def test_no_partial_when_full_match():
    # passrole_lambda: iam:PassRole + lambda:CreateFunction + lambda:InvokeFunction (resource *)
    perms = [
        _perm("iam:PassRole"),
        _perm("lambda:CreateFunction"),
        _perm("lambda:InvokeFunction"),
    ]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    partial_ids = {p["pattern_id"] for p in summary["partial_pattern_matches"]}
    # passrole_lambda is a FULL match — it must NOT appear in partial_matches
    assert "passrole_lambda" not in partial_ids


# ---------------------------------------------------------------------------
# Test 7: empty permissions → no summary
# ---------------------------------------------------------------------------

def test_empty_permissions_no_summary():
    node = _make_role_node(perms=[])
    # _build_identity_metadata should not include permission_summary key
    meta = _build_identity_metadata(node)
    assert "permission_summary" not in meta


# ---------------------------------------------------------------------------
# Test 8: wildcard * covers all notable actions
# ---------------------------------------------------------------------------

def test_wildcard_covers_all_notable():
    perms = [_perm("*")]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    # Should have a single "Full admin wildcard" entry
    assert len(summary["notable_permissions"]) == 1
    assert summary["notable_permissions"][0]["action"] == "*"
    assert "Full admin wildcard" in summary["notable_permissions"][0]["description"]


# ---------------------------------------------------------------------------
# Test 9: service wildcard (s3:*) matches s3 notable actions
# ---------------------------------------------------------------------------

def test_service_wildcard_matches_notable():
    perms = [_perm("s3:*")]
    node = _make_role_node(perms)
    summary = _build_permission_summary(node)

    # s3:* should be writable
    assert "s3" in summary["writable_services"]

    # notable actions for s3 should be present
    notable_actions = {n["action"] for n in summary["notable_permissions"]}
    assert "s3:getobject" in notable_actions
    assert "s3:putobject" in notable_actions


# ---------------------------------------------------------------------------
# Test 10: permission_summary appears in identity_metadata when perms present
# ---------------------------------------------------------------------------

def test_permission_summary_in_metadata():
    perms = [_perm("s3:GetObject"), _perm("iam:PassRole")]
    node = _make_user_node(perms)
    meta = _build_identity_metadata(node)

    assert "permission_summary" in meta
    summary = meta["permission_summary"]
    assert summary["total_action_count"] == 2
    assert summary["total_service_count"] == 2
