"""
Tests for trustblast.collector module.
Uses unittest.mock to stub boto3 calls rather than moto, which may have
Python 3.14 compatibility issues.
"""

from __future__ import annotations

import json
from unittest.mock import MagicMock, patch

import pytest

from trustblast.collector import (
    _extract_permissions_from_policy_doc,
    _parse_arn,
    collect,
)
from trustblast.domain import NodeType
from trustblast.graph import ADMIN_TERMINAL_ID


# ---------------------------------------------------------------------------
# Helper / fixture data
# ---------------------------------------------------------------------------

USER_ARN = "arn:aws:iam::123456789012:user/test-user"
ROLE_ARN = "arn:aws:iam::123456789012:role/TestRole"
ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

ADMIN_POLICY_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}

LIMITED_POLICY_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}],
}


def make_iam_client_mock(
    list_user_policies=None,
    list_attached_user_policies=None,
    get_user_policy=None,
    get_user=None,
    list_groups_for_user=None,
    list_role_policies=None,
    list_attached_role_policies=None,
    get_role_policy=None,
    get_role=None,
    get_policy=None,
    get_policy_version=None,
) -> MagicMock:
    """Create a mock IAM client with sensible defaults."""
    mock = MagicMock()

    # Paginators
    def make_paginator(method):
        pag = MagicMock()
        data = {
            "list_user_policies": list_user_policies or [],
            "list_attached_user_policies": list_attached_user_policies or [],
            "list_groups_for_user": list_groups_for_user or [],
            "list_role_policies": list_role_policies or [],
            "list_attached_role_policies": list_attached_role_policies or [],
        }.get(method, [])
        pag.paginate.return_value = iter([{"PolicyNames": data, "AttachedPolicies": data, "Groups": data}])
        return pag

    mock.get_paginator.side_effect = make_paginator

    # Direct calls
    mock.get_user_policy.return_value = {"PolicyDocument": get_user_policy or {}}
    mock.get_user.return_value = {"User": get_user or {"UserName": "test-user"}}
    mock.get_role_policy.return_value = {"PolicyDocument": get_role_policy or {}}
    mock.get_role.return_value = {"Role": get_role or {"RoleName": "TestRole", "AssumeRolePolicyDocument": {}}}
    mock.get_policy.return_value = {"Policy": get_policy or {"DefaultVersionId": "v1", "PolicyName": "test"}}
    mock.get_policy_version.return_value = {
        "PolicyVersion": {"Document": get_policy_version or {}}
    }
    return mock


# ---------------------------------------------------------------------------
# _parse_arn tests
# ---------------------------------------------------------------------------

def test_parse_arn_user():
    result = _parse_arn("arn:aws:iam::123456789012:user/test-user")
    assert result["account"] == "123456789012"
    assert result["resource_type"] == "user"
    assert result["resource_name"] == "test-user"


def test_parse_arn_role():
    result = _parse_arn("arn:aws:iam::123456789012:role/MyRole")
    assert result["resource_type"] == "role"
    assert result["resource_name"] == "MyRole"


def test_parse_arn_invalid():
    result = _parse_arn("not-an-arn")
    assert result == {}


# ---------------------------------------------------------------------------
# _extract_permissions_from_policy_doc tests
# ---------------------------------------------------------------------------

def test_extract_permissions_allow():
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": ["iam:PassRole"], "Resource": "*"}
        ]
    }
    allows, denies = _extract_permissions_from_policy_doc(doc, "test-policy")
    assert len(allows) == 1
    assert allows[0].action == "iam:PassRole"
    assert denies == []


def test_extract_permissions_deny_skipped():
    doc = {
        "Statement": [
            {"Effect": "Deny", "Action": ["iam:*"], "Resource": "*"}
        ]
    }
    allows, denies = _extract_permissions_from_policy_doc(doc, "test-policy")
    assert allows == []
    assert len(denies) == 1
    assert denies[0].action == "iam:*"


def test_extract_permissions_multiple_actions():
    doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:PassRole", "lambda:CreateFunction"],
                "Resource": "*",
            }
        ]
    }
    allows, denies = _extract_permissions_from_policy_doc(doc, "test-policy")
    actions = {p.action for p in allows}
    assert "iam:PassRole" in actions
    assert "lambda:CreateFunction" in actions


def test_extract_permissions_admin_wildcard():
    allows, denies = _extract_permissions_from_policy_doc(ADMIN_POLICY_DOC, "admin-policy")
    assert len(allows) == 1
    assert allows[0].action == "*"
    assert allows[0].resource == "*"


# ---------------------------------------------------------------------------
# collect() integration tests with mocks
# ---------------------------------------------------------------------------

@patch("trustblast.collector.make_session")
def test_collect_role_admin(mock_make_session):
    """A role with AdministratorAccess should result in a node with is_admin=True."""
    mock_session = MagicMock()
    mock_make_session.return_value = mock_session

    mock_iam = MagicMock()
    mock_session.client.return_value = mock_iam

    # No inline policies
    pag_no_policies = MagicMock()
    pag_no_policies.paginate.return_value = iter([{"PolicyNames": [], "AttachedPolicies": [], "Groups": []}])

    # Attached policy paginator
    pag_attached = MagicMock()
    pag_attached.paginate.return_value = iter([{
        "PolicyNames": [],
        "AttachedPolicies": [{"PolicyArn": ADMIN_POLICY_ARN, "PolicyName": "AdministratorAccess"}],
        "Groups": [],
    }])

    def get_paginator(method):
        if method == "list_attached_role_policies":
            return pag_attached
        return pag_no_policies

    mock_iam.get_paginator.side_effect = get_paginator
    mock_iam.get_role.return_value = {
        "Role": {"RoleName": "TestRole", "AssumeRolePolicyDocument": {}}
    }
    mock_iam.get_policy.return_value = {
        "Policy": {"DefaultVersionId": "v1", "PolicyName": "AdministratorAccess"}
    }
    mock_iam.get_policy_version.return_value = {
        "PolicyVersion": {"Document": ADMIN_POLICY_DOC}
    }

    graph, denied_apis = collect(ROLE_ARN)
    node = graph.get_node(ROLE_ARN)
    assert node is not None
    assert node.node_type == NodeType.ROLE
    assert node.is_admin is True
    # Should have an edge to ADMIN_TERMINAL
    edges = graph.get_edges_from(ROLE_ARN)
    assert any(e.target_node_id == ADMIN_TERMINAL_ID for e in edges)


@patch("trustblast.collector.make_session")
def test_collect_role_limited(mock_make_session):
    """A role with only S3 permissions should not be admin."""
    mock_session = MagicMock()
    mock_make_session.return_value = mock_session
    mock_iam = MagicMock()
    mock_session.client.return_value = mock_iam

    # Inline policy with S3 access
    pag_inline = MagicMock()
    pag_inline.paginate.return_value = iter([{"PolicyNames": ["S3Policy"], "AttachedPolicies": [], "Groups": []}])

    pag_empty = MagicMock()
    pag_empty.paginate.return_value = iter([{"PolicyNames": [], "AttachedPolicies": [], "Groups": []}])

    def get_paginator(method):
        if method == "list_role_policies":
            return pag_inline
        return pag_empty

    mock_iam.get_paginator.side_effect = get_paginator
    mock_iam.get_role_policy.return_value = {"PolicyDocument": LIMITED_POLICY_DOC}
    mock_iam.get_role.return_value = {
        "Role": {"RoleName": "TestRole", "AssumeRolePolicyDocument": {}}
    }

    graph, denied_apis = collect(ROLE_ARN)
    node = graph.get_node(ROLE_ARN)
    assert node is not None
    assert node.is_admin is False


@patch("trustblast.collector.make_session")
def test_collect_handles_client_error(mock_make_session):
    """ClientErrors should be caught and logged, not crash."""
    from botocore.exceptions import ClientError

    mock_session = MagicMock()
    mock_make_session.return_value = mock_session
    mock_iam = MagicMock()
    mock_session.client.return_value = mock_iam

    pag = MagicMock()
    pag.paginate.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}, "ListRolePolicies"
    )
    mock_iam.get_paginator.return_value = pag
    mock_iam.get_role.return_value = {
        "Role": {"RoleName": "TestRole", "AssumeRolePolicyDocument": {}}
    }

    # Should not raise
    result = collect(ROLE_ARN)
    graph, denied_apis = result
    # Node might or might not be there depending on where error occurs
    assert graph is not None
