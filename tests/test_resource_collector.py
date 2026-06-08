"""Tests for Part 1C & 1D: Resource collector and resource policy collector."""

from __future__ import annotations

from unittest.mock import MagicMock, patch, call
from botocore.exceptions import ClientError

import pytest

from trustblast.resource_collector import (
    AdminResource,
    collect_admin_execution_resources,
    _collect_lambda_functions,
    _collect_ec2_instances,
    _collect_ecs_task_definitions,
)
from trustblast.resource_policy_collector import (
    collect_resource_policy_grants,
    _extract_grants_for_principals,
    _collect_s3_bucket_policies,
)


def _client_error(code: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": ""}}, "op")


# 1. Mocked Lambda list returns function with admin role → AdminResource created
def test_collect_lambda_with_admin_role():
    mock_session = MagicMock()
    mock_lam = MagicMock()
    mock_session.client.return_value = mock_lam

    admin_role = "arn:aws:iam::123456789012:role/AdminRole"
    mock_lam.get_paginator.return_value.paginate.return_value = [
        {
            "Functions": [
                {
                    "FunctionName": "my-function",
                    "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:my-function",
                    "Role": admin_role,
                    "Runtime": "python3.12",
                }
            ]
        }
    ]

    result: dict = {}
    _collect_lambda_functions(mock_session, "us-east-1", {admin_role}, result)

    assert admin_role in result
    assert len(result[admin_role]) == 1
    resource = result[admin_role][0]
    assert resource.resource_type == "lambda_function"
    assert resource.execution_role_arn == admin_role
    assert resource.extra["function_name"] == "my-function"


# 2. Mocked EC2 returns instance with admin instance profile
def test_collect_ec2_with_admin_profile():
    mock_session = MagicMock()
    mock_ec2 = MagicMock()
    mock_iam = MagicMock()

    def mock_client(service, region_name=None):
        if service == "ec2":
            return mock_ec2
        return mock_iam

    mock_session.client.side_effect = mock_client

    admin_role = "arn:aws:iam::123456789012:role/AdminRole"
    mock_ec2.get_paginator.return_value.paginate.return_value = [
        {
            "Reservations": [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-1234567890abcdef0",
                            "State": {"Name": "running"},
                            "IamInstanceProfile": {
                                "Arn": "arn:aws:iam::123456789012:instance-profile/AdminProfile",
                                "Id": "AIPA123",
                            },
                        }
                    ]
                }
            ]
        }
    ]

    mock_iam.get_instance_profile.return_value = {
        "InstanceProfile": {
            "Roles": [{"Arn": admin_role}]
        }
    }

    result: dict = {}
    _collect_ec2_instances(mock_session, "us-east-1", {admin_role}, result)

    assert admin_role in result
    assert len(result[admin_role]) == 1
    resource = result[admin_role][0]
    assert resource.resource_type == "ec2_instance"
    assert resource.execution_role_arn == admin_role
    assert resource.extra["instance_id"] == "i-1234567890abcdef0"


# 3. Mocked ECS returns task definition with admin task role
def test_collect_ecs_with_admin_task_role():
    mock_session = MagicMock()
    mock_ecs = MagicMock()
    mock_session.client.return_value = mock_ecs

    admin_role = "arn:aws:iam::123456789012:role/AdminRole"
    td_arn = "arn:aws:ecs:us-east-1:123456789012:task-definition/my-td:1"

    mock_ecs.get_paginator.return_value.paginate.return_value = [
        {"taskDefinitionArns": [td_arn]}
    ]
    mock_ecs.describe_task_definition.return_value = {
        "taskDefinition": {
            "taskDefinitionArn": td_arn,
            "family": "my-td",
            "revision": 1,
            "taskRoleArn": admin_role,
            "executionRoleArn": "",
        }
    }

    result: dict = {}
    _collect_ecs_task_definitions(mock_session, "us-east-1", {admin_role}, result)

    assert admin_role in result
    assert len(result[admin_role]) == 1
    resource = result[admin_role][0]
    assert resource.resource_type == "ecs_task_definition"
    assert resource.execution_role_arn == admin_role
    assert resource.extra["family"] == "my-td"


# 4. When no admin resources exist, result is empty
def test_no_admin_resources_empty_result():
    mock_session = MagicMock()
    mock_lam = MagicMock()
    mock_session.client.return_value = mock_lam

    # Lambda function with non-admin role
    non_admin_role = "arn:aws:iam::123456789012:role/ReadOnlyRole"
    admin_role = "arn:aws:iam::123456789012:role/AdminRole"

    mock_lam.get_paginator.return_value.paginate.return_value = [
        {
            "Functions": [
                {
                    "FunctionName": "safe-function",
                    "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:safe-function",
                    "Role": non_admin_role,
                    "Runtime": "python3.12",
                }
            ]
        }
    ]

    result: dict = {}
    # Filter only for admin_role — the non_admin_role function should be skipped
    _collect_lambda_functions(mock_session, "us-east-1", {admin_role}, result)

    assert len(result) == 0


# 5. Mocked S3 bucket policy grants s3:GetObject to a principal
def test_resource_policy_grants_collected():
    principal_arn = "arn:aws:iam::123456789012:user/alice"
    bucket_name = "my-sensitive-bucket"

    policy_doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": principal_arn},
                "Action": ["s3:GetObject", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket_name}/*", f"arn:aws:s3:::{bucket_name}"],
            }
        ],
    }

    import json
    mock_session = MagicMock()
    mock_s3 = MagicMock()
    mock_session.client.return_value = mock_s3

    mock_s3.list_buckets.return_value = {"Buckets": [{"Name": bucket_name}]}
    mock_s3.get_bucket_policy.return_value = {"Policy": json.dumps(policy_doc)}

    result: dict = {}
    _collect_s3_bucket_policies(mock_session, "us-east-1", {principal_arn}, result)

    assert principal_arn in result
    actions = [p.action for p in result[principal_arn]]
    assert "s3:GetObject" in actions
    assert "s3:ListBucket" in actions
    for perm in result[principal_arn]:
        assert perm.policy_type == "resource_based"
        assert "resource_policy" in perm.source


def test_extract_grants_public_policy():
    """Public S3 policy (* principal) grants to all target principals."""
    policy_doc = {
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::my-bucket/*",
            }
        ]
    }
    target_arns = {"arn:aws:iam::123:user/alice", "arn:aws:iam::123:role/web-role"}
    grants = _extract_grants_for_principals(
        policy_doc, "arn:aws:s3:::my-bucket", "my-bucket", target_arns
    )
    # Both targets should get the grant
    for arn in target_arns:
        assert arn in grants


def test_extract_grants_deny_skipped():
    """Deny statements are not included in grants."""
    policy_doc = {
        "Statement": [
            {
                "Effect": "Deny",
                "Principal": {"AWS": "arn:aws:iam::123:user/alice"},
                "Action": "s3:DeleteObject",
                "Resource": "*",
            }
        ]
    }
    grants = _extract_grants_for_principals(
        policy_doc, "arn:aws:s3:::my-bucket", "my-bucket",
        {"arn:aws:iam::123:user/alice"}
    )
    assert len(grants) == 0
