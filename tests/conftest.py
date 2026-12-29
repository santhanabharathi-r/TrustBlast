"""Shared pytest fixtures — moto-based IAM mocking."""

from __future__ import annotations

from typing import Any

import pytest


@pytest.fixture(autouse=True)
def _never_use_real_aws_credentials(monkeypatch, tmp_path):
    """
    Tests must never reach a real AWS account with the developer's own credentials.
    Point every credential source at nothing and use dummy keys; moto-based tests mock the
    endpoints, and tests that patch the session factory never create a real client.
    """
    for var in ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_SESSION_TOKEN", "AWS_ROLE_ARN",
                "AWS_WEB_IDENTITY_TOKEN_FILE"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")


# --- Fixtures for unit tests (no AWS calls) ---

@pytest.fixture
def admin_policy_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
    }


@pytest.fixture
def readonly_policy_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket", "ec2:DescribeInstances"],
                "Resource": "*",
            }
        ],
    }


@pytest.fixture
def s3_exfil_policy_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListAllMyBuckets"],
                "Resource": "*",
            }
        ],
    }


@pytest.fixture
def priv_esc_policy_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["iam:PassRole", "iam:CreatePolicyVersion", "sts:AssumeRole"],
                "Resource": "*",
            }
        ],
    }


@pytest.fixture
def cross_account_trust_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::999999999999:root"},
                "Action": "sts:AssumeRole",
            }
        ],
    }


@pytest.fixture
def same_account_trust_doc() -> dict[str, Any]:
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


@pytest.fixture
def deny_policy_doc() -> dict[str, Any]:
    return {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
            {"Effect": "Deny", "Action": "s3:DeleteObject", "Resource": "*"},
        ],
    }
