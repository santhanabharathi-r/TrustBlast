"""Shared pytest fixtures — moto-based IAM mocking."""

from __future__ import annotations

from typing import Any

import pytest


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
