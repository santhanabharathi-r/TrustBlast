"""
Regression tests for engine gaps found by the IAM-Vulnerable benchmark
(see docs/benchmarks/iam-vulnerable.md). Pure-function tests: no AWS, no moto.
"""

from __future__ import annotations

from datetime import UTC, datetime

from trustblast.collector import (
    _explicit_trusted_principals,
    _resource_scope_impossible,
)
from trustblast.conditions import Tri, context_for_identity, evaluate
from trustblast.domain import Permission

NOW = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
ACCT = "123456789012"


def perm(action: str, resource: str = "*") -> Permission:
    return Permission(action=action, resource=resource, conditions={}, source="t")


# ---- resource-scope plausibility -------------------------------------------------------

def test_aws_managed_policy_cannot_be_modified():
    assert _resource_scope_impossible(perm("iam:CreatePolicyVersion", "arn:aws:iam::aws:policy/Foo"))


def test_customer_policy_scope_stays_possible():
    assert not _resource_scope_impossible(
        perm("iam:CreatePolicyVersion", f"arn:aws:iam::{ACCT}:policy/fn2-*")
    )
    assert not _resource_scope_impossible(perm("iam:CreatePolicyVersion", "*"))


def test_wrong_entity_type_in_resource_is_impossible():
    # CreatePolicyVersion scoped to a role ARN can never match a policy
    assert _resource_scope_impossible(
        perm("iam:CreatePolicyVersion", f"arn:aws:iam::{ACCT}:role/admin")
    )


def test_unrelated_and_wildcard_actions_never_judged():
    assert not _resource_scope_impossible(perm("iam:*", "arn:aws:iam::aws:policy/Foo"))
    assert not _resource_scope_impossible(perm("s3:GetObject", "arn:aws:s3:::b/*"))


# ---- trust-only principals --------------------------------------------------------------

def _trust(principal, action="sts:AssumeRole", effect="Allow"):
    return {"Statement": [{"Effect": effect, "Action": action, "Principal": principal}]}


def test_explicit_arn_principals_are_extracted():
    arn = f"arn:aws:iam::{ACCT}:role/a"
    assert _explicit_trusted_principals(_trust({"AWS": arn})) == [arn]
    assert _explicit_trusted_principals(_trust({"AWS": [arn]})) == [arn]


def test_roots_wildcards_services_and_deny_are_not_explicit():
    assert _explicit_trusted_principals(_trust({"AWS": f"arn:aws:iam::{ACCT}:root"})) == []
    assert _explicit_trusted_principals(_trust({"AWS": "*"})) == []
    assert _explicit_trusted_principals(_trust({"AWS": f"arn:aws:iam::{ACCT}:role/x*"})) == []
    assert _explicit_trusted_principals(_trust({"Service": "ec2.amazonaws.com"})) == []
    assert _explicit_trusted_principals(
        _trust({"AWS": f"arn:aws:iam::{ACCT}:role/a"}, effect="Deny")
    ) == []
    assert _explicit_trusted_principals(
        _trust({"AWS": f"arn:aws:iam::{ACCT}:role/a"}, action="sts:TagSession")
    ) == []


# ---- request-time keys ------------------------------------------------------------------

def test_current_time_is_now_and_decides_expiry_conditions():
    ctx = context_for_identity(f"arn:aws:iam::{ACCT}:user/u", "user", ACCT, now=NOW)
    expired = {"DateLessThan": {"aws:CurrentTime": "2020-01-01T00:00:00Z"}}
    live = {"DateLessThan": {"aws:CurrentTime": "2099-01-01T00:00:00Z"}}
    assert evaluate(expired, ctx, goal="allow").tri is Tri.FALSE
    assert evaluate(live, ctx, goal="allow").tri is Tri.TRUE


def test_token_issue_time_role_is_now_user_is_attacker_choice():
    old_only = {"DateLessThan": {"aws:TokenIssueTime": "2020-01-01T00:00:00Z"}}
    role = context_for_identity(f"arn:aws:iam::{ACCT}:role/r", "role", ACCT, now=NOW)
    user = context_for_identity(f"arn:aws:iam::{ACCT}:user/u", "user", ACCT, now=NOW)
    assert evaluate(old_only, role, goal="allow").tri is Tri.FALSE
    # a user's long-term key has no TokenIssueTime; DateLessThan on an absent key is false
    assert evaluate(old_only, user, goal="allow").tri is Tri.FALSE
    recent_ok = {"DateGreaterThan": {"aws:TokenIssueTime": "2020-01-01T00:00:00Z"}}
    assert evaluate(recent_ok, role, goal="allow").tri is Tri.TRUE
    assert evaluate(recent_ok, user, goal="allow").tri is Tri.TRUE  # via GetSessionToken
