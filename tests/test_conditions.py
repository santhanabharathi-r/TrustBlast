"""Unit tests for the three-valued IAM condition evaluator (trustblast.conditions)."""

from __future__ import annotations

import pytest

from trustblast.conditions import (
    EvalContext,
    Tri,
    context_for_identity,
    evaluate,
    parse_context_args,
)

ROLE_ARN = "arn:aws:iam::123456789012:role/deploy"
USER_ARN = "arn:aws:iam::123456789012:user/alice"


def mk(pairs: dict) -> EvalContext:
    c = EvalContext()
    for k, v in pairs.items():
        c.set(k, v)
    return c


def allow(cond, c=None) -> Tri:
    return evaluate(cond, c or EvalContext(), "allow").tri


def deny(cond, c=None) -> Tri:
    return evaluate(cond, c or EvalContext(), "deny").tri


# ---------------------------------------------------------------------------
# Basics / three-valued logic
# ---------------------------------------------------------------------------

def test_empty_condition_allow_true_deny_false():
    assert allow({}) is Tri.TRUE
    assert deny({}) is Tri.FALSE


def test_unknown_key_is_unknown_and_reported():
    v = evaluate({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, EvalContext(), "allow")
    assert v.tri is Tri.UNKNOWN
    assert v.unknown_keys == ["aws:SourceIp"]


def test_false_wins_over_unknown_in_and():
    cond = {
        "StringEquals": {"aws:PrincipalAccount": "999999999999"},   # FALSE
        "Bool": {"aws:MultiFactorAuthPresent": "true"},             # UNKNOWN
    }
    assert allow(cond, mk({"aws:PrincipalAccount": "123456789012"})) is Tri.FALSE


def test_keys_and_together():
    c = mk({"a:x": "1", "a:y": "2"})
    assert allow({"StringEquals": {"a:x": "1", "a:y": "2"}}, c) is Tri.TRUE
    assert allow({"StringEquals": {"a:x": "1", "a:y": "3"}}, c) is Tri.FALSE


def test_values_or_together():
    c = mk({"a:x": "b"})
    assert allow({"StringEquals": {"a:x": ["a", "b", "c"]}}, c) is Tri.TRUE
    assert allow({"StringEquals": {"a:x": ["a", "c"]}}, c) is Tri.FALSE


def test_key_lookup_is_case_insensitive_values_are_not():
    c = mk({"AWS:PrincipalAccount": "123456789012"})
    assert allow({"StringEquals": {"aws:principalaccount": "123456789012"}}, c) is Tri.TRUE
    c2 = mk({"a:x": "Prod"})
    assert allow({"StringEquals": {"a:x": "prod"}}, c2) is Tri.FALSE
    assert allow({"StringEqualsIgnoreCase": {"a:x": "prod"}}, c2) is Tri.TRUE


# ---------------------------------------------------------------------------
# String / ARN operators
# ---------------------------------------------------------------------------

def test_string_like_wildcards():
    c = mk({"a:x": "team-platform-7"})
    assert allow({"StringLike": {"a:x": "team-*-7"}}, c) is Tri.TRUE
    assert allow({"StringLike": {"a:x": "team-?latform-7"}}, c) is Tri.TRUE
    assert allow({"StringLike": {"a:x": "team-*-8"}}, c) is Tri.FALSE


def test_like_does_not_treat_brackets_as_glob():
    assert allow({"StringLike": {"a:x": "[abc]"}}, mk({"a:x": "a"})) is Tri.FALSE
    assert allow({"StringLike": {"a:x": "[abc]"}}, mk({"a:x": "[abc]"})) is Tri.TRUE


def test_negated_string_operators():
    c = mk({"a:x": "prod"})
    assert allow({"StringNotEquals": {"a:x": ["dev", "test"]}}, c) is Tri.TRUE
    assert allow({"StringNotEquals": {"a:x": ["dev", "prod"]}}, c) is Tri.FALSE
    assert allow({"StringNotLike": {"a:x": "pr*"}}, c) is Tri.FALSE


def test_arn_like_principal_arn():
    c = mk({"aws:PrincipalArn": ROLE_ARN})
    assert allow({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/*"}}, c) is Tri.TRUE
    assert allow({"ArnNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/deploy"}}, c) is Tri.FALSE
    assert allow({"ArnEquals": {"aws:PrincipalArn": ROLE_ARN}}, c) is Tri.TRUE


# ---------------------------------------------------------------------------
# Missing keys, IfExists, Null
# ---------------------------------------------------------------------------

def test_missing_key_fails_positive_passes_negated():
    c = mk({"a:x": None})
    assert allow({"StringEquals": {"a:x": "v"}}, c) is Tri.FALSE
    assert allow({"StringNotEquals": {"a:x": "v"}}, c) is Tri.TRUE


def test_if_exists_passes_when_key_missing():
    c = mk({"a:x": None})
    assert allow({"StringEqualsIfExists": {"a:x": "v"}}, c) is Tri.TRUE
    assert allow({"BoolIfExists": {"a:x": "true"}}, c) is Tri.TRUE


def test_if_exists_still_unknown_when_presence_unknown():
    assert allow({"BoolIfExists": {"aws:MultiFactorAuthPresent": "true"}}) is Tri.UNKNOWN


def test_null_operator():
    absent, present = mk({"a:x": None}), mk({"a:x": "v"})
    assert allow({"Null": {"a:x": "true"}}, absent) is Tri.TRUE
    assert allow({"Null": {"a:x": "false"}}, absent) is Tri.FALSE
    assert allow({"Null": {"a:x": "true"}}, present) is Tri.FALSE
    assert allow({"Null": {"a:x": "false"}}, present) is Tri.TRUE
    assert allow({"Null": {"a:x": "true"}}) is Tri.UNKNOWN


# ---------------------------------------------------------------------------
# Numeric / Date / Bool / IP
# ---------------------------------------------------------------------------

def test_numeric_operators():
    c = mk({"a:n": "100"})
    assert allow({"NumericLessThan": {"a:n": "200"}}, c) is Tri.TRUE
    assert allow({"NumericGreaterThanEquals": {"a:n": "100"}}, c) is Tri.TRUE
    assert allow({"NumericGreaterThan": {"a:n": "100"}}, c) is Tri.FALSE
    assert allow({"NumericNotEquals": {"a:n": "100"}}, c) is Tri.FALSE


def test_numeric_parse_failure_is_unknown_not_false():
    assert allow({"NumericLessThan": {"a:n": "5"}}, mk({"a:n": "abc"})) is Tri.UNKNOWN


def test_date_operators_with_supplied_time():
    c = mk({"aws:CurrentTime": "2026-06-01T00:00:00Z"})
    assert allow({"DateLessThan": {"aws:CurrentTime": "2026-12-31T00:00:00Z"}}, c) is Tri.TRUE
    assert allow({"DateGreaterThan": {"aws:CurrentTime": "2026-12-31T00:00:00Z"}}, c) is Tri.FALSE


def test_time_is_unknown_by_default():
    assert allow({"DateLessThan": {"aws:CurrentTime": "2026-12-31T00:00:00Z"}}) is Tri.UNKNOWN


def test_date_epoch_form():
    c = mk({"aws:EpochTime": "1000"})
    assert allow({"DateLessThan": {"aws:EpochTime": "2000"}}, c) is Tri.TRUE


def test_bool_operator():
    c = mk({"aws:MultiFactorAuthPresent": "true"})
    assert allow({"Bool": {"aws:MultiFactorAuthPresent": "true"}}, c) is Tri.TRUE
    assert allow({"Bool": {"aws:MultiFactorAuthPresent": "false"}}, c) is Tri.FALSE
    assert allow({"Bool": {"aws:MultiFactorAuthPresent": True}}, c) is Tri.TRUE  # JSON bool


def test_ip_address_in_and_out_of_cidr():
    inside, outside = mk({"aws:SourceIp": "203.0.113.9"}), mk({"aws:SourceIp": "198.51.100.1"})
    cond = {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24", "10.0.0.0/8"]}}
    assert allow(cond, inside) is Tri.TRUE
    assert allow(cond, outside) is Tri.FALSE
    assert allow({"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, inside) is Tri.FALSE
    assert allow({"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, outside) is Tri.TRUE


def test_ipv6_and_family_mismatch():
    assert allow({"IpAddress": {"aws:SourceIp": "2001:db8::/32"}}, mk({"aws:SourceIp": "2001:db8::1"})) is Tri.TRUE
    assert allow({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, mk({"aws:SourceIp": "2001:db8::1"})) is Tri.FALSE


def test_bad_cidr_is_unknown():
    assert allow({"IpAddress": {"aws:SourceIp": "not-a-cidr"}}, mk({"aws:SourceIp": "1.2.3.4"})) is Tri.UNKNOWN


def test_unsupported_operator_is_unknown():
    assert allow({"BinaryEquals": {"a:x": "dGVzdA=="}}, mk({"a:x": "x"})) is Tri.UNKNOWN


# ---------------------------------------------------------------------------
# Set operators
# ---------------------------------------------------------------------------

def test_for_any_value():
    c = mk({"aws:TagKeys": ["env", "team"]})
    assert allow({"ForAnyValue:StringEquals": {"aws:TagKeys": ["team", "x"]}}, c) is Tri.TRUE
    assert allow({"ForAnyValue:StringEquals": {"aws:TagKeys": ["x", "y"]}}, c) is Tri.FALSE


def test_for_all_values():
    c = mk({"aws:TagKeys": ["env", "team"]})
    assert allow({"ForAllValues:StringEquals": {"aws:TagKeys": ["env", "team", "x"]}}, c) is Tri.TRUE
    assert allow({"ForAllValues:StringEquals": {"aws:TagKeys": ["env"]}}, c) is Tri.FALSE


def test_set_operators_on_missing_key():
    c = mk({"aws:TagKeys": None})
    assert allow({"ForAllValues:StringEquals": {"aws:TagKeys": ["a"]}}, c) is Tri.TRUE
    assert allow({"ForAnyValue:StringEquals": {"aws:TagKeys": ["a"]}}, c) is Tri.FALSE


# ---------------------------------------------------------------------------
# Policy variables
# ---------------------------------------------------------------------------

def test_policy_variable_resolved_from_context():
    c = mk({"aws:username": "alice", "a:owner": "alice"})
    assert allow({"StringEquals": {"a:owner": "${aws:username}"}}, c) is Tri.TRUE
    c2 = mk({"aws:username": "bob", "a:owner": "alice"})
    assert allow({"StringEquals": {"a:owner": "${aws:username}"}}, c2) is Tri.FALSE


def test_unresolvable_policy_variable_is_unknown():
    assert allow({"StringEquals": {"a:owner": "${aws:username}"}}, mk({"a:owner": "x"})) is Tri.UNKNOWN


# ---------------------------------------------------------------------------
# FREE (attacker-chosen) keys
# ---------------------------------------------------------------------------

def test_allow_on_free_region_is_satisfiable():
    cond = {"StringEquals": {"aws:RequestedRegion": ["eu-west-1"]}}
    assert allow(cond) is Tri.TRUE


def test_deny_on_free_region_is_avoidable():
    """Deny if region NOT eu-west-1: attacker simply uses eu-west-1."""
    cond = {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}}
    assert deny(cond) is Tri.FALSE


def test_free_key_pinned_by_user_is_respected():
    cond = {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}}
    assert deny(cond, mk({"aws:RequestedRegion": "us-east-1"})) is Tri.TRUE
    assert deny(cond, mk({"aws:RequestedRegion": "eu-west-1"})) is Tri.FALSE


def test_free_key_combined_with_unknown_key_stays_unknown():
    cond = {
        "StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]},
        "NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"},
    }
    v = evaluate(cond, EvalContext(), "deny")
    # attacker avoids the region leg, so the AND is FALSE -> deny avoidable regardless of IP
    assert v.tri is Tri.FALSE


def test_deny_with_only_unknown_ip_key_is_unknown():
    v = evaluate({"NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, EvalContext(), "deny")
    assert v.tri is Tri.UNKNOWN
    assert v.unknown_keys == ["aws:SourceIp"]


def test_secure_transport_deny_is_avoidable():
    """Deny when aws:SecureTransport is false: attacker uses HTTPS."""
    assert deny({"Bool": {"aws:SecureTransport": "false"}}) is Tri.FALSE


def test_request_tag_prefix_is_free():
    assert allow({"StringEquals": {"aws:RequestTag/Owner": "me"}}) is Tri.TRUE


# ---------------------------------------------------------------------------
# Deny semantics with provided context (the "what if" use case)
# ---------------------------------------------------------------------------

MFA_DENY = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
IP_DENY = {"NotIpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}


def test_mfa_deny_applies_when_attacker_has_no_mfa():
    assert deny(MFA_DENY, mk({"aws:MultiFactorAuthPresent": "false"})) is Tri.TRUE


def test_mfa_deny_does_not_apply_with_mfa():
    assert deny(MFA_DENY, mk({"aws:MultiFactorAuthPresent": "true"})) is Tri.FALSE


def test_mfa_deny_applies_when_key_absent_for_access_keys():
    """Long-term access keys carry no MFA key: BoolIfExists passes -> deny applies."""
    assert deny(MFA_DENY, mk({"aws:MultiFactorAuthPresent": None})) is Tri.TRUE


def test_ip_allowlist_deny_with_attacker_inside_and_outside():
    assert deny(IP_DENY, mk({"aws:SourceIp": "203.0.113.5"})) is Tri.FALSE
    assert deny(IP_DENY, mk({"aws:SourceIp": "198.51.100.7"})) is Tri.TRUE


# ---------------------------------------------------------------------------
# Identity context
# ---------------------------------------------------------------------------

def test_identity_context_for_role():
    c = context_for_identity(ROLE_ARN, "role")
    assert allow({"StringEquals": {"aws:PrincipalAccount": "123456789012"}}, c) is Tri.TRUE
    assert allow({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/deploy"}}, c) is Tri.TRUE
    assert allow({"StringEquals": {"aws:PrincipalType": "AssumedRole"}}, c) is Tri.TRUE
    assert allow({"Null": {"aws:username": "true"}}, c) is Tri.TRUE


def test_identity_context_for_user():
    c = context_for_identity(USER_ARN, "user")
    assert allow({"StringEquals": {"aws:username": "alice"}}, c) is Tri.TRUE
    assert allow({"StringEquals": {"aws:PrincipalType": "User"}}, c) is Tri.TRUE


def test_scp_style_admin_exemption_is_decided():
    """Typical SCP: deny unless the caller is the org-admin role."""
    cond = {"StringNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/OrgAdmin"}}
    assert deny(cond, context_for_identity(ROLE_ARN, "role")) is Tri.TRUE
    admin = context_for_identity("arn:aws:iam::123456789012:role/OrgAdmin", "role")
    assert deny(cond, admin) is Tri.FALSE


def test_principal_tag_unknown_unless_supplied():
    cond = {"StringEquals": {"aws:PrincipalTag/Team": "platform"}}
    base = context_for_identity(ROLE_ARN, "role")
    assert allow(cond, base) is Tri.UNKNOWN
    supplied = context_for_identity(ROLE_ARN, "role", extra=mk({"aws:PrincipalTag/Team": "platform"}))
    assert allow(cond, supplied) is Tri.TRUE


def test_extra_context_overrides_derived():
    extra = mk({"aws:PrincipalAccount": "000000000000"})
    c = context_for_identity(ROLE_ARN, "role", extra=extra)
    assert allow({"StringEquals": {"aws:PrincipalAccount": "123456789012"}}, c) is Tri.FALSE


# ---------------------------------------------------------------------------
# CLI arg parsing
# ---------------------------------------------------------------------------

def test_parse_context_args_single_and_multi_value():
    c = parse_context_args([
        "aws:SourceIp=203.0.113.5",
        "aws:TagKeys=env", "aws:TagKeys=team",
        "aws:MultiFactorAuthPresent=<absent>",
    ])
    assert c.values["aws:sourceip"] == ["203.0.113.5"]
    assert c.values["aws:tagkeys"] == ["env", "team"]
    assert c.values["aws:multifactorauthpresent"] is None


@pytest.mark.parametrize("bad", ["novalue", "=x"])
def test_parse_context_args_rejects_malformed(bad):
    with pytest.raises(ValueError):
        parse_context_args([bad])


def test_too_many_free_assignments_degrades_to_unknown_not_crash():
    cond = {"StringEquals": {f"aws:RequestTag/k{i}": [f"v{j}" for j in range(6)] for i in range(5)}}
    v = evaluate(cond, EvalContext(), "allow")
    assert v.tri in (Tri.TRUE, Tri.UNKNOWN)
