"""
Tests for NotAction / NotResource handling in identity policies, permission
boundaries, deny filtering, snapshots, and SCPs.

Semantics under test (AWS IAM):
  Allow + NotAction [X]  -> allows every action EXCEPT X
  Deny  + NotAction [X]  -> denies every action EXCEPT X
  Allow + NotResource    -> allows every resource EXCEPT the listed ones
"""

from __future__ import annotations

from trustblast.collector import (
    _apply_deny_filter,
    _build_escalation_edges,
    _extract_permissions_from_policy_doc,
)
from trustblast.domain import NodeType, Permission
from trustblast.graph import ADMIN_TERMINAL_ID, IdentityGraph, IdentityNode
from trustblast.pathfinder import AdminAccessChecker
from trustblast.patterns import EscalationPattern, load_builtin_patterns
from trustblast.scp import SCPEvaluator

ACCOUNT_ID = "123456789012"
patterns = load_builtin_patterns()


def _extract(statements: list[dict]):
    doc = {"Version": "2012-10-17", "Statement": statements}
    return _extract_permissions_from_policy_doc(doc, source="test")


def _role(name: str, perms: list[Permission]) -> IdentityNode:
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/{name}"
    return IdentityNode(
        node_id=arn, node_type=NodeType.ROLE, name=name, arn=arn,
        account_id=ACCOUNT_ID, effective_permissions=perms,
    )


def _escalation_ids(node: IdentityNode) -> set[str]:
    g = IdentityGraph()
    g.add_node(node)
    _build_escalation_edges(g, patterns)
    return {
        e.matched_pattern_id
        for e in g.get_edges_from(node.node_id)
        if e.target_node_id == ADMIN_TERMINAL_ID
    }


# ---------------------------------------------------------------------------
# Extraction
# ---------------------------------------------------------------------------

def test_allow_notaction_extracted_as_wildcard_with_exclusions():
    allows, denies = _extract([
        {"Effect": "Allow", "NotAction": ["organizations:*", "account:*"], "Resource": "*"},
    ])
    assert denies == []
    assert len(allows) == 1
    assert allows[0].action == "*"
    assert allows[0].not_actions == ["organizations:*", "account:*"]


def test_allow_notaction_string_form():
    allows, _ = _extract([{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}])
    assert allows[0].not_actions == ["iam:*"]


def test_plain_action_statement_has_no_exclusions():
    allows, _ = _extract([{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}])
    assert allows[0].not_actions == []
    assert allows[0].not_resources == []


def test_allow_notresource_extracted():
    allows, _ = _extract([
        {"Effect": "Allow", "Action": "s3:*", "NotResource": "arn:aws:s3:::secret/*"},
    ])
    assert allows[0].resource == "*"
    assert allows[0].not_resources == ["arn:aws:s3:::secret/*"]


def test_conditional_deny_notaction_is_extracted_with_conditions():
    """Force-MFA style 'Deny NotAction ... Condition' is extracted; it is applied as conditional."""
    _, denies = _extract([
        {
            "Effect": "Deny",
            "NotAction": ["iam:ChangePassword"],
            "Resource": "*",
            "Condition": {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}},
        },
    ])
    assert denies[0].not_actions == ["iam:ChangePassword"]
    assert denies[0].conditions


def test_unconditional_deny_notaction_extracted():
    _, denies = _extract([{"Effect": "Deny", "NotAction": ["s3:*"], "Resource": "*"}])
    assert denies[0].action == "*"
    assert denies[0].not_actions == ["s3:*"]


# ---------------------------------------------------------------------------
# Matching / escalation detection
# ---------------------------------------------------------------------------

def test_notaction_excluding_iam_blocks_iam_escalation():
    """PowerUserAccess-like: Allow NotAction [iam:*] must NOT yield IAM escalation."""
    allows, _ = _extract([
        {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"},
    ])
    ids = _escalation_ids(_role("poweruser", allows))
    assert "attach_policy" not in ids
    assert "create_policy_version" not in ids
    assert "passrole_lambda" not in ids  # iam:PassRole is excluded


def test_notaction_not_excluding_iam_allows_iam_escalation():
    """Allow NotAction [sts:*] still grants iam:* -> escalation paths must be found."""
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["sts:*"], "Resource": "*"}])
    ids = _escalation_ids(_role("almost-admin", allows))
    assert "attach_policy" in ids
    assert "create_policy_version" in ids


def test_notaction_partial_glob_exclusion():
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["iam:Pass*"], "Resource": "*"}])
    perm = allows[0]
    assert not perm.covers_action("iam:PassRole")
    assert perm.covers_action("iam:AttachRolePolicy")


def test_exclusion_never_removes_action_it_only_overlaps():
    """NotAction [iam:PassRole] must not exclude a glob requirement like iam:*."""
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["iam:PassRole"], "Resource": "*"}])
    assert allows[0].covers_action("iam:*")


def test_notaction_is_case_insensitive():
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["IAM:passrole"], "Resource": "*"}])
    assert not allows[0].covers_action("iam:PassRole")


def test_notaction_wildcard_is_not_treated_as_admin():
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}])
    result = AdminAccessChecker().check(_role("poweruser", allows))
    assert result.is_admin is False


def test_plain_wildcard_is_still_admin():
    allows, _ = _extract([{"Effect": "Allow", "Action": "*", "Resource": "*"}])
    assert AdminAccessChecker().check(_role("admin", allows)).is_admin is True


def test_notresource_excludes_specific_resource_requirement():
    allows, _ = _extract([
        {"Effect": "Allow", "Action": "s3:GetObject", "NotResource": "arn:aws:s3:::secret/*"},
    ])
    perm = allows[0]
    assert perm.resource_excluded("arn:aws:s3:::secret/key")
    assert not perm.resource_excluded("arn:aws:s3:::public/key")
    # A wildcard requirement is still satisfiable (some resource is allowed).
    assert not perm.resource_excluded("*")


# ---------------------------------------------------------------------------
# Deny interaction
# ---------------------------------------------------------------------------

def test_allow_notaction_narrowed_by_specific_deny():
    """Allow NotAction[sts:*] minus Deny iam:AttachRolePolicy keeps the rest."""
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["sts:*"], "Resource": "*"}])
    denies = [Permission(action="iam:AttachRolePolicy", resource="*", conditions={}, source="d")]
    result = _apply_deny_filter(allows, denies)
    assert len(result) == 1
    assert not result[0].covers_action("iam:AttachRolePolicy")
    assert result[0].covers_action("iam:PutRolePolicy")
    assert result[0].covers_action("s3:GetObject")


def test_deny_notaction_denies_everything_except_listed():
    allows = [
        Permission(action="iam:AttachRolePolicy", resource="*", conditions={}, source="a"),
        Permission(action="s3:GetObject", resource="*", conditions={}, source="a"),
    ]
    _, denies = _extract([{"Effect": "Deny", "NotAction": ["s3:*"], "Resource": "*"}])
    result = _apply_deny_filter(allows, denies)
    assert [p.action for p in result] == ["s3:GetObject"]


# ---------------------------------------------------------------------------
# Snapshot round-trip
# ---------------------------------------------------------------------------

def test_exclusions_survive_snapshot_roundtrip():
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}])
    node = _role("r", allows)
    restored = IdentityNode.from_dict(node.to_dict())
    assert restored.effective_permissions[0].not_actions == ["iam:*"]
    assert not restored.effective_permissions[0].covers_action("iam:PassRole")


def test_old_snapshot_without_exclusion_fields_loads():
    node = _role("r", [Permission(action="s3:*", resource="*", conditions={}, source="x")])
    d = node.to_dict()
    for p in d["effective_permissions"]:
        p.pop("not_actions")
        p.pop("not_resources")
    restored = IdentityNode.from_dict(d)
    assert restored.effective_permissions[0].not_actions == []


# ---------------------------------------------------------------------------
# SCP semantics (previously inverted)
# ---------------------------------------------------------------------------

def test_scp_deny_notaction_blocks_everything_except_listed():
    """Allow-list SCP: Deny NotAction [ec2:*, s3:*] blocks iam:* but NOT ec2:*."""
    ev = SCPEvaluator.from_data({
        "Statement": [{"Effect": "Deny", "NotAction": ["ec2:*", "s3:*"], "Resource": "*"}],
    })
    assert ev.is_blocked("iam:AttachRolePolicy")[0] is True
    assert ev.is_blocked("ec2:RunInstances")[0] is False
    assert ev.is_blocked("s3:GetObject")[0] is False


def test_scp_deny_notaction_with_condition_is_conditional():
    ev = SCPEvaluator.from_data({
        "Statement": [{
            "Effect": "Deny",
            "NotAction": ["cloudfront:*"],
            "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}},
        }],
    })
    unconditional, conditional, keys = ev.is_blocked("iam:AttachRolePolicy")
    assert unconditional is False
    assert conditional is True
    assert "aws:RequestedRegion" in keys


def test_scp_deny_notresource_unknown_resource_does_not_eliminate():
    ev = SCPEvaluator.from_data({
        "Statement": [{
            "Effect": "Deny", "Action": "s3:*", "NotResource": "arn:aws:s3:::allowed/*",
        }],
    })
    assert ev.is_blocked("s3:GetObject", "*")[0] is False
    assert ev.is_blocked("s3:GetObject", "arn:aws:s3:::other/x")[0] is True
    assert ev.is_blocked("s3:GetObject", "arn:aws:s3:::allowed/x")[0] is False


def test_pattern_requirement_uses_exclusions():
    """PermissionRequirement.is_satisfied_by honours NotAction directly."""
    allows, _ = _extract([{"Effect": "Allow", "NotAction": ["lambda:*"], "Resource": "*"}])
    pattern = next(p for p in patterns if p.pattern_id == "passrole_lambda")
    assert isinstance(pattern, EscalationPattern)
    assert pattern.matches(allows) is False
