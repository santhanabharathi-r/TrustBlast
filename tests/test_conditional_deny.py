"""
Conditional Deny statements ("deny unless MFA / from corp IP / in region X") only apply
when their condition holds. Deleting the permission outright hides real escalation paths,
so trustblast keeps it, records the deny, lowers confidence and surfaces `deny_if:<key>`.
Unconditional Denies keep their old behaviour (permission removed).
"""

from __future__ import annotations

from trustblast.collector import (
    _apply_deny_filter,
    _build_escalation_edges,
    _extract_permissions_from_policy_doc,
)
from trustblast.domain import NodeType, Permission
from trustblast.graph import ADMIN_TERMINAL_ID, IdentityGraph, IdentityNode
from trustblast.patterns import load_builtin_patterns

ACCOUNT_ID = "123456789012"
patterns = load_builtin_patterns()

MFA = {"BoolIfExists": {"aws:MultiFactorAuthPresent": "false"}}
IP = {"NotIpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}


def _extract(statements: list[dict], source: str = "pol"):
    return _extract_permissions_from_policy_doc(
        {"Version": "2012-10-17", "Statement": statements}, source=source
    )


def _perm(action: str, resource: str = "*") -> Permission:
    return Permission(action=action, resource=resource, conditions={}, source="allow")


def _edges(perms: list[Permission]):
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/r"
    node = IdentityNode(
        node_id=arn, node_type=NodeType.ROLE, name="r", arn=arn,
        account_id=ACCOUNT_ID, effective_permissions=perms,
    )
    g = IdentityGraph()
    g.add_node(node)
    _build_escalation_edges(g, patterns)
    return {
        e.matched_pattern_id: e
        for e in g.get_edges_from(arn)
        if e.target_node_id == ADMIN_TERMINAL_ID
    }


def test_conditional_deny_keeps_permission_and_records_condition_keys():
    _, denies = _extract(
        [{"Effect": "Deny", "Action": "iam:AttachRolePolicy", "Resource": "*", "Condition": IP}],
        source="deny-pol",
    )
    result = _apply_deny_filter([_perm("iam:AttachRolePolicy")], denies)
    assert len(result) == 1, "conditional deny must not delete the permission"
    assert result[0].conditional_denies == [{
        "source": "deny-pol", "statement_index": 0,
        "condition_keys": ["aws:SourceIp"], "conditions": IP,
    }]


def test_unconditional_deny_still_removes_permission():
    _, denies = _extract([{"Effect": "Deny", "Action": "iam:AttachRolePolicy", "Resource": "*"}])
    assert _apply_deny_filter([_perm("iam:AttachRolePolicy")], denies) == []


def test_unconditional_deny_wins_over_conditional_deny():
    _, denies = _extract([
        {"Effect": "Deny", "Action": "iam:AttachRolePolicy", "Resource": "*", "Condition": IP},
        {"Effect": "Deny", "Action": "iam:AttachRolePolicy", "Resource": "*"},
    ])
    assert _apply_deny_filter([_perm("iam:AttachRolePolicy")], denies) == []


def test_conditional_deny_on_other_action_does_not_annotate():
    _, denies = _extract(
        [{"Effect": "Deny", "Action": "s3:*", "Resource": "*", "Condition": IP}]
    )
    result = _apply_deny_filter([_perm("iam:AttachRolePolicy")], denies)
    assert result[0].conditional_denies == []


def test_conditional_deny_on_other_resource_does_not_annotate():
    _, denies = _extract([{
        "Effect": "Deny", "Action": "s3:GetObject",
        "Resource": "arn:aws:s3:::secret/*", "Condition": IP,
    }])
    result = _apply_deny_filter([_perm("s3:GetObject", "arn:aws:s3:::public/x")], denies)
    assert result[0].conditional_denies == []


def test_force_mfa_policy_flags_everything_except_exempt_actions():
    """AWS-recommended force-MFA pattern: Deny NotAction [...] unless MFA present."""
    _, denies = _extract([{
        "Effect": "Deny",
        "NotAction": ["iam:ChangePassword", "sts:GetSessionToken"],
        "Resource": "*",
        "Condition": MFA,
    }])
    allows = [_perm("iam:AttachRolePolicy"), _perm("iam:ChangePassword")]
    result = {p.action: p for p in _apply_deny_filter(allows, denies)}
    assert result["iam:AttachRolePolicy"].conditional_denies[0]["condition_keys"] == [
        "aws:MultiFactorAuthPresent"
    ]
    assert result["iam:ChangePassword"].conditional_denies == [], "exempt action unaffected"


def test_escalation_edge_gets_deny_if_condition_and_confidence_cap():
    _, denies = _extract(
        [{"Effect": "Deny", "Action": "iam:*", "Resource": "*", "Condition": IP}]
    )
    perms = _apply_deny_filter([_perm("iam:*")], denies)
    edges = _edges(perms)
    assert "attach_policy" in edges, "path must still be reported, not hidden"
    edge = edges["attach_policy"]
    assert "deny_if:aws:SourceIp" in edge.conditions
    assert edge.confidence <= 0.5


def test_no_conditional_deny_keeps_full_confidence():
    edges = _edges([_perm("iam:*")])
    edge = edges["attach_policy"]
    assert not any(c.startswith("deny_if:") for c in edge.conditions)
    assert edge.confidence > 0.5


def test_conditional_deny_survives_snapshot_roundtrip():
    _, denies = _extract(
        [{"Effect": "Deny", "Action": "iam:*", "Resource": "*", "Condition": IP}]
    )
    perms = _apply_deny_filter([_perm("iam:*")], denies)
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/r"
    node = IdentityNode(
        node_id=arn, node_type=NodeType.ROLE, name="r", arn=arn,
        account_id=ACCOUNT_ID, effective_permissions=perms,
    )
    restored = IdentityNode.from_dict(node.to_dict())
    assert restored.effective_permissions[0].conditional_denies == perms[0].conditional_denies


def test_old_snapshot_without_field_loads():
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/r"
    node = IdentityNode(
        node_id=arn, node_type=NodeType.ROLE, name="r", arn=arn,
        account_id=ACCOUNT_ID, effective_permissions=[_perm("s3:*")],
    )
    d = node.to_dict()
    for p in d["effective_permissions"]:
        p.pop("conditional_denies")
    assert IdentityNode.from_dict(d).effective_permissions[0].conditional_denies == []
