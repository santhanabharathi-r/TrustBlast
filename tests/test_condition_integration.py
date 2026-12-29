"""
End-to-end behaviour of the condition evaluator inside the engine:
escalation edges, trust policies, SCPs and the --context option.
"""

from __future__ import annotations

import pytest
from click.testing import CliRunner

from trustblast.cli import main
from trustblast.collector import (
    _add_assume_role_edge_with_trust_check,
    _apply_deny_filter,
    _build_escalation_edges,
    _extract_permissions_from_policy_doc,
    _trust_policy_decision,
)
from trustblast.conditions import EvalContext, set_default_context
from trustblast.domain import NodeType, Permission
from trustblast.graph import ADMIN_TERMINAL_ID, IdentityGraph, IdentityNode
from trustblast.patterns import load_builtin_patterns
from trustblast.scp import SCPEvaluator

ACCOUNT = "123456789012"
ROLE_ARN = f"arn:aws:iam::{ACCOUNT}:role/deploy"
patterns = load_builtin_patterns()


@pytest.fixture(autouse=True)
def _reset_default_context():
    set_default_context(None)
    yield
    set_default_context(None)


def ctx_of(**pairs) -> EvalContext:
    c = EvalContext()
    for k, v in pairs.items():
        c.set(k.replace("__", ":"), v)
    return c


def role(name: str, perms: list[Permission]) -> IdentityNode:
    arn = f"arn:aws:iam::{ACCOUNT}:role/{name}"
    return IdentityNode(
        node_id=arn, node_type=NodeType.ROLE, name=name, arn=arn,
        account_id=ACCOUNT, effective_permissions=perms,
    )


def perm(action="iam:*", conditions=None) -> Permission:
    return Permission(
        action=action, resource="*", conditions=conditions or {},
        source="allow-pol", raw_statement={"Condition": conditions or {}},
    )


def edges_for(node: IdentityNode, eval_context: EvalContext | None = None):
    g = IdentityGraph()
    g.add_node(node)
    _build_escalation_edges(g, patterns, eval_context)
    return {
        e.matched_pattern_id: e
        for e in g.get_edges_from(node.node_id)
        if e.target_node_id == ADMIN_TERMINAL_ID
    }


MFA_ALLOW = {"Bool": {"aws:MultiFactorAuthPresent": "true"}}
IP_DENY = {"NotIpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}


# ---------------------------------------------------------------------------
# Allow-side conditions
# ---------------------------------------------------------------------------

def test_unsatisfiable_allow_condition_removes_path():
    cond = {"StringEquals": {"aws:PrincipalAccount": "999999999999"}}
    assert "attach_policy" not in edges_for(role("r", [perm(conditions=cond)]))


def test_satisfied_allow_condition_keeps_full_confidence():
    cond = {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}}
    edge = edges_for(role("r", [perm(conditions=cond)]))["attach_policy"]
    assert edge.confidence > 0.5
    assert edge.conditions == []


def test_undecidable_allow_condition_lowers_confidence_and_names_key():
    edge = edges_for(role("r", [perm(conditions=MFA_ALLOW)]))["attach_policy"]
    assert edge.confidence <= 0.5
    assert edge.conditions == ["aws:MultiFactorAuthPresent"]


def test_free_key_allow_condition_is_not_penalised():
    cond = {"StringEquals": {"aws:RequestedRegion": ["eu-west-1"]}}
    edge = edges_for(role("r", [perm(conditions=cond)]))["attach_policy"]
    assert edge.confidence > 0.5
    assert edge.conditions == []


def test_user_context_can_prove_allow_condition_false():
    ctx = ctx_of(aws__MultiFactorAuthPresent="false")
    assert "attach_policy" not in edges_for(role("r", [perm(conditions=MFA_ALLOW)]), ctx)


def test_user_context_can_prove_allow_condition_true():
    ctx = ctx_of(aws__MultiFactorAuthPresent="true")
    edge = edges_for(role("r", [perm(conditions=MFA_ALLOW)]), ctx)["attach_policy"]
    assert edge.confidence > 0.5
    assert edge.conditions == []


def test_default_context_is_used_by_edge_builder():
    set_default_context(ctx_of(aws__MultiFactorAuthPresent="false"))
    assert "attach_policy" not in edges_for(role("r", [perm(conditions=MFA_ALLOW)]))


# ---------------------------------------------------------------------------
# Deny-side conditions
# ---------------------------------------------------------------------------

def _with_ip_deny() -> list[Permission]:
    _, denies = _extract_permissions_from_policy_doc(
        {"Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*", "Condition": IP_DENY}]},
        source="ip-deny",
    )
    return _apply_deny_filter([perm()], denies)


def test_conditional_deny_unknown_context_flags_and_caps():
    edge = edges_for(role("r", _with_ip_deny()))["attach_policy"]
    assert edge.conditions == ["deny_if:aws:SourceIp"]
    assert edge.confidence <= 0.5


def test_conditional_deny_definitely_applies_removes_path():
    ctx = ctx_of(aws__SourceIp="198.51.100.7")   # outside the allow-listed range
    assert "attach_policy" not in edges_for(role("r", _with_ip_deny()), ctx)


def test_conditional_deny_avoided_from_inside_range_restores_confidence():
    ctx = ctx_of(aws__SourceIp="203.0.113.5")    # inside the allow-listed range
    edge = edges_for(role("r", _with_ip_deny()), ctx)["attach_policy"]
    assert edge.conditions == []
    assert edge.confidence > 0.5


def test_region_lock_deny_is_avoidable_by_attacker():
    _, denies = _extract_permissions_from_policy_doc(
        {"Statement": [{
            "Effect": "Deny", "Action": "iam:*", "Resource": "*",
            "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-1"]}},
        }]},
        source="region-lock",
    )
    edge = edges_for(role("r", _apply_deny_filter([perm()], denies)))["attach_policy"]
    assert edge.conditions == []
    assert edge.confidence > 0.5


def test_legacy_snapshot_conditional_deny_without_conditions_still_flags():
    p = perm()
    p.conditional_denies = [{"source": "x", "statement_index": 0, "condition_keys": ["aws:SourceIp"]}]
    edge = edges_for(role("r", [p]))["attach_policy"]
    assert edge.conditions == ["deny_if:aws:SourceIp"]


# ---------------------------------------------------------------------------
# Trust policies
# ---------------------------------------------------------------------------

def _trust(cond=None, principal=f"arn:aws:iam::{ACCOUNT}:root") -> dict:
    stmt = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}
    if cond:
        stmt["Condition"] = cond
    return {"Statement": [stmt]}


def test_trust_condition_false_on_principal_account_blocks_assume():
    cond = {"StringEquals": {"aws:PrincipalAccount": "999999999999"}}
    allowed, keys = _trust_policy_decision(_trust(cond), ROLE_ARN, ACCOUNT)
    assert (allowed, keys) == (False, [])


def test_trust_condition_matching_principal_arn_is_clean():
    cond = {"ArnLike": {"aws:PrincipalArn": f"arn:aws:iam::{ACCOUNT}:role/dep*"}}
    assert _trust_policy_decision(_trust(cond), ROLE_ARN, ACCOUNT) == (True, [])


def test_trust_external_id_is_undecidable():
    cond = {"StringEquals": {"sts:ExternalId": "s3cret"}}
    assert _trust_policy_decision(_trust(cond), ROLE_ARN, ACCOUNT) == (True, ["sts:ExternalId"])


def test_trust_prefers_unconditional_statement():
    doc = {"Statement": [
        _trust({"StringEquals": {"sts:ExternalId": "x"}})["Statement"][0],
        _trust()["Statement"][0],
    ]}
    assert _trust_policy_decision(doc, ROLE_ARN, ACCOUNT) == (True, [])


def test_trust_org_id_resolved_from_user_context():
    cond = {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}
    assert _trust_policy_decision(_trust(cond), ROLE_ARN, ACCOUNT)[1] == ["aws:PrincipalOrgID"]
    good = _trust_policy_decision(_trust(cond), ROLE_ARN, ACCOUNT, ctx_of(aws__PrincipalOrgID="o-abc123"))
    bad = _trust_policy_decision(_trust(cond), ROLE_ARN, ACCOUNT, ctx_of(aws__PrincipalOrgID="o-other"))
    assert good == (True, [])
    assert bad == (False, [])


def test_trust_edge_records_unknown_condition_keys():
    g = IdentityGraph()
    source = role("src", [])
    target = role("target", [])
    target.trust_policy = _trust({"StringEquals": {"sts:ExternalId": "x"}}, principal="*")
    g.add_node(source)
    g.add_node(target)
    _add_assume_role_edge_with_trust_check(g, source.node_id, target.node_id, ACCOUNT)
    (edge,) = g.get_edges_from(source.node_id)
    assert edge.confidence == 0.5
    assert "trust:sts:ExternalId" in edge.conditions
    assert "trust_policy_has_conditions" in edge.conditions


def test_trust_edge_skipped_when_condition_false():
    g = IdentityGraph()
    source = role("src", [])
    target = role("target", [])
    target.trust_policy = _trust({"StringEquals": {"aws:PrincipalAccount": "000000000000"}})
    g.add_node(source)
    g.add_node(target)
    _add_assume_role_edge_with_trust_check(g, source.node_id, target.node_id, ACCOUNT)
    assert g.get_edges_from(source.node_id) == []


# ---------------------------------------------------------------------------
# SCPs
# ---------------------------------------------------------------------------

ORG_ADMIN_SCP = {"Statement": [{
    "Effect": "Deny", "Action": "iam:*", "Resource": "*",
    "Condition": {"StringNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/OrgAdmin"}},
}]}


def test_scp_principal_exemption_decided_for_ordinary_role():
    from trustblast.conditions import context_for_identity
    ev = SCPEvaluator.from_data(ORG_ADMIN_SCP)
    ctx = context_for_identity(ROLE_ARN, "role")
    assert ev.is_blocked("iam:AttachRolePolicy", ctx=ctx) == (True, False, [])


def test_scp_principal_exemption_decided_for_exempt_role():
    from trustblast.conditions import context_for_identity
    ev = SCPEvaluator.from_data(ORG_ADMIN_SCP)
    ctx = context_for_identity(f"arn:aws:iam::{ACCOUNT}:role/OrgAdmin", "role")
    assert ev.is_blocked("iam:AttachRolePolicy", ctx=ctx) == (False, False, [])


def test_scp_without_context_keeps_legacy_conditional_behaviour():
    ev = SCPEvaluator.from_data(ORG_ADMIN_SCP)
    unconditional, conditional, keys = ev.is_blocked("iam:AttachRolePolicy")
    assert (unconditional, conditional) == (False, True)
    assert keys == ["aws:PrincipalArn"]


def test_scp_undecidable_condition_reports_only_unknown_keys():
    from trustblast.conditions import context_for_identity
    ev = SCPEvaluator.from_data({"Statement": [{
        "Effect": "Deny", "Action": "iam:*", "Resource": "*",
        "Condition": {
            "StringNotLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/OrgAdmin"},
            "NotIpAddress": {"aws:SourceIp": "203.0.113.0/24"},
        },
    }]})
    unconditional, conditional, keys = ev.is_blocked(
        "iam:AttachRolePolicy", ctx=context_for_identity(ROLE_ARN, "role")
    )
    assert (unconditional, conditional) == (False, True)
    assert keys == ["aws:SourceIp"]   # PrincipalArn leg is decided, only the IP leg is open


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def test_cli_rejects_malformed_context():
    result = CliRunner().invoke(main, ["analyze", ROLE_ARN, "--context", "nonsense"])
    assert result.exit_code == 2
    assert "expected KEY=VALUE" in result.output


def test_cli_help_documents_context():
    for cmd in ("analyze", "scan-account"):
        out = CliRunner().invoke(main, [cmd, "--help"]).output
        assert "--context" in out
