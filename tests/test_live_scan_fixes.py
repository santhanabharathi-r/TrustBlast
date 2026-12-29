"""
Regressions for bugs found by running trustblast against a real AWS account:
pathed ARNs (SSO roles), scan-account snapshots, and admin-finding evidence / typing.
"""

from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws

from trustblast.analyzer import analyze, analyze_graph, scan_account
from trustblast.collector import _parse_arn
from trustblast.domain import FindingType, NodeType, Permission
from trustblast.graph import IdentityGraph, IdentityNode
from trustblast.patterns import load_builtin_patterns
from trustblast.snapshot import load_snapshot

ACCT = "123456789012"
patterns = load_builtin_patterns()


# ---- 1. ARNs with a path ----------------------------------------------------------------

def test_parse_arn_uses_last_segment_as_name_for_pathed_role():
    p = _parse_arn(f"arn:aws:iam::{ACCT}:role/aws-reserved/sso.amazonaws.com/ap-south-1/AWSReservedSSO_X_1")
    assert p["resource_type"] == "role"
    assert p["resource_name"] == "AWSReservedSSO_X_1"
    assert p["resource_path"] == "/aws-reserved/sso.amazonaws.com/ap-south-1/"


def test_parse_arn_plain_and_user_paths():
    assert _parse_arn(f"arn:aws:iam::{ACCT}:role/Plain")["resource_name"] == "Plain"
    assert _parse_arn(f"arn:aws:iam::{ACCT}:role/Plain")["resource_path"] == "/"
    assert _parse_arn(f"arn:aws:iam::{ACCT}:user/team/dev/alice")["resource_name"] == "alice"


ADMIN_TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        yield boto3.client("iam")


def _admin_role_with_path(iam):
    iam.create_role(RoleName="SsoLike", Path="/aws-reserved/sso.amazonaws.com/",
                    AssumeRolePolicyDocument=json.dumps(ADMIN_TRUST))
    iam.put_role_policy(RoleName="SsoLike", PolicyName="admin", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}))
    return iam.get_role(RoleName="SsoLike")["Role"]["Arn"]


def test_analyze_works_on_role_with_path(aws):
    arn = _admin_role_with_path(aws)
    assert "/aws-reserved/sso.amazonaws.com/" in arn
    fs = analyze(arn, auto_collect_scps=False)
    assert fs.total_findings >= 1


# ---- 2. scan-account snapshot -----------------------------------------------------------

def test_scan_account_saves_replayable_snapshot(aws, tmp_path):
    arn = _admin_role_with_path(aws)
    snap = tmp_path / "account.json"
    scan_account(auto_collect_scps=False, snapshot_file=str(snap))
    graph, meta = load_snapshot(snap)
    assert meta["account_id"] == ACCT
    assert graph.get_node(arn) is not None
    # replay offline for one identity
    fs = analyze_graph(arn, graph, patterns)
    assert fs.total_findings >= 1


# ---- 3. admin evidence and finding type -------------------------------------------------

def _graph_with(perm: Permission, attached: list[str] | None = None):
    g = IdentityGraph()
    arn = f"arn:aws:iam::{ACCT}:role/R"
    node = IdentityNode(node_id=arn, node_type=NodeType.ROLE, name="R", account_id=ACCT,
                        arn=arn, attached_policy_arns=attached or [], effective_permissions=[perm])
    g.add_node(node)
    return g, arn


def test_direct_admin_finding_cites_the_granting_policy():
    perm = Permission(action="iam:*", resource="*", conditions={},
                      source="arn:aws:iam::aws:policy/IAMFullAccess", policy_type="identity_managed")
    g, arn = _graph_with(perm)
    from trustblast.collector import AdminAccessChecker
    res = AdminAccessChecker().check(g.get_node(arn))
    g.mark_admin_terminal(arn, reason="; ".join(res.evidence), grants=res.grants)
    fs = analyze_graph(arn, g, patterns)
    f = next(x for x in fs.findings if x.pattern_id == "direct_admin")
    assert f.finding_type == FindingType.DIRECT_ADMIN
    ref = f.attack_path[0].policy_ref
    assert ref.policy_arn == "arn:aws:iam::aws:policy/IAMFullAccess"
    assert ref.policy_arn != "unknown"


def test_one_hop_pattern_path_is_escalation_not_direct_admin():
    perms = [Permission(action="iam:PassRole", resource="*", conditions={}, source="p"),
             Permission(action="lambda:CreateFunction", resource="*", conditions={}, source="p"),
             Permission(action="lambda:InvokeFunction", resource="*", conditions={}, source="p")]
    g = IdentityGraph()
    arn = f"arn:aws:iam::{ACCT}:role/Dev"
    g.add_node(IdentityNode(node_id=arn, node_type=NodeType.ROLE, name="Dev", account_id=ACCT,
                            arn=arn, effective_permissions=perms))
    from trustblast.collector import _build_escalation_edges
    _build_escalation_edges(g, patterns)
    fs = analyze_graph(arn, g, patterns)
    lam = [f for f in fs.findings if f.pattern_id == "passrole_lambda"]
    assert lam and all(f.finding_type == FindingType.PRIVILEGE_ESCALATION for f in lam)
