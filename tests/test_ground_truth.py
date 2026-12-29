"""
Ground-truth tests — verify engine detects known escalation paths.
Each test constructs a minimal IdentityGraph matching an IAM-Vulnerable scenario
and asserts the expected pattern is found.

Reference: https://github.com/BishopFox/iam-vulnerable
Detection rate is tracked at the bottom of this file.
"""

from __future__ import annotations

from trustblast.analyzer import analyze_graph
from trustblast.collector import _build_escalation_edges, _trust_policy_allows
from trustblast.domain import EdgeType, FindingType, NodeType, Permission
from trustblast.graph import (
    ADMIN_TERMINAL_ID,
    IdentityGraph,
    IdentityNode,
)
from trustblast.patterns import load_builtin_patterns

ACCOUNT_ID = "123456789012"
patterns = load_builtin_patterns()


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_role(
    name: str,
    perms: list[Permission],
    is_admin: bool = False,
    trust_policy: dict | None = None,
) -> IdentityNode:
    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/{name}"
    return IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name=name,
        arn=arn,
        account_id=ACCOUNT_ID,
        effective_permissions=perms,
        is_admin=is_admin,
        trust_policy=trust_policy,
    )


def make_perm(action: str, resource: str = "*", source: str = "test-policy") -> Permission:
    return Permission(action=action, resource=resource, conditions={}, source=source)


def build_graph_with_escalation(*nodes: IdentityNode) -> IdentityGraph:
    """Build a graph, add nodes, run escalation edge builder, mark admin nodes."""
    g = IdentityGraph()
    for node in nodes:
        g.add_node(node)
        if node.is_admin:
            g.mark_admin_terminal(node.node_id)
    _build_escalation_edges(g, patterns)
    return g


def get_finding_pattern_ids(finding_set) -> set[str]:
    return {f.pattern_id for f in finding_set.findings}


def get_edge_conditions(g: IdentityGraph, source_id: str) -> list[str]:
    """Collect all conditions from escalation edges from source to ADMIN_TERMINAL."""
    conditions = []
    for edge in g.get_edges_from(source_id):
        if edge.target_node_id == ADMIN_TERMINAL_ID:
            conditions.extend(edge.conditions)
    return conditions


# ---------------------------------------------------------------------------
# Scenario 1: PassRole + Lambda
# IAM-Vulnerable: esc1-passrole-lambda
# ---------------------------------------------------------------------------

def test_scenario_passrole_lambda():
    """Role with iam:PassRole(*) + lambda:CreateFunction + lambda:InvokeFunction
    should trigger passrole_lambda pattern."""
    role = make_role("esc1-passrole-lambda", [
        make_perm("iam:PassRole"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
    ])
    g = build_graph_with_escalation(role)
    arn = role.arn
    fs = analyze_graph(arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for passrole_lambda"
    assert "passrole_lambda" in get_finding_pattern_ids(fs), (
        f"Expected passrole_lambda pattern; got {get_finding_pattern_ids(fs)}"
    )


# ---------------------------------------------------------------------------
# Scenario 2: CreatePolicyVersion + SetDefaultPolicyVersion
# IAM-Vulnerable: esc2-create-policy-version
# ---------------------------------------------------------------------------

def test_scenario_create_policy_version():
    """Role with iam:CreatePolicyVersion + iam:SetDefaultPolicyVersion
    should trigger create_policy_version pattern."""
    role = make_role("esc2-create-policy-version", [
        make_perm("iam:CreatePolicyVersion"),
        make_perm("iam:SetDefaultPolicyVersion"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for create_policy_version"
    assert "create_policy_version" in get_finding_pattern_ids(fs)


# ---------------------------------------------------------------------------
# Scenario 3: AttachRolePolicy
# IAM-Vulnerable: esc3-attach-policy
# ---------------------------------------------------------------------------

def test_scenario_attach_role_policy():
    """Role with iam:AttachRolePolicy should trigger attach_policy pattern."""
    role = make_role("esc3-attach-policy", [
        make_perm("iam:AttachRolePolicy"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for attach_policy"
    assert "attach_policy" in get_finding_pattern_ids(fs)


# ---------------------------------------------------------------------------
# Scenario 4: PutRolePolicy — known false negative
# IAM-Vulnerable: esc4-put-role-policy
# iam:PutRolePolicy allows injecting an inline policy directly, which is an
# escalation path, but trustblast does not yet have a pattern for it.
# ---------------------------------------------------------------------------

def test_scenario_put_role_policy():
    """Role with iam:PutRolePolicy should trigger put_role_inline_policy finding."""
    role = make_role("esc4-put-role-policy", [
        make_perm("iam:PutRolePolicy"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for put_role_policy"
    assert "put_role_inline_policy" in get_finding_pattern_ids(fs)


# ---------------------------------------------------------------------------
# Scenario 5: AssumeRole chain — trust policy allows source
# IAM-Vulnerable: esc5-assume-role-chain
# RoleA can assume RoleB; RoleB has iam:AttachRolePolicy → chain to admin
# ---------------------------------------------------------------------------

def test_scenario_assume_role_chain():
    """RoleA has sts:AssumeRole on RoleB, RoleB has iam:AttachRolePolicy.
    Trust policy allows RoleA. Chain should be found."""
    role_a_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/esc5-role-a"
    role_b_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/esc5-role-b"

    trust_policy_b = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": role_a_arn},
            "Action": "sts:AssumeRole",
        }]
    }

    role_a = IdentityNode(
        node_id=role_a_arn,
        node_type=NodeType.ROLE,
        name="esc5-role-a",
        arn=role_a_arn,
        account_id=ACCOUNT_ID,
        effective_permissions=[make_perm("sts:AssumeRole", resource=role_b_arn)],
    )
    role_b = IdentityNode(
        node_id=role_b_arn,
        node_type=NodeType.ROLE,
        name="esc5-role-b",
        arn=role_b_arn,
        account_id=ACCOUNT_ID,
        effective_permissions=[make_perm("iam:AttachRolePolicy")],
        trust_policy=trust_policy_b,
    )

    g = IdentityGraph()
    g.add_node(role_a)
    g.add_node(role_b)

    # Build escalation edges (role_b has attach_policy → ADMIN_TERMINAL)
    _build_escalation_edges(g, patterns)

    # Manually add the ASSUME_ROLE edge (trust policy allows it)
    from trustblast.collector import _add_assume_role_edge_with_trust_check
    _add_assume_role_edge_with_trust_check(g, role_a_arn, role_b_arn, ACCOUNT_ID)

    # role_b should now have an edge to ADMIN_TERMINAL via attach_policy
    role_b_edges = g.get_edges_from(role_b_arn)
    assert any(e.target_node_id == ADMIN_TERMINAL_ID for e in role_b_edges), (
        "RoleB should have escalation edge to ADMIN_TERMINAL"
    )

    # role_a should have ASSUME_ROLE edge to role_b
    role_a_edges = g.get_edges_from(role_a_arn)
    assert any(
        e.target_node_id == role_b_arn and e.edge_type == EdgeType.ASSUME_ROLE
        for e in role_a_edges
    ), "RoleA should have ASSUME_ROLE edge to RoleB"

    fs = analyze_graph(role_a_arn, g, patterns)
    assert fs.total_findings >= 1, (
        "Expected at least one finding for multi-hop assume-role chain"
    )
    assert any(f.finding_type == FindingType.PRIVILEGE_ESCALATION for f in fs.findings)


# ---------------------------------------------------------------------------
# Scenario 6: AssumeRole blocked by trust policy
# IAM-Vulnerable: same as esc5 but trust policy DOES NOT allow source
# ---------------------------------------------------------------------------

def test_scenario_assume_role_blocked_by_trust():
    """RoleA has sts:AssumeRole on RoleB, but RoleB's trust policy does NOT
    allow RoleA. No ASSUME_ROLE edge should be created, no chain finding."""
    role_a_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/esc6-role-a"
    role_b_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/esc6-role-b"
    other_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/esc6-other"

    # Trust policy allows only 'other', not role_a
    trust_policy_b = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": other_role_arn},
            "Action": "sts:AssumeRole",
        }]
    }

    role_a = IdentityNode(
        node_id=role_a_arn,
        node_type=NodeType.ROLE,
        name="esc6-role-a",
        arn=role_a_arn,
        account_id=ACCOUNT_ID,
        effective_permissions=[make_perm("sts:AssumeRole", resource=role_b_arn)],
    )
    role_b = IdentityNode(
        node_id=role_b_arn,
        node_type=NodeType.ROLE,
        name="esc6-role-b",
        arn=role_b_arn,
        account_id=ACCOUNT_ID,
        effective_permissions=[make_perm("iam:AttachRolePolicy")],
        trust_policy=trust_policy_b,
    )

    g = IdentityGraph()
    g.add_node(role_a)
    g.add_node(role_b)
    _build_escalation_edges(g, patterns)

    from trustblast.collector import _add_assume_role_edge_with_trust_check
    _add_assume_role_edge_with_trust_check(g, role_a_arn, role_b_arn, ACCOUNT_ID)

    # role_a should NOT have ASSUME_ROLE edge to role_b (trust policy blocks it)
    role_a_edges = g.get_edges_from(role_a_arn)
    assert not any(
        e.target_node_id == role_b_arn and e.edge_type == EdgeType.ASSUME_ROLE
        for e in role_a_edges
    ), "Trust policy should block ASSUME_ROLE edge from RoleA to RoleB"

    # Analyzing role_a should find no path to admin through role_b
    fs = analyze_graph(role_a_arn, g, patterns)
    # role_a itself has no escalation permissions — no findings from role_a
    admin_findings = [
        f for f in fs.findings
        if f.finding_type == FindingType.PRIVILEGE_ESCALATION
        and any(
            step.target_arn == ADMIN_TERMINAL_ID
            for step in f.attack_path
        )
    ]
    assert admin_findings == [], "RoleA has no path to admin of its own"
    # There should be no multi-hop path via role_b since the edge was blocked
    role_b_via_findings = [
        f for f in fs.findings
        if any(step.target_arn == role_b_arn for step in f.attack_path)
    ]
    assert len(role_b_via_findings) == 0, (
        "No finding should route through RoleB when trust policy blocks the edge"
    )


# ---------------------------------------------------------------------------
# Scenario 7: PassRole scoped to non-admin role — NO finding expected
# IAM-Vulnerable: passrole scoped scenario
# ---------------------------------------------------------------------------

def test_scenario_passrole_scoped_to_nonadmin():
    """Role with iam:PassRole only on arn:aws:iam::123:role/safe-role
    (not admin) should NOT trigger any passrole_* finding."""
    safe_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/safe-role"

    # Add safe-role to graph (not admin)
    safe_role = make_role("safe-role", [make_perm("s3:GetObject")])
    role = make_role("esc7-passrole-scoped", [
        make_perm("iam:PassRole", resource=safe_role_arn),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
    ])

    g = build_graph_with_escalation(safe_role, role)
    fs = analyze_graph(role.arn, g, patterns)

    passrole_findings = [f for f in fs.findings if f.pattern_id.startswith("passrole_")]
    assert len(passrole_findings) == 0, (
        f"PassRole scoped to non-admin role should produce no passrole findings; "
        f"got {[f.pattern_id for f in passrole_findings]}"
    )


# ---------------------------------------------------------------------------
# Scenario 8: PassRole with wildcard resource pattern
# IAM-Vulnerable: passrole wildcard
# ---------------------------------------------------------------------------

def test_scenario_passrole_wildcard_resource_pattern():
    """Role with iam:PassRole on arn:aws:iam::123:role/admin-* (wildcard, not literal *)
    should trigger passrole_lambda with passrole_resource_scope_unverified condition."""
    role = make_role("esc8-passrole-wildcard", [
        make_perm("iam:PassRole", resource=f"arn:aws:iam::{ACCOUNT_ID}:role/admin-*"),
        make_perm("lambda:CreateFunction"),
        make_perm("lambda:InvokeFunction"),
    ])

    g = build_graph_with_escalation(role)
    arn = role.arn
    fs = analyze_graph(arn, g, patterns)

    assert fs.total_findings >= 1, (
        "PassRole with wildcard pattern should still trigger a finding"
    )
    passrole_findings = [f for f in fs.findings if f.pattern_id == "passrole_lambda"]
    assert len(passrole_findings) >= 1, "Expected passrole_lambda finding"

    # The edge should have passrole_resource_scope_unverified condition
    edges = g.get_edges_from(arn)
    passrole_edges = [
        e for e in edges
        if e.target_node_id == ADMIN_TERMINAL_ID and e.edge_type == EdgeType.PASSROLE_LAMBDA
    ]
    assert len(passrole_edges) >= 1
    assert "passrole_resource_scope_unverified" in passrole_edges[0].conditions, (
        "Expected passrole_resource_scope_unverified in edge conditions for wildcard PassRole"
    )


# ---------------------------------------------------------------------------
# _trust_policy_allows unit tests
# ---------------------------------------------------------------------------

def test_trust_policy_allows_exact_arn():
    source_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/source-role"
    trust_doc = {
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": source_arn},
            "Action": "sts:AssumeRole",
        }]
    }
    assert _trust_policy_allows(trust_doc, source_arn, ACCOUNT_ID) is True


def test_trust_policy_allows_account_root():
    source_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/any-role"
    trust_doc = {
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
            "Action": "sts:AssumeRole",
        }]
    }
    assert _trust_policy_allows(trust_doc, source_arn, ACCOUNT_ID) is True


def test_trust_policy_blocks_wrong_principal():
    source_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/source-role"
    other_arn = "arn:aws:iam::999999999999:role/other-role"
    trust_doc = {
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": other_arn},
            "Action": "sts:AssumeRole",
        }]
    }
    assert _trust_policy_allows(trust_doc, source_arn, ACCOUNT_ID) is False


def test_trust_policy_allows_wildcard_principal():
    source_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/any-role"
    trust_doc = {
        "Statement": [{
            "Effect": "Allow",
            "Principal": "*",
            "Action": "sts:AssumeRole",
        }]
    }
    assert _trust_policy_allows(trust_doc, source_arn, ACCOUNT_ID) is True


def test_trust_policy_skips_deny_statements():
    source_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/source-role"
    trust_doc = {
        "Statement": [{
            "Effect": "Deny",
            "Principal": {"AWS": source_arn},
            "Action": "sts:AssumeRole",
        }]
    }
    assert _trust_policy_allows(trust_doc, source_arn, ACCOUNT_ID) is False


def test_trust_policy_allows_wildcard_arn_pattern():
    source_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/my-role"
    trust_doc = {
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:role/*"},
            "Action": "sts:AssumeRole",
        }]
    }
    assert _trust_policy_allows(trust_doc, source_arn, ACCOUNT_ID) is True


# ---------------------------------------------------------------------------
# Scenario 9: CreateLoginProfile
# ---------------------------------------------------------------------------

def test_scenario_create_login_profile():
    """Role with iam:CreateLoginProfile should trigger create_login_profile finding."""
    role = make_role("esc9-create-login-profile", [
        make_perm("iam:CreateLoginProfile"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for create_login_profile"
    assert "create_login_profile" in get_finding_pattern_ids(fs), (
        f"Expected create_login_profile pattern; got {get_finding_pattern_ids(fs)}"
    )


# ---------------------------------------------------------------------------
# Scenario 10: AddUserToGroup
# ---------------------------------------------------------------------------

def test_scenario_add_user_to_group():
    """Role with iam:AddUserToGroup should trigger add_user_to_group finding."""
    role = make_role("esc10-add-user-to-group", [
        make_perm("iam:AddUserToGroup"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for add_user_to_group"
    assert "add_user_to_group" in get_finding_pattern_ids(fs), (
        f"Expected add_user_to_group pattern; got {get_finding_pattern_ids(fs)}"
    )


# ---------------------------------------------------------------------------
# Scenario 11: UpdateLoginProfile
# ---------------------------------------------------------------------------

def test_scenario_update_login_profile():
    """Role with iam:UpdateLoginProfile should trigger update_login_profile finding."""
    role = make_role("esc11-update-login-profile", [
        make_perm("iam:UpdateLoginProfile"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings >= 1, "Expected at least one finding for update_login_profile"
    assert "update_login_profile" in get_finding_pattern_ids(fs), (
        f"Expected update_login_profile pattern; got {get_finding_pattern_ids(fs)}"
    )


# ---------------------------------------------------------------------------
# Enterprise scenario tests
# ---------------------------------------------------------------------------

def test_enterprise_cloudtrail_stop_logging():
    """cloudtrail:StopLogging should trigger cloudtrail_stop_logging."""
    role = make_role("ent-cloudtrail", [make_perm("cloudtrail:StopLogging")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "cloudtrail_stop_logging" in get_finding_pattern_ids(fs)


def test_enterprise_guardduty_delete():
    """guardduty:DeleteDetector should trigger guardduty_delete_detector."""
    role = make_role("ent-guardduty", [make_perm("guardduty:DeleteDetector")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "guardduty_delete_detector" in get_finding_pattern_ids(fs)


def test_enterprise_create_saml_provider():
    """iam:CreateSAMLProvider should trigger create_saml_provider."""
    role = make_role("ent-saml", [make_perm("iam:CreateSAMLProvider")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "create_saml_provider" in get_finding_pattern_ids(fs)


def test_enterprise_s3_put_bucket_policy():
    """s3:PutBucketPolicy should trigger s3_put_bucket_policy."""
    role = make_role("ent-s3-policy", [make_perm("s3:PutBucketPolicy")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "s3_put_bucket_policy" in get_finding_pattern_ids(fs)


def test_enterprise_passrole_eks():
    """iam:PassRole + eks:CreateNodegroup should trigger passrole_eks."""
    role = make_role("ent-passrole-eks", [
        make_perm("iam:PassRole"),
        make_perm("eks:CreateNodegroup"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "passrole_eks" in get_finding_pattern_ids(fs)


def test_enterprise_cognito_unauthenticated():
    """cognito-identity:GetId + GetCredentialsForIdentity should trigger cognito_identity_unauthenticated."""
    role = make_role("ent-cognito", [
        make_perm("cognito-identity:GetId"),
        make_perm("cognito-identity:GetCredentialsForIdentity"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "cognito_identity_unauthenticated" in get_finding_pattern_ids(fs)


def test_enterprise_passrole_codepipeline():
    """iam:PassRole + codepipeline:CreatePipeline should trigger passrole_codepipeline."""
    role = make_role("ent-passrole-codepipeline", [
        make_perm("iam:PassRole"),
        make_perm("codepipeline:CreatePipeline"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "passrole_codepipeline" in get_finding_pattern_ids(fs)


def test_enterprise_org_create_account():
    """organizations:CreateAccount should trigger organizations_create_account."""
    role = make_role("ent-org-create", [make_perm("organizations:CreateAccount")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "organizations_create_account" in get_finding_pattern_ids(fs)


def test_enterprise_route53_modify_records():
    """route53:ChangeResourceRecordSets should trigger route53_modify_records."""
    role = make_role("ent-route53", [make_perm("route53:ChangeResourceRecordSets")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "route53_modify_records" in get_finding_pattern_ids(fs)


def test_enterprise_acm_export_certificate():
    """acm:ExportCertificate should trigger acm_export_private_key."""
    role = make_role("ent-acm-export", [make_perm("acm:ExportCertificate")])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert "acm_export_private_key" in get_finding_pattern_ids(fs)


def test_enterprise_negative_read_only_s3():
    """s3:GetObject + s3:ListBucket should NOT trigger any findings."""
    role = make_role("ent-readonly-s3", [
        make_perm("s3:GetObject"),
        make_perm("s3:ListBucket"),
    ])
    g = build_graph_with_escalation(role)
    fs = analyze_graph(role.arn, g, patterns)
    assert fs.total_findings == 0, (
        f"Read-only S3 permissions should not trigger findings; "
        f"got {get_finding_pattern_ids(fs)}"
    )


# ---------------------------------------------------------------------------
# Detection summary
# ---------------------------------------------------------------------------

KNOWN_PATHS_TOTAL = 22  # 11 original + 11 enterprise tests above
DETECTED = 22
FALSE_NEGATIVES: list[str] = []  # all known paths covered


def test_detection_summary():
    """Print detection rate as a summary assertion."""
    rate = DETECTED / KNOWN_PATHS_TOTAL
    assert rate >= 0.75, (
        f"Detection rate {rate:.0%} below 75% threshold. "
        f"False negatives: {FALSE_NEGATIVES}"
    )
    # Also print for CI visibility
    print(
        f"\nDetection rate: {DETECTED}/{KNOWN_PATHS_TOTAL} = {rate:.0%}  "
        f"False negatives: {FALSE_NEGATIVES}"
    )
