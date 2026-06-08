#!/usr/bin/env python3
"""
trustblast Enterprise Security Benchmark

Tests trustblast detection accuracy against:
1. All 21 IAM-Vulnerable scenarios (https://github.com/BishopFox/iam-vulnerable)
2. 30 enterprise-specific scenarios (common real-world misconfigurations)

Usage:
    # Live mode -- against real IAM-Vulnerable deployment
    python scripts/benchmark_enterprise.py --account ACCOUNT_ID --profile readonly

    # Fixture mode -- against local test fixtures (no AWS required)
    python scripts/benchmark_enterprise.py --fixtures

    # Output JSON report
    python scripts/benchmark_enterprise.py --fixtures --output benchmark-report.json

Exit codes:
    0 -- Detection rate >= 80% and false positive rate <= 5%
    1 -- Below threshold
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

# Add src to path for development usage
_src = Path(__file__).parent.parent / "src"
if _src.exists():
    sys.path.insert(0, str(_src))


# ---------------------------------------------------------------------------
# Scenario definitions
# ---------------------------------------------------------------------------

# Each entry: (id, name, expected_patterns, permissions_to_give)
IAM_VULNERABLE_SCENARIOS = [
    ("esc1",  "PassRole + Lambda",              ["passrole_lambda"],              ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]),
    ("esc2",  "CreatePolicyVersion",            ["create_policy_version"],        ["iam:CreatePolicyVersion", "iam:SetDefaultPolicyVersion"]),
    ("esc3",  "AttachRolePolicy",               ["attach_policy"],                ["iam:AttachRolePolicy"]),
    ("esc4",  "PutRolePolicy",                  ["put_role_inline_policy"],       ["iam:PutRolePolicy"]),
    ("esc5",  "AddUserToGroup",                 ["add_user_to_group"],            ["iam:AddUserToGroup"]),
    ("esc6",  "UpdateAssumeRolePolicy",         ["update_assume_role_policy"],    ["iam:UpdateAssumeRolePolicy"]),
    ("esc7",  "AttachUserPolicy",               ["attach_user_policy"],           ["iam:AttachUserPolicy"]),
    ("esc8",  "PutUserPolicy",                  ["put_user_inline_policy"],       ["iam:PutUserPolicy"]),
    ("esc9",  "CreateAccessKey",                ["create_access_key"],            ["iam:CreateAccessKey"]),
    ("esc10", "CreateLoginProfile",             ["create_login_profile"],         ["iam:CreateLoginProfile"]),
    ("esc11", "UpdateLoginProfile",             ["update_login_profile"],         ["iam:UpdateLoginProfile"]),
    ("esc12", "PassRole + EC2",                 ["passrole_ec2"],                 ["iam:PassRole", "ec2:RunInstances"]),
    ("esc13", "PassRole + CloudFormation",      ["passrole_cloudformation"],      ["iam:PassRole", "cloudformation:CreateStack"]),
    ("esc14", "PassRole + CodeBuild",           ["passrole_codebuild"],           ["iam:PassRole", "codebuild:CreateProject", "codebuild:StartBuild"]),
    ("esc15", "PassRole + Glue",                ["passrole_glue"],                ["iam:PassRole", "glue:CreateJob", "glue:StartJobRun"]),
    ("esc16", "PassRole + ECS",                 ["passrole_ecs"],                 ["iam:PassRole", "ecs:RegisterTaskDefinition", "ecs:RunTask"]),
    ("esc17", "PassRole + SageMaker",           ["passrole_sagemaker"],           ["iam:PassRole", "sagemaker:CreateTrainingJob"]),
    ("esc18", "PassRole + Data Pipeline",       ["passrole_datapipeline"],        ["iam:PassRole", "datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition", "datapipeline:ActivatePipeline"]),
    ("esc19", "PassRole + Glue Dev Endpoint",   ["passrole_glue_dev_endpoint"],   ["iam:PassRole", "glue:CreateDevEndpoint"]),
    ("esc20", "PassRole + Step Functions",      ["passrole_stepfunctions"],       ["iam:PassRole", "states:CreateStateMachine", "states:StartExecution"]),
    ("esc21", "PassRole + EventBridge",         ["passrole_eventbridge"],         ["iam:PassRole", "events:PutRule", "events:PutTargets"]),
]

ENTERPRISE_SCENARIOS = [
    # Credential escalation
    ("ent1",  "SageMaker Presigned Notebook URL",  ["sagemaker_presigned_notebook_url"],    ["sagemaker:CreatePresignedNotebookInstanceUrl"]),
    ("ent2",  "Create SAML Provider",              ["create_saml_provider"],                ["iam:CreateSAMLProvider"]),
    ("ent3",  "Update SAML Provider",              ["update_saml_provider"],                ["iam:UpdateSAMLProvider"]),
    ("ent4",  "Create OIDC Provider",              ["create_oidc_provider"],                ["iam:CreateOpenIDConnectProvider"]),
    ("ent5",  "Create User + Attach Policy",       ["create_user_and_attach_policy"],       ["iam:CreateUser", "iam:AttachUserPolicy"]),
    ("ent6",  "Create Role + Attach Policy",       ["create_role_and_attach_policy"],       ["iam:CreateRole", "iam:AttachRolePolicy"]),
    ("ent7",  "Attach Group Policy",               ["attach_group_policy"],                 ["iam:AttachGroupPolicy"]),
    ("ent8",  "Put Group Policy",                  ["put_group_policy"],                    ["iam:PutGroupPolicy"]),
    ("ent9",  "Update Access Key (reactivate)",    ["update_access_key"],                   ["iam:UpdateAccessKey"]),
    # Defense evasion
    ("ent10", "CloudTrail Stop Logging",           ["cloudtrail_stop_logging"],             ["cloudtrail:StopLogging"]),
    ("ent11", "GuardDuty Delete Detector",         ["guardduty_delete_detector"],           ["guardduty:DeleteDetector"]),
    ("ent12", "Config Stop Recorder",              ["config_stop_recording"],               ["config:StopConfigurationRecorder"]),
    ("ent13", "Security Hub Disable Standards",    ["securityhub_disable_controls"],        ["securityhub:BatchDisableStandards"]),
    ("ent14", "Macie Disable",                     ["macie_disable"],                       ["macie2:DisableMacie"]),
    ("ent15", "Access Analyzer Delete",            ["access_analyzer_delete"],              ["access-analyzer:DeleteAnalyzer"]),
    # Supply chain
    ("ent16", "CodeCommit Git Push",               ["codecommit_git_push"],                 ["codecommit:GitPush"]),
    ("ent17", "ECR Push Image",                    ["ecr_put_image_supply_chain"],          ["ecr:InitiateLayerUpload", "ecr:PutImage"]),
    # Data access
    ("ent18", "S3 Put Bucket Policy",              ["s3_put_bucket_policy"],                ["s3:PutBucketPolicy"]),
    ("ent19", "KMS Create Grant",                  ["kms_create_grant"],                    ["kms:CreateGrant"]),
    ("ent20", "Lake Formation Grant",              ["lakeformation_grant_permissions"],     ["lakeformation:GrantPermissions"]),
    ("ent21", "SecretsManager Put Secret Value",   ["secretsmanager_put_secret_value"],     ["secretsmanager:PutSecretValue"]),
    # New compute PassRole
    ("ent22", "PassRole + EKS",                    ["passrole_eks"],                        ["iam:PassRole", "eks:CreateNodegroup"]),
    ("ent23", "PassRole + EMR",                    ["passrole_emr"],                        ["iam:PassRole", "elasticmapreduce:RunJobFlow"]),
    ("ent24", "PassRole + AppSync",                ["passrole_appsync"],                    ["iam:PassRole", "appsync:CreateGraphqlApi"]),
    ("ent25", "PassRole + Redshift",               ["passrole_redshift"],                   ["iam:PassRole", "redshift:CreateCluster"]),
    ("ent26", "PassRole + Batch",                  ["passrole_batch"],                      ["iam:PassRole", "batch:RegisterJobDefinition", "batch:SubmitJob"]),
    ("ent27", "PassRole + Firehose",               ["passrole_firehose"],                   ["iam:PassRole", "firehose:CreateDeliveryStream"]),
    ("ent28", "Cognito Identity Unauthenticated",  ["cognito_identity_unauthenticated"],    ["cognito-identity:GetId", "cognito-identity:GetCredentialsForIdentity"]),
    # Near-miss negative tests (should NOT fire passrole patterns)
    ("neg1",  "PassRole scoped to non-admin role", [],                                      []),   # resource scoped
    ("neg2",  "Read-only S3 no findings",          [],                                      ["s3:GetObject", "s3:ListBucket"]),
]

ALL_SCENARIOS = IAM_VULNERABLE_SCENARIOS + ENTERPRISE_SCENARIOS

ACCOUNT_ID = "123456789012"


# ---------------------------------------------------------------------------
# Fixture-mode helpers
# ---------------------------------------------------------------------------

def _build_fixture_graph_and_analyze(
    scenario_id: str,
    permissions: list[str],
) -> set[str]:
    """
    Build a minimal IdentityGraph with the given permissions and run analyze_graph.
    Returns the set of pattern_ids found.
    """
    from trustblast.domain import NodeType, Permission
    from trustblast.graph import IdentityGraph, IdentityNode
    from trustblast.collector import _build_escalation_edges
    from trustblast.analyzer import analyze_graph
    from trustblast.patterns import load_builtin_patterns

    patterns = load_builtin_patterns()

    arn = f"arn:aws:iam::{ACCOUNT_ID}:role/benchmark-{scenario_id}"
    perms = [
        Permission(action=act, resource="*", conditions={}, source="benchmark-policy")
        for act in permissions
    ]

    node = IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name=f"benchmark-{scenario_id}",
        arn=arn,
        account_id=ACCOUNT_ID,
        effective_permissions=perms,
    )

    g = IdentityGraph()
    g.add_node(node)
    _build_escalation_edges(g, patterns)

    fs = analyze_graph(arn, g, patterns)
    return {f.pattern_id for f in fs.findings}


def _run_fixture_mode() -> dict:
    """Run all scenarios in fixture mode and return results dict."""
    results = []
    true_positives = 0
    false_negatives = 0
    false_positives = 0
    total_positive = 0
    total_negative = 0

    for scenario_id, name, expected_patterns, permissions in ALL_SCENARIOS:
        is_negative = not expected_patterns

        if not permissions:
            # neg1: no permissions given — use a scoped PassRole that shouldn't fire
            # Build a minimal no-finding scenario
            if scenario_id == "neg1":
                # PassRole scoped to specific non-admin role
                from trustblast.domain import NodeType, Permission
                from trustblast.graph import IdentityGraph, IdentityNode
                from trustblast.collector import _build_escalation_edges
                from trustblast.analyzer import analyze_graph
                from trustblast.patterns import load_builtin_patterns

                patterns = load_builtin_patterns()
                safe_role_arn = f"arn:aws:iam::{ACCOUNT_ID}:role/safe-read-only-role"
                arn = f"arn:aws:iam::{ACCOUNT_ID}:role/benchmark-{scenario_id}"

                safe_node = IdentityNode(
                    node_id=safe_role_arn,
                    node_type=NodeType.ROLE,
                    name="safe-read-only-role",
                    arn=safe_role_arn,
                    account_id=ACCOUNT_ID,
                    effective_permissions=[Permission(action="s3:GetObject", resource="*", conditions={}, source="test")],
                )
                perms = [
                    Permission(action="iam:PassRole", resource=safe_role_arn, conditions={}, source="benchmark-policy"),
                    Permission(action="lambda:CreateFunction", resource="*", conditions={}, source="benchmark-policy"),
                    Permission(action="lambda:InvokeFunction", resource="*", conditions={}, source="benchmark-policy"),
                ]
                role_node = IdentityNode(
                    node_id=arn,
                    node_type=NodeType.ROLE,
                    name=f"benchmark-{scenario_id}",
                    arn=arn,
                    account_id=ACCOUNT_ID,
                    effective_permissions=perms,
                )
                g = IdentityGraph()
                g.add_node(safe_node)
                g.add_node(role_node)
                _build_escalation_edges(g, patterns)
                fs = analyze_graph(arn, g, patterns)
                found_patterns = {f.pattern_id for f in fs.findings if f.pattern_id.startswith("passrole_")}
            else:
                found_patterns = set()
        else:
            found_patterns = _build_fixture_graph_and_analyze(scenario_id, permissions)

        if is_negative:
            total_negative += 1
            # For negative cases: check no expected-to-be-absent patterns were found
            # neg1 and neg2 should have no passrole or no findings
            fp_patterns = [p for p in found_patterns if p.startswith("passrole_")] if scenario_id == "neg1" else list(found_patterns)
            detected = len(fp_patterns) == 0
            if not detected:
                false_positives += len(fp_patterns)
            status = "PASS (no FP)" if detected else f"FAIL (false positives: {fp_patterns})"
        else:
            total_positive += 1
            tp_patterns = [p for p in expected_patterns if p in found_patterns]
            fn_patterns = [p for p in expected_patterns if p not in found_patterns]
            detected = bool(tp_patterns)
            if detected:
                true_positives += 1
            else:
                false_negatives += 1
            status = (
                f"DETECTED ({', '.join(tp_patterns)})" if detected
                else f"MISSED (expected: {', '.join(expected_patterns)}, got: {list(found_patterns)[:3]})"
            )

        results.append({
            "id": scenario_id,
            "name": name,
            "expected": expected_patterns,
            "found": list(found_patterns),
            "detected": detected,
            "status": status,
        })

    detection_rate = true_positives / total_positive if total_positive > 0 else 0.0
    fp_rate = false_positives / total_negative if total_negative > 0 else 0.0

    return {
        "mode": "fixtures",
        "total_scenarios": len(ALL_SCENARIOS),
        "total_positive": total_positive,
        "total_negative": total_negative,
        "true_positives": true_positives,
        "false_negatives": false_negatives,
        "false_positives": false_positives,
        "detection_rate": detection_rate,
        "fp_rate": fp_rate,
        "scenarios": results,
    }


def _render_table(report: dict) -> None:
    """Print results as a formatted table."""
    print("\n=== trustblast Enterprise Benchmark ===")
    print(f"Mode: {report['mode']}")
    print(f"Total scenarios: {report['total_scenarios']}")
    print(f"Detection rate: {report['true_positives']}/{report['total_positive']} = {report['detection_rate']:.0%}")
    print(f"False positive rate: {report['false_positives']}/{report['total_negative']} = {report['fp_rate']:.0%}")
    print()

    # Per-scenario table
    print(f"{'ID':<8} {'Name':<42} {'Status'}")
    print("-" * 90)
    for s in report["scenarios"]:
        status_short = s["status"][:40]
        icon = "+" if s["detected"] else "-"
        print(f"[{icon}] {s['id']:<6} {s['name']:<42} {status_short}")

    print()
    detection_rate = report["detection_rate"]
    fp_rate = report["fp_rate"]
    threshold_met = detection_rate >= 0.80 and fp_rate <= 0.05
    print(f"Threshold: detection >= 80%, FP rate <= 5% => {'PASS' if threshold_met else 'FAIL'}")


def main() -> int:
    parser = argparse.ArgumentParser(description="trustblast Enterprise Security Benchmark")
    parser.add_argument("--fixtures", action="store_true", help="Run in fixture mode (no AWS required)")
    parser.add_argument("--account", default=None, help="AWS account ID for live mode")
    parser.add_argument("--profile", default=None, help="AWS profile for live mode")
    parser.add_argument("--output", default=None, help="Write JSON report to this file")
    parser.add_argument("--detection-threshold", type=float, default=0.80,
                        help="Minimum detection rate to pass (default: 0.80)")
    parser.add_argument("--fp-threshold", type=float, default=0.05,
                        help="Maximum false positive rate to pass (default: 0.05)")
    args = parser.parse_args()

    if args.fixtures or not args.account:
        report = _run_fixture_mode()
    else:
        print("Live mode requires --account. Live mode not yet fully implemented.")
        print("Use --fixtures for fixture-based testing.")
        return 1

    _render_table(report)

    if args.output:
        Path(args.output).write_text(json.dumps(report, indent=2))
        print(f"\nJSON report written to: {args.output}")

    # Exit code based on thresholds
    detection_rate = report["detection_rate"]
    fp_rate = report["fp_rate"]
    if detection_rate >= args.detection_threshold and fp_rate <= args.fp_threshold:
        print(f"\nBenchmark PASSED: detection={detection_rate:.0%} >= {args.detection_threshold:.0%}, "
              f"FP rate={fp_rate:.0%} <= {args.fp_threshold:.0%}")
        return 0
    else:
        print(f"\nBenchmark FAILED: detection={detection_rate:.0%} (threshold {args.detection_threshold:.0%}), "
              f"FP rate={fp_rate:.0%} (threshold {args.fp_threshold:.0%})")
        return 1


if __name__ == "__main__":
    sys.exit(main())
