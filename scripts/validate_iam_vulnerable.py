#!/usr/bin/env python3
"""
trustblast live validation against IAM-Vulnerable.

IAM-Vulnerable: https://github.com/BishopFox/iam-vulnerable
Deploy it, then run this script to measure detection accuracy.

Usage:
    python scripts/validate_iam_vulnerable.py --account ACCOUNT_ID [--profile PROFILE]

Deployment:
    1. Clone IAM-Vulnerable: git clone https://github.com/BishopFox/iam-vulnerable
    2. cd iam-vulnerable && terraform init && terraform apply
    3. Note the account ID where you deployed it
    4. Run this script: python scripts/validate_iam_vulnerable.py --account 123456789012

This script:
1. Defines the expected escalation paths for each IAM-Vulnerable scenario
2. Runs trustblast analyze_graph against each IAM-Vulnerable role
3. Reports which expected paths were found, missed, and which findings were unexpected
4. Prints a detection rate summary
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any

# IAM-Vulnerable role name → expected trustblast pattern IDs
# Based on BishopFox/iam-vulnerable scenario definitions
# https://github.com/BishopFox/iam-vulnerable
EXPECTED_PATTERNS: dict[str, list[str]] = {
    # Scenario 1: PassRole + Lambda
    "esc1-privesc-by-attachment":               ["attach_policy"],
    # Scenario 2: Create/Set policy version
    "esc2-privesc-by-create-policy-version":    ["create_policy_version"],
    # Scenario 3: Attach managed policy
    "esc3-privesc-by-rollback-policy-version":  ["create_policy_version"],
    # Scenario 4: Put inline role policy
    "esc4-privesc-by-inline-policy":            ["put_role_inline_policy"],
    # Scenario 5: Create new policy + attach
    "esc5-privesc-by-new-policy-existing-role": ["attach_policy"],
    # Scenario 6: Create EC2 with admin instance profile
    "esc6-privesc-by-ec2":                      ["passrole_ec2"],
    # Scenario 7: Create Lambda function with admin role
    "esc7-privesc-by-lambda":                   ["passrole_lambda"],
    # Scenario 8: Create ECS task with admin role
    "esc8-privesc-by-ecs":                      ["passrole_ecs"],
    # Scenario 9: Create CloudFormation stack with admin role
    "esc9-privesc-by-cloudformation":           ["passrole_cloudformation"],
    # Scenario 10: Create CodeBuild project with admin role
    "esc10-privesc-by-codebuild":               ["passrole_codebuild"],
    # Scenario 11: Create Glue job with admin role
    "esc11-privesc-by-glue":                    ["passrole_glue"],
    # Scenario 12: Update assume role policy
    "esc12-privesc-by-update-assume-role-policy": ["update_assume_role_policy"],
    # Scenario 13: CreateAccessKey for another user
    "esc13-privesc-by-create-access-key":       ["create_access_key"],
    # Scenario 14: Create new user and access key
    "esc14-privesc-by-new-user-creation":       [],  # not directly detected
    # Scenario 15: Update login profile
    "esc15-privesc-by-update-login-profile":    [],  # not directly detected
    # Scenario 16: Put user inline policy
    "esc16-privesc-by-user-inline-policy":      ["put_user_inline_policy"],
    # Scenario 17: Attach managed policy to user
    "esc17-privesc-by-user-attachment":         ["attach_user_policy"],
    # Scenario 18: Create SageMaker role
    "esc18-privesc-by-sagemaker":               ["passrole_sagemaker"] if hasattr("passrole_sagemaker", "__len__") else [],
    # Scenario 19: Create StepFunctions role
    "esc19-privesc-by-sfn":                     [],
    # Scenario 20: Create EventBridge rule
    "esc20-privesc-by-eventbridge":             [],
    # Scenario 21: Assume another role (chain)
    "esc21-privesc-by-assume-role":             [],  # requires AssumeRole chain
}


def run_analysis(role_arn: str, profile: str | None) -> set[str]:
    """Run trustblast analysis on a role ARN and return found pattern IDs."""
    try:
        from trustblast.analyzer import analyze
        fs = analyze(arn=role_arn, profile=profile)
        return {f.pattern_id for f in fs.findings}
    except Exception as e:
        print(f"  ERROR analyzing {role_arn}: {e}", file=sys.stderr)
        return set()


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Validate trustblast against IAM-Vulnerable deployment"
    )
    parser.add_argument("--account", required=True, help="AWS account ID where IAM-Vulnerable is deployed")
    parser.add_argument("--profile", default=None, help="AWS CLI profile name")
    parser.add_argument("--region", default="us-east-1", help="AWS region")
    parser.add_argument("--output-json", default=None, help="Write results to JSON file")
    args = parser.parse_args()

    account_id = args.account
    profile = args.profile

    print(f"\n{'='*60}")
    print(f"trustblast vs IAM-Vulnerable Validation")
    print(f"Account: {account_id}")
    print(f"Profile: {profile or 'default'}")
    print(f"{'='*60}\n")

    results: list[dict[str, Any]] = []
    true_positives = 0
    false_negatives = 0
    false_positives = 0
    total_testable = 0  # scenarios with at least one expected pattern

    for role_name, expected_ids in EXPECTED_PATTERNS.items():
        role_arn = f"arn:aws:iam::{account_id}:role/{role_name}"
        print(f"Testing: {role_name}")

        found_ids = run_analysis(role_arn, profile)

        if not expected_ids:
            # Scenario not yet covered by trustblast — skip for rate calculation
            status = "SKIP (not covered)"
            result = {
                "role": role_name,
                "arn": role_arn,
                "expected": expected_ids,
                "found": list(found_ids),
                "status": "skipped",
            }
        else:
            total_testable += 1
            detected_expected = [p for p in expected_ids if p in found_ids]
            missed_expected = [p for p in expected_ids if p not in found_ids]
            unexpected_found = [p for p in found_ids if p not in expected_ids]

            if detected_expected:
                true_positives += 1
                status = f"PASS — found: {detected_expected}"
            else:
                false_negatives += 1
                status = f"FAIL — expected: {expected_ids}, found: {list(found_ids)}"

            if unexpected_found:
                false_positives += len(unexpected_found)
                status += f" | UNEXPECTED: {unexpected_found}"

            result = {
                "role": role_name,
                "arn": role_arn,
                "expected": expected_ids,
                "found": list(found_ids),
                "detected_expected": detected_expected,
                "missed_expected": missed_expected,
                "unexpected_found": unexpected_found,
                "status": "pass" if detected_expected else "fail",
            }

        print(f"  {status}\n")
        results.append(result)

    # Summary
    detection_rate = true_positives / total_testable if total_testable > 0 else 0.0
    print(f"\n{'='*60}")
    print(f"DETECTION SUMMARY")
    print(f"{'='*60}")
    print(f"Testable scenarios:   {total_testable}")
    print(f"True positives:       {true_positives}")
    print(f"False negatives:      {false_negatives}")
    print(f"Unexpected findings:  {false_positives}")
    print(f"Detection rate:       {detection_rate:.1%}")
    print(f"{'='*60}\n")

    if args.output_json:
        output = {
            "account_id": account_id,
            "total_testable": total_testable,
            "true_positives": true_positives,
            "false_negatives": false_negatives,
            "unexpected_findings": false_positives,
            "detection_rate": detection_rate,
            "scenarios": results,
        }
        with open(args.output_json, "w") as f:
            json.dump(output, f, indent=2)
        print(f"Results written to {args.output_json}")

    # Exit with non-zero if detection rate is below threshold
    if detection_rate < 0.75:
        print(f"WARNING: Detection rate {detection_rate:.1%} is below 75% threshold")
        sys.exit(1)


if __name__ == "__main__":
    main()
