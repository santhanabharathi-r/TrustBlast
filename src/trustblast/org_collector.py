"""
AWS Organizations SCP collector.
Auto-fetches SCPs applying to the current account from the Org hierarchy.
Requires organizations:DescribeOrganization, organizations:ListPoliciesForTarget,
organizations:DescribePolicy read-only permissions.
Falls back gracefully if permissions are absent or account is not in an org.
"""

from __future__ import annotations
import json
import logging
from typing import Any, Optional
import boto3
from .awsauth import make_session
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


def collect_scps_for_account(
    account_id: str,
    profile: Optional[str] = None,
    region: str = "us-east-1",
) -> tuple[list[dict], list[str]]:
    """
    Collect all SCPs applying to account_id from the Org hierarchy.
    Returns (scp_docs, notes) where:
    - scp_docs: list of policy document dicts (ready for SCPEvaluator.from_data)
    - notes: list of human-readable notes about what was/wasn't collected

    Returns ([], notes) gracefully if:
    - Account is not part of an AWS Organization
    - Caller lacks organizations:* permissions
    - DescribeOrganization is denied (member account without delegated admin)
    """
    session = make_session(profile, region)
    # Organizations API is global, use us-east-1
    org = session.client("organizations", region_name="us-east-1")

    notes: list[str] = []

    # Step 1: Verify account is in an org and get org details
    try:
        org_resp = org.describe_organization()
        org_id = org_resp["Organization"]["Id"]
        master_account = org_resp["Organization"]["MasterAccountId"]
        notes.append(f"Organization: {org_id} (master: {master_account})")
    except ClientError as e:
        code = e.response["Error"]["Code"]
        if code in ("AWSOrganizationsNotInUseException", "AccessDeniedException"):
            notes.append(
                f"SCP auto-collection skipped: {code} — use --scp-file to provide SCPs manually"
            )
            return [], notes
        raise

    # Step 2: Get the OU hierarchy path for this account
    # We need to find which OUs and root contain this account to get all inherited SCPs
    target_ids = _get_policy_targets_for_account(org, account_id, notes)

    # Step 3: For each target in hierarchy, list SCPs
    scp_ids: set[str] = set()
    for target_id in target_ids:
        try:
            paginator = org.get_paginator("list_policies_for_target")
            for page in paginator.paginate(TargetId=target_id, Filter="SERVICE_CONTROL_POLICY"):
                for policy in page.get("Policies", []):
                    scp_ids.add(policy["Id"])
        except ClientError as e:
            notes.append(
                f"Could not list SCPs for target {target_id}: {e.response['Error']['Code']}"
            )

    if not scp_ids:
        notes.append(
            "No SCPs found applying to this account (all actions permitted by default SCP)"
        )
        return [], notes

    # Step 4: Fetch each SCP document
    scp_docs: list[dict] = []
    for policy_id in scp_ids:
        try:
            resp = org.describe_policy(PolicyId=policy_id)
            policy = resp["Policy"]
            content = policy["Content"]
            if isinstance(content, str):
                content = json.loads(content)
            doc = {
                "PolicyName": policy["PolicySummary"].get("Name", policy_id),
                "Statement": content.get("Statement", []),
            }
            scp_docs.append(doc)
            notes.append(f"Loaded SCP: {doc['PolicyName']} ({policy_id})")
        except ClientError as e:
            notes.append(
                f"Could not describe SCP {policy_id}: {e.response['Error']['Code']}"
            )

    notes.append(f"SCP auto-collection complete: {len(scp_docs)} policies loaded")
    return scp_docs, notes


def _get_policy_targets_for_account(
    org_client: Any,
    account_id: str,
    notes: list[str],
) -> list[str]:
    """
    Returns list of target IDs (account + parent OUs + root) for SCP inheritance.
    SCPs are inherited from root -> OU -> account.
    """
    targets = [account_id]  # always include the account itself

    try:
        # Get direct parent of the account
        resp = org_client.list_parents(ChildId=account_id)
        parents = resp.get("Parents", [])

        # Walk up the hierarchy until we reach the root
        current_parents = parents
        while current_parents:
            for parent in current_parents:
                targets.append(parent["Id"])
                if parent["Type"] == "ROOT":
                    return targets
            # Get next level up (parent of parent)
            next_parents = []
            for parent in current_parents:
                if parent["Type"] == "ORGANIZATIONAL_UNIT":
                    try:
                        resp = org_client.list_parents(ChildId=parent["Id"])
                        next_parents.extend(resp.get("Parents", []))
                    except ClientError:
                        pass
            current_parents = next_parents
    except ClientError as e:
        notes.append(
            f"Could not traverse OU hierarchy: {e.response['Error']['Code']} "
            f"— using account-level SCPs only"
        )

    return targets
