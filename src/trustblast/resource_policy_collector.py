"""
Resource-based policy collector.

Lambda, S3, SQS, SNS resource policies can GRANT permissions to IAM identities
that their own identity policies don't grant. These are additional Allow sources
for the permission graph.
"""

from __future__ import annotations

import json
import logging
from typing import Any, Optional

import boto3
from .awsauth import make_session
from botocore.exceptions import ClientError

from .domain import Permission

logger = logging.getLogger(__name__)


def collect_resource_policy_grants(
    profile: Optional[str] = None,
    region: str = "us-east-1",
    target_principal_arns: Optional[set[str]] = None,
) -> dict[str, list[Permission]]:
    """
    Collect permissions granted TO IAM identities via resource-based policies.
    Returns: dict[principal_arn -> list[Permission granted by resource policies]]

    target_principal_arns: if provided, only collect grants to these principals.
    """
    session = make_session(profile, region)
    result: dict[str, list[Permission]] = {}

    _collect_lambda_resource_policies(session, region, target_principal_arns, result)
    _collect_s3_bucket_policies(session, region, target_principal_arns, result)
    _collect_sqs_policies(session, region, target_principal_arns, result)
    _collect_sns_policies(session, region, target_principal_arns, result)

    return result


def _extract_grants_for_principals(
    policy_doc: dict[str, Any],
    resource_arn: str,
    source_description: str,
    target_principal_arns: Optional[set[str]],
) -> dict[str, list[Permission]]:
    """Extract Allow grants from a resource policy for specific principals."""
    grants: dict[str, list[Permission]] = {}

    for stmt in policy_doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue

        principal = stmt.get("Principal", {})
        if principal == "*":
            # Public access — applies to everyone
            matched_principals = list(target_principal_arns) if target_principal_arns else ["*"]
        else:
            if isinstance(principal, str):
                aws_principals = [principal]
            elif isinstance(principal, dict):
                aws_list = principal.get("AWS", [])
                if isinstance(aws_list, str):
                    aws_list = [aws_list]
                aws_principals = aws_list
            else:
                continue

            if target_principal_arns:
                matched_principals = [p for p in aws_principals if p in target_principal_arns or p == "*"]
            else:
                matched_principals = aws_principals

        if not matched_principals:
            continue

        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]

        for principal_arn in matched_principals:
            for action in actions:
                grants.setdefault(principal_arn, []).append(Permission(
                    action=action,
                    resource=resource_arn,
                    conditions=stmt.get("Condition", {}),
                    source=f"resource_policy:{source_description}",
                    source_api="resource_policy",
                    policy_type="resource_based",
                ))

    return grants


def _collect_lambda_resource_policies(
    session: Any, region: str,
    target_principals: Optional[set[str]],
    result: dict[str, list[Permission]],
) -> None:
    try:
        lam = session.client("lambda", region_name=region)
        paginator = lam.get_paginator("list_functions")
        for page in paginator.paginate():
            for fn in page.get("Functions", []):
                fn_arn = fn.get("FunctionArn", "")
                try:
                    resp = lam.get_policy(FunctionName=fn_arn)
                    doc = json.loads(resp["Policy"])
                    grants = _extract_grants_for_principals(doc, fn_arn, fn_arn, target_principals)
                    for arn, perms in grants.items():
                        result.setdefault(arn, []).extend(perms)
                except ClientError as e:
                    code = e.response.get("Error", {}).get("Code", "")
                    if code not in ("ResourceNotFoundException",):
                        pass
                except Exception:
                    pass
    except ClientError as e:
        logger.warning("Could not collect Lambda resource policies in %s: %s", region, e)


def _collect_s3_bucket_policies(
    session: Any, region: str,
    target_principals: Optional[set[str]],
    result: dict[str, list[Permission]],
) -> None:
    try:
        s3 = session.client("s3", region_name=region)
        buckets = s3.list_buckets().get("Buckets", [])
        for bucket in buckets:
            bucket_name = bucket["Name"]
            try:
                resp = s3.get_bucket_policy(Bucket=bucket_name)
                doc = json.loads(resp["Policy"])
                bucket_arn = f"arn:aws:s3:::{bucket_name}"
                grants = _extract_grants_for_principals(doc, bucket_arn, bucket_name, target_principals)
                for arn, perms in grants.items():
                    result.setdefault(arn, []).extend(perms)
            except ClientError as e:
                if "NoSuchBucketPolicy" not in str(e):
                    pass
    except ClientError as e:
        logger.warning("Could not collect S3 bucket policies: %s", e)


def _collect_sqs_policies(
    session: Any, region: str,
    target_principals: Optional[set[str]],
    result: dict[str, list[Permission]],
) -> None:
    try:
        sqs = session.client("sqs", region_name=region)
        resp = sqs.list_queues()
        for url in resp.get("QueueUrls", []):
            try:
                attrs = sqs.get_queue_attributes(
                    QueueUrl=url, AttributeNames=["Policy", "QueueArn"]
                )
                policy_str = attrs.get("Attributes", {}).get("Policy")
                queue_arn = attrs.get("Attributes", {}).get("QueueArn", url)
                if policy_str:
                    doc = json.loads(policy_str)
                    grants = _extract_grants_for_principals(doc, queue_arn, queue_arn, target_principals)
                    for arn, perms in grants.items():
                        result.setdefault(arn, []).extend(perms)
            except ClientError:
                pass
    except ClientError as e:
        logger.warning("Could not collect SQS policies in %s: %s", region, e)


def _collect_sns_policies(
    session: Any, region: str,
    target_principals: Optional[set[str]],
    result: dict[str, list[Permission]],
) -> None:
    try:
        sns = session.client("sns", region_name=region)
        paginator = sns.get_paginator("list_topics")
        for page in paginator.paginate():
            for topic in page.get("Topics", []):
                topic_arn = topic.get("TopicArn", "")
                try:
                    attrs = sns.get_topic_attributes(TopicArn=topic_arn)
                    policy_str = attrs.get("Attributes", {}).get("Policy")
                    if policy_str:
                        doc = json.loads(policy_str)
                        grants = _extract_grants_for_principals(doc, topic_arn, topic_arn, target_principals)
                        for arn, perms in grants.items():
                            result.setdefault(arn, []).extend(perms)
                except ClientError:
                    pass
    except ClientError as e:
        logger.warning("Could not collect SNS policies in %s: %s", region, e)
