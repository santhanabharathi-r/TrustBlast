"""
Regional resource collector — validates cross-service escalation paths.

Patterns like ssm_send_command and lambda_update_function_code are only
exploitable if real target resources exist with admin execution roles.
This module enumerates those resources to promote/demote confidence.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any, Optional

import boto3
from .awsauth import make_session
from botocore.exceptions import ClientError

logger = logging.getLogger(__name__)


@dataclass
class AdminResource:
    """A resource (EC2 instance, Lambda function, etc.) with an admin execution role."""
    resource_arn:  str
    resource_type: str       # "ec2_instance" | "lambda_function" | "ecs_task_definition"
    execution_role_arn: str
    region: str
    extra: dict = field(default_factory=dict)


def collect_admin_execution_resources(
    profile: Optional[str] = None,
    regions: Optional[list[str]] = None,
    admin_role_arns: Optional[set[str]] = None,
) -> dict[str, list[AdminResource]]:
    """
    Enumerate regional resources that use admin execution roles.
    Returns: dict[role_arn -> list[AdminResource]]

    admin_role_arns: set of role ARNs known to be admin-equivalent.
    If None, collects all resources with ANY execution role and caller
    determines admin status from the graph.
    """
    session = make_session(profile)

    if regions is None:
        try:
            regions = [session.region_name or "us-east-1"]
        except Exception:
            regions = ["us-east-1"]

    result: dict[str, list[AdminResource]] = {}

    for region in regions:
        logger.info("Collecting admin resources in region %s", region)
        _collect_ec2_instances(session, region, admin_role_arns, result)
        _collect_lambda_functions(session, region, admin_role_arns, result)
        _collect_ecs_task_definitions(session, region, admin_role_arns, result)

    return result


def _collect_ec2_instances(
    session: Any,
    region: str,
    admin_role_arns: Optional[set[str]],
    result: dict[str, list[AdminResource]],
) -> None:
    """Find EC2 instances with IAM instance profiles."""
    try:
        ec2 = session.client("ec2", region_name=region)
        iam = session.client("iam", region_name=region)

        paginator = ec2.get_paginator("describe_instances")
        for page in paginator.paginate(
            Filters=[{"Name": "instance-state-name", "Values": ["running", "stopped"]}]
        ):
            for reservation in page.get("Reservations", []):
                for instance in reservation.get("Instances", []):
                    profile = instance.get("IamInstanceProfile")
                    if not profile:
                        continue
                    profile_arn = profile.get("Arn", "")
                    if not profile_arn:
                        continue

                    # Get the role ARN from the instance profile
                    profile_name = profile_arn.split("/")[-1]
                    try:
                        resp = iam.get_instance_profile(InstanceProfileName=profile_name)
                        roles = resp.get("InstanceProfile", {}).get("Roles", [])
                        for role in roles:
                            role_arn = role.get("Arn", "")
                            if not role_arn:
                                continue
                            if admin_role_arns and role_arn not in admin_role_arns:
                                continue
                            resource = AdminResource(
                                resource_arn=f"arn:aws:ec2:{region}::instance/{instance['InstanceId']}",
                                resource_type="ec2_instance",
                                execution_role_arn=role_arn,
                                region=region,
                                extra={
                                    "instance_id": instance["InstanceId"],
                                    "state": instance.get("State", {}).get("Name", ""),
                                },
                            )
                            result.setdefault(role_arn, []).append(resource)
                    except ClientError:
                        pass
    except ClientError as e:
        logger.warning("Could not collect EC2 instances in %s: %s", region, e)


def _collect_lambda_functions(
    session: Any,
    region: str,
    admin_role_arns: Optional[set[str]],
    result: dict[str, list[AdminResource]],
) -> None:
    """Find Lambda functions with execution roles."""
    try:
        lam = session.client("lambda", region_name=region)
        paginator = lam.get_paginator("list_functions")
        for page in paginator.paginate():
            for fn in page.get("Functions", []):
                role_arn = fn.get("Role", "")
                if not role_arn:
                    continue
                if admin_role_arns and role_arn not in admin_role_arns:
                    continue
                resource = AdminResource(
                    resource_arn=fn.get("FunctionArn", ""),
                    resource_type="lambda_function",
                    execution_role_arn=role_arn,
                    region=region,
                    extra={
                        "function_name": fn.get("FunctionName", ""),
                        "runtime": fn.get("Runtime", ""),
                    },
                )
                result.setdefault(role_arn, []).append(resource)
    except ClientError as e:
        logger.warning("Could not collect Lambda functions in %s: %s", region, e)


def _collect_ecs_task_definitions(
    session: Any,
    region: str,
    admin_role_arns: Optional[set[str]],
    result: dict[str, list[AdminResource]],
) -> None:
    """Find ECS task definitions with task roles."""
    try:
        ecs = session.client("ecs", region_name=region)
        paginator = ecs.get_paginator("list_task_definitions")
        for page in paginator.paginate(status="ACTIVE"):
            for td_arn in page.get("taskDefinitionArns", []):
                try:
                    resp = ecs.describe_task_definition(taskDefinition=td_arn)
                    td = resp.get("taskDefinition", {})
                    task_role_arn = td.get("taskRoleArn", "")
                    exec_role_arn = td.get("executionRoleArn", "")

                    for role_arn in [task_role_arn, exec_role_arn]:
                        if not role_arn:
                            continue
                        if admin_role_arns and role_arn not in admin_role_arns:
                            continue
                        resource = AdminResource(
                            resource_arn=td_arn,
                            resource_type="ecs_task_definition",
                            execution_role_arn=role_arn,
                            region=region,
                            extra={
                                "family": td.get("family", ""),
                                "revision": td.get("revision", 0),
                            },
                        )
                        result.setdefault(role_arn, []).append(resource)
                except ClientError:
                    pass
    except ClientError as e:
        logger.warning("Could not collect ECS task definitions in %s: %s", region, e)
