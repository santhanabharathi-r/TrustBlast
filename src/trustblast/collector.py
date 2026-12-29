"""
trustblast v1 — AWS IAM Collector
Read-only boto3 layer that builds an IdentityGraph from live AWS data.
"""

from __future__ import annotations

import json
import logging
import re
import threading
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, replace
from datetime import UTC, datetime
from typing import Any

from botocore.config import Config
from botocore.exceptions import ClientError

from .audit import AuditTrail
from .awsauth import make_session
from .conditions import (
    EvalContext,
    Tri,
    context_for_identity,
    evaluate,
    get_default_context,
)
from .domain import ConfidenceLevelEnum, EdgeType, NodeType, Permission, action_excluded_by
from .graph import IdentityGraph, IdentityNode, PermissionEdge
from .pathfinder import AdminAccessChecker
from .patterns import EscalationPattern

logger = logging.getLogger(__name__)

# Module-level list of API operations that returned AccessDenied.
# Reset at the start of each collect() call.
# NOTE: Not thread-safe — acceptable for v1 single-threaded use.
_access_denied_apis: list[str] = []

# Module-level audit trail — reset per collect() call.
_current_audit: AuditTrail | None = None


class InvalidIdentityArnError(ValueError):
    """The ARN is not an IAM role, IAM user or assumed-role session that trustblast can analyze."""


class IdentityNotFoundError(LookupError):
    """The role or user does not exist in the account (or is not in the snapshot)."""


_IDENTITY_ARN = re.compile(r"^arn:[a-z-]+:iam::\d{12}:(role|user)/\S+$")


def normalize_identity_arn(arn: str) -> str:
    """
    Return the IAM role/user ARN to analyze, or raise InvalidIdentityArnError.

    Assumed-role session ARNs are converted to the underlying role ARN. Anything that is not a
    role or a user (a group, the account root, a service ARN, free text) is rejected instead of
    being analyzed as an identity with no permissions, which would report "no findings".
    """
    arn = _normalize_arn((arn or "").strip())
    if not _IDENTITY_ARN.match(arn):
        raise InvalidIdentityArnError(
            f"{arn!r} is not an IAM role or user ARN. Expected "
            "arn:aws:iam::<12-digit account>:role/<name> or arn:aws:iam::<account>:user/<name> "
            "(an assumed-role session ARN is also accepted)."
        )
    return arn


def _normalize_arn(arn: str) -> str:
    """
    Convert assumed-role session ARNs to IAM role ARNs so the collector
    can look up the underlying role's policies.
      arn:aws:sts::ACCT:assumed-role/ROLE_NAME/SESSION → arn:aws:iam::ACCT:role/ROLE_NAME
    """
    parts = arn.split(":")
    if len(parts) >= 6 and parts[2] == "sts":
        resource = parts[5]
        if resource.startswith("assumed-role/"):
            role_name = resource.split("/")[1]
            account_id = parts[4]
            normalized = f"arn:{parts[1]}:iam::{account_id}:role/{role_name}"
            logger.info("Normalized assumed-role ARN %s → %s", arn, normalized)
            return normalized
    return arn


def _parse_arn(arn: str) -> dict[str, str]:
    """Parse an IAM ARN into its components."""
    parts = arn.split(":")
    if len(parts) < 6:
        return {}
    return {
        "partition": parts[1],
        "service":   parts[2],
        "region":    parts[3],
        "account":   parts[4],
        "resource":  parts[5] if len(parts) > 5 else "",
        "resource_type": parts[5].split("/")[0] if "/" in parts[5] else parts[5],
        # IAM entity names cannot contain "/", so the name is the LAST segment. Anything between
        # the type and the name is the entity's path (e.g. role/aws-reserved/sso.amazonaws.com/Name).
        "resource_name": parts[5].rsplit("/", 1)[-1] if "/" in parts[5] else "",
        "resource_path": "/" + "/".join(parts[5].split("/")[1:-1]) + "/"
        if parts[5].count("/") > 1 else "/",
    }


def _require_identity_exists(iam: Any, kind: str, name: str, arn: str) -> None:
    """
    Raise IdentityNotFoundError if IAM says the role/user does not exist. Without this a typo in the ARN
    (or the wrong account/profile) analyzes an empty identity and reports "no findings".
    Any other error (e.g. AccessDenied) is not fatal here: it is recorded by the later calls and
    shows up as incomplete data.
    """
    try:
        if kind == "user":
            iam.get_user(UserName=name)
        else:
            iam.get_role(RoleName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") == "NoSuchEntity":
            raise IdentityNotFoundError(
                f"{arn} does not exist in this account. Check the ARN, the account and the --profile."
            ) from exc


def _paginate(client: Any, method: str, key: str, **kwargs: Any) -> list[Any]:
    """Paginate through all results for a list operation."""
    results = []
    paginator = client.get_paginator(method)
    try:
        for page in paginator.paginate(**kwargs):
            results.extend(page.get(key, []))
    except ClientError as e:
        logger.warning("Pagination error for %s: %s", method, e)
    return results


def _safe_call(fn: Any, *args: Any, resource: str = "", **kwargs: Any) -> Any | None:
    """Execute a boto3 call, returning None on ClientError."""
    try:
        result = fn(*args, **kwargs)
        if _current_audit is not None:
            op = fn.__name__ if hasattr(fn, "__name__") else str(fn)
            _current_audit.record(operation=op, resource=resource, succeeded=True)
        return result
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        logger.warning("AWS API error: %s", e)
        if code in ("AccessDenied", "AccessDeniedException", "UnauthorizedAccess"):
            op = fn.__name__ if hasattr(fn, "__name__") else str(fn)
            _access_denied_apis.append(op)
            if _current_audit is not None:
                _current_audit.record(operation=op, resource=resource, succeeded=False, error_code=code)
        return None


def _extract_permissions_from_policy_doc(
    doc: dict[str, Any],
    source: str,
    source_api: str = "iam:GetRolePolicy",
    policy_type: str = "identity_managed",
    policy_version_id: str = "",
    retrieved_at: str = "",
) -> tuple[list[Permission], list[Permission]]:
    """
    Extract Allow and Deny permissions from a policy document.
    Returns (allows, denies).
    IAM evaluation logic: explicit Deny always overrides Allow (applied later).
    """
    allows: list[Permission] = []
    denies: list[Permission] = []
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for stmt_index, stmt in enumerate(statements):
        effect = stmt.get("Effect", "Allow")
        if effect not in ("Allow", "Deny"):
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        resources = stmt.get("Resource", ["*"])
        if isinstance(resources, str):
            resources = [resources]
        conditions = stmt.get("Condition", {})

        # NotAction / NotResource: "everything except". Represented as a wildcard with
        # exclusions so downstream matching stays exact instead of enumerating AWS actions.
        not_actions = stmt.get("NotAction")
        if isinstance(not_actions, str):
            not_actions = [not_actions]
        not_resources = stmt.get("NotResource")
        if isinstance(not_resources, str):
            not_resources = [not_resources]
        if not_actions and not actions:
            actions = ["*"]
        else:
            not_actions = None
        if not_resources and "Resource" not in stmt:
            resources = ["*"]
        else:
            not_resources = None

        target_list = allows if effect == "Allow" else denies
        for action in actions:
            for resource in resources:
                target_list.append(Permission(
                    action=action,
                    resource=resource,
                    not_actions=list(not_actions or []),
                    not_resources=list(not_resources or []),
                    conditions=conditions,
                    source=source,
                    statement_index=stmt_index,
                    raw_statement=dict(stmt),
                    source_api=source_api,
                    policy_type=policy_type,
                    policy_version_id=policy_version_id,
                    retrieved_at=retrieved_at,
                ))
    return allows, denies


def _condition_keys(conditions: dict[str, Any]) -> list[str]:
    """Flatten a policy Condition block to its condition keys (operators dropped)."""
    keys: list[str] = []
    for op_map in (conditions or {}).values():
        if isinstance(op_map, dict):
            for k in op_map:
                if k not in keys:
                    keys.append(k)
    return keys


def _apply_deny_filter(
    allow_perms: list[Permission],
    deny_perms: list[Permission],
) -> list[Permission]:
    """
    Remove Allow permissions that are explicitly Denied.
    IAM evaluation logic: explicit Deny always overrides Allow.
    Handles wildcards in both directions.
    """
    if not deny_perms:
        return allow_perms

    from .patterns import _action_matches
    result = []
    for ap in allow_perms:
        is_denied = False
        for dp in deny_perms:
            # Deny covers this Allow if: action matches AND resource matches
            if dp.not_actions:
                # Deny NotAction [X]: denies every action except X.
                action_denied = not any(action_excluded_by(na, ap.action) for na in dp.not_actions)
                if ap.action == "*" and ap.not_actions:
                    action_denied = False  # cannot subtract wildcard sets; keep (conservative)
            else:
                action_denied = (
                    _action_matches(ap.action, dp.action) or _action_matches(dp.action, ap.action)
                )
            resource_denied = dp.resource == "*" or dp.resource == ap.resource
            if dp.not_resources and dp.resource == "*":
                resource_denied = not dp.resource_excluded(ap.resource)
            if action_denied and resource_denied and dp.conditions:
                # Conditional Deny (MFA required, IP allow-list, region lock, ...). It only
                # applies when the condition holds, which we cannot know. Deleting the
                # permission would hide real paths, so keep it and record the deny so the
                # edge builder lowers confidence and surfaces the condition keys.
                ap = replace(ap, conditional_denies=[*ap.conditional_denies, {
                    "source":          dp.source,
                    "statement_index": dp.statement_index,
                    "condition_keys":  _condition_keys(dp.conditions),
                    "conditions":      dp.conditions,   # kept so edge-build can evaluate it
                }])
                continue
            if action_denied and resource_denied:
                if ap.not_actions and not dp.not_actions:
                    # Allow NotAction[A] minus Deny D == Allow NotAction[A, D]: narrow, don't drop.
                    ap = replace(ap, not_actions=[*ap.not_actions, dp.action])
                    continue
                is_denied = True
                break
        if not is_denied:
            result.append(ap)
    return result


def collect(
    arn: str,
    profile: str | None = None,
    region: str = "us-east-1",
    audit: AuditTrail | None = None,
    resource_policies: bool = False,
) -> tuple[IdentityGraph, list[str]]:
    """
    Collect IAM data for the given ARN and return (IdentityGraph, denied_apis).
    Read-only: uses only Describe/List/Get IAM operations.
    The second element is a list of API operation names that returned AccessDenied.
    If audit is provided, all API calls are recorded in it.
    """
    global _access_denied_apis, _current_audit
    _access_denied_apis = []  # reset per call
    _current_audit = audit    # set module-level audit trail

    session = make_session(profile, region)
    iam = session.client("iam")

    graph = IdentityGraph()

    # Normalize assumed-role session ARNs to IAM role ARNs
    # arn:aws:sts::ACCT:assumed-role/ROLE/SESSION → arn:aws:iam::ACCT:role/ROLE
    arn = normalize_identity_arn(arn)

    arn_parts = _parse_arn(arn)
    resource_type = arn_parts.get("resource_type", "")
    resource_name = arn_parts.get("resource_name", "")
    account_id = arn_parts.get("account", "")

    collected_arns: set[str] = set()

    _require_identity_exists(iam, resource_type, resource_name, arn)
    if resource_type == "user":
        _collect_user(iam, arn, resource_name, account_id, graph)
    else:
        _collect_role(iam, arn, resource_name, account_id, graph, collected_arns)

    # Build AssumeRole chain edges for all collected nodes
    from .patterns import load_builtin_patterns
    patterns = load_builtin_patterns()
    _collect_assume_role_targets(iam, graph, account_id, collected_arns, patterns)
    _add_trust_only_assume_edges(iam, graph, account_id, collected_arns)

    # Optionally collect resource-based policy grants
    if resource_policies:
        _apply_resource_policy_grants(graph, profile=profile, region=region)
        # Re-run escalation edges after adding resource policy permissions
        _build_escalation_edges(graph, patterns)
    else:
        # Build escalation edges from PatternMatcher
        _build_escalation_edges(graph, patterns)

    # Run admin checker on all nodes
    checker = AdminAccessChecker()
    for node_id in list(graph.node_ids()):
        node = graph.get_node(node_id)
        if node is None or node_id == "ADMIN_TERMINAL":
            continue
        result = checker.check(node)
        if result.is_admin:
            graph.mark_admin_terminal(
                node_id, reason="; ".join(result.evidence), grants=result.grants
            )

    return graph, list(_access_denied_apis)


# ---------------------------------------------------------------------------
# Pattern-to-EdgeType mapping (Fix 2A)
# ---------------------------------------------------------------------------

# Maps pattern_id to the service principal that PassRole must target
PASSROLE_SERVICE_MAP: dict[str, str] = {
    "passrole_lambda":            "lambda.amazonaws.com",
    "passrole_ec2":               "ec2.amazonaws.com",
    "passrole_ecs":               "ecs-tasks.amazonaws.com",
    "passrole_cloudformation":    "cloudformation.amazonaws.com",
    "passrole_codebuild":         "codebuild.amazonaws.com",
    "passrole_glue":              "glue.amazonaws.com",
    "passrole_sagemaker":         "sagemaker.amazonaws.com",
    "passrole_sagemaker_notebook":   "sagemaker.amazonaws.com",
    "passrole_sagemaker_processing": "sagemaker.amazonaws.com",
    "passrole_lambda_event_source":  "lambda.amazonaws.com",
    "passrole_sfn":               "states.amazonaws.com",
    "passrole_eventbridge":       "events.amazonaws.com",
    "passrole_stepfunctions":     "states.amazonaws.com",
    "passrole_batch":             "batch.amazonaws.com",
    "passrole_glue_dev_endpoint": "glue.amazonaws.com",
    "passrole_datapipeline":      "datapipeline.amazonaws.com",
    "passrole_apprunner":         "tasks.apprunner.amazonaws.com",
    "passrole_bedrock_agent":     "bedrock.amazonaws.com",
    "passrole_transfer":          "transfer.amazonaws.com",
    # Group E: new passrole patterns
    "passrole_eks":               "eks.amazonaws.com",
    "passrole_emr":               "elasticmapreduce.amazonaws.com",
    "passrole_firehose":          "firehose.amazonaws.com",
    "passrole_elasticbeanstalk":  "elasticbeanstalk.amazonaws.com",
    "passrole_quicksight":        "quicksight.amazonaws.com",
    "passrole_redshift":          "redshift.amazonaws.com",
    "passrole_opensearch":        "es.amazonaws.com",
    "passrole_mediaconvert":      "mediaconvert.amazonaws.com",
    "passrole_iot":               "iot.amazonaws.com",
    "passrole_comprehend":        "comprehend.amazonaws.com",
    "passrole_rekognition":       "rekognition.amazonaws.com",
    "passrole_lex":               "lex.amazonaws.com",
    "passrole_appsync":           "appsync.amazonaws.com",
    # Group H: More Compute PassRole
    "passrole_mwaa":              "airflow.amazonaws.com",
    "passrole_dax":               "dax.amazonaws.com",
    "passrole_codepipeline":      "codepipeline.amazonaws.com",
    "passrole_ssm_automation":    "ssm.amazonaws.com",
    "passrole_rolesanywhere":     "rolesanywhere.amazonaws.com",
    "passrole_pinpoint":          "pinpoint.amazonaws.com",
    "passrole_ses":               "ses.amazonaws.com",
    "passrole_codestar":          "codestar.amazonaws.com",
    "passrole_verified_permissions": "verifiedpermissions.amazonaws.com",
    "passrole_connect":           "connect.amazonaws.com",
}

PATTERN_TO_EDGE_TYPE: dict[str, EdgeType] = {
    "passrole_lambda":              EdgeType.PASSROLE_LAMBDA,
    "passrole_ec2":                 EdgeType.PASSROLE_EC2,
    "passrole_ecs":                 EdgeType.PASSROLE_ECS,
    "passrole_cloudformation":      EdgeType.PASSROLE_CLOUDFORMATION,
    "passrole_codebuild":           EdgeType.PASSROLE_CODEBUILD,
    "passrole_glue":                EdgeType.PASSROLE_GLUE,
    "passrole_sagemaker":           EdgeType.PASSROLE_SAGEMAKER,
    "passrole_stepfunctions":       EdgeType.PASSROLE_STEPFUNCTIONS,
    "passrole_eventbridge":         EdgeType.PASSROLE_EVENTBRIDGE,
    "passrole_batch":               EdgeType.PASSROLE_BATCH,
    "passrole_glue_dev_endpoint":   EdgeType.PASSROLE_GLUE_DEV,
    "passrole_datapipeline":        EdgeType.PASSROLE_DATAPIPELINE,
    "passrole_apprunner":           EdgeType.PASSROLE_APPRUNNER,
    "passrole_bedrock_agent":       EdgeType.PASSROLE_BEDROCK,
    "passrole_transfer":            EdgeType.PASSROLE_TRANSFER,
    "create_policy_version":        EdgeType.CREATE_POLICY_VERSION,
    "attach_policy":                EdgeType.ATTACH_POLICY,
    "attach_user_policy":           EdgeType.ATTACH_POLICY,
    "put_role_inline_policy":       EdgeType.PUT_INLINE_POLICY,
    "put_user_inline_policy":       EdgeType.PUT_INLINE_POLICY,
    "create_access_key":            EdgeType.CREATE_ACCESS_KEY,
    "update_assume_role_policy":    EdgeType.UPDATE_ASSUME_ROLE_POLICY,
    "create_login_profile":         EdgeType.CREATE_LOGIN_PROFILE,
    "update_login_profile":         EdgeType.UPDATE_LOGIN_PROFILE,
    "add_user_to_group":            EdgeType.ADD_USER_TO_GROUP,
    "attach_group_policy":          EdgeType.ATTACH_GROUP_POLICY,
    "put_group_policy":             EdgeType.PUT_GROUP_POLICY,
    "update_access_key":            EdgeType.UPDATE_ACCESS_KEY,
    "create_user_and_attach_policy": EdgeType.CREATE_USER_AND_ATTACH,
    "create_role_and_attach_policy": EdgeType.CREATE_ROLE_AND_ATTACH,
    "lambda_update_function_code":  EdgeType.LAMBDA_UPDATE_CODE,
    "ssm_send_command":             EdgeType.SSM_SEND_COMMAND,
    "ec2_modify_instance_attribute": EdgeType.EC2_MODIFY_PROFILE,
    "ec2_replace_iam_instance_profile": EdgeType.EC2_REPLACE_PROFILE,
    "create_saml_provider":         EdgeType.CREATE_SAML_PROVIDER,
    "update_saml_provider":         EdgeType.UPDATE_SAML_PROVIDER,
    "create_oidc_provider":         EdgeType.CREATE_OIDC_PROVIDER,
    # Group E: new passrole patterns
    "passrole_eks":                 EdgeType.PASSROLE_EKS,
    "passrole_emr":                 EdgeType.PASSROLE_EMR,
    "passrole_firehose":            EdgeType.PASSROLE_FIREHOSE,
    "passrole_elasticbeanstalk":    EdgeType.PASSROLE_ELASTICBEANSTALK,
    "passrole_quicksight":          EdgeType.PASSROLE_QUICKSIGHT,
    "passrole_redshift":            EdgeType.PASSROLE_REDSHIFT,
    "passrole_opensearch":          EdgeType.PASSROLE_OPENSEARCH,
    "passrole_mediaconvert":        EdgeType.PASSROLE_MEDIACONVERT,
    "passrole_iot":                 EdgeType.PASSROLE_IOT,
    "passrole_comprehend":          EdgeType.PASSROLE_COMPREHEND,
    "passrole_rekognition":         EdgeType.PASSROLE_REKOGNITION,
    "passrole_lex":                 EdgeType.PASSROLE_LEX,
    "passrole_appsync":             EdgeType.PASSROLE_APPSYNC,
    # Group F: direct credential and data access escalation
    "sagemaker_presigned_notebook_url": EdgeType.SAGEMAKER_PRESIGNED_URL,
    "sts_get_federation_token":     EdgeType.STS_FEDERATION_TOKEN,
    "cognito_identity_unauthenticated": EdgeType.COGNITO_UNAUTHENTICATED,
    "lakeformation_grant_permissions": EdgeType.LAKEFORMATION_GRANT,
    "secretsmanager_put_secret_value": EdgeType.SECRETSMANAGER_MODIFY,
    "s3_put_bucket_policy":         EdgeType.S3_PUT_BUCKET_POLICY,
    "kms_create_grant":             EdgeType.KMS_CREATE_GRANT,
    "codecommit_git_push":          EdgeType.CODECOMMIT_PUSH,
    "ecr_put_image_supply_chain":   EdgeType.ECR_PUT_IMAGE,
    # Group G: defense evasion
    "cloudtrail_stop_logging":      EdgeType.CLOUDTRAIL_STOP,
    "guardduty_delete_detector":    EdgeType.GUARDDUTY_DISABLE,
    "config_stop_recording":        EdgeType.CONFIG_STOP,
    "securityhub_disable_controls": EdgeType.SECURITYHUB_DISABLE,
    "macie_disable":                EdgeType.MACIE_DISABLE,
    "access_analyzer_delete":       EdgeType.ACCESS_ANALYZER_DELETE,
    # Group H: More Compute PassRole
    "passrole_mwaa":                EdgeType.PASSROLE_MWAA,
    "passrole_dax":                 EdgeType.PASSROLE_DAX,
    "passrole_codepipeline":        EdgeType.PASSROLE_CODEPIPELINE,
    "passrole_ssm_automation":      EdgeType.PASSROLE_SSM_AUTOMATION,
    "passrole_rolesanywhere":       EdgeType.PASSROLE_ROLESANYWHERE,
    "passrole_pinpoint":            EdgeType.PASSROLE_PINPOINT,
    "passrole_ses":                 EdgeType.PASSROLE_SES,
    "passrole_codestar":            EdgeType.PASSROLE_CODESTAR,
    "passrole_verified_permissions": EdgeType.PASSROLE_VERIFIED_PERMS,
    "passrole_connect":             EdgeType.PASSROLE_CONNECT,
    # Group I: Direct IAM Escalation (additional)
    "iam_delete_virtual_mfa":       EdgeType.IAM_DELETE_MFA,
    "iam_detach_policy_remove_guardrails": EdgeType.IAM_DETACH_GUARDRAILS,
    "iam_set_security_token_service_preferences": EdgeType.IAM_SET_STS_PREFS,
    # Group J: Data Exfiltration Escalation
    "rds_snapshot_export":          EdgeType.RDS_SNAPSHOT_EXPORT,
    "dynamodb_export_to_s3":        EdgeType.DYNAMODB_EXPORT_S3,
    "s3_batch_operations_with_passrole": EdgeType.S3_BATCH_OPS_PASSROLE,
    "glue_get_catalog_data":        EdgeType.GLUE_GET_CATALOG,
    "redshift_get_credentials":     EdgeType.REDSHIFT_GET_CREDS,
    # Group K: Network and Infrastructure
    "waf_delete_protection":        EdgeType.WAF_DELETE_PROTECTION,
    "route53_modify_records":       EdgeType.ROUTE53_MODIFY_RECORDS,
    "acm_export_private_key":       EdgeType.ACM_EXPORT_PRIVATE_KEY,
    "vpc_modify_route_tables":      EdgeType.VPC_MODIFY_ROUTES,
    "cloudwatch_delete_alarms":     EdgeType.CLOUDWATCH_DELETE_ALARMS,
    # Group L: Organization-Level Escalation
    "organizations_create_account": EdgeType.ORG_CREATE_ACCOUNT,
    "organizations_leave_org":      EdgeType.ORG_LEAVE_ORG,
    "organizations_modify_policies": EdgeType.ORG_MODIFY_POLICIES,
    # Group M: New Service Patterns
    "ssm_start_session":            EdgeType.SSM_START_SESSION,
    "ec2_instance_connect":         EdgeType.EC2_INSTANCE_CONNECT,
    "lightsail_get_instance_access": EdgeType.LIGHTSAIL_INSTANCE_ACCESS,
    "cognito_set_identity_pool_roles": EdgeType.COGNITO_SET_POOL_ROLES,
}

# Inverted mapping: EdgeType → pattern_id (for analyzer.py)
EDGE_TYPE_TO_PATTERN: dict[EdgeType, str] = {v: k for k, v in PATTERN_TO_EDGE_TYPE.items()}


def _passrole_service_matches_pattern(
    scope_perms: list[Permission],
    pattern_id: str,
) -> bool:
    """
    If any PassRole permission has iam:PassedToService condition, check that
    the condition value is compatible with this pattern's required service.
    Returns True if compatible or no PassedToService condition exists.
    Returns False if PassedToService exists and excludes the required service.
    """
    import fnmatch as _fnmatch

    required_service = PASSROLE_SERVICE_MAP.get(pattern_id)
    if required_service is None:
        return True  # not a passrole pattern — no service check needed

    for p in scope_perms:
        stmt_conditions = p.raw_statement.get("Condition", {})
        for op in ("StringEquals", "StringLike", "ArnLike", "ArnEquals"):
            passed_to = stmt_conditions.get(op, {}).get("iam:PassedToService")
            if passed_to is None:
                continue
            # passed_to is a string or list
            if isinstance(passed_to, str):
                passed_to = [passed_to]
            # If PassedToService is specified and required_service is NOT in it → incompatible
            compatible = any(
                _fnmatch.fnmatch(required_service, svc) or _fnmatch.fnmatch(svc, required_service)
                for svc in passed_to
            )
            if not compatible:
                return False  # condition explicitly excludes this service
    return True  # no restrictive PassedToService condition found


def _passrole_has_admin_scope(
    node: IdentityNode,
    graph: IdentityGraph,
    perms: list[Permission] | None = None,
) -> tuple[bool, list[Permission]]:
    """
    Return (True, matching_perms) if at least one iam:PassRole permission
    on this node could pass an admin-equivalent role.

    Rules:
    - resource == "*"                  → assume admin role may be reachable
    - resource contains * or ?         → wildcard pattern, may cover admin roles
    - resource is a specific role ARN  → check if that role is admin in the graph
    """
    matching: list[Permission] = []

    for p in (node.effective_permissions if perms is None else perms):
        if not p.covers_action("iam:PassRole"):
            continue
        r = p.resource
        if r == "*":
            matching.append(p)
        elif "*" in r or "?" in r:
            # Wildcard pattern — may or may not cover admin roles
            matching.append(p)
        else:
            # Specific ARN — check if it's an admin node
            target_node = graph.get_node(r)
            if target_node is not None and target_node.is_admin:
                matching.append(p)
            # else: specific non-admin role — skip

    return bool(matching), matching


# IAM write actions whose Resource must be an ARN of a specific IAM entity type.
_IAM_ACTION_TARGET_TYPE: dict[str, str] = {
    "iam:createpolicyversion": "policy", "iam:setdefaultpolicyversion": "policy",
    "iam:deletepolicyversion": "policy",
    "iam:attachrolepolicy": "role", "iam:putrolepolicy": "role",
    "iam:updateassumerolepolicy": "role", "iam:detachrolepolicy": "role",
    "iam:attachuserpolicy": "user", "iam:putuserpolicy": "user",
    "iam:createaccesskey": "user", "iam:createloginprofile": "user",
    "iam:updateloginprofile": "user", "iam:updateaccesskey": "user",
    "iam:attachgrouppolicy": "group", "iam:putgrouppolicy": "group",
}


def _resource_scope_impossible(perm: Permission) -> bool:
    """
    True if a resource-scoped IAM write permission provably cannot touch any customer entity.

    Deliberately conservative: only exact (non-wildcard) action names are judged, and only when
    the ARN names a different IAM entity type, or targets the AWS-managed policy namespace
    (arn:aws:iam::aws:policy/...), which cannot be modified. Anything else stays possible.
    """
    target = _IAM_ACTION_TARGET_TYPE.get(perm.action.lower())
    res = perm.resource
    if target is None or res == "*":
        return False
    parts = res.split(":", 5)
    if len(parts) < 6 or parts[0] != "arn" or parts[2] != "iam":
        return False
    account, rtype = parts[4], parts[5].split("/")[0]
    if rtype and not any(ch in rtype for ch in "*?") and rtype != target:
        return True                       # e.g. CreatePolicyVersion scoped to a role ARN
    if target == "policy" and account == "aws":
        return True                       # AWS-managed policies are immutable
    return False


@dataclass
class _PermView:
    """Result of evaluating one permission's conditions for a given identity context."""
    unknown_allow_keys: list[str]
    unknown_deny_keys: list[str]


def _usable_permissions(
    node: IdentityNode,
    eval_context: EvalContext | None = None,
) -> tuple[list[Permission], dict[int, _PermView]]:
    """
    Evaluate each permission's own Condition and any recorded conditional Denies.

    - allow-condition provably FALSE         -> permission cannot grant anything: dropped
    - conditional Deny provably applies      -> permission is denied: dropped
    - conditional Deny provably avoidable    -> ignored
    - anything undecidable                   -> kept; the unknown keys are reported
    """
    ctx = context_for_identity(
        node.arn, node.node_type.value, node.account_id,
        extra=get_default_context().merged(eval_context),
    )
    usable: list[Permission] = []
    views: dict[int, _PermView] = {}
    for p in node.effective_permissions:
        if _resource_scope_impossible(p):
            logger.debug("Dropping %s on %s from %s: resource scope cannot match any customer entity",
                         p.action, p.resource, node.node_id)
            continue
        unknown_allow: list[str] = []
        if p.conditions:
            v = evaluate(p.conditions, ctx, "allow")
            if v.tri is Tri.FALSE:
                logger.debug("Dropping %s from %s: Allow condition cannot be satisfied",
                             p.action, node.node_id)
                continue
            if v.tri is Tri.UNKNOWN:
                unknown_allow = v.unknown_keys
        unknown_deny: list[str] = []
        denied = False
        for cd in p.conditional_denies:
            cond = cd.get("conditions")
            if not cond:  # legacy snapshot: only keys recorded
                unknown_deny.extend(cd.get("condition_keys", []) or ["(unspecified)"])
                continue
            dv = evaluate(cond, ctx, "deny")
            if dv.tri is Tri.TRUE:
                denied = True
                break
            if dv.tri is Tri.UNKNOWN:
                unknown_deny.extend(dv.unknown_keys or cd.get("condition_keys", []))
        if denied:
            logger.debug("Dropping %s from %s: conditional Deny definitely applies",
                         p.action, node.node_id)
            continue
        usable.append(p)
        views[id(p)] = _PermView(unknown_allow, list(dict.fromkeys(unknown_deny)))
    return usable, views


def _build_escalation_edges(
    graph: IdentityGraph,
    patterns: list[EscalationPattern],
    eval_context: EvalContext | None = None,
) -> None:
    """
    For each non-terminal node in the graph, check all patterns.
    When a pattern matches, add an escalation edge to ADMIN_TERMINAL.
    """
    from .graph import ADMIN_TERMINAL_ID

    for node_id in list(graph.node_ids()):
        if node_id == ADMIN_TERMINAL_ID:
            continue
        node = graph.get_node(node_id)
        if node is None:
            continue

        # Evaluate Allow conditions and conditional Denies once per identity.
        usable_perms, perm_views = _usable_permissions(node, eval_context)

        for pattern in patterns:
            # Fix 3: For passrole_* patterns, validate resource scope before matching
            is_passrole_pattern = pattern.pattern_id.startswith("passrole_")
            passrole_wildcard_only = False

            if is_passrole_pattern:
                has_scope, scope_perms = _passrole_has_admin_scope(node, graph, usable_perms)
                if not has_scope:
                    # PassRole is scoped to specific non-admin roles — skip
                    continue
                # Check if all PassRole matches are wildcard patterns (not literal * or specific admin)
                passrole_wildcard_only = all(
                    p.resource != "*" and ("*" in p.resource or "?" in p.resource)
                    for p in scope_perms
                )
                # Check iam:PassedToService condition — if present and excludes this pattern's service, skip
                if not _passrole_service_matches_pattern(scope_perms, pattern.pattern_id):
                    logger.debug(
                        "Skipping %s for %s: iam:PassedToService condition incompatible",
                        pattern.pattern_id, node_id,
                    )
                    continue

            if not pattern.matches(usable_perms):
                continue

            edge_type = PATTERN_TO_EDGE_TYPE.get(pattern.pattern_id, EdgeType.ATTACH_POLICY)

            # Collect all required actions from pattern steps
            required_actions: list[str] = []
            for step in pattern.steps:
                for req in step.requirements:
                    required_actions.append(req.action)

            # Collect unique policy sources from matching permissions
            policy_arns: list[str] = list({
                p.source
                for p in usable_perms
                if p.source
            })

            edge_id = f"{node_id}->{ADMIN_TERMINAL_ID}:{pattern.pattern_id}"
            # Skip if this edge already exists
            existing = graph.get_edges_from(node_id)
            if any(e.edge_id == edge_id for e in existing):
                continue

            # Fix 1d: Find the actual permissions that satisfied the pattern requirements
            matching_perms: list[dict[str, Any]] = []
            matching_objs: list[Permission] = []
            for step in pattern.steps:
                for req in step.requirements:
                    for p in usable_perms:
                        if req.is_satisfied_by([p]):
                            matching_objs.append(p)
                            matching_perms.append({
                                "action":            p.action,
                                "resource":          p.resource,
                                "source":            p.source,
                                "statement_index":   p.statement_index,
                                "raw_statement":     p.raw_statement,
                                "source_api":        p.source_api,
                                "policy_type":       p.policy_type,
                                "policy_version_id": p.policy_version_id,
                                "retrieved_at":      p.retrieved_at,
                                "conditional_denies": p.conditional_denies,
                            })
                            break  # one match per requirement is enough

            # Build edge conditions — extract condition keys from matching permissions
            edge_conditions: list[str] = []
            confidence = pattern.base_confidence

            if passrole_wildcard_only:
                confidence = max(0.0, confidence - 0.1)
                edge_conditions.append("passrole_resource_scope_unverified")

            # Only conditions that could NOT be decided (runtime context we do not have) lower
            # confidence. Conditions proven satisfiable add nothing; proven unsatisfiable ones
            # already removed the permission above.
            seen_condition_keys: set[str] = set()
            for mp in matching_objs:
                view = perm_views.get(id(mp))
                if view is None:
                    continue
                for ckey in view.unknown_allow_keys:
                    if ckey not in seen_condition_keys:
                        seen_condition_keys.add(ckey)
                        edge_conditions.append(ckey)
                for ckey in view.unknown_deny_keys:
                    tag = f"deny_if:{ckey}"
                    if tag not in seen_condition_keys:
                        seen_condition_keys.add(tag)
                        edge_conditions.append(tag)
            if seen_condition_keys:
                confidence = min(confidence, 0.5)

            edge = PermissionEdge(
                edge_id=edge_id,
                source_node_id=node_id,
                target_node_id=ADMIN_TERMINAL_ID,
                edge_type=edge_type,
                required_actions=required_actions,
                confidence=confidence,
                confidence_level=ConfidenceLevelEnum.from_score(confidence),
                scp_unresolved=True,
                policy_arns=policy_arns,
                evidence_refs=matching_perms,
                conditions=edge_conditions,
                matched_pattern_id=pattern.pattern_id,
            )
            graph.add_edge(edge)
            logger.info(
                "Escalation edge added: %s → ADMIN_TERMINAL via pattern %s",
                node_id, pattern.pattern_id,
            )


def _list_all_roles(iam: Any) -> list[dict[str, Any]]:
    """Paginate through all IAM roles in the account. Returns list of Role dicts."""
    results = []
    paginator = iam.get_paginator("list_roles")
    try:
        for page in paginator.paginate():
            results.extend(page.get("Roles", []))
    except ClientError as e:
        logger.warning("Could not list all roles: %s", e)
    return results


def _list_all_users(iam: Any) -> list[dict[str, Any]]:
    """Paginate through all IAM users in the account. Returns list of User dicts."""
    results = []
    paginator = iam.get_paginator("list_users")
    try:
        for page in paginator.paginate():
            results.extend(page.get("Users", []))
    except ClientError as e:
        logger.warning("Could not list all users: %s", e)
    return results


def _principal_matches(stmt: dict[str, Any], source_arn: str, source_account_id: str) -> bool:
    """True if the statement's Principal covers source_arn (conditions NOT considered)."""
    import fnmatch as _fnmatch

    principal = stmt.get("Principal", {})
    if principal == "*":
        return True
    if isinstance(principal, str):
        principal = {"AWS": principal}
    aws_principals = principal.get("AWS", [])
    if isinstance(aws_principals, str):
        aws_principals = [aws_principals]
    for p in aws_principals:
        if p == "*":
            return True
        if p == source_arn:                                   # exact ARN
            return True
        if p == f"arn:aws:iam::{source_account_id}:root":     # account root
            return True
        if p == source_account_id:                            # bare account ID
            return True
        if ("*" in p or "?" in p) and _fnmatch.fnmatch(source_arn, p):
            return True
    return False


def _trust_policy_decision(
    trust_doc: dict[str, Any],
    source_arn: str,
    source_account_id: str,
    eval_context: EvalContext | None = None,
    source_node_type: str = "",
) -> tuple[bool, list[str]]:
    """
    Decide whether the trust policy lets source_arn call sts:AssumeRole.
    Returns (allowed, unknown_condition_keys).

    Statement conditions are evaluated against the source principal's context:
      FALSE   -> that statement cannot grant access (e.g. aws:PrincipalArn / PrincipalAccount
                 mismatch) and is skipped
      TRUE    -> access granted with no caveat
      UNKNOWN -> access granted, but the undecidable keys (sts:ExternalId, MFA, source IP...)
                 are returned so the caller can lower confidence
    A statement with no unknown keys is preferred over one with caveats.
    """
    ctx = context_for_identity(
        source_arn, source_node_type, source_account_id,
        extra=get_default_context().merged(eval_context),
    )
    best: list[str] | None = None
    for stmt in trust_doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        if isinstance(actions, str):
            actions = [actions]
        if not any(a.lower() in ("sts:assumerole", "sts:*", "*") for a in actions):
            continue
        if not _principal_matches(stmt, source_arn, source_account_id):
            continue
        cond = stmt.get("Condition")
        if not cond:
            return True, []
        v = evaluate(cond, ctx, "allow")
        if v.tri is Tri.FALSE:
            continue
        if v.tri is Tri.TRUE:
            return True, []
        if best is None or len(v.unknown_keys) < len(best):
            best = v.unknown_keys or ["(unspecified)"]
    if best is not None:
        return True, best
    return False, []


def _trust_policy_allows(
    trust_doc: dict[str, Any],
    source_arn: str,
    source_account_id: str,
) -> bool:
    """
    True if the trust policy allows source_arn to call sts:AssumeRole.
    Conditions are evaluated (see _trust_policy_decision); undecidable ones count as allowed.
    """
    return _trust_policy_decision(trust_doc, source_arn, source_account_id)[0]


def _parse_trust_doc(raw: Any) -> dict[str, Any]:
    """AssumeRolePolicyDocument may arrive as a dict or a URL-encoded JSON string."""
    if isinstance(raw, str):
        import urllib.parse
        try:
            return json.loads(urllib.parse.unquote(raw))  # type: ignore[no-any-return]
        except Exception:  # noqa: BLE001
            return {}
    return raw or {}


def _explicit_trusted_principals(trust_doc: dict[str, Any]) -> list[str]:
    """
    Same-account-capable principals a trust policy names by EXPLICIT ARN
    (role/user ARNs; not account roots, bare account IDs, wildcards or service principals).
    """
    out: list[str] = []
    for stmt in trust_doc.get("Statement", []):
        if stmt.get("Effect") != "Allow":
            continue
        actions = stmt.get("Action", [])
        actions = [actions] if isinstance(actions, str) else actions
        if not any(a.lower() in ("sts:assumerole", "sts:*", "*") for a in actions):
            continue
        principal = stmt.get("Principal", {})
        if not isinstance(principal, dict):
            continue
        aws = principal.get("AWS", [])
        for p in ([aws] if isinstance(aws, str) else aws):
            if p.startswith("arn:") and "*" not in p and "?" not in p and not p.endswith(":root"):
                out.append(p)
    return out


def _add_trust_only_assume_edges(
    iam: Any,
    graph: IdentityGraph,
    account_id: str,
    collected_arns: set[str],
    roles: list[dict[str, Any]] | None = None,
    max_rounds: int = 10,
) -> None:
    """
    Add ASSUME_ROLE edges that exist purely because a role's trust policy names a principal
    by explicit ARN.

    Within one account, a resource-based policy that names the principal directly grants access
    without any matching identity-based policy (AWS policy evaluation logic, same-account case).
    So `sts:AssumeRole` need not appear in the source's own permissions. Edges created from
    identity permissions alone miss these chains (IAM-Vulnerable "privesc-AssumeRole").

    Trust-policy conditions are evaluated; an unsatisfiable one blocks the edge and undecidable
    keys are reported. Cross-account principals are excluded: those need both sides to allow.
    """
    if not account_id:
        return
    all_roles = roles if roles is not None else _list_all_roles(iam)
    trust_by_role = {
        r["Arn"]: (r, _parse_trust_doc(r.get("AssumeRolePolicyDocument")))
        for r in all_roles
    }
    for _ in range(max_rounds):
        added = False
        for target_arn, (role_data, trust_doc) in trust_by_role.items():
            if _parse_arn(target_arn).get("account", "") != account_id:
                continue
            for principal in _explicit_trusted_principals(trust_doc):
                if principal == target_arn or principal not in graph.node_ids():
                    continue
                if _parse_arn(principal).get("account", "") != account_id:
                    continue
                src = graph.get_node(principal)
                allowed, unknown = _trust_policy_decision(
                    trust_doc, principal, account_id,
                    source_node_type=src.node_type.value if src else "",
                )
                if not allowed:
                    continue
                if graph.get_node(target_arn) is None:
                    _collect_role(
                        iam, target_arn, role_data.get("RoleName", target_arn.split("/")[-1]),
                        account_id, graph, collected_arns,
                    )
                    if graph.get_node(target_arn) is None:
                        continue
                edge_id = f"{principal}->{target_arn}:assume_role"
                if any(e.edge_id == edge_id for e in graph.get_edges_from(principal)):
                    continue
                if unknown:
                    _add_assume_role_edge(
                        graph, principal, target_arn, confidence=0.5,
                        conditions=["trust_policy_has_conditions", *[f"trust:{k}" for k in unknown]],
                    )
                else:
                    _add_assume_role_edge(graph, principal, target_arn)
                added = True
        if not added:
            break


def _collect_assume_role_targets(
    iam: Any,
    graph: IdentityGraph,
    account_id: str,
    collected_arns: set[str],
    patterns: list[EscalationPattern],
    depth: int = 0,
    max_depth: int = 3,
) -> None:
    """
    For every node already in the graph, scan effective_permissions for sts:AssumeRole.
    Add ASSUME_ROLE edges and recursively collect target roles (up to max_depth).
    """
    from .graph import ADMIN_TERMINAL_ID

    if depth >= max_depth:
        return

    # Snapshot current nodes to avoid modifying while iterating
    current_node_ids = [
        nid for nid in graph.node_ids()
        if nid != ADMIN_TERMINAL_ID
    ]

    for node_id in current_node_ids:
        node = graph.get_node(node_id)
        if node is None:
            continue

        for perm in node.effective_permissions:
            if not perm.covers_action("sts:AssumeRole"):
                continue

            resource = perm.resource
            if resource == "*":
                # Enumerate all roles in the account and add edges for those
                # whose trust policy allows this source to assume them.
                all_roles = _list_all_roles(iam)
                logger.info(
                    "sts:AssumeRole on '*' — enumerating %d account roles for %s",
                    len(all_roles), node_id
                )
                source_account = node_id.split(":")[4] if ":" in node_id else ""
                for role_data in all_roles:
                    target_arn = role_data["Arn"]
                    if target_arn in collected_arns or target_arn == node_id:
                        continue
                    trust_doc = role_data.get("AssumeRolePolicyDocument", {})
                    if isinstance(trust_doc, str):
                        import urllib.parse
                        try:
                            trust_doc = json.loads(urllib.parse.unquote(trust_doc))
                        except Exception:
                            trust_doc = {}
                    # Only add edge if trust policy actually allows this source
                    allowed, trust_unknown = _trust_policy_decision(
                        trust_doc, node_id, source_account,
                        source_node_type=node.node_type.value,
                    )
                    if allowed:
                        target_name = role_data.get("RoleName", target_arn.split("/")[-1])
                        target_account = target_arn.split(":")[4] if ":" in target_arn else ""
                        if target_account != account_id:
                            _add_cross_account_assume_role_edge(graph, node_id, target_arn, target_account)
                        else:
                            _collect_role(iam, target_arn, target_name, account_id, graph, collected_arns)
                            if trust_unknown:
                                _add_assume_role_edge(
                                    graph, node_id, target_arn, confidence=0.5,
                                    conditions=["trust_policy_has_conditions",
                                                *[f"trust:{k}" for k in trust_unknown]],
                                )
                            else:
                                _add_assume_role_edge(graph, node_id, target_arn)
                continue  # skip the old specific-ARN handling below

            # resource is a specific role ARN
            target_arn = resource
            if target_arn in collected_arns:
                # Already collected; check trust policy then add edge if allowed
                _add_assume_role_edge_with_trust_check(
                    graph, node_id, target_arn, account_id
                )
                continue

            # Parse ARN and collect the target role
            target_parts = _parse_arn(target_arn)
            target_type = target_parts.get("resource_type", "")
            target_name = target_parts.get("resource_name", "")
            target_account = target_parts.get("account", "")
            if target_type != "role" or not target_name:
                continue

            # Cross-account detection: if target is in a different account, flag it
            if target_account and target_account != account_id:
                logger.info(
                    "Cross-account AssumeRole target detected: %s (from %s) — not analyzing",
                    target_arn, node_id,
                )
                _add_cross_account_assume_role_edge(graph, node_id, target_arn, target_account)
                continue

            logger.info(
                "Collecting AssumeRole target: %s (from %s, depth=%d)",
                target_arn, node_id, depth,
            )
            _collect_role(iam, target_arn, target_name, account_id, graph, collected_arns)
            _add_assume_role_edge_with_trust_check(
                graph, node_id, target_arn, account_id
            )

    # Recurse to pick up newly added nodes
    new_node_ids = [
        nid for nid in graph.node_ids()
        if nid != ADMIN_TERMINAL_ID and nid not in current_node_ids
    ]
    if new_node_ids:
        _collect_assume_role_targets(
            iam, graph, account_id, collected_arns, patterns,
            depth=depth + 1, max_depth=max_depth,
        )


def _add_cross_account_assume_role_edge(
    graph: IdentityGraph,
    source_id: str,
    target_arn: str,
    target_account: str,
) -> None:
    """
    Add a cross-account ASSUME_ROLE edge with low confidence and an informational flag.
    The target role is in a different account — we cannot analyze its permissions.
    """
    edge_id = f"{source_id}->{target_arn}:cross_account_assume_role"
    existing = graph.get_edges_from(source_id)
    if any(e.edge_id == edge_id for e in existing):
        return
    edge = PermissionEdge(
        edge_id=edge_id,
        source_node_id=source_id,
        target_node_id=target_arn,
        edge_type=EdgeType.ASSUME_ROLE,
        required_actions=["sts:AssumeRole"],
        confidence=0.3,
        confidence_level=ConfidenceLevelEnum.from_score(0.3),
        scp_unresolved=True,
        conditions=["cross_account_target_not_analyzed"],
        matched_pattern_id="cross_account_assume_role",
    )
    graph.add_edge(edge)
    logger.info(
        "Cross-account edge added: %s → %s (account %s not analyzed)",
        source_id, target_arn, target_account,
    )


def _add_assume_role_edge(
    graph: IdentityGraph,
    source_id: str,
    target_id: str,
    confidence: float = 0.85,
    conditions: list[str] | None = None,
) -> None:
    """Add an ASSUME_ROLE edge if not already present."""
    edge_id = f"{source_id}->{target_id}:assume_role"
    existing = graph.get_edges_from(source_id)
    if any(e.edge_id == edge_id for e in existing):
        return
    edge = PermissionEdge(
        edge_id=edge_id,
        source_node_id=source_id,
        target_node_id=target_id,
        edge_type=EdgeType.ASSUME_ROLE,
        required_actions=["sts:AssumeRole"],
        confidence=confidence,
        confidence_level=ConfidenceLevelEnum.from_score(confidence),
        scp_unresolved=True,
        conditions=conditions or [],
    )
    graph.add_edge(edge)


def _add_assume_role_edge_with_trust_check(
    graph: IdentityGraph,
    source_id: str,
    target_id: str,
    source_account_id: str,
) -> None:
    """
    Add an ASSUME_ROLE edge after validating the target role's trust policy.
    If trust policy is None or doesn't allow the source, skip the edge.
    If trust policy has conditions, add with reduced confidence.
    """
    target_node = graph.get_node(target_id)
    if target_node is None:
        # Target not in graph yet — add edge optimistically
        _add_assume_role_edge(graph, source_id, target_id)
        return

    trust_doc = target_node.trust_policy
    if trust_doc is None:
        # Trust policy not fetched — skip edge to avoid false positives
        logger.debug(
            "Trust policy of %s not available, skipping ASSUME_ROLE edge from %s",
            target_id, source_id,
        )
        return

    # Check if trust policy allows source (statement conditions are evaluated)
    source_node = graph.get_node(source_id)
    allowed, unknown_keys = _trust_policy_decision(
        trust_doc, source_id, source_account_id,
        source_node_type=source_node.node_type.value if source_node else "",
    )
    if not allowed:
        logger.debug(
            "Trust policy of %s does not allow %s to assume it — skipping edge",
            target_id, source_id,
        )
        return

    if unknown_keys:
        _add_assume_role_edge(
            graph, source_id, target_id,
            confidence=0.5,
            conditions=["trust_policy_has_conditions", *[f"trust:{k}" for k in unknown_keys]],
        )
    else:
        _add_assume_role_edge(graph, source_id, target_id)


def _apply_permission_boundary(
    iam: Any,
    boundary_arn: str,
    perms: list[Permission],
    account_id: str,
) -> list[Permission]:
    """
    Fetch the boundary policy and return only those permissions that are
    allowed by the boundary. A boundary permission covers an identity permission
    if its action matches (including wildcards) AND its resource matches.
    """
    # Fetch boundary policy without adding to graph (use a temp graph)
    temp_graph = IdentityGraph()
    boundary_allows, _boundary_denies = _collect_managed_policy(iam, boundary_arn, temp_graph, account_id)
    if not boundary_allows:
        # Could not fetch boundary; conservatively return all perms unevaluated
        logger.warning("Could not fetch permission boundary %s — skipping evaluation", boundary_arn)
        return perms

    import fnmatch as _fnmatch

    def _boundary_covers(boundary_perm: Permission, identity_perm: Permission) -> bool:
        """True if boundary_perm allows the given identity_perm action+resource."""
        from .patterns import _action_matches
        action_ok = _action_matches(boundary_perm.action, identity_perm.action)
        if not action_ok:
            return False
        # Boundary written with NotAction: it allows everything except the listed actions.
        if any(action_excluded_by(na, identity_perm.action) for na in boundary_perm.not_actions):
            return False
        # Resource matching: boundary resource "*" allows any, or fnmatch
        if boundary_perm.resource == "*":
            return True
        return (
            identity_perm.resource == "*"
            or _fnmatch.fnmatch(identity_perm.resource, boundary_perm.resource)
            or _fnmatch.fnmatch(boundary_perm.resource, identity_perm.resource)
        )

    filtered: list[Permission] = []
    for perm in perms:
        if any(_boundary_covers(bp, perm) for bp in boundary_allows):
            filtered.append(perm)
    return filtered


def _enrich_user_credentials(iam: Any, user_name: str) -> dict[str, Any]:
    """
    Collect credential metadata for an IAM user.
    Returns dict with: has_active_access_key, access_key_count, access_key_last_used,
    has_login_profile, password_last_used, mfa_enabled, mfa_device_count
    """
    result = {
        "has_active_access_key": False,
        "access_key_count": 0,
        "access_key_last_used": "",
        "has_login_profile": False,
        "password_last_used": "",
        "mfa_enabled": False,
        "mfa_device_count": 0,
    }

    try:
        # Access keys
        keys_resp = _safe_call(iam.list_access_keys, UserName=user_name)
        if keys_resp:
            keys = keys_resp.get("AccessKeyMetadata", [])
            active_keys = [k for k in keys if k.get("Status") == "Active"]
            result["access_key_count"] = len(keys)
            result["has_active_access_key"] = bool(active_keys)
            # Get last used for most recent active key
            last_used_times = []
            for key in active_keys:
                try:
                    lu_resp = _safe_call(iam.get_access_key_last_used, AccessKeyId=key["AccessKeyId"])
                    if lu_resp:
                        lu = lu_resp.get("AccessKeyLastUsed", {})
                        if "LastUsedDate" in lu:
                            last_used_times.append(str(lu["LastUsedDate"]))
                except Exception:
                    pass
            if last_used_times:
                result["access_key_last_used"] = sorted(last_used_times)[-1]
    except Exception:
        pass

    try:
        # Login profile (console password)
        try:
            iam.get_login_profile(UserName=user_name)
            result["has_login_profile"] = True
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "NoSuchEntity":
                result["has_login_profile"] = False
            # permission denied or other error — leave default False
    except Exception:
        pass

    try:
        # MFA devices
        mfa_resp = _safe_call(iam.list_mfa_devices, UserName=user_name)
        if mfa_resp:
            devices = mfa_resp.get("MFADevices", [])
            result["mfa_device_count"] = len(devices)
            result["mfa_enabled"] = bool(devices)
    except Exception:
        pass

    return result


def _collect_user(
    iam: Any,
    user_arn: str,
    user_name: str,
    account_id: str,
    graph: IdentityGraph,
) -> None:
    """Collect IAM user, its policies, and group memberships."""
    perms: list[Permission] = []
    deny_perms: list[Permission] = []
    attached_policy_arns: list[str] = []

    # Get inline policies
    inline_names = _paginate(iam, "list_user_policies", "PolicyNames", UserName=user_name)
    for pname in inline_names:
        resp = _safe_call(iam.get_user_policy, UserName=user_name, PolicyName=pname)
        if resp:
            doc = resp.get("PolicyDocument", {})
            if isinstance(doc, str):
                doc = json.loads(doc)
            source = f"inline:{user_arn}/{pname}"
            allows, denies = _extract_permissions_from_policy_doc(
                doc, source,
                source_api="iam:GetUserPolicy",
                policy_type="identity_inline",
                policy_version_id="",
                retrieved_at=datetime.now(UTC).isoformat(),
            )
            perms.extend(allows)
            deny_perms.extend(denies)

    # Get attached managed policies
    attached = _paginate(
        iam, "list_attached_user_policies", "AttachedPolicies", UserName=user_name
    )
    for pol in attached:
        pol_arn = pol["PolicyArn"]
        attached_policy_arns.append(pol_arn)
        pol_allows, pol_denies = _collect_managed_policy(iam, pol_arn, graph, account_id)
        perms.extend(pol_allows)
        deny_perms.extend(pol_denies)

    # Get permission boundary and evaluate it; also grab password_last_used
    boundary_arn: str | None = None
    boundary_evaluated = False
    password_last_used = ""
    resp = _safe_call(iam.get_user, UserName=user_name)
    if resp:
        user_data = resp.get("User", {})
        boundary = user_data.get("PermissionsBoundary", {})
        if boundary:
            boundary_arn = boundary.get("PermissionsBoundaryArn")
            if boundary_arn:
                logger.info("Evaluating permission boundary %s for user %s", boundary_arn, user_arn)
                perms = _apply_permission_boundary(iam, boundary_arn, perms, account_id)
                boundary_evaluated = True
        password_last_used = str(user_data.get("PasswordLastUsed", ""))

    # Apply explicit Deny filter (IAM evaluation: Deny overrides Allow)
    perms = _apply_deny_filter(perms, deny_perms)

    # Collect credential metadata
    creds = _enrich_user_credentials(iam, user_name)
    if password_last_used:
        creds["password_last_used"] = password_last_used

    node = IdentityNode(
        node_id=user_arn,
        node_type=NodeType.USER,
        name=user_name,
        arn=user_arn,
        account_id=account_id,
        effective_permissions=perms,
        denied_permissions=deny_perms,
        attached_policy_arns=attached_policy_arns,
        permission_boundary_arn=boundary_arn,
        permission_boundary_evaluated=boundary_evaluated,
        has_active_access_key=creds["has_active_access_key"],
        access_key_count=creds["access_key_count"],
        access_key_last_used=creds["access_key_last_used"],
        has_login_profile=creds["has_login_profile"],
        password_last_used=creds["password_last_used"],
        mfa_enabled=creds["mfa_enabled"],
        mfa_device_count=creds["mfa_device_count"],
    )
    graph.add_node(node)

    # Group memberships
    groups = _paginate(iam, "list_groups_for_user", "Groups", UserName=user_name)
    for group in groups:
        group_arn = group["Arn"]
        group_name = group["GroupName"]
        _collect_group(iam, group_arn, group_name, account_id, graph)
        # Add MEMBER_OF edge
        edge = PermissionEdge(
            edge_id=f"{user_arn}->{group_arn}:member_of",
            source_node_id=user_arn,
            target_node_id=group_arn,
            edge_type=EdgeType.MEMBER_OF,
            required_actions=[],
            confidence=1.0,
            confidence_level=__import__("trustblast.domain", fromlist=["ConfidenceLevelEnum"]).ConfidenceLevelEnum.HIGH,
        )
        graph.add_edge(edge)


def _is_service_role(trust_doc: dict[str, Any]) -> bool:
    """
    Returns True if ALL principals in the trust policy are AWS service principals
    (*.amazonaws.com or *.amazon.com). Such roles can only be assumed by AWS services,
    not by humans or other accounts directly.
    """
    if not trust_doc:
        return False
    statements = trust_doc.get("Statement", [])
    if not statements:
        return False

    has_any_principal = False
    all_service = True

    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal", {})
        if principal == "*":
            return False  # wildcard — not service-only

        if isinstance(principal, str):
            principals = [principal]
            has_any_principal = True
            for p in principals:
                if not (p.endswith(".amazonaws.com") or p.endswith(".amazon.com")):
                    all_service = False
        elif isinstance(principal, dict):
            service_list = principal.get("Service", [])
            if isinstance(service_list, str):
                service_list = [service_list]
            aws_list = principal.get("AWS", [])
            if isinstance(aws_list, str):
                aws_list = [aws_list]
            federated_list = principal.get("Federated", [])
            if isinstance(federated_list, str):
                federated_list = [federated_list]

            if aws_list or federated_list:
                all_service = False  # has non-service principals

            for p in service_list:
                has_any_principal = True
                if not (p.endswith(".amazonaws.com") or p.endswith(".amazon.com")):
                    all_service = False
        else:
            continue

    return has_any_principal and all_service


def _collect_role(
    iam: Any,
    role_arn: str,
    role_name: str,
    account_id: str,
    graph: IdentityGraph,
    collected_arns: set[str] | None = None,
) -> None:
    """Collect IAM role and its policies."""
    if collected_arns is None:
        collected_arns = set()
    if role_arn in collected_arns:
        return  # recursion guard
    collected_arns.add(role_arn)

    perms: list[Permission] = []
    deny_perms: list[Permission] = []
    attached_policy_arns: list[str] = []

    # Inline policies
    inline_names = _paginate(iam, "list_role_policies", "PolicyNames", RoleName=role_name)
    for pname in inline_names:
        resp = _safe_call(iam.get_role_policy, RoleName=role_name, PolicyName=pname)
        if resp:
            doc = resp.get("PolicyDocument", {})
            if isinstance(doc, str):
                doc = json.loads(doc)
            source = f"inline:{role_arn}/{pname}"
            allows, denies = _extract_permissions_from_policy_doc(
                doc, source,
                source_api="iam:GetRolePolicy",
                policy_type="identity_inline",
                policy_version_id="",
                retrieved_at=datetime.now(UTC).isoformat(),
            )
            perms.extend(allows)
            deny_perms.extend(denies)

    # Attached managed policies
    attached = _paginate(
        iam, "list_attached_role_policies", "AttachedPolicies", RoleName=role_name
    )
    for pol in attached:
        pol_arn = pol["PolicyArn"]
        attached_policy_arns.append(pol_arn)
        pol_allows, pol_denies = _collect_managed_policy(iam, pol_arn, graph, account_id)
        perms.extend(pol_allows)
        deny_perms.extend(pol_denies)

    # Trust policy + permission boundary
    boundary_arn: str | None = None
    boundary_evaluated = False
    trust_doc: dict[str, Any] | None = None
    resp = _safe_call(iam.get_role, RoleName=role_name)
    if resp:
        role_data = resp.get("Role", {})
        raw_trust = role_data.get("AssumeRolePolicyDocument", {})
        if isinstance(raw_trust, str):
            raw_trust = json.loads(raw_trust)
        trust_doc = raw_trust if raw_trust else None

        boundary = role_data.get("PermissionsBoundary", {})
        if boundary:
            boundary_arn = boundary.get("PermissionsBoundaryArn")
            if boundary_arn:
                logger.info("Evaluating permission boundary %s for role %s", boundary_arn, role_arn)
                perms = _apply_permission_boundary(iam, boundary_arn, perms, account_id)
                boundary_evaluated = True

    # Apply explicit Deny filter (IAM evaluation: Deny overrides Allow)
    perms = _apply_deny_filter(perms, deny_perms)

    node = IdentityNode(
        node_id=role_arn,
        node_type=NodeType.ROLE,
        name=role_name,
        arn=role_arn,
        account_id=account_id,
        effective_permissions=perms,
        denied_permissions=deny_perms,
        attached_policy_arns=attached_policy_arns,
        permission_boundary_arn=boundary_arn,
        permission_boundary_evaluated=boundary_evaluated,
        trust_policy=trust_doc,
        is_service_role=_is_service_role(trust_doc or {}),
    )
    graph.add_node(node)


def _collect_group(
    iam: Any,
    group_arn: str,
    group_name: str,
    account_id: str,
    graph: IdentityGraph,
) -> None:
    """Collect IAM group and its policies."""
    if graph.get_node(group_arn) is not None:
        return  # already collected

    perms: list[Permission] = []
    deny_perms: list[Permission] = []
    attached_policy_arns: list[str] = []

    # Inline policies
    inline_names = _paginate(iam, "list_group_policies", "PolicyNames", GroupName=group_name)
    for pname in inline_names:
        resp = _safe_call(iam.get_group_policy, GroupName=group_name, PolicyName=pname)
        if resp:
            doc = resp.get("PolicyDocument", {})
            if isinstance(doc, str):
                doc = json.loads(doc)
            source = f"inline:{group_arn}/{pname}"
            allows, denies = _extract_permissions_from_policy_doc(
                doc, source,
                source_api="iam:GetGroupPolicy",
                policy_type="identity_inline",
                policy_version_id="",
                retrieved_at=datetime.now(UTC).isoformat(),
            )
            perms.extend(allows)
            deny_perms.extend(denies)

    # Attached managed policies
    attached = _paginate(
        iam, "list_attached_group_policies", "AttachedPolicies", GroupName=group_name
    )
    for pol in attached:
        pol_arn = pol["PolicyArn"]
        attached_policy_arns.append(pol_arn)
        pol_allows, pol_denies = _collect_managed_policy(iam, pol_arn, graph, account_id)
        perms.extend(pol_allows)
        deny_perms.extend(pol_denies)

    # Apply explicit Deny filter (IAM evaluation: Deny overrides Allow)
    perms = _apply_deny_filter(perms, deny_perms)

    node = IdentityNode(
        node_id=group_arn,
        node_type=NodeType.GROUP,
        name=group_name,
        arn=group_arn,
        account_id=account_id,
        effective_permissions=perms,
        denied_permissions=deny_perms,
        attached_policy_arns=attached_policy_arns,
    )
    graph.add_node(node)


def _collect_managed_policy(
    iam: Any,
    policy_arn: str,
    graph: IdentityGraph,
    account_id: str,
) -> tuple[list[Permission], list[Permission]]:
    """
    Fetch a managed policy's default version and return (allows, denies).
    Also adds a MANAGED_POLICY node to the graph.
    """
    empty: tuple[list[Permission], list[Permission]] = ([], [])

    resp = _safe_call(iam.get_policy, PolicyArn=policy_arn)
    if not resp:
        return empty

    policy = resp.get("Policy", {})
    version_id = policy.get("DefaultVersionId", "v1")

    resp2 = _safe_call(
        iam.get_policy_version,
        PolicyArn=policy_arn,
        VersionId=version_id,
    )
    if not resp2:
        return empty

    doc = resp2.get("PolicyVersion", {}).get("Document", {})
    if isinstance(doc, str):
        doc = json.loads(doc)
    allows, denies = _extract_permissions_from_policy_doc(
        doc, policy_arn,
        source_api="iam:GetPolicyVersion",
        policy_type="identity_managed",
        policy_version_id=version_id,
        retrieved_at=datetime.now(UTC).isoformat(),
    )

    # Add a MANAGED_POLICY node to the graph if not already present
    if graph.get_node(policy_arn) is None:
        policy_node = IdentityNode(
            node_id=policy_arn,
            node_type=NodeType.MANAGED_POLICY,
            name=policy.get("PolicyName", policy_arn.split("/")[-1]),
            arn=policy_arn,
            account_id=account_id,
            effective_permissions=allows,
            denied_permissions=denies,
        )
        graph.add_node(policy_node)

    return allows, denies


def _apply_resource_policy_grants(
    graph: IdentityGraph,
    profile: str | None = None,
    region: str = "us-east-1",
) -> None:
    """
    Collect resource-based policy grants and extend effective_permissions for
    matching nodes in the graph. Called when resource_policies=True.
    """
    try:
        from .graph import ADMIN_TERMINAL_ID
        from .resource_policy_collector import collect_resource_policy_grants

        target_arns = {
            nid for nid in graph.node_ids()
            if nid != ADMIN_TERMINAL_ID
        }
        grants = collect_resource_policy_grants(
            profile=profile,
            region=region,
            target_principal_arns=target_arns,
        )

        enriched_count = 0
        for principal_arn, new_perms in grants.items():
            node = graph.get_node(principal_arn)
            if node is not None and new_perms:
                node.effective_permissions.extend(new_perms)
                enriched_count += 1

        logger.info("Resource policy grants added for %d identities", enriched_count)
    except Exception as e:
        logger.warning("Could not collect resource policy grants: %s", e)


def collect_account(
    profile: str | None = None,
    region: str = "us-east-1",
    audit: AuditTrail | None = None,
    progress_callback: Any | None = None,
    resource_policies: bool = False,
    workers: int = 6,
) -> tuple[IdentityGraph, list[str]]:
    """
    Collect ALL IAM roles and users in the account into a single IdentityGraph.
    This is the account-wide analysis mode.

    progress_callback: optional callable(done: int, total: int, name: str), called as each
        identity finishes (from worker threads when workers > 1).
    workers: identities collected concurrently (1 = sequential). The result does not depend on
        the number of workers: graph order is normalised afterwards.
    Returns (IdentityGraph, denied_apis)
    """
    global _access_denied_apis, _current_audit
    _access_denied_apis = []
    _current_audit = audit

    session = make_session(profile, region)
    # Adaptive retries absorb IAM throttling when several identities are fetched at once.
    iam = session.client(
        "iam", config=Config(retries={"mode": "adaptive", "max_attempts": 10})
    )
    sts = session.client("sts")

    # Get account ID
    try:
        caller = sts.get_caller_identity()
        account_id = caller["Account"]
    except ClientError:
        account_id = ""

    graph = IdentityGraph()
    collected_arns: set[str] = set()

    # Enumerate all roles and users
    all_roles = _list_all_roles(iam)
    all_users = _list_all_users(iam)
    total = len(all_roles) + len(all_users)
    logger.info(
        "Account-wide scan: %d roles + %d users = %d identities",
        len(all_roles), len(all_users), total,
    )

    tasks: list[tuple[str, str, str]] = (
        [("role", r["Arn"], r["RoleName"]) for r in all_roles]
        + [("user", u["Arn"], u["UserName"]) for u in all_users]
    )
    done = 0
    done_lock = threading.Lock()

    def _collect_one(task: tuple[str, str, str]) -> None:
        nonlocal done
        kind, arn, name = task
        if kind == "role":
            if arn not in collected_arns:
                _collect_role(iam, arn, name, account_id, graph, collected_arns)
        else:
            _collect_user(iam, arn, name, account_id, graph)
        if progress_callback:
            with done_lock:
                done += 1
                progress_callback(done, total, name)

    if workers <= 1 or total <= 1:
        for task in tasks:
            _collect_one(task)
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="trustblast") as pool:
            for fut in [pool.submit(_collect_one, t) for t in tasks]:
                fut.result()          # re-raise the first worker error, if any
    graph.normalize_order([arn for _, arn, _ in tasks])

    # Build AssumeRole edges across all collected nodes
    from .patterns import load_builtin_patterns
    patterns = load_builtin_patterns()
    _collect_assume_role_targets(iam, graph, account_id, collected_arns, patterns)
    _add_trust_only_assume_edges(iam, graph, account_id, collected_arns, roles=all_roles)

    # Optionally collect resource-based policy grants
    if resource_policies:
        _apply_resource_policy_grants(graph, profile=profile, region=region)

    # Build escalation edges
    _build_escalation_edges(graph, patterns)

    # Mark admin nodes
    checker = AdminAccessChecker()
    for node_id in list(graph.node_ids()):
        node = graph.get_node(node_id)
        if node is None or node_id == "ADMIN_TERMINAL":
            continue
        result = checker.check(node)
        if result.is_admin:
            graph.mark_admin_terminal(
                node_id, reason="; ".join(result.evidence), grants=result.grants
            )

    return graph, list(_access_denied_apis)
