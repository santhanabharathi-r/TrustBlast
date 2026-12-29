"""
trustblast v1 — Canonical Domain Model
Shared enumerations and base types used across all modules.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class ConfidenceLevelEnum(str, Enum):
    HIGH        = "HIGH"         # score >= 0.85
    MEDIUM      = "MEDIUM"       # score >= 0.50
    LOW         = "LOW"          # score >= 0.20
    THEORETICAL = "THEORETICAL"  # score <  0.20

    @staticmethod
    def from_score(score: float) -> ConfidenceLevelEnum:
        if score >= 0.85:
            return ConfidenceLevelEnum.HIGH
        if score >= 0.50:
            return ConfidenceLevelEnum.MEDIUM
        if score >= 0.20:
            return ConfidenceLevelEnum.LOW
        return ConfidenceLevelEnum.THEORETICAL


class PolicyType(str, Enum):
    IDENTITY_MANAGED     = "identity_managed"
    IDENTITY_INLINE      = "identity_inline"
    RESOURCE_BASED       = "resource_based"
    PERMISSION_BOUNDARY  = "permission_boundary"
    SESSION_POLICY       = "session_policy"
    SCP                  = "scp"


class AssumptionCategory(str, Enum):
    NO_SCP_DATA              = "no_scp_data"
    NO_PERMISSION_BOUNDARY   = "no_permission_boundary"
    NO_RESOURCE_POLICY       = "no_resource_policy"
    CONDITION_NOT_EVALUATED  = "condition_not_evaluated"
    WILDCARD_RESOURCE        = "wildcard_resource"
    MFA_NOT_VERIFIED         = "mfa_not_verified"
    EXTERNAL_ID_NOT_VERIFIED = "external_id_not_verified"
    CROSS_ACCOUNT_UNVERIFIED = "cross_account_unverified"


class FindingType(str, Enum):
    DIRECT_ADMIN             = "direct_admin"
    PRIVILEGE_ESCALATION     = "privilege_escalation"
    CROSS_ACCOUNT_ESCALATION = "cross_account_escalation"


class NodeType(Enum):
    USER           = "user"
    ROLE           = "role"
    GROUP          = "group"
    MANAGED_POLICY = "managed_policy"
    INLINE_POLICY  = "inline_policy"
    ADMIN_TERMINAL = "admin_terminal"


class EdgeType(Enum):
    # Structural (not attack steps)
    HAS_POLICY                = "has_policy"
    MEMBER_OF                 = "member_of"
    # Direct IAM manipulation
    ASSUME_ROLE               = "assume_role"
    ATTACH_POLICY             = "attach_policy"
    PUT_INLINE_POLICY         = "put_inline_policy"
    CREATE_POLICY_VERSION     = "create_policy_version"
    SET_DEFAULT_VERSION       = "set_default_version"
    ADD_USER_TO_GROUP         = "add_user_to_group"
    UPDATE_ASSUME_ROLE_POLICY = "update_assume_role_policy"
    CREATE_ACCESS_KEY         = "create_access_key"
    UPDATE_LOGIN_PROFILE      = "update_login_profile"
    # PassRole + compute (composite — all required_actions on one edge)
    PASSROLE_LAMBDA           = "passrole_lambda"
    PASSROLE_EC2              = "passrole_ec2"
    PASSROLE_ECS              = "passrole_ecs"
    PASSROLE_CLOUDFORMATION   = "passrole_cf"
    PASSROLE_CODEBUILD        = "passrole_codebuild"
    PASSROLE_GLUE             = "passrole_glue"
    PASSROLE_SAGEMAKER        = "passrole_sagemaker"
    PASSROLE_STEPFUNCTIONS    = "passrole_sfn"
    PASSROLE_EVENTBRIDGE      = "passrole_eventbridge"
    PASSROLE_BATCH            = "passrole_batch"
    PASSROLE_GLUE_DEV         = "passrole_glue_dev"
    PASSROLE_DATAPIPELINE     = "passrole_datapipeline"
    PASSROLE_APPRUNNER        = "passrole_apprunner"
    PASSROLE_BEDROCK          = "passrole_bedrock"
    PASSROLE_TRANSFER         = "passrole_transfer"
    CREATE_LOGIN_PROFILE      = "create_login_profile"
    ATTACH_GROUP_POLICY       = "attach_group_policy"
    PUT_GROUP_POLICY          = "put_group_policy"
    UPDATE_ACCESS_KEY         = "update_access_key"
    CREATE_USER_AND_ATTACH    = "create_user_and_attach"
    CREATE_ROLE_AND_ATTACH    = "create_role_and_attach"
    LAMBDA_UPDATE_CODE        = "lambda_update_code"
    SSM_SEND_COMMAND          = "ssm_send_command"
    EC2_MODIFY_PROFILE        = "ec2_modify_profile"
    EC2_REPLACE_PROFILE       = "ec2_replace_profile"
    CREATE_SAML_PROVIDER      = "create_saml_provider"
    UPDATE_SAML_PROVIDER      = "update_saml_provider"
    CREATE_OIDC_PROVIDER      = "create_oidc_provider"
    # Group E: PassRole + Additional Compute/Analytics Services
    PASSROLE_EKS              = "passrole_eks"
    PASSROLE_EMR              = "passrole_emr"
    PASSROLE_FIREHOSE         = "passrole_firehose"
    PASSROLE_ELASTICBEANSTALK = "passrole_elasticbeanstalk"
    PASSROLE_QUICKSIGHT       = "passrole_quicksight"
    PASSROLE_REDSHIFT         = "passrole_redshift"
    PASSROLE_OPENSEARCH       = "passrole_opensearch"
    PASSROLE_MEDIACONVERT     = "passrole_mediaconvert"
    PASSROLE_IOT              = "passrole_iot"
    PASSROLE_COMPREHEND       = "passrole_comprehend"
    PASSROLE_REKOGNITION      = "passrole_rekognition"
    PASSROLE_LEX              = "passrole_lex"
    PASSROLE_APPSYNC          = "passrole_appsync"
    # Group F: Direct Credential and Data Access Escalation
    SAGEMAKER_PRESIGNED_URL   = "sagemaker_presigned_url"
    STS_FEDERATION_TOKEN      = "sts_federation_token"
    COGNITO_UNAUTHENTICATED   = "cognito_unauthenticated"
    LAKEFORMATION_GRANT       = "lakeformation_grant"
    SECRETSMANAGER_MODIFY     = "secretsmanager_modify"
    S3_PUT_BUCKET_POLICY      = "s3_put_bucket_policy"
    KMS_CREATE_GRANT          = "kms_create_grant"
    CODECOMMIT_PUSH           = "codecommit_push"
    ECR_PUT_IMAGE             = "ecr_put_image"
    # Group G: Defense Evasion
    CLOUDTRAIL_STOP           = "cloudtrail_stop"
    GUARDDUTY_DISABLE         = "guardduty_disable"
    CONFIG_STOP               = "config_stop"
    SECURITYHUB_DISABLE       = "securityhub_disable"
    MACIE_DISABLE             = "macie_disable"
    ACCESS_ANALYZER_DELETE    = "access_analyzer_delete"
    # Group H: More Compute PassRole
    PASSROLE_MWAA             = "passrole_mwaa"
    PASSROLE_DAX              = "passrole_dax"
    PASSROLE_CODEPIPELINE     = "passrole_codepipeline"
    PASSROLE_SSM_AUTOMATION   = "passrole_ssm_automation"
    PASSROLE_ROLESANYWHERE    = "passrole_rolesanywhere"
    PASSROLE_PINPOINT         = "passrole_pinpoint"
    PASSROLE_SES              = "passrole_ses"
    PASSROLE_CODESTAR         = "passrole_codestar"
    PASSROLE_VERIFIED_PERMS   = "passrole_verified_permissions"
    PASSROLE_CONNECT          = "passrole_connect"
    # Group I: Direct IAM Escalation (additional)
    IAM_DELETE_MFA            = "iam_delete_virtual_mfa"
    IAM_DETACH_GUARDRAILS     = "iam_detach_policy_remove_guardrails"
    IAM_SET_STS_PREFS         = "iam_set_security_token_service_preferences"
    # Group J: Data Exfiltration Escalation
    RDS_SNAPSHOT_EXPORT       = "rds_snapshot_export"
    DYNAMODB_EXPORT_S3        = "dynamodb_export_to_s3"
    S3_BATCH_OPS_PASSROLE     = "s3_batch_operations_with_passrole"
    GLUE_GET_CATALOG          = "glue_get_catalog_data"
    REDSHIFT_GET_CREDS        = "redshift_get_credentials"
    # Group K: Network and Infrastructure
    WAF_DELETE_PROTECTION     = "waf_delete_protection"
    ROUTE53_MODIFY_RECORDS    = "route53_modify_records"
    ACM_EXPORT_PRIVATE_KEY    = "acm_export_private_key"
    VPC_MODIFY_ROUTES         = "vpc_modify_route_tables"
    CLOUDWATCH_DELETE_ALARMS  = "cloudwatch_delete_alarms"
    # Group L: Organization-Level Escalation
    ORG_CREATE_ACCOUNT        = "organizations_create_account"
    ORG_LEAVE_ORG             = "organizations_leave_org"
    ORG_MODIFY_POLICIES       = "organizations_modify_policies"
    # Group M: New Service Patterns
    SSM_START_SESSION         = "ssm_start_session"
    EC2_INSTANCE_CONNECT      = "ec2_instance_connect"
    LIGHTSAIL_INSTANCE_ACCESS = "lightsail_get_instance_access"
    COGNITO_SET_POOL_ROLES    = "cognito_set_identity_pool_roles"


@dataclass
class Permission:
    """A single effective IAM permission held by an identity."""
    action:     str
    resource:   str
    conditions: dict[str, Any]
    source:     str   # policy ARN or "inline:<resource-arn>/<policy-name>"
    # Evidence fields — populated by collector, used by analyzer
    statement_index:    int  = 0                            # 0-based index in Statement array
    raw_statement:      dict[str, Any] = field(default_factory=dict)  # verbatim statement from policy doc
    source_api:         str  = ""                           # e.g. "iam:GetRolePolicy"
    policy_type:        str  = "identity_managed"           # PolicyType value string
    policy_version_id:  str  = ""                           # e.g. "v3"; empty for inline
    retrieved_at:       str  = ""                           # ISO-8601 UTC
    # NotAction / NotResource support. An `Allow` + `NotAction: [X]` statement is stored as
    # action="*" with not_actions=[X] ("everything except X"). Same idea for NotResource.
    not_actions:        list[Any] = field(default_factory=list)
    not_resources:      list[Any] = field(default_factory=list)
    # Conditional Deny statements that cover this permission but may not apply at runtime
    # (e.g. "deny unless MFA / from corp IP"). Each: {"source", "statement_index", "condition_keys"}.
    conditional_denies: list[Any] = field(default_factory=list)

    def covers_action(self, required: str) -> bool:
        """True if this permission's action (honouring NotAction exclusions) covers `required`."""
        from .patterns import _action_matches
        if not _action_matches(self.action, required):
            return False
        return not any(action_excluded_by(na, required) for na in self.not_actions)

    def resource_excluded(self, resource: str) -> bool:
        """True if a NotResource entry excludes `resource` (concrete ARN or pattern)."""
        import fnmatch
        return any(
            nr == "*" or fnmatch.fnmatchcase(resource, nr)
            for nr in self.not_resources
        )


def action_excluded_by(excluded_pattern: str, action: str) -> bool:
    """
    True if a NotAction entry fully covers `action`. One-directional on purpose: an exclusion
    only removes an action it definitely covers (`iam:Pass*` removes `iam:PassRole`), never an
    action it merely overlaps with, so exclusions never over-remove.
    """
    import fnmatch
    ep, a = excluded_pattern.lower(), action.lower()
    if ep == "*":
        return True
    if ":" not in ep or ":" not in a:
        return ep == a
    e_svc, e_name = ep.split(":", 1)
    a_svc, a_name = a.split(":", 1)
    return fnmatch.fnmatchcase(a_svc, e_svc) and fnmatch.fnmatchcase(a_name, e_name)
