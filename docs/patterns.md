# Escalation patterns

## Escalation Patterns

trustblast ships **101 built-in patterns** in 5 categories. All patterns are YAML data in `src/trustblast/data/builtin.yaml`; new techniques need no code (see [Adding Custom Patterns](#adding-custom-patterns)). The tables below are generated from that file by `python scripts/gen_pattern_docs.py`.

### Direct IAM Manipulation (24 patterns)

| Pattern ID | Required actions | Severity |
|---|---|---|
| `create_policy_version` | `iam:CreatePolicyVersion` | CRITICAL |
| `attach_policy` | `iam:AttachRolePolicy` | CRITICAL |
| `update_assume_role_policy` | `iam:UpdateAssumeRolePolicy` | CRITICAL |
| `put_role_inline_policy` | `iam:PutRolePolicy` | CRITICAL |
| `put_user_inline_policy` | `iam:PutUserPolicy` | CRITICAL |
| `attach_user_policy` | `iam:AttachUserPolicy` | CRITICAL |
| `create_login_profile` | `iam:CreateLoginProfile` | CRITICAL |
| `update_login_profile` | `iam:UpdateLoginProfile` | CRITICAL |
| `add_user_to_group` | `iam:AddUserToGroup` | CRITICAL |
| `attach_group_policy` | `iam:AttachGroupPolicy` | CRITICAL |
| `put_group_policy` | `iam:PutGroupPolicy` | CRITICAL |
| `create_user_and_attach_policy` | `iam:CreateUser`, `iam:AttachUserPolicy` | CRITICAL |
| `create_role_and_attach_policy` | `iam:CreateRole`, `iam:AttachRolePolicy` | CRITICAL |
| `create_saml_provider` | `iam:CreateSAMLProvider` | CRITICAL |
| `update_saml_provider` | `iam:UpdateSAMLProvider` | CRITICAL |
| `create_oidc_provider` | `iam:CreateOpenIDConnectProvider` | CRITICAL |
| `lakeformation_grant_permissions` | `lakeformation:GrantPermissions` | CRITICAL |
| `organizations_create_account` | `organizations:CreateAccount` | CRITICAL |
| `organizations_leave_org` | `organizations:LeaveOrganization` | CRITICAL |
| `organizations_modify_policies` | `organizations:UpdatePolicy`, `organizations:DetachPolicy` | CRITICAL |
| `iam_delete_virtual_mfa` | `iam:DeactivateMFADevice`, `iam:DeleteVirtualMFADevice` | HIGH |
| `iam_detach_policy_remove_guardrails` | `iam:DetachRolePolicy`, `iam:DetachUserPolicy` | HIGH |
| `set_default_policy_version` | `iam:SetDefaultPolicyVersion` | HIGH |
| `iam_set_security_token_service_preferences` | `iam:SetSecurityTokenServicePreferences` | MEDIUM |

### Credential Access (9 patterns)

| Pattern ID | Required actions | Severity |
|---|---|---|
| `sagemaker_presigned_notebook_url` | `sagemaker:CreatePresignedNotebookInstanceUrl` | CRITICAL |
| `sts_get_federation_token` | `sts:GetFederationToken` | CRITICAL |
| `acm_export_private_key` | `acm:ExportCertificate` | CRITICAL |
| `cognito_set_identity_pool_roles` | `cognito-identity:SetIdentityPoolRoles` | CRITICAL |
| `create_access_key` | `iam:CreateAccessKey` | HIGH |
| `update_access_key` | `iam:UpdateAccessKey` | HIGH |
| `cognito_identity_unauthenticated` | `cognito-identity:GetId`, `cognito-identity:GetCredentialsForIdentity` | HIGH |
| `redshift_get_credentials` | `redshift:GetClusterCredentials` | HIGH |
| `lightsail_get_instance_access` | `lightsail:GetInstanceAccessDetails` | HIGH |

### PassRole + Service Execution (41 patterns)

| Pattern ID | Required actions | Severity |
|---|---|---|
| `passrole_lambda` | `iam:PassRole`, `lambda:CreateFunction`, `lambda:InvokeFunction` | CRITICAL |
| `passrole_ec2` | `iam:PassRole`, `ec2:RunInstances` | CRITICAL |
| `passrole_cloudformation` | `iam:PassRole`, `cloudformation:CreateStack` | CRITICAL |
| `passrole_stepfunctions` | `iam:PassRole`, `states:CreateStateMachine`, `states:StartExecution` | CRITICAL |
| `passrole_eventbridge` | `iam:PassRole`, `events:PutRule`, `events:PutTargets` | CRITICAL |
| `passrole_codepipeline` | `iam:PassRole`, `codepipeline:CreatePipeline` | CRITICAL |
| `passrole_rolesanywhere` | `iam:PassRole`, `rolesanywhere:CreateProfile` | CRITICAL |
| `passrole_codestar` | `iam:PassRole`, `codestar:CreateProject` | CRITICAL |
| `passrole_lambda_event_source` | `iam:PassRole`, `lambda:CreateFunction`, `lambda:CreateEventSourceMapping` | CRITICAL |
| `passrole_ecs` | `iam:PassRole`, `ecs:RegisterTaskDefinition`, `ecs:RunTask` | HIGH |
| `passrole_codebuild` | `iam:PassRole`, `codebuild:CreateProject`, `codebuild:StartBuild` | HIGH |
| `passrole_glue` | `iam:PassRole`, `glue:CreateJob`, `glue:StartJobRun` | HIGH |
| `passrole_sagemaker` | `iam:PassRole`, `sagemaker:CreateTrainingJob` | HIGH |
| `passrole_batch` | `iam:PassRole`, `batch:RegisterJobDefinition`, `batch:SubmitJob` | HIGH |
| `passrole_glue_dev_endpoint` | `iam:PassRole`, `glue:CreateDevEndpoint` | HIGH |
| `passrole_datapipeline` | `iam:PassRole`, `datapipeline:CreatePipeline`, `datapipeline:PutPipelineDefinition`, `datapipeline:ActivatePipeline` | HIGH |
| `passrole_apprunner` | `iam:PassRole`, `apprunner:CreateService` | HIGH |
| `passrole_bedrock_agent` | `iam:PassRole`, `bedrock:CreateAgent` | HIGH |
| `passrole_eks` | `iam:PassRole`, `eks:CreateNodegroup` | HIGH |
| `passrole_emr` | `iam:PassRole`, `elasticmapreduce:RunJobFlow` | HIGH |
| `passrole_firehose` | `iam:PassRole`, `firehose:CreateDeliveryStream` | HIGH |
| `passrole_elasticbeanstalk` | `iam:PassRole`, `elasticbeanstalk:CreateEnvironment` | HIGH |
| `passrole_redshift` | `iam:PassRole`, `redshift:CreateCluster` | HIGH |
| `passrole_opensearch` | `iam:PassRole`, `es:CreateDomain` | HIGH |
| `passrole_appsync` | `iam:PassRole`, `appsync:CreateGraphqlApi` | HIGH |
| `passrole_mwaa` | `iam:PassRole`, `airflow:CreateEnvironment` | HIGH |
| `passrole_ssm_automation` | `iam:PassRole`, `ssm:StartAutomationExecution` | HIGH |
| `passrole_ses` | `iam:PassRole`, `ses:CreateReceiptRuleSet`, `ses:CreateReceiptRule` | HIGH |
| `passrole_sagemaker_notebook` | `iam:PassRole`, `sagemaker:CreateNotebookInstance`, `sagemaker:CreatePresignedNotebookInstanceUrl` | HIGH |
| `passrole_sagemaker_processing` | `iam:PassRole`, `sagemaker:CreateProcessingJob` | HIGH |
| `passrole_transfer` | `iam:PassRole`, `transfer:CreateServer` | MEDIUM |
| `passrole_quicksight` | `iam:PassRole`, `quicksight:CreateDataSource` | MEDIUM |
| `passrole_mediaconvert` | `iam:PassRole`, `mediaconvert:CreateJob` | MEDIUM |
| `passrole_iot` | `iam:PassRole`, `iot:CreateTopicRule` | MEDIUM |
| `passrole_comprehend` | `iam:PassRole`, `comprehend:StartEntitiesDetectionJob` | MEDIUM |
| `passrole_rekognition` | `iam:PassRole`, `rekognition:CreateStreamProcessor` | MEDIUM |
| `passrole_lex` | `iam:PassRole`, `lex:CreateBot` | MEDIUM |
| `passrole_dax` | `iam:PassRole`, `dax:CreateCluster` | MEDIUM |
| `passrole_pinpoint` | `iam:PassRole`, `mobiletargeting:CreateCampaign` | MEDIUM |
| `passrole_verified_permissions` | `iam:PassRole`, `verifiedpermissions:CreatePolicyStore` | MEDIUM |
| `passrole_connect` | `iam:PassRole`, `connect:CreateInstance` | MEDIUM |

### Cross-Service Lateral Movement (19 patterns)

| Pattern ID | Required actions | Severity |
|---|---|---|
| `lambda_update_function_code` | `lambda:UpdateFunctionCode` | CRITICAL |
| `codecommit_git_push` | `codecommit:GitPush` | CRITICAL |
| `ecr_put_image_supply_chain` | `ecr:InitiateLayerUpload`, `ecr:PutImage` | CRITICAL |
| `route53_modify_records` | `route53:ChangeResourceRecordSets` | CRITICAL |
| `ssm_send_command` | `ssm:SendCommand` | HIGH |
| `ec2_modify_instance_attribute` | `ec2:ModifyInstanceAttribute`, `iam:PassRole` | HIGH |
| `ec2_replace_iam_instance_profile` | `ec2:AssociateIamInstanceProfile`, `iam:PassRole` | HIGH |
| `secretsmanager_put_secret_value` | `secretsmanager:PutSecretValue` | HIGH |
| `s3_put_bucket_policy` | `s3:PutBucketPolicy` | HIGH |
| `kms_create_grant` | `kms:CreateGrant` | HIGH |
| `rds_snapshot_export` | `rds:CreateDBSnapshot`, `rds:StartExportTask`, `iam:PassRole` | HIGH |
| `dynamodb_export_to_s3` | `dynamodb:ExportTableToPointInTime` | HIGH |
| `s3_batch_operations_with_passrole` | `iam:PassRole`, `s3:CreateJob` | HIGH |
| `glue_get_catalog_data` | `glue:GetTables`, `glue:GetTable`, `glue:BatchGetPartition` | HIGH |
| `vpc_modify_route_tables` | `ec2:CreateRoute`, `ec2:ReplaceRoute` | HIGH |
| `ssm_start_session` | `ssm:StartSession` | HIGH |
| `ec2_instance_connect` | `ec2-instance-connect:SendSSHPublicKey` | HIGH |
| `glue_update_dev_endpoint` | `glue:UpdateDevEndpoint` | HIGH |
| `cloudformation_update_stack` | `cloudformation:UpdateStack` | HIGH |

### Defense Evasion (8 patterns)

| Pattern ID | Required actions | Severity |
|---|---|---|
| `cloudtrail_stop_logging` | `cloudtrail:StopLogging` | CRITICAL |
| `guardduty_delete_detector` | `guardduty:DeleteDetector` | CRITICAL |
| `config_stop_recording` | `config:StopConfigurationRecorder` | HIGH |
| `securityhub_disable_controls` | `securityhub:BatchDisableStandards` | HIGH |
| `macie_disable` | `macie2:DisableMacie` | HIGH |
| `access_analyzer_delete` | `access-analyzer:DeleteAnalyzer` | HIGH |
| `waf_delete_protection` | `wafv2:DeleteWebACL` | HIGH |
| `cloudwatch_delete_alarms` | `cloudwatch:DeleteAlarms` | HIGH |

---

## Service Coverage

50+ AWS services across all pattern categories.

| Category | Services |
|---|---|
| Compute | EC2, ECS, EKS, Lambda, Elastic Beanstalk, App Runner |
| Serverless / Workflow | Lambda, Step Functions, EventBridge |
| Data / Analytics | Glue, EMR, Batch, Data Pipeline, Redshift, OpenSearch, Kinesis Firehose, Lake Formation, QuickSight |
| AI / ML | SageMaker, Bedrock, Comprehend, Rekognition, Lex |
| Storage | S3, ECR |
| Secrets / Keys | Secrets Manager, KMS |
| Identity | IAM, STS, Cognito |
| DevOps / CI | CodeBuild, CodeCommit, CloudFormation |
| Media / IoT | MediaConvert, IoT, AppSync, Transfer Family |
| Security Controls | CloudTrail, GuardDuty, AWS Config, Security Hub, Macie, IAM Access Analyzer |
| Networking / Management | Systems Manager (SSM) |
| Organizations | AWS Organizations, Lake Formation |

---

## Adding Custom Patterns

The 101 built-in patterns live in `src/trustblast/data/builtin.yaml`. To add your own, put them in a separate YAML
file (same format) and load it at run time. No code and no fork:

```bash
trustblast scan-account --custom-patterns ./patterns/            # a directory of .yaml/.yml files
trustblast analyze ARN --custom-patterns acme.yaml --custom-patterns more.yaml
trustblast patterns list --custom-patterns ./patterns/           # see them next to the built-ins
```

`--custom-patterns` (or `custom_patterns` in the [config file](cli.md#configuration-file)) works on `analyze`,
`scan-account` and `patterns list`. Custom patterns take part in detection, severity filters, `--fail-on`, SARIF and
CSV exactly like built-in ones. A file is checked when it loads and an invalid one stops the run with exit code 2,
so a mistake can never look like "no findings". The checks: `id`, `name` and `steps` present; `id` is lowercase
snake_case; `severity` is a known level; `confidence_base` is in (0, 1]; every step has a unique integer `step_id`
and at least one action written as `service:Action`; `mitre` entries are technique ids. A custom `id` may not
reuse a built-in id or one from another file, so a custom file cannot silently replace a shipped detection.
Custom patterns have category `custom` unless the file sets one. The full schema is below; for a custom file only
`id`, `name` and `steps` are required; `severity` defaults to `HIGH` and `confidence_base` to `0.8`.

### Full Pattern Schema

```yaml
patterns:
  - id: unique_snake_case_id           # stable identifier — becomes pattern_id in Finding
    name: Human-readable pattern name
    description: >
      One paragraph: what the attacker does and why this works.
      Be specific about the AWS API sequence.
    category: compute_passrole         # direct_iam | compute_passrole | credential_access
                                       # | cross_service | defense_evasion | federation
                                       # | organization
    severity: CRITICAL                 # CRITICAL | HIGH | MEDIUM | LOW
    mitre: [T1098.003]                 # optional MITRE ATT&CK technique ids
    confidence_base: 0.85              # 0.0–1.0 base score before per-edge adjustments
    outcome: >
      What the attacker achieves. Include the specific capability gained.
    references:
      - https://link-to-research-or-docs
    remediation: >
      Numbered remediation steps. Be specific — "restrict iam:PassRole resource to
      specific ARNs" is better than "fix IAM permissions".
    steps:
      - step_id: 1
        description: What this step achieves.
        required_permissions:
          - action: iam:PassRole           # exact IAM action or glob (e.g. iam:*)
            resource_match: "*"            # "*" or ARN pattern
            conditions: {}                 # empty = unconditional
          - action: service:CreateResource
            resource_match: "*"
            conditions: {}
      - step_id: 2
        description: What this step achieves.
        required_permissions:
          - action: service:InvokeOrStartResource
            resource_match: "*"
            conditions: {}
```

**Schema field reference:**

| Field | Required | Description |
|---|---|---|
| `id` | Yes | Stable snake_case identifier — becomes `pattern_id` in `Finding`. Do not change after deployment. |
| `name` | Yes | Human-readable name shown in terminal output |
| `description` | Yes | Attack narrative for the pattern |
| `category` | Yes | One of: `direct_iam`, `compute_passrole`, `credential_access`, `cross_service`, `defense_evasion`, `federation`, `organization` |
| `severity` | Yes | `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` |
| `mitre` | No | MITRE ATT&CK technique ids such as `T1098.003`. The tactic (`TA0004` Privilege Escalation, or `TA0005` Defense Evasion for the `defense_evasion` category) is added automatically. |
| `confidence_base` | Yes | Base confidence before per-edge reductions. Use 0.85 for fully-deterministic patterns, 0.70–0.80 for patterns with minor assumptions. |
| `outcome` | Yes | What capability the attacker gains on success |
| `references` | No | URLs to research, CVEs, or official AWS docs |
| `remediation` | Yes | Actionable fix steps |
| `steps[].step_id` | Yes | 1-based integer; must be sequential |
| `steps[].required_permissions[].action` | Yes | Exact IAM action (e.g. `iam:PassRole`) or wildcard (e.g. `iam:*`) |
| `steps[].required_permissions[].resource_match` | Yes | `"*"` or ARN pattern to restrict which resources count |
| `steps[].required_permissions[].conditions` | No | IAM conditions. Set `iam:PassedToService` for PassRole patterns to enable deterministic service-scope filtering. |

**`iam:PassedToService` awareness:** For PassRole + compute patterns, add `StringEquals: {iam:PassedToService: service.amazonaws.com}` to the conditions block. trustblast reads this to eliminate the pattern when the PassRole permission is scoped to a different service principal.

### Complete Example — PassRole to SageMaker Processing Job

```yaml
- id: passrole_sagemaker_processing
  name: PassRole to SageMaker Processing Job
  description: >
    An identity with iam:PassRole and sagemaker:CreateProcessingJob can create
    a SageMaker processing job with an admin execution role. The job container
    runs with admin credentials available from the container metadata endpoint.
    Processing jobs have shorter startup times than training jobs, making them
    attractive for credential theft.
  category: compute_passrole
  severity: HIGH
  confidence_base: 0.78
  outcome: >
    Attacker retrieves temporary admin credentials from the processing container's
    metadata endpoint. If the passed role is admin-equivalent, full account
    access is achieved.
  references:
    - https://docs.aws.amazon.com/sagemaker/latest/dg/sagemaker-roles.html
    - https://rhinosecuritylabs.com/aws/aws-privilege-escalation-methods-mitigation/
  remediation: >
    1. Restrict iam:PassRole resource to specific non-admin SageMaker role ARNs.
    2. Add iam:PassedToService condition: sagemaker.amazonaws.com.
    3. Deny iam:PassRole of admin roles to sagemaker.amazonaws.com via SCP.
    4. Audit all SageMaker execution roles for excess permissions.
  steps:
    - step_id: 1
      description: Pass an admin role to a SageMaker processing job.
      required_permissions:
        - action: iam:PassRole
          resource_match: "*"
          conditions:
            StringEquals:
              iam:PassedToService: sagemaker.amazonaws.com
        - action: sagemaker:CreateProcessingJob
          resource_match: "*"
          conditions: {}
```

---
