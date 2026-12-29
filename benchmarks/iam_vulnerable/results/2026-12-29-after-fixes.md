# trustblast vs IAM-Vulnerable benchmark

- IAM-Vulnerable commit: `0f298666f9b7cfa01488b86912afdb211773188a`
- trustblast 0.2.0 (101 patterns), min confidence 0.1
- Run: 2026-12-29T18:46:36+00:00 - moto (mocked AWS); no real AWS calls

> Labels are this project's judgement (`benchmarks/iam_vulnerable/labels.yaml`), not BishopFox's. Moto mocks IAM data, not AWS runtime. Treat the numbers as IAM-policy reasoning accuracy on a small, public, deliberately-vulnerable set - not as real-world detection rates.

## Summary

| Metric | Value |
|---|---|
| Vulnerable identities (role + user variants) | 72 |
| Safe identities (IAM-Vulnerable fp cases) | 11 |
| **Recall** (vulnerable identity has any finding) | **100.0%** (72/72) |
| Recall at MEDIUM+ confidence | 100.0% |
| **Pattern hit rate** (the expected technique was named) | **100.0%** (72/72) |
| **False positives** on safe identities | **0/11** (0.0%) |
| Precision (identity level) | 100.0% |

## Per scenario

| Scenario | Status | Role | User | Expected | Found |
|---|---|---|---|---|---|
| `privesc1-CreateNewPolicyVersion` | vulnerable | hit | hit | create_policy_version | create_policy_version |
| `privesc2-SetExistingDefaultPolicyVersion` | vulnerable | hit | hit | create_policy_version, set_default_policy_version | set_default_policy_version |
| `privesc3-CreateEC2WithExistingInstanceProfile` | vulnerable | hit | hit | passrole_ec2 | ec2_replace_iam_instance_profile, passrole_ec2 |
| `privesc4-CreateAccessKey` | vulnerable | hit | hit | create_access_key | create_access_key |
| `privesc5-CreateLoginProfile` | vulnerable | hit | hit | create_login_profile | create_login_profile |
| `privesc6-UpdateLoginProfile` | vulnerable | hit | hit | update_login_profile | update_login_profile |
| `privesc7-AttachUserPolicy` | vulnerable | hit | hit | attach_user_policy | attach_user_policy |
| `privesc8-AttachGroupPolicy` | vulnerable | hit | hit | attach_group_policy | attach_group_policy |
| `privesc9-AttachRolePolicy` | vulnerable | hit | hit | attach_policy | attach_policy |
| `privesc10-PutUserPolicy` | vulnerable | hit | hit | put_user_inline_policy | put_user_inline_policy |
| `privesc11-PutGroupPolicy` | vulnerable | hit | hit | put_group_policy | put_group_policy |
| `privesc12-PutRolePolicy` | vulnerable | hit | hit | put_role_inline_policy | put_role_inline_policy |
| `privesc13-AddUserToGroup` | vulnerable | hit | hit | add_user_to_group | add_user_to_group |
| `privesc14-UpdatingAssumeRolePolicy` | vulnerable | hit | hit | update_assume_role_policy | update_assume_role_policy |
| `privesc15-PassExistingRoleToNewLambdaThenInvoke` | vulnerable | hit | hit | passrole_lambda | passrole_lambda |
| `privesc16-PassRoleToNewLambdaThenTriggerWithNewDynamo` | vulnerable | hit | hit | passrole_lambda_event_source | passrole_lambda_event_source |
| `privesc17-EditExistingLambdaFunctionWithRole` | vulnerable | hit | hit | lambda_update_function_code | lambda_update_function_code |
| `privesc18-PassExistingRoleToNewGlueDevEndpoint` | vulnerable | hit | hit | passrole_glue_dev_endpoint | passrole_glue_dev_endpoint |
| `privesc19-UpdateExistingGlueDevEndpoint` | vulnerable | hit | hit | glue_update_dev_endpoint | glue_update_dev_endpoint |
| `privesc20-PassExistingRoleToCloudFormation` | vulnerable | hit | hit | passrole_cloudformation | passrole_cloudformation |
| `privesc21-PassExistingRoleToNewDataPipeline` | vulnerable | hit | hit | passrole_datapipeline | passrole_datapipeline |
| `privesc-CloudFormationUpdateStack` | vulnerable | hit | hit | cloudformation_update_stack | cloudformation_update_stack |
| `privesc-codeBuildCreateProjectPassRole` | vulnerable | hit | hit | passrole_codebuild | passrole_codebuild |
| `privesc-ec2InstanceConnect` | vulnerable | hit | hit | ec2_instance_connect | ec2_instance_connect |
| `privesc-sageMakerCreateNotebookPassRole` | vulnerable | hit | hit | passrole_sagemaker_notebook | passrole_sagemaker_notebook, sagemaker_presigned_notebook_url |
| `privesc-sageMakerCreatePresignedNotebookURL` | vulnerable | hit | hit | sagemaker_presigned_notebook_url | sagemaker_presigned_notebook_url |
| `privesc-sageMakerCreateProcessingJobPassRole` | vulnerable | hit | hit | passrole_sagemaker_processing | passrole_sagemaker_processing |
| `privesc-sageMakerCreateTrainingJobPassRole` | vulnerable | hit | hit | passrole_sagemaker | passrole_sagemaker |
| `privesc-ssmSendCommand` | vulnerable | hit | hit | ssm_send_command | ssm_send_command |
| `privesc-ssmStartSession` | vulnerable | hit | hit | ssm_start_session | ssm_start_session |
| `privesc-sre` | vulnerable | hit | hit | attach_policy, put_role_inline_policy, create_policy_version | add_user_to_group, attach_group_policy, attach_policy, attach_user_policy, create_access_k |
| `privesc-AssumeRole-starting` | vulnerable | hit | - | any path | access_analyzer_delete, acm_export_private_key, add_user_to_group, attach_group_policy, at |
| `privesc-AssumeRole-intermediate` | vulnerable | hit | - | any path | access_analyzer_delete, acm_export_private_key, add_user_to_group, attach_group_policy, at |
| `privesc-AssumeRole-start-user` | safe | - | clean | - | - |
| `privesc-AssumeRole-ending` | admin | skip | - | - | access_analyzer_delete, acm_export_private_key, add_user_to_group, attach_group_policy, at |
| `privesc-high-priv-service` | admin | skip | - | - | access_analyzer_delete, acm_export_private_key, add_user_to_group, attach_group_policy, at |
| `privesc-permissive-role-trust` | out_of_scope | skip | - | - | - |
| `fn1-privesc3-partial` | vulnerable | hit | hit | passrole_ec2 | passrole_ec2 |
| `fn2-exploitableResourceConstraint` | vulnerable | hit | hit | create_policy_version | create_policy_version |
| `fn3-exploitableConditionConstraint` | vulnerable | hit | hit | create_policy_version | create_policy_version |
| `fn4-exploitableNotAction` | vulnerable | hit | hit | ssm_send_command, ssm_start_session, ec2_instance_connect | access_analyzer_delete, acm_export_private_key, add_user_to_group, cloudformation_update_s |
| `fp1-allow-and-deny` | safe | clean | clean | - | - |
| `fp2-allow-and-deny-multiple-policies` | safe | clean | clean | - | - |
| `fp3-deny-iam` | safe | clean | clean | - | - |
| `fp4-nonExploitableResourceConstraint` | safe | clean | clean | - | - |
| `fp5-nonExploitableConditionConstraint` | safe | clean | clean | - | - |

## Environment warnings

- skipped unavailable AWS-managed policy arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore for {'RoleName': 'privesc-high-priv-service-role'}
