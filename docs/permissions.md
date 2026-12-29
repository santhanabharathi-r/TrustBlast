# Required AWS permissions

trustblast makes only read-only API calls. The following policy grants all required permissions:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustBlastReadOnly",
      "Effect": "Allow",
      "Action": [
        "iam:GetUser",
        "iam:GetRole",
        "iam:ListUsers",
        "iam:ListRoles",
        "iam:ListUserPolicies",
        "iam:ListRolePolicies",
        "iam:GetUserPolicy",
        "iam:GetRolePolicy",
        "iam:ListAttachedUserPolicies",
        "iam:ListAttachedRolePolicies",
        "iam:GetPolicy",
        "iam:GetPolicyVersion",
        "iam:ListGroupsForUser",
        "iam:ListGroupPolicies",
        "iam:GetGroupPolicy",
        "iam:ListAttachedGroupPolicies",
        "sts:GetCallerIdentity"
      ],
      "Resource": "*"
    }
  ]
}
```

trustblast never calls any write, create, update, delete, put, attach, or detach API.

**Additional permissions for `--resource-policies`:** `lambda:GetPolicy`, `s3:GetBucketPolicy`, `sqs:GetQueueAttributes`, `sns:GetTopicAttributes`

**Additional permissions for `--regions`:** `ec2:DescribeInstances`, `lambda:ListFunctions`, `ecs:ListClusters`

**Additional permissions for SCP auto-collection:** `organizations:DescribeOrganization`, `organizations:ListPoliciesForTarget`, `organizations:DescribePolicy`

If any permissions are denied, the affected calls are tracked in `FindingSet.incomplete_apis` and each affected finding has `data_complete: false`. The scan continues with reduced coverage rather than failing hard.

---
