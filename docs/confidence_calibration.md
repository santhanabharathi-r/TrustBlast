# Confidence Calibration

## Overview

trustblast assigns a confidence score (0.0–1.0) to each escalation finding.
This document explains what each level means, what reduces confidence, and how
the current values were chosen — and how to improve them with empirical data.

---

## Confidence Levels

| Level       | Score Range | Meaning |
|-------------|-------------|---------|
| HIGH        | ≥ 0.85      | Strong evidence the path is viable. The required permissions are present and no obvious blockers were detected. |
| MEDIUM      | ≥ 0.50      | Path is plausible but one or more uncertainty factors reduce confidence (unresolved SCP, conditions present, wildcard resource scope). |
| LOW         | ≥ 0.20      | Path exists on paper but has significant uncertainty (e.g., cross-account target unanalyzed, many conditions unresolved). |
| THEORETICAL | < 0.20      | Edge case — path requires multiple favourable assumptions. Should be treated as a hypothesis, not a confirmed finding. |

---

## Base Confidence Values Per Pattern

These values are set in `patterns/builtin.yaml` under `confidence_base`.
They reflect the author's threat-model reasoning, not empirical measurement.

| Pattern ID               | Base Confidence | Rationale |
|--------------------------|-----------------|-----------|
| create_policy_version    | 0.90            | Deterministic: two IAM actions, no compute dependency. High reliability. |
| attach_policy            | 0.90            | Single IAM action — straightforward and reliable detection. |
| attach_user_policy       | 0.90            | Same as attach_policy, targeting users. |
| put_role_inline_policy   | 0.90            | Single action, direct injection path. |
| put_user_inline_policy   | 0.90            | Same as put_role_inline_policy for users. |
| update_assume_role_policy| 0.88            | Two steps (update trust + assume), but very reliable when permissions are present. |
| passrole_lambda          | 0.85            | Requires PassRole + Lambda perms + an available admin execution role. |
| create_access_key        | 0.85            | Single action, but requires another user to exist with admin permissions. |
| passrole_cloudformation  | 0.85            | Requires PassRole + CloudFormation service role + stack creation. |
| passrole_ec2             | 0.80            | Requires PassRole + EC2 perms. IMDS access adds a runtime dependency. |
| passrole_ecs             | 0.80            | Similar to EC2 — ECS task scheduling adds runtime dependency. |
| passrole_codebuild       | 0.80            | Requires project creation + build trigger — more steps. |
| passrole_glue            | 0.78            | Glue jobs are less commonly exploited; slightly lower base confidence. |

---

## Confidence Reductions (Caps and Penalties)

The following factors reduce final edge confidence from the base value:

### 1. SCP Unresolved (cap to 0.7)
- **Trigger**: trustblast does not collect or evaluate AWS Organizations SCPs.
- **Effect**: All escalation edges are created with `scp_unresolved=True`, which caps confidence at 0.7 in `PermissionEdge.__post_init__`.
- **Rationale**: An SCP could deny the required actions account-wide, making any path impossible. Without SCP data, we cannot confirm viability.

### 2. IAM Conditions Present (cap to 0.5)
- **Trigger**: The matching policy statement contains a `Condition` block.
- **Effect**: Edge confidence is capped at 0.5.
- **Rationale**: Conditions like MFA required, IP allowlist, `iam:PassedToService`, or time-of-day restrictions may make the path non-viable without satisfying them. Since conditions are not evaluated in v1, we reduce confidence to reflect the uncertainty.
- **Exception**: `iam:PassedToService` IS now evaluated (see GAP 2) — if it excludes the required service, the path is skipped entirely rather than just downgraded.

### 3. PassRole Wildcard Resource (subtract 0.1)
- **Trigger**: `iam:PassRole` is granted on a wildcard ARN pattern (e.g., `arn:aws:iam::123:role/admin-*`) rather than literal `*` or a specific admin role ARN.
- **Effect**: `confidence -= 0.1`, and `passrole_resource_scope_unverified` is added to edge conditions.
- **Rationale**: A wildcard resource MAY cover admin roles, but trustblast cannot confirm this without full role enumeration. Slightly lower confidence reflects this uncertainty.

### 4. Cross-Account Target (confidence = 0.3)
- **Trigger**: The `sts:AssumeRole` target ARN belongs to a different account.
- **Effect**: Confidence is set to 0.3 and the path is flagged as `cross_account_assume_role`.
- **Rationale**: We cannot analyze the target role's permissions. Even if sts:AssumeRole is possible, the target role may have no escalation paths.

---

## Path Confidence: Weakest-Link Propagation

For multi-hop paths, the overall path confidence is `min(edge.confidence)` across all steps. This ensures that uncertainty at any step degrades the entire path's confidence — matching IAM's logical chain: a path is only as strong as its weakest link.

---

## Known Limitations

1. **Numbers are not empirically calibrated.** The current `confidence_base` values are based on threat-model reasoning (author judgment about how reliable each detection is), not statistical measurement against real-world data.

2. **No false positive rate data.** We do not yet have data on how often each pattern fires incorrectly against real AWS environments.

3. **No false negative rate data.** We do not know what percentage of actual escalation paths in the wild are detected.

---

## How to Calibrate Empirically

The intended future calibration method:

1. **Deploy IAM-Vulnerable** (https://github.com/BishopFox/iam-vulnerable) in a test account.
2. Run `scripts/validate_iam_vulnerable.py` to measure detection rate against known-vulnerable roles.
3. For each pattern, track:
   - True positive rate (detected / total vulnerable roles with that pattern)
   - False positive rate (detected / total non-vulnerable roles with similar permissions)
4. Adjust `confidence_base` up when false negative rate is low, and down when false positive rate is high.
5. Repeat across multiple real-world AWS environments (with permission) to improve generalization.

---

## Reporting Calibration Data

If you have data to improve these confidence values, please open a GitHub issue with:
- Pattern ID
- Number of true positives
- Number of false positives
- Number of false negatives
- Description of the test environment (SCPs present? Permission boundaries? etc.)

We will incorporate this data into future confidence updates.
