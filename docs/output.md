# Understanding the output

## Understanding Output

### Identity Panel (always shown)

For roles:

```
╭─ Identity: deploy-role ────────────────────────────────────────────────────╮
│ Type:   ROLE                                                                │
│ Service role: NO — can be assumed by IAM principals directly                │
│ Permission boundary: EngineerBoundary (evaluated)                           │
╰─────────────────────────────────────────────────────────────────────────────╯
```

For users, includes: active access key status, MFA enabled, console access, last used timestamps, and immediate risk callouts (e.g. "Active key with no MFA — credential compromise immediately exploitable").

### Effective Permissions Panel (always shown)

Summarizes all effective permissions after Deny evaluation.

```
╭─ Effective Permissions: deploy-role ───────────────────────────────────────╮
│ 12 service(s)  47 action(s)  4 writable                                     │
│                                                                             │
│ Services:                                                                   │
│   iam                   GetRole, ListRoles, GetPolicy +1 more               │
│   lambda          [W]   CreateFunction, InvokeFunction, UpdateFunctionCode  │
│   s3              [W]   GetObject, PutObject +3 more                        │
│   glue            [W]   CreateJob, StartJobRun +2 more                      │
│                                                                             │
│ Notable:                                                                    │
│   iam:PassRole                          can pass roles to compute services  │
│   lambda:CreateFunction                 can create Lambda functions         │
│                                                                             │
│ Near-miss patterns (partial match — not full escalation):                  │
│   passrole_ec2         1/2 steps  missing: ec2:RunInstances                 │
╰─────────────────────────────────────────────────────────────────────────────╯
```

`[W]` marks services with write/mutation permissions. Near-miss patterns are actionable even when no full escalation path exists — they indicate one permission grant away from a finding.

### Summary Panel

```
╭─ Summary ───────────────────────────────────────────────────────────────────╮
│ Blast Radius:   7.5 / 10  ███████░░░  HIGH                                 │
│ Total findings: 12  (2 suppressed — use --show-suppressed)                 │
│ High-confidence findings: YES                                               │
╰─────────────────────────────────────────────────────────────────────────────╯
```

### Score Breakdown Panel (shown when score >= 4.0)

```
╭─ Score Breakdown ───────────────────────────────────────────────────────────╮
│ Base score:                           1.0                                   │
│ + Multi-hop escalation (MEDIUM+):    +2.5                                   │
│ + CRITICAL patterns (>=1 finding):   +0.5                                   │
│ + Defense evasion capability:        +1.0                                   │
│ + Supply chain capability:           +0.5                                   │
│ + High volume (>=10 findings):       +0.5                                   │
│ - Service role:                      −1.0   (not applicable here)           │
│   Final score:                        6.0  → HIGH                           │
╰─────────────────────────────────────────────────────────────────────────────╯
```

### Finding Panel

One panel per finding. Border color indicates confidence (red = HIGH, yellow = MEDIUM, blue = LOW, dim = THEORETICAL).

```
╭─ Finding 1: deploy-role → ADMIN_TERMINAL via passrole_lambda ──────────────╮
│ Type:        privilege_escalation                                           │
│ Confidence:  MEDIUM (score=0.70)                                            │
│ Path length: 1 hop(s)                                                       │
│ Pattern:     passrole_lambda                                                │
│ ID:          a3f9c2e1b4d82f1a...                                            │
│                                                                             │
│ What an attacker does:                                                      │
│   An attacker with deploy-role can call iam:PassRole to assign an admin     │
│   execution role to a new Lambda function, then invoke it to execute        │
│   arbitrary code under the passed role's permissions.                       │
│                                                                             │
│ Attack Path:                                                                │
│   Step 1: iam:PassRole → ADMIN_TERMINAL (conf=0.70)                         │
│     Policy:    arn:aws:iam::123456789012:policy/DeployPolicy                │
│     Version:   v4                                                           │
│     Statement: index 2                                                      │
│                                                                             │
│ Assumptions:                                                                │
│   [no_scp_data] SCP data not collected. An SCP may restrict this path.     │
│                                                                             │
│ Remediation:                                                                │
│   1. Restrict iam:PassRole to specific execution role ARNs.                 │
│   2. Apply iam:PassedToService condition if PassRole is required.           │
╰─────────────────────────────────────────────────────────────────────────────╯
```

### Blast Radius Score (1–10)

| Range | Risk Level |
|---|---|
| 8.0–10.0 | CRITICAL |
| 6.0–7.9 | HIGH |
| 4.0–5.9 | MEDIUM |
| 2.0–3.9 | LOW |
| 1.0–1.9 | MINIMAL |

**Scoring factors** (additive from base 1.0):

| Factor | Adjustment |
|---|---|
| Direct admin path (HIGH confidence) | +4.0 |
| Multi-hop escalation (MEDIUM+ confidence) | +2.5 |
| CRITICAL-severity patterns (>= 5 findings) | +1.5 |
| CRITICAL-severity patterns (>= 3 findings) | +1.0 |
| CRITICAL-severity patterns (>= 1 finding) | +0.5 |
| Defense evasion capability | +1.0 |
| Supply chain capability | +0.5 |
| High volume (>= 20 findings) | +1.0 |
| High volume (>= 10 findings) | +0.5 |
| Permission boundary applied | -0.5 |
| Service role | -1.0 |

---

## Sample Report

The `--anonymize` flag replaces account IDs, ARNs, and role names with generic placeholders — safe to share externally, post in PRs, or include in documentation.

```bash
trustblast scan-account --profile readonly --output json --output-file scan.json
trustblast report generate scan.json --anonymize --output sample-report.html --open
```

**What anonymization replaces:**

| Original | Anonymized |
|---|---|
| `123456789012` (account ID) | `XXXXXXXXXXXX` |
| `arn:aws:iam::123456789012:role/my-deploy-role` | `arn:aws:iam::XXXXXXXXXXXX:role/example-role-1` |
| Role and user names | `example-role-1`, `example-role-2`, etc. |

**Report layout:**

```
┌─────────────────────────────────────────────────────────────────────┐
│  trustblast                                    Account Scan Report    │
│  Account-Wide Scan — XXXXXXXXXXXX             2026-06-08 13:32 UTC  │
│  Pattern file: 1  ·  Run ID: 25935cd5-...    Scan complete: yes     │
└─────────────────────────────────────────────────────────────────────┘

Executive Summary
┌──────────────┬──────────────┬──────────────┬──────────────┬──────────────┐
│      56      │      24      │      3       │      8       │     273      │
│  IDENTITIES  │ WITH FINDINGS│   CRITICAL   │    HIGH      │   FINDINGS   │
│   ANALYZED   │              │  IDENTITIES  │  IDENTITIES  │    TOTAL     │
└──────────────┴──────────────┴──────────────┴──────────────┴──────────────┘

  Highest Blast Radius: [CRITICAL]   Max Score: 9.0 / 10   ##########

Risk Heatmap
┌────────────────────────────────┬──────┬───────┬──────────┬──────────────┐
│ Identity                       │ Type │ Score │ Findings │ Level        │
├────────────────────────────────┼──────┼───────┼──────────┼──────────────┤
│ example-role-1                 │ role │   9.0 │       96 │ CRITICAL     │
│ example-role-2                 │ role │   9.0 │       96 │ CRITICAL     │
│ example-role-3                 │ role │   9.0 │       32 │ CRITICAL     │
│ example-role-4                 │ role │   4.0 │        7 │ MEDIUM       │
│ example-role-5                 │ role │   4.0 │        5 │ MEDIUM       │
│ example-role-6                 │ svc  │   3.0 │        6 │ LOW          │
│ ...                            │ ...  │   ... │      ... │ ...          │
└────────────────────────────────┴──────┴───────┴──────────┴──────────────┘

Top Identities (expanded cards with finding details, narrative, remediation)
All Findings Table (filterable by pattern, confidence, identity)
Methodology (what was/was not evaluated, confidence model explanation)
```

Report format: single self-contained `.html` file, no CDN dependencies, works offline.

---
