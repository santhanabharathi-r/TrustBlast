# TrustBlast

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![AWS Calls: Read-Only](https://img.shields.io/badge/AWS%20calls-read--only-green.svg)](#required-aws-permissions)
[![CI](https://github.com/santhanabharathi-r/trustblast/actions/workflows/ci.yml/badge.svg)](https://github.com/santhanabharathi-r/trustblast/actions/workflows/ci.yml)
[![Patterns](https://img.shields.io/badge/patterns-101%20escalation-orange.svg)](#escalation-patterns)
[![Services](https://img.shields.io/badge/services-50%2B%20AWS-lightblue.svg)](#service-coverage)

**AWS Identity Attack-Path Analysis Engine**

> If this AWS identity is compromised, what is the path to administrative access — and what can an attacker do right now?

Built for security engineers, incident responders, red teams, DevSecOps platform teams, auditors, and cloud architects.

---

## Table of Contents

1. [Data Privacy](#data-privacy)
2. [Why trustblast](#why-trustblast)
3. [Who Uses It](#who-uses-it)
4. [Use Cases](#use-cases)
   - [UC1: Incident Response](#uc1-incident-response--we-had-a-breach-what-could-they-have-done)
   - [UC2: Security Audit](#uc2-security-audit--which-identities-are-highest-risk)
   - [UC3: CI/CD Gate](#uc3-cicd-gate--does-this-pr-increase-blast-radius)
   - [UC4: Least Privilege Review](#uc4-least-privilege-review--what-can-this-service-account-actually-do)
   - [UC5: Red Team Scope](#uc5-red-team-scope--shortest-path-to-admin-from-this-foothold)
   - [UC6: SCP-Filtered Analysis](#uc6-scp-filtered-analysis--which-findings-survive-our-org-controls)
   - [UC7: Supply Chain Assessment](#uc7-supply-chain-assessment--which-roles-can-push-malicious-codeimages)
   - [UC8: Defense Evasion](#uc8-defense-evasion--which-roles-can-disable-our-security-controls)
   - [UC9: Weekly Drift Detection](#uc9-weekly-drift-detection--alert-me-when-blast-radius-increases)
5. [Installation](#installation)
6. [Quick Start](#quick-start)
7. [CLI Reference](#cli-reference)
8. [Understanding Output](#understanding-output)
9. [Escalation Patterns](#escalation-patterns)
10. [Service Coverage](#service-coverage)
11. [Confidence Model](#confidence-model)
12. [Finding Schema](#finding-schema)
13. [What It Analyzes](#what-it-analyzes)
14. [Required AWS Permissions](#required-aws-permissions)
15. [Architecture](#architecture)
16. [CI/CD Integration](#cicd-integration)
17. [Adding Custom Patterns](#adding-custom-patterns)
18. [Sample Report](#sample-report)
19. [Accuracy and Ground Truth](#accuracy-and-ground-truth)
20. [Known Limitations](#known-limitations)
21. [Finding Suppression](#finding-suppression)
22. [Development](#development)
23. [License](#license)

---

## Data Privacy

trustblast runs entirely on your machine. No telemetry. No callbacks. Nothing sent to any remote server.

| Data | Where it goes | Leaves your machine? |
|---|---|---|
| AWS account ID | Local history DB (`~/.trustblast/history.db`) | Never |
| IAM ARNs and findings | JSON output files you explicitly create | Never automatically |
| AWS API credentials | Used only for boto3 calls to YOUR account | Never stored |

**Before sharing any output externally** (JSON, HTML report, snapshot), use `--anonymize`:

```bash
trustblast report generate scan.json --anonymize --output public-report.html
```

Never commit raw scan output to a public repository. The `.gitignore` in this repo excludes all trustblast output files.

---

## Why trustblast

- **Every finding cites the exact policy statement** — verbatim JSON, `statement_index`, `policy_version_id`. Any finding is verifiable in under 2 minutes.
- **Deny statements are evaluated**, including `NotAction`/`NotResource` and conditional Denies. `Allow: iam:*` combined with `Deny: iam:AttachRolePolicy` produces no finding for that action.
- **IAM conditions are evaluated, not ignored.** A three-valued evaluator decides what it can and reports exactly which keys stayed unknown; `--context` lets you ask "what if the attacker has MFA / is on the corporate network?"
- **`iam:PassedToService` evaluated deterministically.** `PassRole` scoped to `lambda.amazonaws.com` eliminates `passrole_ec2` entirely — not downgraded, removed.
- **Trust policies validated.** An `ASSUME_ROLE` edge is only added when the target role's trust policy actually allows the source principal.
- **`finding_id` is a deterministic SHA-256** of the path structure. Same infrastructure = same IDs across runs, branches, and team members. CI diffs work.
- **101 patterns across 50+ services** — compute, data, AI/ML, supply chain, defense evasion, federation. All YAML data; extend without code changes.
- **No telemetry.** Data never leaves your machine.

---

## Who Uses It

| Role | Primary Use |
|---|---|
| Security engineers | Weekly account scans, IR investigations, IAM change review |
| Incident responders | Capture blast radius at compromise time, replay from snapshot after remediation |
| Red teams | Find escalation paths from a foothold, identify highest-value targets |
| DevSecOps / Platform teams | CI gate on IAM changes, catch overprivileged deploy roles before merge |
| Auditors | Evidence packages with deterministic finding IDs for cross-team traceability |
| Cloud architects | Validate IAM designs before deployment against the full escalation pattern library |

---

## Use Cases

### UC1: Incident Response — "We had a breach, what could they have done?"

Capture an immutable snapshot at investigation time. Share findings by deterministic ID. Replay offline after remediation to confirm the path is broken. Re-analyze live to confirm the fix holds.

```bash
# Step 1: Capture IAM state and findings at time of investigation.
# --save-snapshot preserves the full permission graph.
# --audit-file records every AWS API call — chain of custody for compliance.
trustblast analyze arn:aws:iam::123456789012:role/CompromisedRole \
  --save-snapshot incident-2026-06-08.json \
  --audit-file  incident-2026-06-08-audit.json \
  --output json \
  --output-file incident-2026-06-08-findings.json

# Step 2: Share incident-2026-06-08-findings.json with the IR team.
# Each finding_id is a deterministic SHA-256 — team members cross-reference
# exactly the same finding regardless of when or where they run trustblast.

# Step 3: After remediation, replay from snapshot to confirm path is broken.
# No AWS calls made — uses preserved IAM state from Step 1.
# If finding_id still appears, the fix is incomplete.
trustblast analyze --from-snapshot incident-2026-06-08.json

# Step 4: Re-analyze live to confirm fix holds.
trustblast analyze arn:aws:iam::123456789012:role/CompromisedRole \
  --output json > post-remediation-findings.json

# Step 5: Diff finding_ids — paths in Step 1 absent now = confirmed fixed.
python3 - <<'EOF'
import json, sys

before = {f["finding_id"] for f in json.load(open("incident-2026-06-08-findings.json"))["findings"]}
after  = {f["finding_id"] for f in json.load(open("post-remediation-findings.json"))["findings"]}

fixed     = before - after
regressed = after - before

print(f"Fixed:     {len(fixed)}")
print(f"Regressed: {len(regressed)}")
for fid in regressed:
    print(f"  NEW finding introduced: {fid}")
if regressed:
    sys.exit(1)
EOF

# Shortcut using the built-in diff command
trustblast diff incident-2026-06-08-findings.json post-remediation-findings.json
```

---

### UC2: Security Audit — "Which identities are highest risk?"

Scan every IAM identity in the account. Parse JSON output to prioritize remediation by blast radius level and confidence.

```bash
trustblast scan-account \
  --profile prod-readonly \
  --output json \
  --output-file account-scan.json \
  --top-n 20 \
  --min-confidence 0.3

python3 - <<'EOF'
import json

result = json.load(open("account-scan.json"))

print(f"Account: {result['account_id']}")
print(f"Identities analyzed: {result['total_identities_analyzed']}")
print(f"Identities with findings: {result['identities_with_findings']}")
print()

high_risk = [
    i for i in result["results"]
    if i.get("blast_radius_level") in ("CRITICAL", "HIGH")
]
high_risk.sort(key=lambda i: i.get("blast_radius_score", 0), reverse=True)

for identity in high_risk:
    print(f"[{identity['blast_radius_level']}] score={identity['blast_radius_score']:.1f}  {identity['arn']}")
    for f in identity["findings"]:
        if f["confidence"]["level"] in ("HIGH", "MEDIUM"):
            print(f"  [{f['confidence']['level']}] {f['title']}  ({f['pattern_id']})")
    print()
EOF
```

---

### UC3: CI/CD Gate — "Does this PR increase blast radius?"

Run trustblast on every IAM change. Diff `finding_id` sets. Fail the PR if new escalation paths appear. Update the baseline on merge.

```yaml
# .github/workflows/iam-blast-radius.yml
name: IAM Blast Radius Gate

on:
  pull_request:
    paths:
      - 'iam/**'
      - 'terraform/**'
      - 'cloudformation/**'
  push:
    branches: [main]

jobs:
  blast-radius-check:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read

    steps:
      - uses: actions/checkout@v4

      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.TRUSTBLAST_READONLY_ROLE_ARN }}
          aws-region: us-east-1

      - name: Install trustblast
        run: pip install trustblast

      - name: Scan current state
        run: |
          trustblast scan-account \
            --output json \
            --output-file current.json \
            --min-confidence 0.3

      - name: Download baseline (PR only)
        if: github.event_name == 'pull_request'
        run: |
          aws s3 cp s3://${{ vars.TRUSTBLAST_BUCKET }}/baseline/findings.json \
            baseline.json || echo '{"findings":[]}' > baseline.json

      - name: Diff and gate (PR only)
        if: github.event_name == 'pull_request'
        run: |
          trustblast diff baseline.json current.json \
            --fail-on-new \
            --min-severity HIGH

      - name: Update baseline (merge to main only)
        if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        run: |
          aws s3 cp current.json \
            s3://${{ vars.TRUSTBLAST_BUCKET }}/baseline/findings.json
```

```bash
# Built-in diff command — exit code 1 on new HIGH+ findings
trustblast diff baseline.json current.json \
  --fail-on-new \
  --min-severity HIGH
```

---

### UC4: Least Privilege Review — "What can this service account actually do?"

Zero escalation findings does not mean low risk. The Effective Permissions panel shows actual permissions regardless of finding count.

```bash
trustblast analyze arn:aws:iam::123456789012:user/data-pipeline-svc \
  --profile readonly
```

Sample output with zero escalation findings:

```
╭─ Identity: data-pipeline-svc ──────────────────────────────────────────────╮
│ Type:   USER                                                                │
│ Active access key:  YES  (1 total, last used: 2026-06-07)                  │
│ MFA enabled:        NO   (0 device(s))                                      │
│ Console access:     NO   (password last used: never)                        │
│   Risk: Active key with no MFA — credential compromise immediately          │
│   exploitable without second factor                                         │
╰─────────────────────────────────────────────────────────────────────────────╯

╭─ Effective Permissions: data-pipeline-svc ─────────────────────────────────╮
│ 30 service(s)  164 action(s)  12 writable                                   │
│                                                                             │
│ Services:                                                                   │
│   s3              [W]  GetObject, PutObject, DeleteObject +8 more           │
│   glue            [W]  CreateJob, StartJobRun, GetJob +5 more               │
│   iam                  GetRole, ListRoles, GetPolicy +4 more                │
│   secretsmanager  [W]  GetSecretValue, PutSecretValue +2 more               │
│   ...                                                                       │
│                                                                             │
│ Notable:                                                                    │
│   secretsmanager:PutSecretValue     can overwrite application secrets       │
│   iam:GetRole                       IAM reconnaissance capability           │
│   iam:ListAttachedRolePolicies      IAM reconnaissance capability           │
│                                                                             │
│ Near-miss patterns (partial match — not full escalation):                  │
│   passrole_glue      2/2 steps  missing: iam:PassRole                      │
│   passrole_lambda    1/2 steps  missing: iam:PassRole                      │
╰─────────────────────────────────────────────────────────────────────────────╯

╭─ Summary ───────────────────────────────────────────────────────────────────╮
│ Blast Radius:   1.0 / 10   MINIMAL                                          │
│ Total findings: 0                                                           │
╰─────────────────────────────────────────────────────────────────────────────╯
```

The near-miss panel shows `passrole_glue` is one `iam:PassRole` grant away from a full escalation path. Actionable even with zero findings.

---

### UC5: Red Team Scope — "Shortest path to admin from this foothold?"

Analyze a compromised role and extract the shortest escalation path programmatically.

```bash
trustblast analyze arn:aws:iam::123456789012:role/example-role \
  --output json > role-findings.json
```

```python
import json

data = json.load(open("role-findings.json"))

if not data["findings"]:
    print("No escalation paths found from this foothold.")
else:
    ranked = sorted(
        data["findings"],
        key=lambda f: (f["path_length"], -f["confidence"]["score"])
    )
    best = ranked[0]

    print(f"Shortest escalation path: {best['path_length']} hop(s)")
    print(f"Confidence: {best['confidence']['level']} ({best['confidence']['score']:.2f})")
    print(f"Pattern:    {best['pattern_id']}")
    print()
    print("Narrative:")
    print(f"  {best['narrative']}")
    print()
    print("Steps:")
    for step in best["attack_path"]:
        print(f"  Step {step['step_number']}: {step['action']} -> {step['target_arn']}")
        ref = step["policy_ref"]
        print(f"    Policy:    {ref['policy_arn']}")
        print(f"    Version:   {ref['policy_version_id']}")
        print(f"    Statement: index {ref['statement_index']}")
    print()
    print("Assumptions:")
    for a in best["assumptions"]:
        print(f"  [{a['category']}] {a['description']}")
```

---

### UC6: SCP-Filtered Analysis — "Which findings survive our org controls?"

Paths blocked by SCP are eliminated. Surviving findings are confirmed exploitable under current org policy.

```bash
# Export SCPs for the target account from AWS Organizations.
aws organizations list-policies-for-target \
  --target-id 123456789012 \
  --filter SERVICE_CONTROL_POLICY \
  --query 'Policies[*].Id' \
  --output text | tr '\t' '\n' | while read pid; do
    aws organizations describe-policy --policy-id "$pid" \
      --query 'Policy.Content' --output text
  done | python3 -c "
import sys, json
policies = [json.loads(l) for l in sys.stdin if l.strip()]
json.dump({'policies': policies}, open('scps.json', 'w'))
"

# Run analysis with SCP evaluation.
# Paths blocked by SCP are eliminated, not downgraded.
trustblast analyze arn:aws:iam::123456789012:role/deploy-role \
  --scp-file scps.json \
  --output json \
  --output-file findings-scp-filtered.json

# Use --no-auto-scp to disable automatic SCP collection from Organizations API.
trustblast analyze arn:aws:iam::123456789012:role/deploy-role \
  --no-auto-scp \
  --scp-file scps.json \
  --output json

python3 - <<'EOF'
import json

findings = json.load(open("findings-scp-filtered.json"))["findings"]
survived = [f for f in findings if f["confidence"]["level"] in ("HIGH", "MEDIUM")]

print(f"Findings that survive SCP evaluation: {len(survived)}")
for f in survived:
    print(f"  [{f['confidence']['level']}] {f['pattern_id']}: {f['title']}")
EOF
```

Without `--scp-file`, all findings are capped at MEDIUM (score <= 0.7) due to the `no_scp_data` assumption. With SCPs provided, SCP-blocked paths are removed entirely; surviving paths may reach HIGH.

---

### UC7: Supply Chain Assessment — "Which roles can push malicious code/images?"

Identify roles that can inject malicious code into CI/CD pipelines or container registries.

```bash
trustblast scan-account \
  --profile prod-readonly \
  --output json \
  --output-file account-findings.json

python3 - <<'EOF'
import json

SUPPLY_CHAIN_PATTERNS = {
    "codecommit_git_push",
    "ecr_put_image_supply_chain",
    "passrole_codebuild",
    "passrole_cloudformation",
    "lambda_update_function_code",
}

result = json.load(open("account-findings.json"))
print("Supply Chain Risk:\n")

for identity in result["results"]:
    sc_findings = [
        f for f in identity["findings"]
        if f["pattern_id"] in SUPPLY_CHAIN_PATTERNS
    ]
    if not sc_findings:
        continue
    print(f"[{identity['node_type'].upper()}] {identity['arn']}")
    for f in sc_findings:
        conf = f["confidence"]
        print(f"  [{conf['level']}] {f['pattern_id']}: {f['title']}")
        print(f"  Narrative: {f['narrative'][:120]}...")
    print()
EOF
```

---

### UC8: Defense Evasion — "Which roles can disable our security controls?"

Identify identities that can blind detection capabilities before or during escalation.

```bash
trustblast scan-account \
  --profile prod-readonly \
  --output json \
  --output-file account-findings.json

python3 - <<'EOF'
import json

DEFENSE_EVASION_PATTERNS = {
    "cloudtrail_stop_logging",
    "guardduty_delete_detector",
    "config_stop_recording",
    "securityhub_disable_controls",
    "macie_disable",
    "access_analyzer_delete",
}

result = json.load(open("account-findings.json"))
print("Defense Evasion Risk:\n")

at_risk = []
for identity in result["results"]:
    de_findings = [
        f for f in identity["findings"]
        if f["pattern_id"] in DEFENSE_EVASION_PATTERNS
    ]
    if de_findings:
        at_risk.append((identity, de_findings))

at_risk.sort(key=lambda x: len(x[1]), reverse=True)

for identity, de_findings in at_risk:
    print(f"[{identity['node_type'].upper()}] {identity['arn']}")
    print(f"  Can disable {len(de_findings)} security control(s):")
    for f in de_findings:
        print(f"  - {f['pattern_id']}")
    print()

print(f"Total identities with defense evasion capability: {len(at_risk)}")
EOF
```

---

### UC9: Weekly Drift Detection — "Alert me when blast radius increases"

trustblast scans on a schedule, diffs against the previous scan, and posts to Slack only when new escalation paths appear.

```bash
trustblast watch \
  --profile prod-readonly \
  --interval 6h \
  --webhook https://hooks.slack.com/services/YOUR/WEBHOOK/URL \
  --output-dir ./security/trustblast-scans/ \
  --min-severity HIGH
```

Slack alert format on regression:

```
trustblast: 2 new escalation path(s) detected
- deploy-role — passrole_codepipeline [HIGH]
- backend-service-role — ssm_send_command [MEDIUM]
Account: 123456789012 | Severity: HIGH | New: 2 | Remediated: 0
```

Running as a systemd service:

```ini
# /etc/systemd/system/trustblast-watch.service
[Unit]
Description=trustblast continuous IAM monitoring
After=network.target

[Service]
ExecStart=/usr/local/bin/trustblast watch \
  --profile prod-readonly \
  --interval 6h \
  --webhook https://hooks.slack.com/services/XXX \
  --output-dir /var/lib/trustblast/scans/
Restart=on-failure
User=trustblast

[Install]
WantedBy=multi-user.target
```

---

## Installation

```bash
git clone https://github.com/santhanabharathi-r/trustblast
cd trustblast
pip install -e .
```

Development (tests, linting, type checking):

```bash
pip install -e ".[dev]"
pytest  # 453 tests (1 skipped by default), no live AWS required
```

---

## Quick Start

```bash
# Analyze current credentials (auto-detects via sts:GetCallerIdentity)
trustblast analyze

# Analyze a specific role
trustblast analyze arn:aws:iam::123456789012:role/deploy-role

# Analyze a specific user
trustblast analyze arn:aws:iam::123456789012:user/alice

# Use a named AWS profile
trustblast analyze arn:aws:iam::123456789012:role/deploy-role --profile prod-readonly

# JSON output for programmatic use
trustblast analyze arn:aws:iam::123456789012:role/deploy-role --output json

# Scan all identities in the account (builds full permission graph)
trustblast scan-account --profile prod-readonly

# Diff two scans (works with analyze and scan-account output)
trustblast diff baseline.json current.json --fail-on-new

# Watch account every 6h, alert Slack
trustblast watch --profile prod-readonly \
  --interval 6h \
  --webhook https://hooks.slack.com/services/...

# View scan history
trustblast history show

# Generate HTML report
trustblast report generate scan.json --output report.html --open

# Generate anonymized report (safe to share)
trustblast report generate scan.json --anonymize --output public-report.html

# Suppress an accepted-risk finding
trustblast suppress add FINDING_ID --reason "accepted risk"

# List all 101 patterns
trustblast patterns list
```

---

## CLI Reference

### `trustblast analyze [ARN]`

Analyze an IAM role or user ARN for privilege escalation paths. If `ARN` is omitted, uses `sts:GetCallerIdentity` to analyze the current credentials. Assumed-role session ARNs are normalized to the underlying IAM role ARN.

| Option | Default | Description |
|---|---|---|
| `ARN` | caller identity | Role or user ARN to analyze |
| `--region`, `-r` | `us-east-1` | AWS region for API calls |
| `--profile`, `-p` | None | AWS CLI named profile |
| `--output`, `-o` | `terminal` | `terminal` (Rich) or `json` |
| `--output-file` | None | Write JSON output to this path |
| `--max-hops` | `5` | Maximum escalation path length |
| `--min-confidence` | `0.1` | Filter findings below this confidence score |
| `--save-snapshot` | None | Save the collected permission graph for offline replay |
| `--from-snapshot` | None | Replay analysis from a snapshot — makes no AWS API calls |
| `--audit-file` | None | Write structured log of every AWS API call made |
| `--scp-file` | None | SCP JSON file; eliminates SCP-blocked paths rather than downgrading them |
| `--regions` | None | Comma-separated regions for resource validation (e.g. `us-east-1,eu-west-1`) |
| `--resource-policies` | false | Collect resource-based policies (Lambda, S3, SQS, SNS) as additional sources |
| `--no-auto-scp` | false | Disable automatic SCP collection from Organizations API |
| `--show-suppressed` | false | Include suppressed findings in output |
| `--context KEY=VALUE` | None | Assume an attacker/request context for condition evaluation (repeatable), e.g. `aws:SourceIp=203.0.113.5`. See [Condition Evaluation](#condition-evaluation) |

### `trustblast scan-account`

Analyze all IAM users and roles in the account.

| Option | Default | Description |
|---|---|---|
| `--region`, `-r` | `us-east-1` | AWS region for API calls |
| `--profile`, `-p` | None | AWS CLI named profile |
| `--output`, `-o` | `terminal` | `terminal` (Rich) or `json` |
| `--output-file` | None | Write JSON output to this path |
| `--top-n` | `10` | Show top N highest-risk identities in terminal output |
| `--max-hops` | `5` | Maximum escalation path length |
| `--min-confidence` | `0.1` | Filter findings below this confidence score |
| `--scp-file` | None | SCP JSON file for evaluation |
| `--audit-file` | None | Write API call audit trail to this file |
| `--save-snapshot` | None | Save account graph snapshot for offline replay |
| `--regions` | None | Comma-separated regions for resource validation |
| `--resource-policies` / `--no-resource-policies` | enabled | Collect resource-based policies (Lambda, S3, SQS, SNS). Disable with `--no-resource-policies` |
| `--show-suppressed` | false | Include suppressed findings in output |
| `--context KEY=VALUE` | None | Assume an attacker/request context for condition evaluation (repeatable), e.g. `aws:SourceIp=203.0.113.5`. See [Condition Evaluation](#condition-evaluation) |

### Reporting options (`analyze` and `scan-account`)

| Option | Default | Description |
|---|---|---|
| `-M`, `--output-formats` | None | Also write results to files; repeatable. `json`, `sarif` (GitHub code scanning), `csv` |
| `--output-directory` | `.` | Directory for those files (created if missing) |
| `--output-filename` | `trustblast-ACCOUNT-TIMESTAMP` | File name without extension |
| `--severity` | all | Only report findings of this pattern severity (`critical`, `high`, `medium`, `low`); repeatable |
| `--pattern` | all | Only patterns matching a glob, e.g. `'passrole_*'`; repeatable |
| `--exclude-pattern` | none | Drop patterns matching a glob; repeatable |
| `--category` | all | Only this pattern category (`direct_iam`, `compute_passrole`, `credential_access`, `cross_service`, `defense_evasion`); repeatable |
| `--fail-on` | off | Exit with code **3** if any reported finding is at or above this severity |

Filters apply first, then output and the `--fail-on` check, so `--severity high --fail-on critical` never fails.
Exit codes: `0` success, `1` the run failed, `2` bad usage, `3` a finding met `--fail-on`.

Severity is a property of the escalation pattern (see [Escalation Patterns](#escalation-patterns)), not of the
confidence score. Filtering does not recompute the blast radius score, which still reflects all findings.

SARIF notes: IAM findings have no source file, so each result is located by a logical location (the identity ARN)
and carries trustblast's deterministic `finding_id` as a `partialFingerprint`. GitHub's code-scanning UI is built
around files, so findings appear in the alert list rather than inline in code.

```bash
# CI gate that also feeds GitHub code scanning
trustblast scan-account --severity critical --severity high -M sarif --output-directory reports --fail-on critical
```

### Assuming a role (`analyze` and `scan-account`)

Audit another account, or use a dedicated read-only role, without changing your shell profile:

```bash
trustblast scan-account --profile security --role arn:aws:iam::222222222222:role/TrustBlastAudit \
  --external-id my-external-id --session-duration 7200
```

| Option | Default | Description |
|---|---|---|
| `--role ROLE_ARN` | None | Assume this role on top of `--profile` for every AWS call (IAM, Organizations, resource policies) |
| `--external-id` | None | External ID required by the role's trust policy |
| `--role-session-name` | `trustblast` | Session name recorded in CloudTrail |
| `--session-duration` | 3600 | Session lifetime in seconds (900-43200, capped by the role's maximum) |
| `--mfa-serial ARN` | None | MFA device required to assume the role. The code is prompted for (hidden) or passed with `--mfa-code` |

Without MFA the session renews itself, so a long scan does not stop when the first session expires. With MFA a
one-time code cannot be reused, so the scan has to finish within `--session-duration`.

### Scan speed and progress (`scan-account`)

Identities are collected in parallel: `--workers N` (default 6, `1` = sequential). The result does not depend on
the number of workers. If AWS throttles IAM, lower it; the client already retries with adaptive back-off. On a
terminal a progress bar with an estimate is shown on stderr; it is not drawn when output is piped.

### Suppression rules

`trustblast-suppressions.yaml` (or `--suppressions-file PATH`) holds rules meant to be committed and reviewed.
A rule matches on identity and/or pattern globs and requires a reason:

```yaml
suppressions:
  - id: sso-admin
    identity: "AWSReservedSSO_AdministratorAccess_*"   # ARN or role/user name, glob
    pattern: "passrole_*"                              # pattern id, glob (optional)
    reason: "Break-glass role, access reviewed quarterly"
    owner: secops
    expires: 2027-03-31                                # YYYY-MM-DD (optional)
```

A rule needs at least one of `identity`, `pattern`, `finding_id` (otherwise it would hide everything); all
matchers given must match. Expired rules stop applying and a warning is logged. An invalid file stops the run
with exit code 2 rather than being ignored. `trustblast suppress list` shows the rules next to the per-finding
suppressions created with `trustblast suppress add`.

### MITRE ATT&CK

Patterns carry MITRE ATT&CK ids. 65 of the 101 built-in patterns name a technique (for example
`create_access_key` -> `T1098.001`, `cloudtrail_stop_logging` -> `T1562.008`); every pattern has its tactic,
`TA0004` Privilege Escalation or `TA0005` Defense Evasion. Patterns without a technique id show the tactic only
rather than a guess. The ids appear in `trustblast patterns list` (an ATT&CK column, or `-o json`), in SARIF rule
tags (`mitre-attack:T1098.003`) and in a `mitre_attack` CSV column. The technique mapping is part of the
pattern data, so it can be corrected without code changes.

### Configuration file

Defaults can live in `trustblast.yaml` (or `.trustblast.yaml`) in the current directory, in a file named by
`--config PATH` (a global option, placed before the command), or in `$TRUSTBLAST_CONFIG`. Command-line flags
override the file. Keys are option names written with `-` or `_`; an unknown key is an error, so a typo cannot
silently turn off a setting.

```yaml
defaults:                 # applied to every command that has the option
  profile: audit-readonly
  min_confidence: 0.3
  severity: [critical, high]
  exclude_pattern: ["cloudtrail_*"]
  fail_on: high
  output_formats: [sarif]
  output_directory: reports
  context: ["aws:MultiFactorAuthPresent=false"]
analyze:                  # per-command overrides
  max_hops: 3
```

### `trustblast diff BASELINE CURRENT`

Compare two scan result JSON files. Works with both `analyze` (FindingSet) and `scan-account` (AccountScanResult) output. Both files must be the same scan type.

| Option | Default | Description |
|---|---|---|
| `BASELINE` | required | Path to older scan JSON |
| `CURRENT` | required | Path to newer scan JSON |
| `--output` | `terminal` | `terminal` (Rich) or `json` |
| `--output-file` | None | Write JSON diff to this path |
| `--min-severity` | None | Only flag new findings at or above `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` |
| `--fail-on-new` | false | Exit code 1 if any new findings exist |

### `trustblast watch [ARN]`

Continuously scan on a schedule and alert on new escalation paths. Saves each scan as a timestamped JSON and diffs against the previous. Press Ctrl+C to stop.

| Option | Default | Description |
|---|---|---|
| `ARN` | None (account-wide) | Role/user ARN to watch; omit for account-wide |
| `--interval` | `6h` | Scan interval: `30s`, `5m`, `2h`, `1d` |
| `--output-dir` | `./trustblast-scans` | Directory for timestamped scan JSON files |
| `--webhook` | None | Slack incoming webhook or generic HTTP endpoint |
| `--webhook-type` | `slack` | `slack` or `generic` (Teams, PagerDuty, OpsGenie, custom) |
| `--min-severity` | `HIGH` | Minimum severity to trigger alert |
| `--region`, `-r` | `us-east-1` | AWS region |
| `--profile`, `-p` | None | AWS CLI named profile |
| `--scp-file` | None | SCP JSON file for evaluation |

### `trustblast history`

| Subcommand | Description |
|---|---|
| `show [--limit 20] [--account ID] [--arn ARN]` | Show scan history, optionally filtered by account or ARN |
| `trend [ARN] [--days 30] [--account ID]` | Show blast radius trend over time for an identity or account |
| `compare [--weeks 4] [--arn ARN] [--account ID]` | Compare scan results week by week |

### `trustblast report generate SCAN_FILE`

| Option | Description |
|---|---|
| `--output` / `-o` | Output HTML file path |
| `--format` | Output format — currently `html` |
| `--open` | Open the report in the default browser after generation |
| `--anonymize` | Replace account IDs, ARNs, and role names with generic placeholders |

### `trustblast suppress`

| Subcommand | Description |
|---|---|
| `add FINDING_ID --reason TEXT [--expires DATE] [--by EMAIL]` | Suppress a finding permanently or until expiry |
| `list` | List all active suppressions |
| `remove FINDING_ID` | Remove a suppression |

### `trustblast patterns list`

Lists all 101 loaded escalation patterns with ID, name, severity, category, step count, and base confidence score.

---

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

## Confidence Model

### Levels

| Level | Score Range | Meaning |
|---|---|---|
| `HIGH` | >= 0.85 | All steps confirmed in policy documents. No blocking conditions or unresolved SCPs detected. Remediate immediately. |
| `MEDIUM` | 0.50–0.84 | Path confirmed in policies, but SCP or permission boundary data is unresolved. Treat as probable. |
| `LOW` | 0.20–0.49 | Path exists in policies but has material uncertainty (conditions, wildcard resource). Treat as a lead for manual investigation. |
| `THEORETICAL` | < 0.20 | Path requires multiple favorable assumptions. Cross-account unverified targets fall here. |

### Weakest-Link Calculation

Path confidence = `min(step_confidence for each step in path)`.

A 5-hop path of 0.95-confidence steps has path confidence 0.95. One step with an unresolved SCP drops the entire path to 0.7. The score reflects the weakest link — not an average that hides uncertainty.

### Confidence Reduction Factors

| Factor | Effect |
|---|---|
| SCP not evaluated (`--scp-file` not provided, auto-collection not available) | All findings capped at 0.7 |
| IAM conditions present on granting statement (except `iam:PassedToService`) | Step capped at 0.5 |
| `iam:PassRole` resource is a wildcard pattern (not `*`, not a specific admin ARN) | -0.1 from step confidence |
| Cross-account AssumeRole target not analyzed | Path capped at 0.3 |

### Condition Evaluation

trustblast evaluates IAM `Condition` blocks with a **three-valued evaluator** (`TRUE` / `FALSE` / `UNKNOWN`). It never guesses: anything it cannot model is `UNKNOWN`, never `FALSE`, so an evaluator limitation cannot hide a real path.

| Key group | Examples | Treatment |
|---|---|---|
| **Identity** (derived from the analysed principal) | `aws:PrincipalArn`, `aws:PrincipalAccount`, `aws:PrincipalType`, `aws:username` | Decided exactly |
| **Attacker-chosen** | `aws:RequestedRegion`, `aws:SecureTransport`, `aws:RequestTag/*`, `aws:TagKeys`, `iam:PassedToService` | The attacker picks the best value: an Allow is satisfiable, a Deny is avoidable |
| **User-supplied** | anything passed with `--context KEY=VALUE` | Decided exactly against your assumption |
| **Request time** | `aws:CurrentTime`, `aws:EpochTime`, `aws:TokenIssueTime` | Evaluated against the current time (an attack happening now). `TokenIssueTime` is "now" for roles and absent for a user's long-term key. Pin a time with `--context` for reproducible runs |
| **Undecidable** | `aws:SourceIp`, `aws:MultiFactorAuthPresent`, `aws:PrincipalTag/*`, `aws:PrincipalOrgID`, `sts:ExternalId` | `UNKNOWN`: finding kept, confidence capped at 0.5, key listed |

Where it is applied:

- **Allow statements:** provably unsatisfiable condition → the permission grants nothing (path removed). Undecidable → kept, only the *undecided* keys are listed.
- **Conditional Deny statements:** definitely applies → permission removed; avoidable (e.g. a region lock, a corporate-IP allow-list you are inside) → ignored; undecidable → `deny_if:<key>` and confidence capped.
- **Trust policies:** statement conditions are evaluated per statement (e.g. `aws:PrincipalAccount` mismatch removes the edge; `sts:ExternalId` is reported as `trust:sts:ExternalId`).
- **SCPs:** Deny conditions are evaluated for the analysed principal, so the common "deny unless the caller is the OrgAdmin role" pattern is decided instead of being treated as unknown.

Supported: `String*`, `Arn*`, `Numeric*`, `Date*`, `Bool`, `IpAddress`/`NotIpAddress` (IPv4 + IPv6), `Null`, the `IfExists` suffix, `ForAnyValue:` / `ForAllValues:`, and `${policy-variables}`. `BinaryEquals` and unparseable values are `UNKNOWN`.

Ask "what if" questions by assuming an attacker context:

```bash
# Attacker holds a long-term access key (no MFA), outside the corporate network:
trustblast analyze arn:aws:iam::123456789012:role/deploy-role \
  --context aws:MultiFactorAuthPresent=false \
  --context aws:SourceIp=198.51.100.7

# Attacker inside the corporate range, with MFA:
trustblast analyze arn:aws:iam::123456789012:role/deploy-role \
  --context aws:MultiFactorAuthPresent=true \
  --context aws:SourceIp=203.0.113.5
```

Use `KEY=<absent>` for a key that is not present in the request (long-term access keys carry no `aws:MultiFactorAuthPresent`). The assumed context is printed at the start of the run; record it alongside any output you share.

---

## Finding Schema

### `Finding`

| Field | Type | Description |
|---|---|---|
| `finding_id` | `str` | Deterministic SHA-256 of `(analyzed_arn, finding_type, [(step_number, action, target_arn)])`. Identical path on identical infrastructure = identical ID. |
| `finding_type` | enum | `direct_admin`, `privilege_escalation`, `cross_account_escalation` |
| `title` | `str` | One-line human summary |
| `path_length` | `int` | Number of attack steps |
| `attack_path` | `list[AttackStep]` | Ordered steps — each carries action, target ARN, exact policy evidence, step confidence |
| `narrative` | `str` | Attacker-perspective description of what is done and why it works |
| `confidence` | `ConfidenceAssessment` | Numeric score, level, evaluated/unevaluated layers |
| `assumptions` | `list[AssumptionRecord]` | What was not evaluated, with `impact_if_wrong` for each |
| `remediation` | `list[RemediationStep]` | Numbered steps with `breaks_functionality` flag |
| `pattern_id` | `str` | Which escalation pattern matched |
| `data_complete` | `bool` | `False` if any AWS API call for this finding's evidence returned AccessDenied |
| `missing_data` | `list[str]` | API operations that were denied and may leave this finding incomplete |
| `detected_at` | `str` | ISO-8601 UTC timestamp |

### `AttackStep`

| Field | Type | Description |
|---|---|---|
| `step_number` | `int` | 1-based position in the attack path |
| `action` | `str` | IAM action used at this hop (e.g. `iam:PassRole`) |
| `target_arn` | `str` | Resource the action is performed on |
| `grants_new_identity` | `bool` | True if this step moves execution context to a new IAM principal |
| `new_identity_arn` | `str or None` | ARN of the new principal if `grants_new_identity` is True |
| `policy_ref` | `PolicyStatementRef` | Exact pointer: policy ARN, version ID, statement array index, verbatim raw statement JSON |
| `requires_conditions` | `list[str]` | IAM condition keys present in the granting statement |
| `step_confidence` | `float` | 0.0–1.0 confidence for this specific step |
| `step_confidence_level` | `ConfidenceLevelEnum` | Derived from `step_confidence` — validated consistent at construction time |

### `PolicyStatementRef`

| Field | Type | Description |
|---|---|---|
| `policy_arn` | `str` | ARN of the managed policy, or `inline:<resource-arn>/<policy-name>` for inline policies |
| `policy_type` | `PolicyType` | `managed_aws`, `managed_customer`, `inline_role`, `inline_user`, `inline_group`, `permission_boundary` |
| `policy_version_id` | `str` | e.g. `v3` — the exact version analyzed; empty string for inline policies |
| `statement_index` | `int` | 0-based index in the `Statement` array |
| `effect` | `str` | `Allow` or `Deny` |
| `actions_matched` | `list[str]` | Specific actions from this statement that satisfy the step |
| `resources_matched` | `list[str]` | Resources matched |
| `conditions` | `dict` | Condition block from the statement verbatim |
| `evidence` | `EvidenceRecord` | Raw API response data with `source_api`, `retrieved_at`, `account_id` |

### `FindingSet` (top-level envelope)

| Field | Type | Description |
|---|---|---|
| `findings` | `list[Finding]` | All findings for this analysis run |
| `total_findings` | `int` | Count |
| `has_high_confidence` | `bool` | Any finding at HIGH or MEDIUM confidence |
| `scan_complete` | `bool` | `False` if any API call was denied during collection |
| `incomplete_apis` | `list[str]` | API operations that returned AccessDenied |
| `pattern_file_version` | `str` | Version of `builtin.yaml` used — enables reproducible CI diffs |
| `policy_layers_evaluated` | `list[PolicyType]` | Which IAM policy layers were evaluated |
| `analyzed_arn` | `str` | The IAM ARN that was analyzed |
| `account_id` | `str` | AWS account ID |
| `run_id` | `str` | UUID for this run |
| `scan_started_at` | `str` | ISO-8601 UTC |
| `scan_completed_at` | `str` | ISO-8601 UTC |
| `blast_radius_score` | `float` | 1.0–10.0 aggregate score for this identity |
| `blast_radius_level` | `str` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, or `MINIMAL` |
| `blast_radius_factors` | `list[dict]` | Score components that contributed to the final score |
| `suppressed_findings_count` | `int` | Number of findings hidden by active suppressions |
| `scp_collection_notes` | `str or None` | Notes on SCP auto-collection result (success, partial, or fallback) |
| `identity_metadata` | `dict` | Identity panel data: node type, credential state, boundary info |

---

## What It Analyzes

| Layer | Collected | Evaluated |
|---|---|---|
| Inline policies (identity) | All inline policy documents | Full Allow + Deny |
| Managed policies (AWS + customer) | Default active version of each attached policy | Full Allow + Deny |
| Group memberships | All group inline and managed policies (users only) | Full Allow + Deny |
| Permission boundary | Boundary policy document fetched and applied | Filters effective permissions |
| Trust policy | Role trust document | Validates AssumeRole edges; conditions evaluated. A same-account principal named by explicit ARN needs no `sts:AssumeRole` in its own policies |
| AssumeRole chains | Roles reachable via `sts:AssumeRole`, up to `--max-hops` | Recursive collection |
| Service Control Policies (SCPs) | Auto-collected from Organizations API when permissions allow | SCP-blocked paths eliminated; use `--scp-file` for manual; confidence capped at 0.7 without SCP data |
| Resource-based policies | Collected by default for `scan-account`; opt-in for `analyze` with `--resource-policies` | Flagged as assumption when not collected |
| Session policies | Not collected | Flagged as assumption |
| Cross-account targets | Detected, not analyzed | Flagged at confidence 0.3 |

---

## Required AWS Permissions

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

## Architecture

```
trustblast/
├── pyproject.toml
├── benchmarks/
│   └── iam_vulnerable/         # offline IAM-Vulnerable benchmark harness, labels, results
├── docs/
│   ├── confidence_calibration.md
│   └── benchmarks/iam-vulnerable.md
├── scripts/
│   ├── benchmark_enterprise.py
│   ├── gen_pattern_docs.py     # regenerates the pattern tables in this README
│   └── validate_iam_vulnerable.py   # pointer to the benchmark harness
└── src/
    └── trustblast/
        ├── data/
        │   └── builtin.yaml    # 101 escalation patterns — YAML data, not code
        ├── conditions.py       # three-valued IAM condition evaluator
        ├── domain.py           # shared enums: ConfidenceLevelEnum, PolicyType,
        │                       #   NodeType, EdgeType, FindingType, AssumptionCategory
        ├── findings.py         # frozen Pydantic v2 output contract: Finding,
        │                       #   AttackStep, PolicyStatementRef, EvidenceRecord,
        │                       #   ConfidenceAssessment, AssumptionRecord,
        │                       #   RemediationStep, FindingSet
        ├── graph.py            # in-memory adjacency-list IdentityGraph with
        │                       #   ADMIN_TERMINAL synthetic node; BFS path-finding
        ├── patterns.py         # YAML loader, EscalationPattern, PatternMatcher
        ├── pathfinder.py       # AdminAccessChecker + PathFinder (BFS,
        │                       #   weakest-link confidence, path-local cycle guard)
        ├── collector.py        # read-only boto3 boundary — only module that
        │                       #   calls AWS APIs
        ├── analyzer.py         # orchestrates collector → graph → pathfinder
        │                       #   → FindingSet; AccountScanResult
        ├── snapshot.py         # save/load IdentityGraph for offline replay
        ├── audit.py            # structured API call log for compliance
        ├── scoring.py          # blast radius score computation
        ├── suppressions.py     # per-finding suppression store + YAML suppression rules
        ├── awsauth.py          # boto3 session factory: --profile plus optional --role/MFA
        ├── config.py           # trustblast.yaml option defaults
        ├── export.py           # severity/filters, SARIF, CSV, --fail-on threshold
        ├── diff.py             # finding diff engine for trustblast diff
        ├── watch.py            # continuous scan loop and alerting
        ├── history.py          # local SQLite history tracking
        ├── alerts.py           # Slack / generic webhook alerting
        ├── org_collector.py    # SCP collection from AWS Organizations
        ├── resource_collector.py / resource_policy_collector.py
        │                       #   resource-based policy collection (Lambda, S3, SQS, SNS, KMS)
        ├── scp.py              # SCP evaluation and path elimination
        ├── report.py           # HTML report generation with anonymization
        └── cli.py              # Click CLI entry point
```

### Key Design Decisions

| ID | Decision | Rationale |
|---|---|---|
| D1 | Weakest-link confidence | `min(step_confidences)`. A chain is bounded by its least-certain link. Averaging hides uncertainty in multi-hop paths. |
| D2 | Deterministic `finding_id` | SHA-256 of path structure. Same infrastructure = same IDs across runs, branches, and team members. CI diffs work. |
| D3 | Synthetic `ADMIN_TERMINAL` node | Decouples admin-detection from graph traversal. Defining "admin" only touches `AdminAccessChecker` — not the BFS logic. |
| D4 | Patterns are YAML data | Security researchers contribute without writing Python. Patterns are auditable without reading code. `pattern_file_version` is recorded in every `FindingSet`. |
| D5 | PassRole + compute = one composite edge | The target compute resource does not exist yet — no phantom nodes in the graph. The pattern covers the full lifecycle in one match. |
| D6 | `ConfidenceLevelEnum` derived from score | `model_validator` enforces consistency at construction. `level=HIGH, score=0.3` raises a runtime error — no silent inconsistencies. |
| D7 | Path-local `frozenset` for cycle detection | Global visited set suppresses valid paths through different predecessors. Path-local tracking prevents infinite loops while preserving all valid paths. |
| D8 | Inline policy naming convention | `inline:<resource-arn>/<policy-name>` distinguishes inline from managed in evidence refs without a separate type flag. |
| D9 | `iam:PassedToService` eliminates patterns | Deterministic constraint — not a probability. A condition that excludes a service removes the finding entirely, not reduces confidence. |
| D10 | Explicit Deny evaluated before pattern matching | IAM standard: explicit Deny overrides Allow regardless of policy attachment order. Applied across all inline and managed policies before pattern matching runs. |

---

## CI/CD Integration

### GitHub Actions

Full workflow with S3 baseline, diff gate, and branch-conditional baseline update:

```yaml
# .github/workflows/iam-blast-radius.yml
name: IAM Blast Radius Gate

on:
  pull_request:
    paths:
      - 'iam/**'
      - 'terraform/**'
      - 'cloudformation/**'
  push:
    branches: [main]

jobs:
  blast-radius-check:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read

    steps:
      - uses: actions/checkout@v4

      - name: Configure AWS credentials
        uses: aws-actions/configure-aws-credentials@v4
        with:
          role-to-assume: ${{ vars.TRUSTBLAST_READONLY_ROLE_ARN }}
          aws-region: us-east-1

      - name: Install trustblast
        run: pip install trustblast

      - name: Analyze deploy role
        run: |
          trustblast analyze "${{ vars.DEPLOY_ROLE_ARN }}" \
            --output json \
            --output-file current-findings.json \
            --min-confidence 0.3

      - name: Download baseline (PR only)
        if: github.event_name == 'pull_request'
        run: |
          aws s3 cp s3://${{ vars.TRUSTBLAST_BUCKET }}/baseline/findings.json \
            baseline-findings.json || echo '{"findings":[]}' > baseline-findings.json

      - name: Gate on new findings (PR only)
        if: github.event_name == 'pull_request'
        run: |
          trustblast diff baseline-findings.json current-findings.json \
            --fail-on-new \
            --min-severity HIGH

      - name: Update baseline (merge to main only)
        if: github.event_name == 'push' && github.ref == 'refs/heads/main'
        run: |
          aws s3 cp current-findings.json \
            s3://${{ vars.TRUSTBLAST_BUCKET }}/baseline/findings.json
          echo "Baseline updated."
```

### Terraform Post-Deploy Gate

trustblast analyzes the deployed role, not the plan. Run after `terraform apply` in staging:

```bash
trustblast analyze "$(terraform output -raw deploy_role_arn)" \
  --output json \
  --output-file staging-findings.json \
  --min-confidence 0.3

python3 -c "
import json, sys
fs = json.load(open('staging-findings.json'))
critical = [f for f in fs['findings'] if f['confidence']['level'] in ('HIGH', 'CRITICAL')]
if critical:
    print(f'Blocking: {len(critical)} HIGH/CRITICAL escalation path(s)')
    for f in critical:
        print(f'  [{f[\"confidence\"][\"level\"]}] {f[\"title\"]}')
    sys.exit(1)
print('PASS: No high-confidence escalation paths found')
"
```

---

## Adding Custom Patterns

The 101 built-in patterns live in `src/trustblast/data/builtin.yaml`. To add your own, put them in a separate YAML
file (same format) and load it at run time. No code and no fork:

```bash
trustblast scan-account --custom-patterns ./patterns/            # a directory of .yaml/.yml files
trustblast analyze ARN --custom-patterns acme.yaml --custom-patterns more.yaml
trustblast patterns list --custom-patterns ./patterns/           # see them next to the built-ins
```

`--custom-patterns` (or `custom_patterns` in the [config file](#configuration-file)) works on `analyze`,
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

## Accuracy and Ground Truth

### Detection Rate

Validated against canonical privilege escalation scenarios derived from the [IAM-Vulnerable](https://github.com/BishopFox/iam-vulnerable) project:

| Scenario | Expected Pattern | Detected |
|---|---|---|
| PassRole to Lambda | `passrole_lambda` | Yes |
| CreatePolicyVersion (set as default) | `create_policy_version` | Yes |
| AttachRolePolicy | `attach_policy` | Yes |
| PutRolePolicy | `put_role_inline_policy` | Yes |
| AssumeRole chain (trust allows) | `attach_policy` via chain | Yes |
| AssumeRole chain (trust blocks) | none (no finding generated) | Yes |
| PassRole scoped to non-admin role | none (no finding generated) | Yes |
| PassRole with wildcard resource pattern | `passrole_lambda` at reduced confidence | Yes |
| PassRole scoped to `lambda.amazonaws.com` — tested against `passrole_ec2` | none (eliminated by `PassedToService`) | Yes |
| Explicit Deny overrides Allow: iam:AttachRolePolicy | `attach_policy` not generated | Yes |
| Explicit Deny via wildcard: Deny iam:* | no IAM patterns generated | Yes |

**11/11 documented scenarios pass in the test suite** (synthetic fixtures modelled on IAM-Vulnerable).

**Benchmark against IAM-Vulnerable** (moto-based, self-labelled, pinned commit): recall rose from 71.2% to 100% of
72 vulnerable identities, with 0 false positives on 11 safe ones, after fixes made on the same data. This is a
development-set result, not a real-world detection rate. Method, labels and caveats:
[docs/benchmarks/iam-vulnerable.md](docs/benchmarks/iam-vulnerable.md).

```bash
python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable
```

### False Positive Controls

- **Deny evaluation** eliminates patterns where a Deny in any collected policy overrides the required Allow.
- **Trust policy validation** prevents AssumeRole edges for principals not explicitly allowed in the target role's trust policy.
- **`iam:PassedToService` elimination** removes PassRole patterns that cannot fire given the service constraint on the PassRole grant.
- **Permission boundary filtering** removes effective permissions blocked by an attached boundary.
- **`data_complete: false`** flags findings where policy data could not be fully retrieved — surfaced transparently rather than silently omitted.

---

## Known Limitations

| Limitation | Impact | Workaround |
|---|---|---|
| SCP auto-collection requires org permissions | Without org permissions, findings capped at MEDIUM (0.7) | Use `--scp-file` with manually exported SCPs; use `--no-auto-scp` to suppress the auto-collection attempt |
| Cross-account analysis | Cross-account `sts:AssumeRole` targets detected but not analyzed; confidence capped at 0.3 | Run trustblast separately in each account; multi-account org-wide support planned |
| Conditional `Deny` (MFA, source IP, region lock) | Evaluated where the keys are known. If a Deny's condition is undecidable the permission is kept, the finding shows `deny_if:<key>` and confidence is capped at 0.5 | Supply `--context`; review the listed condition keys |
| Session policies | Not evaluated | Flagged as `CONDITION_NOT_EVALUATED` assumption on affected findings |
| Condition evaluation | Identity, attacker-chosen and `--context` keys are decided; runtime keys (`aws:SourceIp`, MFA, `PrincipalTag`, `PrincipalOrgID`, `sts:ExternalId`) stay `UNKNOWN` unless supplied. IAM principal tags are not collected yet. | Supply `--context`; review the listed condition keys on each finding |
| Single account per run | No org-wide sweep in one command | Run per account via a wrapper script or CI matrix job |
| Confidence not empirically calibrated | Base confidence values set from threat-model reasoning, not controlled experiments | See `docs/confidence_calibration.md`; treat LOW/THEORETICAL as investigation leads |
| No CloudTrail integration | Does not show what an identity has done historically | Use CloudTrail Insights or Athena queries for historical analysis; trustblast covers what is possible, not what occurred |
| Service coverage not exhaustive | Novel techniques for newer AWS services not yet modeled | Use `--patterns list` to see current coverage; add custom patterns via `src/trustblast/data/builtin.yaml` |

---

## Finding Suppression

Suppress known-accepted-risk findings so they do not appear in future scans.

Suppressions are stored in `~/.trustblast/suppressions.json` (global) or `.trustblast-suppressions.json` in the current directory (project-local, takes precedence when present).

```bash
# Suppress a finding by ID
trustblast suppress add abc123def456789... \
  --reason "AWSServiceRoleForSSO — AWS-managed, cannot modify" \
  --by "security-engineer@example.com" \
  --expires 2026-12-31

# Suppress without expiry (permanent)
trustblast suppress add abc123def456789... \
  --reason "Accepted risk — isolated test account"

# List all active suppressions
trustblast suppress list

# Remove a suppression
trustblast suppress remove abc123def456789...

# Show suppressed findings in output (hidden by default)
trustblast analyze arn:aws:iam::123456789012:role/example-role --show-suppressed
trustblast scan-account --show-suppressed
```

When suppressions are active, the Summary panel reflects them:

```
Blast Radius:   6.5 / 10  HIGH
Total findings: 8  (3 suppressed — use --show-suppressed)
```

**Suppression file format:**

```json
{
  "version": "1",
  "suppressions": [
    {
      "finding_id": "abc123...",
      "reason": "Accepted risk — AWS-managed service role",
      "suppressed_by": "security-engineer@example.com",
      "suppressed_at": "2026-06-08T09:00:00Z",
      "expires_at": "2026-12-31T00:00:00Z"
    }
  ]
}
```

Best practices:
- Set expiry dates. Suppressions without expiry become stale.
- Use `--by` to record who accepted the risk — required for audit evidence.
- Review and re-evaluate all suppressions quarterly.
- Commit `.trustblast-suppressions.json` to your repo so the team shares accepted-risk decisions.

---

## Development

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run full test suite (453 tests, no live AWS required; the IAM-Vulnerable benchmark test is skipped by default)
pytest

# Run with coverage report
pytest --cov=src/trustblast --cov-report=html

# Lint
ruff check src/ tests/

# Type check
mypy src/

# Benchmark against enterprise-scale fixture data
python scripts/benchmark_enterprise.py --fixtures

# IAM-Vulnerable benchmark (offline, mocked AWS)
python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable

# ...or read-only against an account where IAM-Vulnerable is already deployed
python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable --live-profile readonly

# Regenerate the pattern tables in this README
python scripts/gen_pattern_docs.py
```

### Test Coverage

| File | Tests | Coverage Focus |
|---|---|---|
| `test_account_scan.py` | 5 | AccountScanResult, multi-identity scan, top-N ranking |
| `test_alerts.py` | 5 | Slack/generic webhook payloads, HTTP success/failure |
| `test_analyzer.py` | 8 | End-to-end: collector → graph → findings |
| `test_benchmark_fixes.py` | 8 | Regressions for gaps found by the IAM-Vulnerable benchmark |
| `test_benchmark_iam_vulnerable.py` | 1 | Full benchmark floors (skipped unless `IAM_VULNERABLE_DIR` is set) |
| `test_benchmark_tfparse.py` | 3 | Benchmark HCL-subset parser |
| `test_cli_batch3.py` | 26 | Custom pattern files (validation, no shadowing built-ins), ATT&CK ids, short flags |
| `test_cli_batch2.py` | 20 | Role assumption, parallel scans (identical to sequential), YAML suppression rules |
| `test_cli_reporting.py` | 17 | `--severity`/`--pattern` filters, `--fail-on` exit code, SARIF/CSV/JSON output, config file |
| `test_collector.py` | 10 | boto3 boundary, pagination, permission boundaries, denied APIs |
| `test_condition_evaluation.py` | 9 | `iam:PassedToService` elimination, wildcard compatibility |
| `test_condition_integration.py` | 25 | Conditions applied to Allow, Deny, trust policies and SCPs end to end |
| `test_conditional_deny.py` | 10 | Conditional Deny kept, annotated `deny_if:<key>`, confidence handling |
| `test_conditions.py` | 49 | Three-valued condition evaluator: operators, IfExists, set operators, free keys, `--context` |
| `test_deny_evaluation.py` | 10 | Explicit Deny overrides Allow, wildcard Deny, multi-policy evaluation |
| `test_diff.py` | 10 | Diff engine: new/remediated findings, score changes |
| `test_findings.py` | 36 | Finding schema invariants, deterministic ID, validators |
| `test_graph.py` | 18 | Graph construction, BFS, cycle detection, serialization |
| `test_ground_truth.py` | 29 | IAM-Vulnerable-style scenarios and trust-policy unit tests (synthetic fixtures) |
| `test_history.py` | 9 | SQLite history: store/retrieve, trend, compare |
| `test_live_scan_fixes.py` | 6 | Regressions for bugs found by scanning a real account (pathed ARNs, severity, evidence) |
| `test_negative_cases.py` | 8 | Zero-finding roles: read-only access, incomplete patterns, boundary blocks |
| `test_not_action.py` | 22 | `NotAction`/`NotResource` in Allow, Deny and SCPs |
| `test_pathfinder.py` | 13 | Direct admin, single/multi-hop, cycle prevention, confidence pruning |
| `test_patterns.py` | 27 | YAML loading, pattern matching, wildcards, PassedToService, new-pattern regressions |
| `test_permission_summary.py` | 10 | Effective permissions panel, writable markers, near-miss patterns |
| `test_report.py` | 5 | HTML report generation, anonymization |
| `test_resource_collector.py` | 7 | Resource-based policy collection and parsing |
| `test_scoring.py` | 8 | Blast radius score computation, risk thresholds |
| `test_scp.py` | 8 | SCP evaluation, path elimination, confidence restoration |
| `test_service_role.py` | 9 | Service role detection, trust policy analysis |
| `test_suppressions.py` | 8 | Add/remove/expire suppressions, filtering |
| `test_user_credentials.py` | 9 | User identity panel: access keys, MFA, console access |
| `test_watch.py` | 5 | Interval parsing |
| **Total** | **453** | |

---

## License

Apache 2.0 — see [LICENSE](LICENSE) for details.

Copyright 2026 [Santhana Bharathi](https://in.linkedin.com/in/santhanabharathi11)
