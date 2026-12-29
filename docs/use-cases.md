# Use cases

## UC1: Incident Response — "We had a breach, what could they have done?"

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

## UC2: Security Audit — "Which identities are highest risk?"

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

## UC3: CI/CD Gate — "Does this PR increase blast radius?"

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

## UC4: Least Privilege Review — "What can this service account actually do?"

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

## UC5: Red Team Scope — "Shortest path to admin from this foothold?"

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

## UC6: SCP-Filtered Analysis — "Which findings survive our org controls?"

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

## UC7: Supply Chain Assessment — "Which roles can push malicious code/images?"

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

## UC8: Defense Evasion — "Which roles can disable our security controls?"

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

## UC9: Weekly Drift Detection — "Alert me when blast radius increases"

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
