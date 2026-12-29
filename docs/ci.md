# CI/CD integration

## The TrustBlast GitHub Action

The repository is itself a composite action: it scans, uploads SARIF to code scanning and fails the job on a
severity threshold.

```yaml
permissions:
  id-token: write
  contents: read
  security-events: write
steps:
  - uses: aws-actions/configure-aws-credentials@v6
    with:
      role-to-assume: ${{ vars.AUDIT_ROLE_ARN }}
      aws-region: us-east-1
  - uses: santhanabharathi-r/TrustBlast@main
    with:
      fail-on: high
```

Inputs, outputs and more examples are in [docs/github-action.md](github-action.md).

## GitHub Actions (manual workflow)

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

## Terraform Post-Deploy Gate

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
