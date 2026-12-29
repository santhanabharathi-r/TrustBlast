# GitHub Action

The repository root is a composite action. It installs trustblast from the same ref you pin, runs a scan,
uploads the results to GitHub code scanning as SARIF and fails the job on a severity threshold. It is read-only: it
only makes read-only AWS API calls.

## Minimal workflow

```yaml
name: iam-attack-paths
on:
  schedule:
    - cron: "0 5 * * 1"
  workflow_dispatch:

permissions:
  id-token: write          # OIDC to AWS
  contents: read
  security-events: write   # upload SARIF to code scanning

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: aws-actions/configure-aws-credentials@v6
        with:
          role-to-assume: ${{ vars.AUDIT_ROLE_ARN }}
          aws-region: us-east-1

      - uses: santhanabharathi-r/TrustBlast@main
        with:
          fail-on: high
```

Pin `@main` to a release tag or a commit SHA for anything you rely on.

## Scan another account through a role

Use the credentials in the environment to reach a role in the target account:

```yaml
      - uses: santhanabharathi-r/TrustBlast@main
        with:
          role-to-assume: arn:aws:iam::222222222222:role/TrustBlastAudit
          external-id: ${{ secrets.AUDIT_EXTERNAL_ID }}
          severity: critical,high
          fail-on: critical
          sarif-category: trustblast-prod
```

## Inputs

| Input | Default | Description |
|---|---|---|
| `command` | `scan-account` | `scan-account` (every role and user) or `analyze` (one identity, needs `arn`) |
| `arn` | | Role or user ARN for `analyze` |
| `profile` | | AWS CLI profile; empty uses the credentials already in the environment |
| `region` | `us-east-1` | AWS region for API calls, and the Security Hub region in `json-asff` output |
| `role-to-assume` | | Role to assume for the scan (`--role`) |
| `external-id` | | External ID for `role-to-assume` |
| `severity` | | Only report these severities, comma separated |
| `fail-on` | | Fail the job at or above this severity (exit code 3). Empty never fails on findings |
| `min-confidence` | | Minimum path confidence (0.0-1.0) |
| `custom-patterns` | | Custom pattern file or directory |
| `suppressions-file` | | YAML suppression rules |
| `config` | | `trustblast.yaml` config file |
| `output-formats` | | Extra formats, comma separated: `json`, `csv`, `json-ocsf`, `json-asff` |
| `output-directory` | `trustblast-results` | Where result files are written |
| `upload-sarif` | `true` | Upload SARIF to code scanning |
| `sarif-category` | `trustblast` | SARIF category; use one per account when scanning several |
| `upload-artifact` | `false` | Also keep the result files as a workflow artifact |
| `python-version` | `3.12` | Python used to run trustblast (3.11 or newer) |
| `extra-args` | | Extra arguments passed to trustblast unchanged |

## Outputs

| Output | Description |
|---|---|
| `exit-code` | `0` ok, `1` run failed, `2` bad usage, `3` findings met `fail-on` |
| `results-directory` | Directory with the result files |
| `sarif-file` | Path of the SARIF file, empty if none was written |

The SARIF upload runs even when `fail-on` fails the job, so findings appear in the Security tab either way. The
job still fails afterwards with the scan's exit code.

## What shows up in code scanning

GitHub displays a code scanning result only if it points at a file and line. IAM identities have no source file,
so each result is placed at a synthetic path per identity, for example `aws/123456789012/iam/role/Dev` line 1.
The real identity ARN is in the result's logical location and in the message. Alerts are grouped by identity, and
the finding ID is used as the fingerprint so the same finding stays one alert across runs.

Code scanning needs GitHub Advanced Security on private repositories. Without it, set `upload-sarif: "false"` and
keep the files with `upload-artifact: "true"`.

## Security Hub and OCSF

```yaml
      - uses: santhanabharathi-r/TrustBlast@main
        with:
          output-formats: json-asff,json-ocsf
          upload-artifact: "true"
```

`json-asff` produces an array that `aws securityhub batch-import-findings --findings file://...` accepts
(at most 100 findings per call), `json-ocsf` an array of OCSF Detection Findings.
