# TrustBlast

**Find the paths from a compromised AWS identity to administrator access, before an attacker does.**

[![CI](https://github.com/santhanabharathi-r/TrustBlast/actions/workflows/ci.yml/badge.svg)](https://github.com/santhanabharathi-r/TrustBlast/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue.svg)](https://www.python.org/downloads/)
[![Read-only AWS calls](https://img.shields.io/badge/AWS%20calls-read--only-green.svg)](docs/permissions.md)

TrustBlast reads the IAM configuration of an AWS account, builds a graph of who can do what and who can become whom,
and reports every route from a given role or user to administrative access: `iam:PassRole` into a Lambda function,
a writable policy version, a trust policy that lets another role in, and dozens of other techniques. Each finding names the
exact policy statements involved, states how confident the tool is and why, and explains the fix.

It is a command-line tool. It runs on your machine, makes only read-only AWS calls, and sends nothing anywhere.

```text
$ trustblast analyze arn:aws:iam::123456789012:role/ci-deploy

╭──────────────────────────────── Summary ─────────────────────────────────╮
│ Blast Radius:   3.5 / 10  ████░░░░░░  LOW                                │
│ Total findings: 1                                                        │
╰──────────────────────────────────────────────────────────────────────────╯
╭─ Finding 1: ci-deploy → AdministratorAccess via 1-hop path (passrole_lambda) ─╮
│ Type: privilege_escalation                                               │
│ Confidence: MEDIUM (score=0.70)                                          │
│ What an attacker does:                                                   │
│   An attacker with access to ci-deploy can call iam:PassRole to assign   │
│   an admin execution role to a new Lambda function, then invoke it ...   │
│ Attack Path:                                                             │
│   Step 1: iam:PassRole → ADMIN_TERMINAL (conf=0.70)                      │
│ Assumptions:                                                             │
│   • AWS Organizations SCP data was not collected or evaluated.           │
│   • Permission boundaries were not evaluated for this identity.          │
│ Remediation:                                                             │
│   1. Restrict iam:PassRole to specific execution role ARNs. ...          │
╰──────────────────────────────────────────────────────────────────────────╯
```

(Output shortened. The example role is a fixture in a mocked account.)

## Contents

- [Features](#features)
- [Install](#install)
- [Quick start](#quick-start)
- [Commands](#commands)
- [Output formats and exit codes](#output-formats-and-exit-codes)
- [Use it in CI](#use-it-in-ci)
- [How findings are decided](#how-findings-are-decided)
- [Accuracy and limits](#accuracy-and-limits)
- [Privacy and permissions](#privacy-and-permissions)
- [Documentation](#documentation)
- [Contributing](#contributing)
- [Security](#security)
- [License](#license)

## Features

**Analysis**
- 101 escalation patterns across IAM, compute, data, AI/ML, supply chain and defense evasion, kept as YAML so new
  techniques need no code. 65 carry MITRE ATT&CK technique ids.
- Explicit `Deny`, `NotAction`/`NotResource`, permission boundaries, trust policies, service control policies and
  resource-based policies are all evaluated.
- IAM conditions are evaluated with three outcomes (true, false, unknown), and the findings list exactly which keys
  stayed unknown. `--context` answers "what if the attacker has MFA, or is on the corporate network?".
- Multi-hop paths through role chains, with confidence that is the weakest link of the path.
- Every finding cites the verbatim policy statement it relies on. Finding ids are deterministic SHA-256 hashes, so the
  same configuration gives the same ids across runs, branches and people.

**Workflow**
- `analyze` one identity, `scan-account` a whole account, `scan-org` every account of an AWS Organization.
- `diff` two scans, `watch` on a schedule with Slack or webhook alerts, `history` for trends over time.
- Offline replay from a saved snapshot, so you can re-analyze an incident without touching AWS again.
- Suppression rules with a required reason, owner and expiry, designed to be committed and reviewed.
- Custom patterns, config file, role assumption with external ID and MFA, parallel collection.

**Integrations**
- SARIF for GitHub code scanning, ASFF for AWS Security Hub, OCSF for Amazon Security Lake and other OCSF tools,
  CSV, JSON, and a standalone HTML report with an anonymize option.
- A GitHub Action that scans, uploads SARIF and fails the job on a severity threshold.

## Install

TrustBlast is not on PyPI yet. Install from source (Python 3.11 or newer):

```bash
git clone https://github.com/santhanabharathi-r/TrustBlast
cd TrustBlast
pip install .
trustblast --version
```

Or with Docker:

```bash
docker build -f docker/Dockerfile -t trustblast .
docker run --rm -v ~/.aws:/home/trustblast/.aws:ro -e AWS_PROFILE=audit trustblast scan-account
```

For development, `pip install -e ".[dev]"` and run `pytest`. No live AWS account is needed for the tests.

## Quick start

TrustBlast uses the standard AWS credential chain (environment, `--profile`, SSO, instance role). The credentials
need read access to IAM; see [required permissions](docs/permissions.md).

```bash
# One identity (a role or user ARN); with no ARN it uses the caller's own identity
trustblast analyze arn:aws:iam::123456789012:role/deploy-role --profile audit

# Every identity in the account, highest risk first
trustblast scan-account --profile audit

# Every account in the organization, entering each through a role
trustblast scan-org --profile mgmt-readonly --member-role AuditRole

# "What changed since last week?"
trustblast scan-account -o json --output-file today.json
trustblast diff last-week.json today.json --fail-on-new

# A report you can hand to someone else
trustblast report generate today.json --anonymize --output report.html
```

## Commands

| Command | What it does |
|---|---|
| `analyze [ARN]` | Attack paths from one role or user to admin, with findings, confidence and remediation |
| `scan-account` | Analyze every identity in the account and rank them by blast radius |
| `scan-org` | Scan every account of an AWS Organization by assuming a role in each |
| `diff BASELINE CURRENT` | New and fixed findings between two scans; `--fail-on-new` for CI |
| `watch [ARN]` | Scan on an interval and send a Slack or generic webhook when new findings appear |
| `history` | Stored scans, score trends and week-over-week comparison |
| `report generate FILE` | HTML report from a scan file, optionally anonymized |
| `suppress` | Accept a finding with a reason and optional expiry |
| `patterns list` | The built-in and custom patterns with severity and ATT&CK ids |

Every option is documented in the [CLI reference](docs/cli.md). Common ones across `analyze`, `scan-account` and
`scan-org`:

| Option | Purpose |
|---|---|
| `-p/--profile`, `-r/--region` | AWS profile and region |
| `--role ROLE_ARN`, `--external-id`, `--mfa-serial` | Assume a role first (`scan-org` uses `--member-role`) |
| `-M/--output-formats` | Also write `json`, `sarif`, `csv`, `json-asff` or `json-ocsf` files |
| `--severity`, `--pattern`, `--exclude-pattern`, `--category` | Filter what is reported |
| `--fail-on SEVERITY` | Exit 3 if a reported finding is at or above that severity |
| `--scp-file`, `--context KEY=VALUE`, `--custom-patterns PATH` | Extra inputs to the analysis (`scan-org` reads SCPs from Organizations instead of `--scp-file`) |
| `--save-snapshot`, `--from-snapshot` | Save the collected graph, replay it offline (`analyze`) |
| `--workers N` | Parallel collection (default 6) |

Defaults can live in a `trustblast.yaml` file; command-line flags override it.

## Output formats and exit codes

| Format | Flag | Use |
|---|---|---|
| Terminal | default | Reading |
| JSON | `-o json`, `-M json` | Scripts, `diff`, `report`, history |
| SARIF 2.1.0 | `-M sarif` | GitHub code scanning |
| ASFF | `-M json-asff` | AWS Security Hub `BatchImportFindings` |
| OCSF 1.3.0 | `-M json-ocsf` | Amazon Security Lake and other OCSF tools |
| CSV | `-M csv` | Spreadsheets, ticket imports |
| HTML | `report generate` | Sharing; `--anonymize` masks account ids and names |

| Exit code | Meaning |
|---|---|
| 0 | Success |
| 1 | The run failed (including an identity that does not exist, or `scan-org` accounts that could not be scanned) |
| 2 | Bad usage, such as a malformed ARN or an invalid option |
| 3 | A reported finding met `--fail-on` |

A scan that cannot see the identity or account you asked about fails. It never reports a clean result.

## Use it in CI

The repository is a GitHub Action. It scans, uploads SARIF to code scanning and fails the job on a severity
threshold:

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
  - uses: santhanabharathi-r/TrustBlast@main    # pin a tag or commit SHA for anything you rely on
    with:
      fail-on: high
```

More in the [GitHub Action guide](docs/github-action.md) and [CI patterns](docs/ci.md), including diffing a pull
request against the main branch and gating Terraform deployments.

## How findings are decided

1. **Collect.** IAM users, roles, groups, policies, permission boundaries and trust policies are read with
   read-only calls, plus SCPs and resource policies where the credentials allow it. APIs that return access denied
   are recorded, and the result is marked incomplete rather than silently thinner.
2. **Build a graph.** Identities are nodes. Permissions that match an escalation pattern become edges to an admin
   terminal; `sts:AssumeRole` edges are added only when the target's trust policy admits the source.
3. **Evaluate.** Denies, boundaries, SCPs and conditions remove or downgrade edges. Conditions that depend on runtime
   facts stay unknown and are listed.
4. **Search.** Paths to admin are found up to `--max-hops`. Confidence is the weakest step, reduced for each
   assumption (for example "SCPs not evaluated").
5. **Report.** Each finding carries the path, the policy statements, the assumptions, an attacker narrative and
   remediation steps.

Details, the confidence model and the finding schema are in [How it works](docs/how-it-works.md). The pattern
library, with severities and ATT&CK ids, is in [Escalation patterns](docs/patterns.md).

## Accuracy and limits

On an offline benchmark built from the public [IAM-Vulnerable](https://github.com/BishopFox/iam-vulnerable)
corpus, the tool found 72 of 72 vulnerable identities and raised no finding on 11 safe ones. Treat that as a
development-set result, not a field detection rate: the patterns were extended using the same corpus, and the labels
are ours. Method and caveats are in [docs/benchmarks/iam-vulnerable.md](docs/benchmarks/iam-vulnerable.md).

What to keep in mind when reading results:

- Findings show what the configuration permits. They do not prove an attacker can succeed: session policies, some
  runtime condition keys and IAM principal tags are not evaluated, and each finding lists its assumptions.
- A path through a role your credentials cannot read is invisible. Check the incomplete-data warning.
- The full list of known gaps is in [How it works](docs/how-it-works.md#known-limitations).
- Confidence scores are heuristics. How they are built and calibrated is in
  [docs/confidence_calibration.md](docs/confidence_calibration.md).

Treat results as input to a review, especially before acting on a production change.

## Privacy and permissions

- Everything runs locally. No telemetry, no callbacks. Output files and the local history database
  (`~/.trustblast/history.db`) stay on your machine.
- Only read-only AWS calls are made. The full IAM policy is in [docs/permissions.md](docs/permissions.md).
- Scan output contains account ids, ARNs and policy details. Do not commit it. Use `report generate --anonymize`
  before sharing a report.

## Documentation

| Document | Contents |
|---|---|
| [CLI reference](docs/cli.md) | Every command and option, config file, role assumption, suppression files |
| [Use cases](docs/use-cases.md) | Incident response, audits, CI gates, red team scoping, drift detection |
| [Understanding the output](docs/output.md) | Reading the panels, score, and a sample report |
| [Escalation patterns](docs/patterns.md) | Pattern catalogue, service coverage, writing custom patterns |
| [How it works](docs/how-it-works.md) | Confidence model, conditions, finding schema, architecture, limitations |
| [Required permissions](docs/permissions.md) | The read-only IAM policy |
| [CI/CD integration](docs/ci.md), [GitHub Action](docs/github-action.md) | Pipelines and code scanning |
| [Finding suppression](docs/suppression.md) | Accepting risk with a reason and expiry |
| [Benchmark](docs/benchmarks/iam-vulnerable.md) | Method and results against IAM-Vulnerable |
| [Development](docs/development.md) | Layout, tests, benchmarks |
| [Changelog](CHANGELOG.md) | Release notes |

## Contributing

Contributions are welcome, and new escalation patterns are the most useful kind. A pattern needs a public source, a
positive test and a negative test. See [CONTRIBUTING.md](CONTRIBUTING.md). Please never include real account data in
issues, fixtures or pull requests.

## Security

Report vulnerabilities privately through GitHub Security Advisories; see [SECURITY.md](SECURITY.md). A finding the
tool should have reported but did not counts as security-relevant; include a minimal policy fixture.

## License

Apache License 2.0. See [LICENSE](LICENSE).
