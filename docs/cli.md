# CLI reference

## `trustblast analyze [ARN]`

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
| `--context KEY=VALUE` | None | Assume an attacker/request context for condition evaluation (repeatable), e.g. `aws:SourceIp=203.0.113.5`. See [Condition Evaluation](how-it-works.md#condition-evaluation) |

## `trustblast scan-account`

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
| `--context KEY=VALUE` | None | Assume an attacker/request context for condition evaluation (repeatable), e.g. `aws:SourceIp=203.0.113.5`. See [Condition Evaluation](how-it-works.md#condition-evaluation) |

## `trustblast scan-org`

Scans every account of an AWS Organization. Run it with management-account (or delegated administrator)
credentials; each member account is entered by assuming a role in it and scanned like `scan-account`.

```bash
trustblast scan-org --profile mgmt-readonly --member-role AuditRole \
    -M sarif -M json-asff --output-directory out --fail-on HIGH
```

| Option | Default | Description |
|--------|---------|-------------|
| `--member-role` | `OrganizationAccountAccessRole` | Role name (not an ARN) assumed in each member account |
| `--external-id`, `--role-session-name`, `--session-duration` | | Passed to the role assumptions |
| `--accounts ID` / `--exclude-accounts ID` | all active | Restrict or skip accounts (repeatable); unknown ids are an error |
| `--skip-management` | off | Do not scan the management account itself |
| `--allow-partial` | off | Exit 0 even if some accounts could not be scanned |
| `--no-auto-scp` | off | Do not read the organization's SCPs for each account |

The reporting, filter, `--fail-on`, `--workers`, `--custom-patterns` and `--context` options of `scan-account` apply.
`-M` files hold all accounts together (one SARIF/ASFF/OCSF/CSV file); `-o json` keeps each account's result
separate. Accounts are scanned one after another.

- An account that cannot be entered or scanned is listed as failed and never counted as clean. By default that
  makes the command exit `1` (`--fail-on` still wins with `3`); accounts whose scan was cut short by denied APIs
  are listed as incomplete.
- SCPs are read with the management credentials (the member role cannot call Organizations) and applied to each
  account. Suspended accounts are skipped with the reason recorded.
- The member role needs the same read access as `scan-account` (see [permissions](permissions.md)); the caller needs
  `organizations:DescribeOrganization`, `ListAccounts` and, for SCPs, the `List*`/`DescribePolicy` calls.

## Reporting options (`analyze`, `scan-account` and `scan-org`)

| Option | Default | Description |
|---|---|---|
| `-M`, `--output-formats` | None | Also write results to files; repeatable. `json`, `sarif` (GitHub code scanning), `csv`, `json-asff` (AWS Security Hub), `json-ocsf` (OCSF) |
| `--output-directory` | `.` | Directory for those files (created if missing) |
| `--output-filename` | `trustblast-ACCOUNT-TIMESTAMP` | File name without extension |
| `--severity` | all | Only report findings of this pattern severity (`critical`, `high`, `medium`, `low`); repeatable |
| `--pattern` | all | Only patterns matching a glob, e.g. `'passrole_*'`; repeatable |
| `--exclude-pattern` | none | Drop patterns matching a glob; repeatable |
| `--category` | all | Only this pattern category (`direct_iam`, `compute_passrole`, `credential_access`, `cross_service`, `defense_evasion`); repeatable |
| `--fail-on` | off | Exit with code **3** if any reported finding is at or above this severity |

Filters apply first, then output and the `--fail-on` check, so `--severity high --fail-on critical` never fails.
Exit codes: `0` success, `1` the run failed, `2` bad usage, `3` a finding met `--fail-on`.

`analyze` checks the ARN before scanning: a malformed or unsupported ARN exits `2`, and a role or user that does not
exist exits `1`. Neither can look like an all-clear to a CI gate. `sts` assumed-role ARNs are mapped to their IAM role.

Severity is a property of the escalation pattern (see [Escalation Patterns](patterns.md#escalation-patterns)), not of the
confidence score. Filtering does not recompute the blast radius score, which still reflects all findings.

SARIF notes: IAM findings have no source file, but GitHub shows a code-scanning result only if it points at a file
and line. Each result is therefore placed at a synthetic path per identity (for example
`aws/123456789012/iam/role/Dev`, line 1); the real ARN is in the result's logical location and message. The
deterministic `finding_id` is the fingerprint, so a finding stays one alert across runs. Findings appear in the
alert list rather than inline in code.

**Security Hub and OCSF.** `-M json-asff` writes a JSON array that `aws securityhub batch-import-findings`
accepts (at most 100 findings per call). Findings use the account's default product ARN in the `--region` you
scan with, so pass the region of the Security Hub you will import into. `-M json-ocsf` writes an array of OCSF 1.3.0
Detection Findings (class 2004) with ATT&CK data in `finding_info.attacks`. Both carry severity, confidence, the
identity as the resource and the first remediation step. Files are named `NAME.asff.json` and `NAME.ocsf.json`.

```bash
# CI gate that also feeds GitHub code scanning
trustblast scan-account --severity critical --severity high -M sarif --output-directory reports --fail-on critical
```

## Assuming a role (`analyze` and `scan-account`)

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

## Scan speed and progress (`scan-account`)

Identities are collected in parallel: `--workers N` (default 6, `1` = sequential). The result does not depend on
the number of workers. If AWS throttles IAM, lower it; the client already retries with adaptive back-off. On a
terminal a progress bar with an estimate is shown on stderr; it is not drawn when output is piped.

## Suppression rules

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

## MITRE ATT&CK

Patterns carry MITRE ATT&CK ids. 65 of the 101 built-in patterns name a technique (for example
`create_access_key` -> `T1098.001`, `cloudtrail_stop_logging` -> `T1562.008`); every pattern has its tactic,
`TA0004` Privilege Escalation or `TA0005` Defense Evasion. Patterns without a technique id show the tactic only
rather than a guess. The ids appear in `trustblast patterns list` (an ATT&CK column, or `-o json`), in SARIF rule
tags (`mitre-attack:T1098.003`) and in a `mitre_attack` CSV column. The technique mapping is part of the
pattern data, so it can be corrected without code changes.

## Configuration file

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

## `trustblast diff BASELINE CURRENT`

Compare two scan result JSON files. Works with both `analyze` (FindingSet) and `scan-account` (AccountScanResult) output. Both files must be the same scan type.

| Option | Default | Description |
|---|---|---|
| `BASELINE` | required | Path to older scan JSON |
| `CURRENT` | required | Path to newer scan JSON |
| `--output` | `terminal` | `terminal` (Rich) or `json` |
| `--output-file` | None | Write JSON diff to this path |
| `--min-severity` | None | Only report new findings whose pattern severity is at or above `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW` (applies to terminal and JSON output and to `--fail-on-new`) |
| `--fail-on-new` | false | Exit code 1 if any new findings exist |

## `trustblast watch [ARN]`

Continuously scan on a schedule and alert on new escalation paths. Saves each scan as a timestamped JSON and diffs against the previous. Press Ctrl+C to stop.

| Option | Default | Description |
|---|---|---|
| `ARN` | None (account-wide) | Role/user ARN to watch; omit for account-wide |
| `--interval` | `6h` | Scan interval: `30s`, `5m`, `2h`, `1d` |
| `--output-dir` | `./trustblast-scans` | Directory for timestamped scan JSON files |
| `--webhook` | None | Slack incoming webhook or generic HTTP endpoint |
| `--webhook-type` | `slack` | `slack` or `generic` (Teams, PagerDuty, OpsGenie, custom) |
| `--min-severity` | `HIGH` | Minimum pattern severity of a new finding to trigger an alert |
| `--region`, `-r` | `us-east-1` | AWS region |
| `--profile`, `-p` | None | AWS CLI named profile |
| `--scp-file` | None | SCP JSON file for evaluation |

## `trustblast history`

| Subcommand | Description |
|---|---|
| `show [--limit 20] [--account ID] [--arn ARN]` | Show scan history, optionally filtered by account or ARN |
| `trend [ARN] [--days 30] [--account ID]` | Show blast radius trend over time for an identity or account |
| `compare [--weeks 4] [--arn ARN] [--account ID]` | Compare scan results week by week |

## `trustblast report generate SCAN_FILE`

| Option | Description |
|---|---|
| `--output` / `-o` | Output HTML file path |
| `--format` | Output format — currently `html` |
| `--open` | Open the report in the default browser after generation |
| `--anonymize` | Replace account IDs, ARNs, and role names with generic placeholders |

## `trustblast suppress`

| Subcommand | Description |
|---|---|
| `add FINDING_ID --reason TEXT [--expires DATE] [--by EMAIL]` | Suppress a finding permanently or until expiry |
| `list` | List all active suppressions |
| `remove FINDING_ID` | Remove a suppression |

## `trustblast patterns list`

Lists all 101 loaded escalation patterns with ID, name, severity, category, step count, and base confidence score.

---
