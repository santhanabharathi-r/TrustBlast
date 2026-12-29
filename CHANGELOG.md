# Changelog

## Unreleased
### Added
- **`trustblast scan-org`**: scan every account of an AWS Organization by assuming a role in each member
  account (`--member-role`, `--external-id`, `--accounts`, `--exclude-accounts`, `--skip-management`). SCPs are
  read with the management credentials and applied per account; combined SARIF/ASFF/OCSF/CSV/JSON output; an
  account that fails is reported and makes the run exit 1 unless `--allow-partial`.
- **Security Hub and OCSF output**: `-M json-asff` (ASFF, accepted by `batch-import-findings`) and
  `-M json-ocsf` (OCSF 1.3.0 Detection Finding with ATT&CK data).
- **GitHub Action** (`action.yml`, docs in `docs/github-action.md`): scan, SARIF upload to code scanning even when
  the severity gate fails the job, optional artifact upload.
- **Custom patterns at run time**: `--custom-patterns PATH` (file or directory, repeatable; also a config-file key)
  on `analyze`, `scan-account` and `patterns list`. Files are validated on load, ids cannot shadow built-in
  patterns, and custom patterns work with severity filters, `--fail-on`, SARIF and CSV.
- **MITRE ATT&CK tags**: optional `mitre` field on patterns (65 of 101 built-in patterns tagged; tactic derived
  from category), shown in `patterns list`, SARIF rule tags and a `mitre_attack` CSV column.
- Short flags `-r/--region`, `-p/--profile`, `-o/--output` on `analyze`, `scan-account` and `watch`;
  `patterns list -o json`.
- **Role assumption** on `analyze` and `scan-account`: `--role`, `--external-id`, `--role-session-name`,
  `--session-duration`, `--mfa-serial`/`--mfa-code`. All collectors share one session factory (`awsauth.py`);
  sessions without MFA renew automatically.
- **Parallel account scans**: `scan-account --workers N` (default 6) with adaptive retries and a progress bar.
  Graph order is normalised after collection so results are identical for any worker count.
- **Suppression rules file** (`trustblast-suppressions.yaml`, `--suppressions-file`): identity/pattern globs with
  a required reason, owner and expiry; invalid files fail the run.
- **CLI reporting** on `analyze` and `scan-account`: `-M/--output-formats` (`json`, `sarif`, `csv`) with
  `--output-directory` and `--output-filename`; filters `--severity`, `--pattern`, `--exclude-pattern`,
  `--category`; `--fail-on SEVERITY` exits with code 3 for CI gates.
- **Config file** (`trustblast.yaml`, `--config`, `$TRUSTBLAST_CONFIG`) supplying option defaults; unknown keys are
  an error.
- **IAM-Vulnerable benchmark** (`benchmarks/iam_vulnerable`, report in `docs/benchmarks/iam-vulnerable.md`): offline
  moto-based harness, self-labelled. Baseline 71.2% recall -> 100% after fixes (development-set result; see caveats).
- Six patterns: `set_default_policy_version`, `passrole_lambda_event_source`, `glue_update_dev_endpoint`,
  `cloudformation_update_stack`, `passrole_sagemaker_notebook`, `passrole_sagemaker_processing` (101 total).
- Trust-only same-account assume-role edges: an explicit principal ARN in a role's trust policy needs no
  `sts:AssumeRole` in the caller's own policies.
- `aws:CurrentTime`, `aws:EpochTime`, `aws:TokenIssueTime` evaluated against the current time.
- **IAM condition evaluator** (`trustblast/conditions.py`): three-valued (TRUE/FALSE/UNKNOWN) evaluation of
  `String*`, `Arn*`, `Numeric*`, `Date*`, `Bool`, `IpAddress`, `Null`, `IfExists`, `ForAnyValue`/`ForAllValues`
  and policy variables. Identity keys (`aws:PrincipalArn/Account/Type`, `aws:username`) are decided exactly;
  attacker-chosen keys (region, transport, request tags, `iam:PassedToService`) are treated as attacker-controlled.
- `--context KEY=VALUE` on `analyze` and `scan-account` to assume an attacker context (source IP, MFA, ...).
- Conditions are now evaluated for Allow statements, conditional Denies, trust policies and SCPs.
### Changed
- Confidence is only capped at 0.5 for conditions that are genuinely undecidable, and only those keys are
  listed. Previously any condition key capped confidence. Provably unsatisfiable Allow conditions now remove the
  permission; provably unavoidable conditional Denies remove it too.
- Trust-policy statements with an unsatisfiable condition (e.g. `aws:PrincipalAccount` mismatch) no longer yield
  an `ASSUME_ROLE` edge; undecidable ones are reported as `trust:<key>`.
- SCP Deny conditions are evaluated per principal (e.g. "deny unless caller is OrgAdmin") instead of always
  being treated as unknown.
### Fixed
- **`analyze` reported "no escalation paths, MINIMAL" for an ARN that does not exist** (or is malformed or of an
  unsupported type), exit code 0, so a typo passed a `--fail-on` gate. It now exits 2 for a bad ARN and 1 for a
  missing identity. `sts` assumed-role ARNs are resolved to the IAM role (they previously produced zero findings)
  and the partition (`aws-cn`, `aws-us-gov`) is preserved.
- **`analyze --save-snapshot` silently ignored `--scp-file`, automatic SCP collection, `--regions` and
  `--resource-policies`.** Saving a snapshot no longer changes the analysis, and `--from-snapshot` accepts `--scp-file`.
- **SCP evaluation only checked a path's edge action** (e.g. `iam:PassRole`). An SCP denying `lambda:CreateFunction`
  did not affect `passrole_lambda`. Every concrete action the pattern requires is now checked. A finding that
  passed SCP evaluation is marked as SCP-checked instead of still reading "SCP not evaluated".
- `diff --min-severity`, `diff --fail-on-new` and `watch --min-severity` compared the confidence score against a
  severity name. They now use the pattern's severity, which is also shown in diff output, webhook payloads and JSON.
  `--min-severity` is case-insensitive and also filters `diff -o json`.
- `history compare` never showed the current week's scan (scans stamped in the same second as the query fell outside
  the window).
- `watch` kept sleeping up to a minute after Ctrl+C when a scan had failed.
- Dropped the unused `pytest-asyncio` dependency (it made pytest warn). `ruff` and `mypy --strict` now pass and are
  blocking in CI.
- SARIF results now carry a physical location and `primaryLocationLineHash`; GitHub code scanning only displays
  results with a file and line, so previous SARIF output would not have shown up there.
- `create_access_key` pointed to ATT&CK `T1552/005` (cloud instance metadata); now `T1098/001`.
- **Roles and users with an IAM path** (e.g. AWS SSO roles under `/aws-reserved/sso.amazonaws.com/`) failed in
  `analyze`: the whole path was sent to AWS as the entity name. The name is now the last ARN segment.
- `scan-account --save-snapshot` printed "not supported". It now saves the account graph; replay one identity with
  `trustblast analyze ARN --from-snapshot FILE`.
- Admin findings now cite the policy that grants admin (e.g. `IAMFullAccess`) instead of "unknown".
- A one-hop path created by an escalation pattern is `privilege_escalation`; `direct_admin` is reserved for identities
  that already hold admin permissions. Note: `finding_id` values for such one-hop findings change.
- `create_policy_version` no longer requires `iam:SetDefaultPolicyVersion`; `passrole_ec2` no longer requires
  `iam:AddRoleToInstanceProfile`.
- IAM write actions whose Resource is an AWS-managed policy (or the wrong entity type) no longer count as usable.
- **Conditional `Deny` statements no longer delete permissions.** A `Deny` with a `Condition` (force-MFA,
  source-IP allow-list, region lock) only applies when the condition holds, but was treated as unconditional,
  hiding real escalation paths. The permission is now kept and the deny recorded; affected findings show
  `deny_if:<condition-key>` in their conditions and are capped at confidence 0.5. Unconditional denies are unchanged.
- **`NotAction` / `NotResource` were ignored in identity policies and permission boundaries.** Identities
  granted via `Allow + NotAction` (e.g. PowerUserAccess-style policies) were under-reported. They are now
  modelled as a wildcard with exclusions; pattern matching, PassRole, `sts:AssumeRole`, deny filtering and
  boundaries honour them. Snapshots persist the exclusions (old snapshots still load).
- **SCP `Deny + NotAction` was inverted.** It was read as "deny the listed actions" instead of "deny everything
  except them", which could mark real escalation paths as SCP-eliminated. `Deny + NotResource` is handled too.
- `Allow NotAction` is no longer treated as full admin; escalation patterns assess what remains.
- `pyproject.toml`: `classifiers`/`dependencies` were nested under `[project.urls]`, breaking `pip install`.
- Built-in patterns YAML is now packaged at `trustblast/data/builtin.yaml`; wheel installs no longer crash.
- Docker image/compose no longer reference a non-existent `serve` command.
- Added missing `py.typed` marker.
### Added
- GitHub Actions CI (3.11–3.13 matrix, wheel smoke test, Docker build), SECURITY.md, CONTRIBUTING.md.
