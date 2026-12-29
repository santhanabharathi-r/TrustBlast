# Development

```bash
# Install with dev dependencies
pip install -e ".[dev]"

# Run full test suite (528 tests, no live AWS required; the IAM-Vulnerable benchmark test is skipped by default)
pytest

# Run with coverage report
pytest --cov=src/trustblast --cov-report=html

# Lint
ruff check src tests benchmarks scripts

# Type check
mypy src/

# Benchmark against enterprise-scale fixture data
python scripts/benchmark_enterprise.py --fixtures

# IAM-Vulnerable benchmark (offline, mocked AWS)
python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable

# ...or read-only against an account where IAM-Vulnerable is already deployed
python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable --live-profile readonly

# Regenerate the pattern tables in docs/patterns.md
python scripts/gen_pattern_docs.py
```

## Test Coverage

| File | Tests | Coverage Focus |
|---|---|---|
| `test_account_scan.py` | 5 | AccountScanResult, multi-identity scan, top-N ranking |
| `test_alerts.py` | 5 | Slack/generic webhook payloads, HTTP success/failure |
| `test_analyzer.py` | 8 | End-to-end: collector → graph → findings |
| `test_benchmark_fixes.py` | 8 | Regressions for gaps found by the IAM-Vulnerable benchmark |
| `test_benchmark_iam_vulnerable.py` | 1 | Full benchmark floors (skipped unless `IAM_VULNERABLE_DIR` is set) |
| `test_benchmark_tfparse.py` | 3 | Benchmark HCL-subset parser |
| `test_cli_batch4.py` | 22 | ASFF (validated with botocore's Security Hub model), OCSF required fields, SARIF locations, action script |
| `test_cli_batch3.py` | 26 | Custom pattern files (validation, no shadowing built-ins), ATT&CK ids, short flags |
| `test_cli_batch2.py` | 20 | Role assumption, parallel scans (identical to sequential), YAML suppression rules |
| `test_cli_reporting.py` | 17 | `--severity`/`--pattern` filters, `--fail-on` exit code, SARIF/CSV/JSON output, config file |
| `test_collector.py` | 10 | boto3 boundary, pagination, permission boundaries, denied APIs |
| `test_condition_evaluation.py` | 9 | `iam:PassedToService` elimination, wildcard compatibility |
| `test_condition_integration.py` | 25 | Conditions applied to Allow, Deny, trust policies and SCPs end to end |
| `test_conditional_deny.py` | 10 | Conditional Deny kept, annotated `deny_if:<key>`, confidence handling |
| `test_conditions.py` | 49 | Three-valued condition evaluator: operators, IfExists, set operators, free keys, `--context` |
| `test_deny_evaluation.py` | 10 | Explicit Deny overrides Allow, wildcard Deny, multi-policy evaluation |
| `test_diff.py` | 13 | Diff engine: new/remediated findings, score changes, pattern severity and `--min-severity` |
| `test_findings.py` | 36 | Finding schema invariants, deterministic ID, validators |
| `test_graph.py` | 18 | Graph construction, BFS, cycle detection, serialization |
| `test_ground_truth.py` | 29 | IAM-Vulnerable-style scenarios and trust-policy unit tests (synthetic fixtures) |
| `test_identity_validation.py` | 31 | ARN validation and not-found handling, `--save-snapshot`/replay keep SCP options, SCP required-action evaluation |
| `test_history.py` | 11 | SQLite history: store/retrieve, trend, compare |
| `test_live_scan_fixes.py` | 6 | Regressions for bugs found by scanning a real account (pathed ARNs, severity, evidence) |
| `test_negative_cases.py` | 8 | Zero-finding roles: read-only access, incomplete patterns, boundary blocks |
| `test_not_action.py` | 22 | `NotAction`/`NotResource` in Allow, Deny and SCPs |
| `test_pathfinder.py` | 13 | Direct admin, single/multi-hop, cycle prevention, confidence pruning |
| `test_orgscan.py` | 15 | `scan-org`: member-account entry, selection flags, failed accounts, SCPs, combined outputs (moto Organizations) |
| `test_patterns.py` | 27 | YAML loading, pattern matching, wildcards, PassedToService, new-pattern regressions |
| `test_permission_summary.py` | 10 | Effective permissions panel, writable markers, near-miss patterns |
| `test_report.py` | 5 | HTML report generation, anonymization |
| `test_resource_collector.py` | 7 | Resource-based policy collection and parsing |
| `test_scoring.py` | 8 | Blast radius score computation, risk thresholds |
| `test_scp.py` | 8 | SCP evaluation, path elimination, confidence restoration |
| `test_service_role.py` | 9 | Service role detection, trust policy analysis |
| `test_suppressions.py` | 8 | Add/remove/expire suppressions, filtering |
| `test_user_credentials.py` | 9 | User identity panel: access keys, MFA, console access |
| `test_watch.py` | 7 | Interval parsing, which new findings trigger a webhook alert |
| **Total** | **528** | |

---
