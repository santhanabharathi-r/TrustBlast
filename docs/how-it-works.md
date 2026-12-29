# How it works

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
│   ├── gen_pattern_docs.py     # regenerates the pattern tables in docs/patterns.md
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
        ├── orgscan.py          # scan-org: list accounts, assume a role in each, scan, aggregate
        ├── snapshot.py         # save/load IdentityGraph for offline replay
        ├── audit.py            # structured API call log for compliance
        ├── scoring.py          # blast radius score computation
        ├── suppressions.py     # per-finding suppression store + YAML suppression rules
        ├── awsauth.py          # boto3 session factory: --profile plus optional --role/MFA
        ├── config.py           # trustblast.yaml option defaults
        ├── export.py           # severity/filters, SARIF, CSV, --fail-on threshold
        ├── asff.py / ocsf.py   # AWS Security Hub (ASFF) and OCSF Detection Finding output
        ├── attack.py           # MITRE ATT&CK tactic and technique names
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
[docs/benchmarks/iam-vulnerable.md](benchmarks/iam-vulnerable.md).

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
