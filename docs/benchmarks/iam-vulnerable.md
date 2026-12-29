# Benchmark: BishopFox IAM-Vulnerable

## What this measures

Whether trustblast's IAM reasoning finds the privilege-escalation paths in
[BishopFox/iam-vulnerable](https://github.com/BishopFox/iam-vulnerable) (MIT licence), and stays quiet on the
scenarios designed not to be exploitable.

- IAM-Vulnerable commit: `0f298666f9b7cfa01488b86912afdb211773188a`
- Method: a small HCL-subset parser reads the Terraform *as data* (nothing is executed, nothing is copied into this
  repo), the policies/roles/users are recreated in [moto](https://github.com/getmoto/moto) (mocked AWS, no credentials,
  no real account), and the real `analyze()` runs once per principal.
- Optional: `--live-profile PROFILE` runs the same read-only analysis against an account where the user has *already*
  deployed IAM-Vulnerable. Not used for the numbers below.

```bash
git clone https://github.com/BishopFox/iam-vulnerable && git -C iam-vulnerable checkout 0f29866
python -m benchmarks.iam_vulnerable.run --repo ./iam-vulnerable --markdown report.md --json report.json
IAM_VULNERABLE_DIR=./iam-vulnerable pytest tests/test_benchmark_iam_vulnerable.py   # regression floors
```

## Results

| Metric | Baseline (v0.2.0, 95 patterns) | After fixes (101 patterns) |
|---|---|---|
| Vulnerable identities | 73 | 72 |
| Safe identities | 10 | 11 |
| Recall (any finding) | 71.2% (52/73) | 100% (72/72) |
| Pattern hit rate (named the expected technique) | 65.8% (48/73) | 100% (72/72) |
| False positives on safe identities | 0/10 | 0/11 |

Full per-scenario tables: [`before`](../../benchmarks/iam_vulnerable/results/2026-12-29-baseline-before-fixes.md),
[`after`](../../benchmarks/iam_vulnerable/results/2026-12-29-after-fixes.md).

## How to read this honestly

1. **The labels are this project's judgement, not BishopFox's.** See `benchmarks/iam_vulnerable/labels.yaml`.
2. **The fixes were made after seeing the failures, on the same data.** The "after" column is therefore a
   development-set result, not a held-out one. The 100% mainly shows the specific gaps are closed; it is **not** a
   prediction of real-world recall. A fair next step is a second, independently labelled corpus.
3. **Two labels changed during the work**, both disclosed here:
   - `privesc16`: expected pattern changed from `passrole_lambda` to the new, more precise `passrole_lambda_event_source`.
   - `privesc-AssumeRole-start-user`: relabelled **vulnerable -> safe** after reading the Terraform: no role trusts this
     user and it has no policies. Counted as a miss in an earlier run; the denominators moved (73/10 -> 72/11) for this reason.
4. **moto mocks IAM data, not AWS behaviour.** AWS-managed policies missing from moto are skipped and reported under
   "warnings" in the report.
5. **Findings beyond the labelled technique are not scored.** Broad identities (`privesc-sre`, `fn4`) legitimately
   have dozens of paths. Narrow identities sometimes show an extra valid technique (e.g. `privesc3` also
   `ec2_replace_iam_instance_profile`). Precision here is identity-level only, not path-level.
6. Time-dependent scenarios (`aws:CurrentTime` / `TokenIssueTime` conditions) depend on the run date; pin with `--context`.

## Engine gaps the benchmark exposed, and what changed

| Gap | Change |
|---|---|
| `create_policy_version` required `SetDefaultPolicyVersion` as well (the API has a set-as-default flag) | Requires only `iam:CreatePolicyVersion`; new `set_default_policy_version` pattern |
| `passrole_ec2` required `iam:AddRoleToInstanceProfile` even when an existing instance profile can be used | Requirement removed |
| No patterns for Lambda event-source trigger, Glue `UpdateDevEndpoint`, CloudFormation `UpdateStack`, SageMaker notebook / processing | Six new patterns (101 total), each with a public reference |
| `passrole_sagemaker` described processing jobs but only modelled training | Description corrected; processing is its own pattern |
| Role chains were found only when the source identity had `sts:AssumeRole` | Same-account explicit-ARN trust policies now create assume edges (conditions evaluated; cross-account excluded) |
| Resource scoping could not rule anything out (`fp4` would have become a false positive once `create_policy_version` was relaxed) | Actions scoped to AWS-managed policies or the wrong entity type are dropped |
| `aws:CurrentTime` / `TokenIssueTime` were always unknown (`fp5`, `fn3`) | Evaluated against "now" (injectable clock); `TokenIssueTime` absent for long-term user keys |

The `confidence_base` values for the new patterns are judgement calls, not measured; the benchmark has not
calibrated them.
