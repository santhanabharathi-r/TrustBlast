# Contributing

## Setup
    pip install -e ".[dev]"
    pytest

## Adding or changing an escalation pattern
Patterns are data in `src/trustblast/data/builtin.yaml`. Every pattern PR must include:
1. A public source in `references` (research write-up, advisory, or documented technique).
2. A positive test (policy fixture that must produce the finding).
3. A negative test (similar policy that must not).
4. A `confidence_base` rationale in the PR description.

## Never commit real account data
No real account IDs, ARNs, or scan output in fixtures or issues. Use `--anonymize`.

## Style
`ruff check src tests benchmarks scripts` and `mypy src` (strict) must pass; CI fails otherwise.
