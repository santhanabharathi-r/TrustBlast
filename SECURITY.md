# Security Policy

trustblast is a read-only analysis tool, but it processes sensitive IAM data.

## Reporting a vulnerability
Please report privately via GitHub Security Advisories on this repository
(or email the maintainer listed in `pyproject.toml`). Do not open a public issue.
We aim to acknowledge within 5 business days.

## Scope
- Code execution, credential exposure, or unintended AWS write calls
- Unsafe handling of scan output, snapshots, or the local history DB
- Incorrect results that cause a real escalation path to be hidden (false negatives)
  are treated as security-relevant: please include a minimal policy fixture.

## Supported versions
Only the latest minor release receives fixes while the project is pre-1.0.
