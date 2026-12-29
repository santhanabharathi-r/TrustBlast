"""
Output helpers shared by the CLI: finding severity, filtering, SARIF and CSV export, and
severity-based exit codes.

A Finding carries a confidence level but not a severity; severity is a property of the escalation
pattern that produced it, so it is looked up from the pattern library here.
"""

from __future__ import annotations

import csv
import fnmatch
import io
import json
from collections.abc import Iterable, Sequence
from datetime import UTC, datetime
from functools import lru_cache
from pathlib import Path
from typing import Any

from . import __version__
from .findings import Finding, FindingSet

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")
SEVERITY_RANK = {s: i for i, s in enumerate(reversed(SEVERITIES), start=1)}  # LOW=1 ... CRITICAL=4

#: Exit code when --fail-on is set and a finding at or above the threshold exists
#: (distinct from 1, which means the run itself failed). Same convention as Prowler.
EXIT_FINDINGS = 3

# Pseudo-patterns produced by the engine itself rather than patterns/builtin.yaml.
_PSEUDO_SEVERITY = {"direct_admin": "CRITICAL", "cross_account_assume_role": "LOW"}
_DEFAULT_SEVERITY = "MEDIUM"

FORMATS = ("json", "sarif", "csv", "json-ocsf", "json-asff")

#: File extension per format (the two JSON-array dialects keep their own suffix).
_EXT = {
    "json": "json", "sarif": "sarif", "csv": "csv",
    "json-ocsf": "ocsf.json", "json-asff": "asff.json",
}


@lru_cache(maxsize=1)
def _builtin() -> dict[str, Any]:
    """pattern_id -> EscalationPattern for the shipped library (custom ones live in _custom)."""
    from .patterns import EscalationPattern

    return {p.pattern_id: p for p in EscalationPattern.load_yaml()}


def _pattern_meta() -> dict[str, tuple[str, str, str]]:
    """pattern_id -> (severity, category, name) from the built-in library."""
    return {pid: (p.severity, p.category, p.name) for pid, p in _builtin().items()}


_custom: dict[str, tuple[str, str, str]] = {}
_custom_attack: dict[str, tuple[str, ...]] = {}

#: ATT&CK ids for the pseudo-patterns the engine itself produces.
_PSEUDO_ATTACK = {
    "direct_admin": ("TA0004",),
    "cross_account_assume_role": ("TA0004", "T1078.004"),
}


def register_patterns(patterns: Iterable[Any]) -> None:
    """Make additional (custom) patterns known to severity/category lookups."""
    for p in patterns:
        _custom[p.pattern_id] = (p.severity, p.category, p.name)
        _custom_attack[p.pattern_id] = p.attack_ids


def clear_custom_patterns() -> None:
    _custom.clear()
    _custom_attack.clear()


def attack_ids_of(pattern_id: str) -> tuple[str, ...]:
    """MITRE ATT&CK tactic and technique ids for a pattern id (empty if unknown)."""
    if pattern_id in _custom_attack:
        return _custom_attack[pattern_id]
    if pattern_id in _builtin():
        return tuple(_builtin()[pattern_id].attack_ids)
    return _PSEUDO_ATTACK.get(pattern_id, ())


def _lookup(pattern_id: str) -> tuple[str, str, str] | None:
    return _custom.get(pattern_id) or _pattern_meta().get(pattern_id)


def severity_for_pattern(pattern_id: str) -> str:
    """CRITICAL/HIGH/MEDIUM/LOW of a pattern id (MEDIUM for ids that are no longer known)."""
    meta = _lookup(pattern_id)
    if meta:
        return meta[0].upper()
    return _PSEUDO_SEVERITY.get(pattern_id, _DEFAULT_SEVERITY)


def severity_of(finding: Finding) -> str:
    return severity_for_pattern(finding.pattern_id)


def category_of(finding: Finding) -> str:
    meta = _lookup(finding.pattern_id)
    if meta:
        return meta[1]
    return "direct_admin" if finding.pattern_id == "direct_admin" else "other"


# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------

def _glob_any(value: str, patterns: Sequence[str]) -> bool:
    return any(fnmatch.fnmatchcase(value, p) for p in patterns)


def finding_matches(
    finding: Finding,
    severities: Sequence[str] = (),
    patterns: Sequence[str] = (),
    exclude_patterns: Sequence[str] = (),
    categories: Sequence[str] = (),
) -> bool:
    """True if the finding passes every filter. Empty filters match everything."""
    if severities and severity_of(finding) not in {s.upper() for s in severities}:
        return False
    if patterns and not _glob_any(finding.pattern_id, patterns):
        return False
    if exclude_patterns and _glob_any(finding.pattern_id, exclude_patterns):
        return False
    return not (categories and category_of(finding) not in categories)


def filter_finding_set(fs: FindingSet, **filters: Any) -> FindingSet:
    kept = [f for f in fs.findings if finding_matches(f, **filters)]
    if len(kept) == len(fs.findings):
        return fs
    return fs.model_copy(update={"findings": kept, "total_findings": len(kept)})


def filter_account_scan(result: Any, **filters: Any) -> Any:
    """Filter an AccountScanResult in place-style (returns a new object) and recount."""
    from dataclasses import replace

    new_results = []
    for r in result.results:
        kept = [f for f in r.findings if finding_matches(f, **filters)]
        if not kept:
            continue
        new_results.append(replace(
            r, findings=kept, finding_count=len(kept),
            highest_confidence=max(f.confidence.score for f in kept),
        ))
    return replace(result, results=new_results, identities_with_findings=len(new_results))


def all_findings(result: Any) -> list[Finding]:
    """Flat finding list from a FindingSet or an AccountScanResult."""
    if isinstance(result, FindingSet):
        return list(result.findings)
    return [f for r in result.results for f in r.findings]


# ---------------------------------------------------------------------------
# Exit code
# ---------------------------------------------------------------------------

def breaches_threshold(findings: Iterable[Finding], fail_on: str | None) -> bool:
    """True if any finding is at or above the `fail_on` severity."""
    if not fail_on:
        return False
    floor = SEVERITY_RANK[fail_on.upper()]
    return any(SEVERITY_RANK.get(severity_of(f), 0) >= floor for f in findings)


# ---------------------------------------------------------------------------
# SARIF 2.1.0
# ---------------------------------------------------------------------------

_SARIF_LEVEL = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
_SARIF_SCORE = {"CRITICAL": "9.5", "HIGH": "8.0", "MEDIUM": "5.5", "LOW": "3.0"}


def _identity_name(arn: str) -> str:
    return arn.rsplit("/", 1)[-1] if "/" in arn else arn


def _artifact_uri(arn: str, account: str) -> str:
    """
    Stand-in file path for an IAM identity, e.g. aws/123456789012/iam/role/Dev.

    GitHub code scanning displays a result only if it has a physical location (file and line), and
    an IAM identity has no source file. A stable synthetic path per identity gives the alert a home
    and groups findings by identity.
    """
    parts = arn.split(":", 5)
    acct = account or (parts[4] if len(parts) > 4 else "") or "unknown"
    if len(parts) < 6:
        return f"aws/{acct}/iam/identity/{arn}"
    kind, _, name = parts[5].partition("/")
    return f"aws/{acct}/iam/{kind}/{name or parts[5]}"


def to_sarif(findings: Sequence[Finding]) -> dict[str, Any]:
    """
    SARIF 2.1.0 log. IAM findings have no source file, so each result carries a synthetic
    physical location (required for GitHub code scanning to display it, see `_artifact_uri`) and a
    logical location holding the real identity ARN. `partialFingerprints` carries trustblast's
    deterministic finding_id so code-scanning tools can track the same finding across runs.
    """
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        sev = severity_of(f)
        meta = _lookup(f.pattern_id)
        if f.pattern_id not in rules:
            rules[f.pattern_id] = {
                "id": f.pattern_id,
                "name": meta[2] if meta else f.pattern_id,
                "shortDescription": {"text": meta[2] if meta else f.pattern_id},
                "defaultConfiguration": {"level": _SARIF_LEVEL[sev]},
                "properties": {
                    "category": category_of(f),
                    "security-severity": _SARIF_SCORE[sev],
                    "tags": ["security", "iam", "privilege-escalation",
                             *(f"mitre-attack:{a}" for a in attack_ids_of(f.pattern_id))],
                },
            }
        steps = " -> ".join(
            f"{s.action} ({_identity_name(s.target_arn)})" for s in f.attack_path
        )
        results.append({
            "ruleId": f.pattern_id,
            "level": _SARIF_LEVEL[sev],
            "message": {"text": f"{f.title}. Path: {steps}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": _artifact_uri(f.analyzed_arn, f.account_id)},
                    "region": {"startLine": 1},
                },
                "logicalLocations": [{
                    "name": _identity_name(f.analyzed_arn),
                    "fullyQualifiedName": f.analyzed_arn,
                    "kind": "member",
                }],
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": f"{f.finding_id[:16]}:1",
                "trustBlastFindingId/v1": f.finding_id,
            },
            "properties": {
                "severity": sev,
                "confidence": f.confidence.level.value,
                "confidenceScore": round(f.confidence.score, 3),
                "pathLength": f.path_length,
                "accountId": f.account_id,
            },
        })
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "trustblast",
                "version": __version__,
                "informationUri": "https://github.com/santhanabharathi-r/trustblast",
                "rules": list(rules.values()),
            }},
            "results": results,
        }],
    }


# ---------------------------------------------------------------------------
# CSV
# ---------------------------------------------------------------------------

CSV_COLUMNS = (
    "account_id", "identity_arn", "pattern_id", "severity", "category", "confidence_level",
    "confidence_score", "path_length", "path", "finding_id", "detected_at", "title", "mitre_attack",
)


def to_csv(findings: Sequence[Finding]) -> str:
    out = io.StringIO()
    w = csv.writer(out, lineterminator="\n")
    w.writerow(CSV_COLUMNS)
    for f in findings:
        w.writerow([
            f.account_id, f.analyzed_arn, f.pattern_id, severity_of(f), category_of(f),
            f.confidence.level.value, f"{f.confidence.score:.3f}", f.path_length,
            " > ".join(s.action for s in f.attack_path), f.finding_id, f.detected_at, f.title,
            ";".join(attack_ids_of(f.pattern_id)),
        ])
    return out.getvalue()


# ---------------------------------------------------------------------------
# Writer
# ---------------------------------------------------------------------------

def write_outputs(
    result: Any,
    formats: Sequence[str],
    directory: str | Path = ".",
    filename: str | None = None,
    region: str = "us-east-1",
) -> list[Path]:
    """
    Write `result` in each requested format and return the paths written.

    `region` only matters for json-asff: the Security Hub region the findings will be imported into.
    """
    unknown = [f for f in formats if f not in FORMATS]
    if unknown:
        raise ValueError(f"unknown output format(s): {', '.join(unknown)}")
    out_dir = Path(directory)
    out_dir.mkdir(parents=True, exist_ok=True)
    account = getattr(result, "account_id", "") or "account"
    stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
    stem = filename or f"trustblast-{account}-{stamp}"
    findings = all_findings(result)
    written: list[Path] = []
    for fmt in dict.fromkeys(formats):           # de-duplicate, keep order
        path = out_dir / f"{stem}.{_EXT[fmt]}"
        if fmt == "json":
            body = (result.model_dump_json(indent=2) if isinstance(result, FindingSet)
                    else json.dumps(result.to_dict(), indent=2))
        elif fmt == "sarif":
            body = json.dumps(to_sarif(findings), indent=2)
        elif fmt == "json-asff":
            from .asff import to_asff
            body = json.dumps(to_asff(findings, attack_ids_of, severity_of, region), indent=2)
        elif fmt == "json-ocsf":
            from .ocsf import to_ocsf
            body = json.dumps(to_ocsf(findings, attack_ids_of, severity_of), indent=2)
        else:
            body = to_csv(findings)
        path.write_text(body)
        written.append(path)
    return written
