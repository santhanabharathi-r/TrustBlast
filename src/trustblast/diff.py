"""
trustblast diff engine.

Compares two scan results (FindingSet or AccountScanResult JSON) and produces
a structured diff: new escalation paths, remediated paths, score changes.

Handles both:
  - Single-identity scans (FindingSet from `trustblast analyze`)
  - Account-wide scans (AccountScanResult from `trustblast scan-account`)
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from .export import severity_for_pattern

_RANK = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


@dataclass
class FindingChange:
    finding_id:    str
    arn:           str
    identity_name: str
    pattern_id:    str
    confidence:    float
    confidence_level: str
    title:         str
    finding_type:  str
    severity:      str = "MEDIUM"   # of the pattern: CRITICAL/HIGH/MEDIUM/LOW (not the confidence)


@dataclass
class ScoreChange:
    arn:           str
    identity_name: str
    before_score:  float
    before_level:  str
    after_score:   float
    after_level:   str
    delta:         float   # after - before (positive = worse)


@dataclass
class ScanDiff:
    baseline_file:  str
    current_file:   str
    baseline_time:  str
    current_time:   str
    scan_type:      str   # "single" or "account"

    new_findings:        list[FindingChange] = field(default_factory=list)
    remediated_findings: list[FindingChange] = field(default_factory=list)
    score_changes:       list[ScoreChange]   = field(default_factory=list)
    new_identities:      list[str]           = field(default_factory=list)
    cleared_identities:  list[str]           = field(default_factory=list)

    @property
    def has_regressions(self) -> bool:
        """True if any new findings introduced."""
        return bool(self.new_findings)

    @property
    def max_new_confidence(self) -> float:
        """Highest confidence of new findings (0.0 if none)."""
        if not self.new_findings:
            return 0.0
        return max(f.confidence for f in self.new_findings)

    @property
    def severity_summary(self) -> str:
        """Highest pattern severity among the new findings: CRITICAL/HIGH/MEDIUM/LOW, or NONE."""
        if not self.new_findings:
            return "NONE"
        return max((f.severity for f in self.new_findings), key=lambda s: _RANK.get(s, 0))

    def at_or_above(self, min_severity: str | None) -> ScanDiff:
        """Copy of this diff keeping only new findings at or above `min_severity`."""
        if not min_severity:
            return self
        floor = _RANK[min_severity.upper()]
        kept = [f for f in self.new_findings if _RANK.get(f.severity, 0) >= floor]
        return replace(self, new_findings=kept)

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_file":  self.baseline_file,
            "current_file":   self.current_file,
            "baseline_time":  self.baseline_time,
            "current_time":   self.current_time,
            "scan_type":      self.scan_type,
            "has_regressions": self.has_regressions,
            "severity_summary": self.severity_summary,
            "summary": {
                "new_findings":        len(self.new_findings),
                "remediated_findings": len(self.remediated_findings),
                "new_identities":      len(self.new_identities),
                "cleared_identities":  len(self.cleared_identities),
                "score_regressions":   len([s for s in self.score_changes if s.delta > 0]),
            },
            "new_findings":        [_finding_change_dict(f) for f in self.new_findings],
            "remediated_findings": [_finding_change_dict(f) for f in self.remediated_findings],
            "score_changes":       [_score_change_dict(s) for s in self.score_changes],
            "new_identities":      self.new_identities,
            "cleared_identities":  self.cleared_identities,
        }


def _finding_change_dict(f: FindingChange) -> dict[str, Any]:
    return {
        "finding_id":    f.finding_id,
        "arn":           f.arn,
        "identity_name": f.identity_name,
        "pattern_id":    f.pattern_id,
        "confidence":    f.confidence,
        "confidence_level": f.confidence_level,
        "severity":      f.severity,
        "title":         f.title,
    }


def _score_change_dict(s: ScoreChange) -> dict[str, Any]:
    return {
        "arn":           s.arn,
        "identity_name": s.identity_name,
        "before_score":  s.before_score,
        "before_level":  s.before_level,
        "after_score":   s.after_score,
        "after_level":   s.after_level,
        "delta":         s.delta,
    }


def _detect_scan_type(data: dict[str, Any]) -> str:
    """Detect if JSON is a FindingSet (single) or AccountScanResult (account)."""
    if "findings" in data and "analyzed_arn" in data:
        return "single"
    if "results" in data and "total_identities_analyzed" in data:
        return "account"
    raise ValueError("Unrecognized scan file format. Expected FindingSet or AccountScanResult.")


def _extract_findings_from_single(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract {finding_id: finding_dict} from a FindingSet."""
    arn = data.get("analyzed_arn", "unknown")
    identity_name = arn.split("/")[-1]
    result = {}
    for f in data.get("findings", []):
        result[f["finding_id"]] = {
            "arn": arn,
            "identity_name": identity_name,
            "finding_id": f["finding_id"],
            "pattern_id": f.get("pattern_id", "unknown"),
            "confidence": f.get("confidence", {}).get("score", 0.0),
            "confidence_level": f.get("confidence", {}).get("level", ""),
            "title": f.get("title", ""),
            "finding_type": f.get("finding_type", ""),
            "severity": severity_for_pattern(f.get("pattern_id", "unknown")),
        }
    return result


def _extract_findings_from_account(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """Extract {finding_id: finding_dict} from an AccountScanResult."""
    result = {}
    for identity in data.get("results", []):
        arn = identity.get("arn", "")
        identity_name = identity.get("name", arn.split("/")[-1])
        for f in identity.get("findings", []):
            result[f["finding_id"]] = {
                "arn": arn,
                "identity_name": identity_name,
                "finding_id": f["finding_id"],
                "pattern_id": f.get("pattern_id", "unknown"),
                "confidence": f.get("confidence", {}).get("score", 0.0),
                "confidence_level": f.get("confidence", {}).get("level", ""),
                "title": f.get("title", ""),
                "finding_type": f.get("finding_type", ""),
                "severity": severity_for_pattern(f.get("pattern_id", "unknown")),
            }
    return result


def _extract_scores_from_single(data: dict[str, Any]) -> dict[str, tuple[float, str]]:
    arn = data.get("analyzed_arn", "")
    return {
        arn: (
            data.get("blast_radius_score", 0.0),
            data.get("blast_radius_level", ""),
        )
    }


def _extract_scores_from_account(data: dict[str, Any]) -> dict[str, tuple[float, str]]:
    result = {}
    for identity in data.get("results", []):
        arn = identity.get("arn", "")
        result[arn] = (
            identity.get("blast_radius_score", 0.0),
            identity.get("blast_radius_level", ""),
        )
    return result


def compute_diff(baseline_path: str | Path, current_path: str | Path) -> ScanDiff:
    """
    Compute the diff between two scan result files.
    Handles both FindingSet (single identity) and AccountScanResult (account-wide).
    """
    b_path = Path(baseline_path)
    c_path = Path(current_path)

    b_data = json.loads(b_path.read_text())
    c_data = json.loads(c_path.read_text())

    b_type = _detect_scan_type(b_data)
    c_type = _detect_scan_type(c_data)

    if b_type != c_type:
        raise ValueError(
            f"Scan type mismatch: baseline is '{b_type}', current is '{c_type}'. "
            f"Both must be the same type (both from `analyze` or both from `scan-account`)."
        )

    scan_type = b_type

    # Extract findings and scores
    if scan_type == "single":
        b_findings = _extract_findings_from_single(b_data)
        c_findings = _extract_findings_from_single(c_data)
        b_scores = _extract_scores_from_single(b_data)
        c_scores = _extract_scores_from_single(c_data)
    else:
        b_findings = _extract_findings_from_account(b_data)
        c_findings = _extract_findings_from_account(c_data)
        b_scores = _extract_scores_from_account(b_data)
        c_scores = _extract_scores_from_account(c_data)

    # New findings: in current but not baseline
    new_finding_ids = set(c_findings.keys()) - set(b_findings.keys())
    new_findings = [
        FindingChange(**{k: v for k, v in c_findings[fid].items() if k in FindingChange.__dataclass_fields__})
        for fid in new_finding_ids
    ]
    new_findings.sort(key=lambda f: (-f.confidence, f.pattern_id))

    # Remediated: in baseline but not current
    remediated_ids = set(b_findings.keys()) - set(c_findings.keys())
    remediated_findings = [
        FindingChange(**{k: v for k, v in b_findings[fid].items() if k in FindingChange.__dataclass_fields__})
        for fid in remediated_ids
    ]

    # Score changes
    score_changes = []
    all_arns = set(b_scores.keys()) | set(c_scores.keys())
    for arn in all_arns:
        b_score, b_level = b_scores.get(arn, (0.0, ""))
        c_score, c_level = c_scores.get(arn, (0.0, ""))
        if abs(c_score - b_score) >= 0.1:  # only notable changes
            name = arn.split("/")[-1]
            score_changes.append(ScoreChange(
                arn=arn, identity_name=name,
                before_score=b_score, before_level=b_level,
                after_score=c_score, after_level=c_level,
                delta=round(c_score - b_score, 1),
            ))
    score_changes.sort(key=lambda s: -abs(s.delta))

    # New/cleared identities (account-wide only)
    new_identities: list[str] = []
    cleared_identities: list[str] = []
    if scan_type == "account":
        b_arns_with_findings = {f["arn"] for f in b_findings.values()}
        c_arns_with_findings = {f["arn"] for f in c_findings.values()}
        new_identities = sorted(c_arns_with_findings - b_arns_with_findings)
        cleared_identities = sorted(b_arns_with_findings - c_arns_with_findings)

    # Extract timestamps
    b_time = b_data.get("scan_started_at", b_data.get("scan_completed_at", ""))
    c_time = c_data.get("scan_started_at", c_data.get("scan_completed_at", ""))

    return ScanDiff(
        baseline_file=str(b_path),
        current_file=str(c_path),
        baseline_time=b_time,
        current_time=c_time,
        scan_type=scan_type,
        new_findings=new_findings,
        remediated_findings=remediated_findings,
        score_changes=score_changes,
        new_identities=new_identities,
        cleared_identities=cleared_identities,
    )
