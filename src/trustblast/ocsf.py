"""
OCSF output: one Detection Finding (class 2004, category Findings) per finding.

Field names, required attributes and enum values follow the public OCSF schema at version
`OCSF_VERSION`. Findings are written as a JSON array.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from . import __version__
from .asff import _arn_parts, account_of
from .attack import TACTICS, TECHNIQUES, split_technique
from .findings import Finding

OCSF_VERSION = "1.3.0"

_SEVERITY_ID = {"INFORMATIONAL": 1, "LOW": 2, "MEDIUM": 3, "HIGH": 4, "CRITICAL": 5}
_SEVERITY_NAME = {1: "Informational", 2: "Low", 3: "Medium", 4: "High", 5: "Critical"}
# THEORETICAL and anything else maps to 0 (Unknown)
_CONFIDENCE_ID = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}
_CONFIDENCE_NAME = {0: "Unknown", 1: "Low", 2: "Medium", 3: "High"}


def _epoch_ms(value: str) -> int:
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        dt = datetime.now(UTC)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return int(dt.timestamp() * 1000)


def _named(uid: str, names: dict[str, str]) -> dict[str, str]:
    obj = {"uid": uid}
    if uid in names:
        obj["name"] = names[uid]
    return obj


def _attacks(attack_ids: Sequence[str]) -> list[dict[str, Any]]:
    tactics = [_named(i, TACTICS) for i in attack_ids if i in TACTICS]
    attacks: list[dict[str, Any]] = []
    for tid in (i for i in attack_ids if i not in TACTICS):
        base, sub = split_technique(tid)
        entry: dict[str, Any] = {"tactics": tactics, "technique": _named(base, TECHNIQUES)}
        if sub:
            entry["sub_technique"] = _named(sub, TECHNIQUES)
        attacks.append(entry)
    if not attacks and tactics:
        attacks.append({"tactics": tactics})
    return attacks


def to_ocsf(
    findings: Sequence[Finding], attack_ids_of: Any, severity_of: Any
) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in findings:
        partition, _, kind = _arn_parts(f.analyzed_arn)
        account = account_of(f)
        sev_id = _SEVERITY_ID.get(severity_of(f), 0)
        conf_id = _CONFIDENCE_ID.get(f.confidence.level.value, 0)
        created = _epoch_ms(f.detected_at)
        steps = [s.action for s in f.attack_path]
        remediation = sorted(f.remediation, key=lambda r: r.priority)
        event: dict[str, Any] = {
            "activity_id": 1,
            "activity_name": "Create",
            "category_uid": 2,
            "category_name": "Findings",
            "class_uid": 2004,
            "class_name": "Detection Finding",
            "type_uid": 200401,
            "type_name": "Detection Finding: Create",
            "severity_id": sev_id,
            "severity": _SEVERITY_NAME.get(sev_id, "Unknown"),
            "status_id": 1,
            "status": "New",
            "confidence_id": conf_id,
            "confidence": _CONFIDENCE_NAME[conf_id],
            "confidence_score": int(round(f.confidence.score * 100)),
            "time": created,
            "message": f.title,
            "metadata": {
                "version": OCSF_VERSION,
                "product": {
                    "name": "trustblast", "vendor_name": "trustblast", "version": __version__,
                },
            },
            "cloud": {"provider": "AWS", "account": {"uid": account}},
            "finding_info": {
                "uid": f.finding_id,
                "title": f.title,
                "desc": f.narrative or f"{f.title}. Path: " + " -> ".join(steps),
                "types": [f.pattern_id],
                "created_time": created,
                "product_uid": "trustblast",
                "attacks": _attacks(attack_ids_of(f.pattern_id)),
            },
            "resources": [{
                "uid": f.analyzed_arn,
                "name": f.analyzed_arn.rsplit("/", 1)[-1],
                "type": {"role": "AWS::IAM::Role", "user": "AWS::IAM::User"}.get(kind, "Other"),
                "cloud_partition": partition,
                "region": "global",
                "owner": {"account": {"uid": account}},
            }],
            "unmapped": {
                "pattern_id": f.pattern_id,
                "finding_type": f.finding_type.value,
                "path_length": f.path_length,
                "path": steps,
                "confidence_level": f.confidence.level.value,
            },
        }
        if remediation:
            event["remediation"] = {"desc": remediation[0].action}
        out.append(event)
    return out
