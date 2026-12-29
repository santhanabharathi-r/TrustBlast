"""
AWS Security Finding Format (ASFF) output, for `securityhub batch-import-findings`.

The result is a JSON array of findings. Each one satisfies the AWS Security Hub
`BatchImportFindings` request model (checked in the tests with botocore's own validator).
"""

from __future__ import annotations

import re
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Any

from .attack import TACTICS
from .findings import Finding

SCHEMA_VERSION = "2018-10-08"
_MAX_TITLE, _MAX_DESCRIPTION, _MAX_REMEDIATION = 256, 1024, 512
_TACTIC_LABEL = {"TA0004": "Privilege Escalation", "TA0005": "Defense Evasion"}


def _clip(text: str, limit: int) -> str:
    text = " ".join(text.split()) or "-"
    return text if len(text) <= limit else text[: limit - 3].rstrip() + "..."


def _timestamp(value: str) -> str:
    """ISO-8601 UTC with milliseconds and a trailing Z, as ASFF expects."""
    try:
        dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except (ValueError, AttributeError):
        dt = datetime.now(UTC)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def _arn_parts(arn: str) -> tuple[str, str, str]:
    """(partition, account, resource-type) of an identity ARN; best effort."""
    parts = arn.split(":", 5)
    partition = parts[1] if len(parts) > 1 and parts[1] else "aws"
    account = parts[4] if len(parts) > 4 else ""
    kind = parts[5].split("/", 1)[0] if len(parts) > 5 else ""
    return partition, account, kind


def account_of(finding: Finding) -> str:
    return finding.account_id or _arn_parts(finding.analyzed_arn)[1]


def to_asff(
    findings: Sequence[Finding],
    attack_ids_of: Any,
    severity_of: Any,
    region: str = "us-east-1",
) -> list[dict[str, Any]]:
    """
    One ASFF finding per trustblast finding.

    `region` is the Security Hub home region used in ProductArn, i.e. where you will import them.
    IAM is global, so the resource carries no region of its own.
    """
    out: list[dict[str, Any]] = []
    for f in findings:
        partition, _, kind = _arn_parts(f.analyzed_arn)
        account = account_of(f)
        sev = severity_of(f)
        ids = attack_ids_of(f.pattern_id)
        tactics = [i for i in ids if i in TACTICS]
        types = [f"TTPs/{_TACTIC_LABEL[t]}" for t in tactics] or ["TTPs/Privilege Escalation"]
        types += [f"{types[0]}/{i}" for i in ids if re.fullmatch(r"T\d{4}(\.\d{3})?", i)]
        steps = " -> ".join(s.action for s in f.attack_path)
        remediation = sorted(f.remediation, key=lambda r: r.priority)
        asff: dict[str, Any] = {
            "SchemaVersion": SCHEMA_VERSION,
            "Id": f"trustblast/{f.finding_id}",
            "ProductArn": (
                f"arn:{partition}:securityhub:{region}:{account}:product/{account}/default"
            ),
            "GeneratorId": f"trustblast/{f.pattern_id}",
            "AwsAccountId": account,
            "Types": types,
            "CreatedAt": _timestamp(f.detected_at),
            "UpdatedAt": _timestamp(f.detected_at),
            "Severity": {"Label": sev},
            "Confidence": int(round(f.confidence.score * 100)),
            "Title": _clip(f.title, _MAX_TITLE),
            "Description": _clip(f.narrative or f"{f.title}. Path: {steps}", _MAX_DESCRIPTION),
            "Resources": [{
                "Type": {"role": "AwsIamRole", "user": "AwsIamUser"}.get(kind, "Other"),
                "Id": f.analyzed_arn,
                "Partition": partition if partition in ("aws", "aws-cn", "aws-us-gov") else "aws",
            }],
            "RecordState": "ACTIVE",
            "Workflow": {"Status": "NEW"},
            "FindingProviderFields": {
                "Severity": {"Label": sev},
                "Types": types,
                "Confidence": int(round(f.confidence.score * 100)),
            },
            "UserDefinedFields": {
                "pattern_id": f.pattern_id,
                "finding_type": f.finding_type.value,
                "path_length": str(f.path_length),
                "path": _clip(steps, 256),
                "confidence_level": f.confidence.level.value,
            },
        }
        if remediation:
            text = _clip(remediation[0].action, _MAX_REMEDIATION)
            asff["Remediation"] = {"Recommendation": {"Text": text}}
        out.append(asff)
    return out
