"""
trustblast audit trail — structured log of every AWS API call made during collection.
Security teams may need to document read-only access for compliance/chain-of-custody.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


@dataclass
class ApiCall:
    operation:   str       # e.g. "iam:GetRole"
    resource:    str       # ARN or identifier of the resource accessed
    timestamp:   str       # ISO-8601 UTC
    succeeded:   bool
    error_code:  str = ""  # empty if succeeded


@dataclass
class AuditTrail:
    """Records all AWS API calls made during a trustblast analysis run."""
    run_id:     str
    started_at: str
    calls:      list[ApiCall] = field(default_factory=list)

    def record(self, operation: str, resource: str, succeeded: bool, error_code: str = "") -> None:
        self.calls.append(ApiCall(
            operation=operation,
            resource=resource,
            timestamp=datetime.now(timezone.utc).isoformat(),
            succeeded=succeeded,
            error_code=error_code,
        ))

    def summary(self) -> dict[str, Any]:
        total = len(self.calls)
        denied = [c for c in self.calls if not c.succeeded]
        return {
            "total_calls":   total,
            "denied_calls":  len(denied),
            "denied_ops":    list({c.operation for c in denied}),
            "operations":    list({c.operation for c in self.calls}),
        }

    def save(self, path: str | Path) -> None:
        data = {
            "run_id":     self.run_id,
            "started_at": self.started_at,
            "summary":    self.summary(),
            "calls":      [
                {
                    "operation":  c.operation,
                    "resource":   c.resource,
                    "timestamp":  c.timestamp,
                    "succeeded":  c.succeeded,
                    "error_code": c.error_code,
                }
                for c in self.calls
            ],
        }
        Path(path).write_text(json.dumps(data, indent=2))
