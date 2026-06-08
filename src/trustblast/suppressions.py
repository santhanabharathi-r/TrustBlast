"""
Finding suppression management.

Suppressions are stored in ~/.trustblast/suppressions.json (global)
OR .trustblast-suppressions.json (project-local, takes precedence).

Format:
{
  "version": "1",
  "suppressions": [
    {
      "finding_id": "abc123...",
      "reason": "accepted risk — AWS service role, cannot be modified",
      "suppressed_by": "user@example.com",
      "suppressed_at": "2026-06-08T09:00:00Z",
      "expires_at": null
    }
  ]
}

Expired suppressions are automatically treated as active (not silently removed)
but flagged with a warning.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


GLOBAL_SUPPRESSIONS_FILE = Path.home() / ".trustblast" / "suppressions.json"
LOCAL_SUPPRESSIONS_FILE = Path(".trustblast-suppressions.json")


@dataclass
class Suppression:
    finding_id:    str
    reason:        str
    suppressed_by: str = ""
    suppressed_at: str = ""
    expires_at:    Optional[str] = None   # ISO-8601 or null

    def is_expired(self) -> bool:
        if not self.expires_at:
            return False
        try:
            expiry = datetime.fromisoformat(self.expires_at.replace("Z", "+00:00"))
            return datetime.now(timezone.utc) > expiry
        except (ValueError, AttributeError):
            return False

    def to_dict(self) -> dict:
        return {
            "finding_id":    self.finding_id,
            "reason":        self.reason,
            "suppressed_by": self.suppressed_by,
            "suppressed_at": self.suppressed_at,
            "expires_at":    self.expires_at,
        }


class SuppressionStore:
    """Loads, saves, and queries suppressions."""

    def __init__(self, path: Optional[Path] = None) -> None:
        if path:
            self._path = path
        elif LOCAL_SUPPRESSIONS_FILE.exists():
            self._path = LOCAL_SUPPRESSIONS_FILE
        else:
            self._path = GLOBAL_SUPPRESSIONS_FILE
        self._suppressions: dict[str, Suppression] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text())
            for s in raw.get("suppressions", []):
                sup = Suppression(**{k: v for k, v in s.items() if k in Suppression.__dataclass_fields__})
                self._suppressions[sup.finding_id] = sup
        except Exception:
            pass  # corrupt file — start fresh

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        data = {
            "version": "1",
            "suppressions": [s.to_dict() for s in self._suppressions.values()],
        }
        self._path.write_text(json.dumps(data, indent=2))

    def add(
        self,
        finding_id: str,
        reason: str,
        suppressed_by: str = "",
        expires_at: Optional[str] = None,
    ) -> Suppression:
        now = datetime.now(timezone.utc).isoformat()
        sup = Suppression(
            finding_id=finding_id,
            reason=reason,
            suppressed_by=suppressed_by,
            suppressed_at=now,
            expires_at=expires_at,
        )
        self._suppressions[finding_id] = sup
        self._save()
        return sup

    def remove(self, finding_id: str) -> bool:
        if finding_id in self._suppressions:
            del self._suppressions[finding_id]
            self._save()
            return True
        return False

    def is_suppressed(self, finding_id: str) -> tuple[bool, Optional[Suppression]]:
        """Returns (is_active_suppression, suppression_or_None)."""
        sup = self._suppressions.get(finding_id)
        if sup is None:
            return False, None
        if sup.is_expired():
            return False, sup  # expired — return so caller can warn
        return True, sup

    def list_all(self) -> list[Suppression]:
        return sorted(self._suppressions.values(), key=lambda s: s.suppressed_at, reverse=True)

    def filter_findings(
        self,
        findings: list,
        warn_expired: bool = True,
    ) -> tuple[list, list, int]:
        """
        Filter suppressed findings from a list of Finding objects.
        Returns (active_findings, suppressed_findings, expired_suppression_count).
        """
        active = []
        suppressed = []
        expired_count = 0
        for f in findings:
            active_sup, sup = self.is_suppressed(f.finding_id)
            if active_sup:
                suppressed.append(f)
            else:
                active.append(f)
                if sup is not None and sup.is_expired():
                    expired_count += 1
        return active, suppressed, expired_count

    @property
    def path(self) -> Path:
        return self._path
