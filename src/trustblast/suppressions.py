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

import fnmatch
import json
import logging
from dataclasses import dataclass, field, asdict
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Any, Optional

import yaml

logger = logging.getLogger(__name__)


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


# ---------------------------------------------------------------------------
# Rule-based suppressions (YAML, meant to be reviewed and committed with the repo)
# ---------------------------------------------------------------------------

RULES_FILE_NAMES = ("trustblast-suppressions.yaml", ".trustblast-suppressions.yaml")


class SuppressionRulesError(ValueError):
    """The rules file is invalid. Raised, never ignored: a broken file must not silently
    change what is reported."""


@dataclass
class SuppressionRule:
    """
    Suppress findings that match ALL of the given matchers. Unlike a finding_id (a hash that
    changes whenever the path changes), a rule says "this identity may do this", which is what a
    reviewer actually accepted.
    """
    reason:     str
    id:         str = ""
    identity:   str = ""          # glob matched against the identity ARN or its name
    pattern:    str = ""          # glob matched against the pattern id
    finding_id: str = ""          # exact finding id
    owner:      str = ""
    expires:    Optional[date] = None

    def is_expired(self, today: Optional[date] = None) -> bool:
        return self.expires is not None and (today or datetime.now(timezone.utc).date()) > self.expires

    def matches(self, finding: Any) -> bool:
        if self.finding_id and finding.finding_id != self.finding_id:
            return False
        if self.pattern and not fnmatch.fnmatchcase(finding.pattern_id, self.pattern):
            return False
        if self.identity:
            arn = finding.analyzed_arn
            name = arn.rsplit("/", 1)[-1]
            if not (fnmatch.fnmatchcase(arn, self.identity) or fnmatch.fnmatchcase(name, self.identity)):
                return False
        return True

    @property
    def label(self) -> str:
        return self.id or self.reason[:40]


def _parse_expires(raw: Any, where: str) -> Optional[date]:
    if raw in (None, ""):
        return None
    if isinstance(raw, datetime):
        return raw.date()
    if isinstance(raw, date):
        return raw
    try:
        return date.fromisoformat(str(raw)[:10])
    except ValueError as exc:
        raise SuppressionRulesError(f"{where}: bad expires {raw!r}, use YYYY-MM-DD") from exc


def load_rules(path: Path) -> list[SuppressionRule]:
    """Parse and validate a rules file. Every entry needs a reason and at least one matcher."""
    try:
        raw = yaml.safe_load(path.read_text())
    except (OSError, yaml.YAMLError) as exc:
        raise SuppressionRulesError(f"cannot read {path}: {exc}") from exc
    if raw is None:
        return []
    if not isinstance(raw, dict) or not isinstance(raw.get("suppressions", []), list):
        raise SuppressionRulesError(f"{path}: expected a mapping with a 'suppressions' list")
    allowed = {"id", "identity", "pattern", "finding_id", "reason", "owner", "expires"}
    rules: list[SuppressionRule] = []
    for i, entry in enumerate(raw.get("suppressions", []), start=1):
        where = f"{path} entry {i}"
        if not isinstance(entry, dict):
            raise SuppressionRulesError(f"{where}: must be a mapping")
        unknown = set(entry) - allowed
        if unknown:
            raise SuppressionRulesError(f"{where}: unknown key(s) {sorted(unknown)}; valid: {sorted(allowed)}")
        reason = str(entry.get("reason") or "").strip()
        if not reason:
            raise SuppressionRulesError(f"{where}: 'reason' is required")
        if not any(entry.get(k) for k in ("identity", "pattern", "finding_id")):
            raise SuppressionRulesError(
                f"{where}: needs at least one of identity, pattern, finding_id "
                "(a rule with no matcher would hide every finding)"
            )
        rules.append(SuppressionRule(
            reason=reason, id=str(entry.get("id") or ""),
            identity=str(entry.get("identity") or ""), pattern=str(entry.get("pattern") or ""),
            finding_id=str(entry.get("finding_id") or ""), owner=str(entry.get("owner") or ""),
            expires=_parse_expires(entry.get("expires"), where),
        ))
    return rules


_rules_override: Optional[Path] = None
_rules_cache: dict[tuple[str, float], list[SuppressionRule]] = {}


def set_rules_file(path: Optional[str | Path]) -> None:
    """Use this rules file (None = auto-discover in the working directory)."""
    global _rules_override
    _rules_override = Path(path) if path else None
    if _rules_override is not None and not _rules_override.is_file():
        raise SuppressionRulesError(f"suppressions file not found: {_rules_override}")


def rules_path() -> Optional[Path]:
    if _rules_override is not None:
        return _rules_override
    for name in RULES_FILE_NAMES:
        if Path(name).is_file():
            return Path(name)
    return None


def active_rules() -> tuple[Optional[Path], list[SuppressionRule]]:
    """(path, all rules) for the configured/discovered file; cached per file version."""
    path = rules_path()
    if path is None:
        return None, []
    key = (str(path.resolve()), path.stat().st_mtime)
    if key not in _rules_cache:
        _rules_cache.clear()
        _rules_cache[key] = load_rules(path)
    return path, _rules_cache[key]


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
        rules_file, rules = active_rules()
        live_rules = [r for r in rules if not r.is_expired()]
        for r in rules:
            if r.is_expired() and warn_expired and (str(rules_file), r.label) not in _warned:
                _warned.add((str(rules_file), r.label))
                logger.warning("Suppression rule %r in %s expired on %s and is no longer applied",
                               r.label, rules_file, r.expires)
        for f in findings:
            active_sup, sup = self.is_suppressed(f.finding_id)
            if active_sup or any(r.matches(f) for r in live_rules):
                suppressed.append(f)
            else:
                active.append(f)
                if sup is not None and sup.is_expired():
                    expired_count += 1
        return active, suppressed, expired_count

    @property
    def path(self) -> Path:
        return self._path


_warned: set[tuple[str, str]] = set()
