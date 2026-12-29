"""
Pattern loading and matching engine.
EscalationPattern loaded from YAML. PatternMatcher checks
if a node's effective_permissions satisfy a pattern's steps.
"""

from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .domain import Permission


# Packaged inside the wheel so it works after `pip install`, not just from a checkout.
BUILTIN_PATTERNS_PATH = Path(__file__).parent / "data" / "builtin.yaml"

# Module-level pattern file version — populated by load_yaml()
PATTERN_FILE_VERSION: str = "unknown"


@dataclass(frozen=True)
class PermissionRequirement:
    action: str           # exact action or glob e.g. "iam:PassRole" or "iam:*"
    resource_match: str   # "*" or ARN pattern
    conditions: dict[str, Any] = field(default_factory=dict)

    def is_satisfied_by(self, perms: list[Permission]) -> bool:
        """True if any Permission in perms satisfies this requirement."""
        for p in perms:
            if p.covers_action(self.action):
                if p.resource == "*":
                    if not p.resource_excluded(self.resource_match):
                        return True
                elif fnmatch.fnmatch(p.resource, self.resource_match):
                    return True
        return False


@dataclass(frozen=True)
class EscalationStep:
    step_id:      int
    description:  str
    requirements: tuple[PermissionRequirement, ...]  # AND — all required

    def is_satisfied_by(self, perms: list[Permission]) -> bool:
        return all(req.is_satisfied_by(perms) for req in self.requirements)


@dataclass
class EscalationPattern:
    pattern_id:      str
    name:            str
    description:     str
    category:        str    # "direct_iam" | "compute_passrole" | "credential_access" | "cross_service"
    severity:        str    # "CRITICAL" | "HIGH" | "MEDIUM"
    base_confidence: float  # 0.0-1.0
    outcome:         str
    references:      list[str]
    remediation:     str
    steps:           list[EscalationStep]
    mitre:           tuple[str, ...] = ()   # ATT&CK technique ids, e.g. ("T1098.003",)
    source:          str = "builtin"          # "builtin" or the file a custom pattern came from

    @property
    def tactics(self) -> tuple[str, ...]:
        """ATT&CK tactic ids implied by the category (defense evasion vs privilege escalation)."""
        return (TACTIC_DEFENSE_EVASION,) if self.category == "defense_evasion" else (TACTIC_PRIVESC,)

    @property
    def attack_ids(self) -> tuple[str, ...]:
        """Tactic ids followed by technique ids, for tags and reports."""
        return self.tactics + self.mitre

    def matches(self, perms: list[Permission]) -> bool:
        """True if a single identity with `perms` can execute this escalation."""
        return all(step.is_satisfied_by(perms) for step in self.steps)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "EscalationPattern":
        steps = []
        for s in data.get("steps", []):
            reqs = tuple(
                PermissionRequirement(
                    action=r["action"],
                    resource_match=r.get("resource_match", "*"),
                    conditions=r.get("conditions", {}),
                )
                for r in s.get("required_permissions", [])
            )
            steps.append(EscalationStep(
                step_id=s["step_id"],
                description=s.get("description", ""),
                requirements=reqs,
            ))
        return cls(
            pattern_id=data["id"],
            name=data["name"],
            description=data.get("description", ""),
            category=data.get("category", "unknown"),
            severity=data.get("severity", "HIGH"),
            base_confidence=float(data.get("confidence_base", 0.8)),
            outcome=data.get("outcome", ""),
            references=data.get("references", []),
            remediation=data.get("remediation", ""),
            steps=steps,
            mitre=tuple(str(m) for m in data.get("mitre", []) or []),
        )

    @classmethod
    def load_yaml(cls, path: Path | None = None) -> list["EscalationPattern"]:
        global PATTERN_FILE_VERSION
        target = path or BUILTIN_PATTERNS_PATH
        with open(target) as f:
            raw = yaml.safe_load(f)
        PATTERN_FILE_VERSION = str(raw.get("version", "unknown"))
        return [cls.from_dict(p) for p in raw.get("patterns", [])]


TACTIC_PRIVESC = "TA0004"          # Privilege Escalation
TACTIC_DEFENSE_EVASION = "TA0005"  # Defense Evasion

_ATTACK_TECHNIQUE = re.compile(r"^T\d{4}(\.\d{3})?$")
_PATTERN_ID = re.compile(r"^[a-z0-9][a-z0-9_]*$")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW")

_extra_patterns: list[EscalationPattern] = []


class PatternFileError(ValueError):
    """A custom pattern file is invalid. Raised, never skipped: a silently dropped pattern
    would look like "no finding"."""


def set_extra_patterns(patterns: list[EscalationPattern]) -> None:
    """Patterns loaded with --custom-patterns; load_builtin_patterns() returns them too."""
    global _extra_patterns
    _extra_patterns = list(patterns)


def load_builtin_patterns() -> list[EscalationPattern]:
    """All patterns in effect: the built-in set plus any registered custom ones."""
    return EscalationPattern.load_yaml() + _extra_patterns


def _validate_pattern(data: Any, where: str) -> None:
    if not isinstance(data, dict):
        raise PatternFileError(f"{where}: a pattern must be a mapping")
    for key in ("id", "name", "steps"):
        if not data.get(key):
            raise PatternFileError(f"{where}: '{key}' is required")
    pid = str(data["id"])
    if not _PATTERN_ID.match(pid):
        raise PatternFileError(
            f"{where}: id {pid!r} must be lowercase letters, digits and underscores"
        )
    sev = str(data.get("severity", "HIGH")).upper()
    if sev not in SEVERITIES:
        raise PatternFileError(f"{where} ({pid}): severity must be one of {', '.join(SEVERITIES)}")
    try:
        conf = float(data.get("confidence_base", 0.8))
    except (TypeError, ValueError):
        raise PatternFileError(f"{where} ({pid}): confidence_base must be a number") from None
    if not 0.0 < conf <= 1.0:
        raise PatternFileError(f"{where} ({pid}): confidence_base must be in (0, 1]")
    for m in data.get("mitre", []) or []:
        if not _ATTACK_TECHNIQUE.match(str(m)):
            raise PatternFileError(
                f"{where} ({pid}): mitre {m!r} is not a technique id like T1098 or T1098.003"
            )
    steps = data["steps"]
    if not isinstance(steps, list):
        raise PatternFileError(f"{where} ({pid}): 'steps' must be a list")
    seen: set[int] = set()
    for s in steps:
        if not isinstance(s, dict) or not isinstance(s.get("step_id"), int):
            raise PatternFileError(f"{where} ({pid}): every step needs an integer step_id")
        if s["step_id"] in seen:
            raise PatternFileError(f"{where} ({pid}): duplicate step_id {s['step_id']}")
        seen.add(s["step_id"])
        reqs = s.get("required_permissions")
        if not reqs or not isinstance(reqs, list):
            raise PatternFileError(
                f"{where} ({pid}) step {s['step_id']}: required_permissions is empty"
            )
        for r in reqs:
            action = r.get("action") if isinstance(r, dict) else None
            if not isinstance(action, str) or not (":" in action or action == "*"):
                raise PatternFileError(
                    f"{where} ({pid}) step {s['step_id']}: "
                    f"action {action!r} must look like 'service:Action'"
                )


def load_custom_patterns(paths: list[str] | tuple[str, ...]) -> list[EscalationPattern]:
    """
    Load patterns from YAML files, or every *.yaml / *.yml in a directory (non-recursive, sorted).
    Same format as the built-in file. Ids must be unique and must not reuse a built-in id, so a
    custom file can never silently replace a shipped detection.
    """
    files: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            found = sorted([*p.glob("*.yaml"), *p.glob("*.yml")])
            if not found:
                raise PatternFileError(f"{p}: no .yaml/.yml files found")
            files.extend(found)
        elif p.is_file():
            files.append(p)
        else:
            raise PatternFileError(f"{p}: no such file or directory")

    builtin_ids = {x.pattern_id for x in EscalationPattern.load_yaml()}
    loaded: dict[str, str] = {}
    out: list[EscalationPattern] = []
    for f in files:
        try:
            raw = yaml.safe_load(f.read_text())
        except (OSError, yaml.YAMLError) as exc:
            raise PatternFileError(f"{f}: cannot read: {exc}") from exc
        if not isinstance(raw, dict) or not isinstance(raw.get("patterns"), list):
            raise PatternFileError(f"{f}: expected a mapping with a 'patterns' list")
        for i, entry in enumerate(raw["patterns"], start=1):
            _validate_pattern(entry, f"{f} pattern {i}")
            pid = str(entry["id"])
            if pid in builtin_ids:
                raise PatternFileError(f"{f}: id {pid!r} is a built-in pattern; choose another id")
            if pid in loaded:
                raise PatternFileError(f"{f}: id {pid!r} already defined in {loaded[pid]}")
            loaded[pid] = str(f)
            pat = EscalationPattern.from_dict({"category": "custom", **entry})
            pat.severity = pat.severity.upper()
            pat.source = str(f)
            out.append(pat)
    return out


def _action_matches(permission_action: str, required_action: str) -> bool:
    """True if permission_action satisfies required_action (glob or exact)."""
    pa = permission_action.lower()
    ra = required_action.lower()
    if pa == "*" or ra == "*":
        return True
    if ":" in pa and ":" in ra:
        pa_service, pa_name = pa.split(":", 1)
        ra_service, ra_name = ra.split(":", 1)
        if pa_service != ra_service and pa_service != "*":
            return False
        if pa_name == "*":
            return True
        # permission may use a glob (e.g. "attach*"); check both directions
        return (
            fnmatch.fnmatch(pa_name, ra_name)   # required is a glob
            or fnmatch.fnmatch(ra_name, pa_name)  # permission is a glob
            or pa_name == ra_name
        )
    return pa == ra
