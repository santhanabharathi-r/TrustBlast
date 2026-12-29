"""
Pattern loading and matching engine.
EscalationPattern loaded from YAML. PatternMatcher checks
if a node's effective_permissions satisfy a pattern's steps.
"""

from __future__ import annotations

import fnmatch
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
        )

    @classmethod
    def load_yaml(cls, path: Path | None = None) -> list["EscalationPattern"]:
        global PATTERN_FILE_VERSION
        target = path or BUILTIN_PATTERNS_PATH
        with open(target) as f:
            raw = yaml.safe_load(f)
        PATTERN_FILE_VERSION = str(raw.get("version", "unknown"))
        return [cls.from_dict(p) for p in raw.get("patterns", [])]


def load_builtin_patterns() -> list[EscalationPattern]:
    return EscalationPattern.load_yaml()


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
