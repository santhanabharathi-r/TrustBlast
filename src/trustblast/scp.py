"""
SCP (Service Control Policy) evaluation for trustblast.

Usage:
    trustblast analyze ARN --scp-file scps.json
    trustblast scan-account --scp-file scps.json

The SCP file can be:
  - A single IAM policy document: {"Version": "...", "Statement": [...]}
  - A list of policy documents: [{"Version": "...", ...}, ...]
  - AWS Organizations policy export format (with nested "content" field)

When an SCP unconditionally denies a required action, the finding is marked
scp_blocks=True and confidence is set to THEORETICAL (0.05).
When an SCP has conditions on the deny, the condition keys are noted but
the finding is not eliminated.
"""

from __future__ import annotations

import fnmatch
import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .conditions import EvalContext, Tri, evaluate

logger = logging.getLogger(__name__)


@dataclass
class SCPDenyRule:
    actions:    list[str]      # lowercased action patterns (may contain *)
    resources:  list[str]      # resource patterns
    conditions: dict[str, Any]  # conditions — empty = unconditional deny
    policy_name: str = ""
    not_actions:   list[str] = field(default_factory=list)  # Deny NotAction: all EXCEPT these
    not_resources: list[str] = field(default_factory=list)  # Deny NotResource: all EXCEPT these


class SCPEvaluator:
    """
    Evaluates whether a set of SCPs blocks specific IAM actions.
    Conservative: only eliminates findings when deny is unconditional.
    """

    def __init__(self, deny_rules: list[SCPDenyRule]) -> None:
        self._deny_rules = deny_rules

    @classmethod
    def from_file(cls, path: str | Path) -> SCPEvaluator:
        raw = json.loads(Path(path).read_text())
        return cls.from_data(raw)

    @classmethod
    def from_data(cls, data: Any) -> SCPEvaluator:
        """
        Parse SCP data in any of these formats:
        - Single policy document dict
        - List of policy document dicts
        - AWS Organizations format with "Content" or "content" field
        """
        docs: list[dict[str, Any]] = []

        if isinstance(data, list):
            for item in data:
                doc = _extract_policy_doc(item)
                if doc:
                    docs.append(doc)
        elif isinstance(data, dict):
            doc = _extract_policy_doc(data)
            if doc:
                docs.append(doc)

        rules: list[SCPDenyRule] = []
        for doc in docs:
            policy_name = doc.get("PolicyName", "")
            for stmt in doc.get("Statement", []):
                if stmt.get("Effect") != "Deny":
                    continue
                actions = stmt.get("Action", [])
                if isinstance(actions, str):
                    actions = [actions]
                not_actions = stmt.get("NotAction", [])
                if isinstance(not_actions, str):
                    not_actions = [not_actions]
                resources = stmt.get("Resource", ["*"])
                if isinstance(resources, str):
                    resources = [resources]
                not_resources = stmt.get("NotResource", [])
                if isinstance(not_resources, str):
                    not_resources = [not_resources]
                if not_actions and not actions:
                    actions = ["*"]  # Deny NotAction[X] == deny everything except X
                if not_resources and "Resource" not in stmt:
                    resources = ["*"]
                conditions = stmt.get("Condition", {})
                rules.append(SCPDenyRule(
                    actions=[a.lower() for a in actions],
                    resources=resources,
                    conditions=conditions,
                    policy_name=policy_name,
                    not_actions=[a.lower() for a in not_actions],
                    not_resources=list(not_resources),
                ))

        logger.info("SCPEvaluator loaded %d deny rules from %d documents", len(rules), len(docs))
        return cls(rules)

    def is_blocked(
        self,
        action: str,
        resource: str = "*",
        ctx: EvalContext | None = None,
    ) -> tuple[bool, bool, list[str]]:
        """
        Returns (is_unconditionally_blocked, is_conditionally_blocked, condition_keys).
        - is_unconditionally_blocked: safe to eliminate the finding
        - is_conditionally_blocked: reduce confidence, note conditions
        """
        action_lower = action.lower()
        unconditional = False
        conditional = False
        condition_keys: list[str] = []

        for rule in self._deny_rules:
            # Check action match
            action_matches = any(
                fnmatch.fnmatch(action_lower, pattern)
                for pattern in rule.actions
            )
            if not action_matches:
                continue
            if any(fnmatch.fnmatch(action_lower, na) for na in rule.not_actions):
                continue  # explicitly excluded from this Deny (NotAction)

            # Check resource match (basic)
            resource_matches = any(
                r == "*" or fnmatch.fnmatch(resource, r)
                for r in rule.resources
            )
            if not resource_matches:
                continue
            if rule.not_resources and (
                resource == "*"  # unknown target: it might be the excluded one, so don't eliminate
                or any(nr == "*" or fnmatch.fnmatch(resource, nr) for nr in rule.not_resources)
            ):
                continue  # resource excluded from this Deny (NotResource)

            if not rule.conditions:
                unconditional = True
            elif ctx is None:
                conditional = True
                for op_map in rule.conditions.values():
                    if isinstance(op_map, dict):
                        condition_keys.extend(op_map.keys())
            else:
                # Evaluate the Deny's condition for this principal. SCPs commonly exempt
                # specific roles (StringNotLike aws:PrincipalArn ...), which is decidable.
                v = evaluate(rule.conditions, ctx, "deny")
                if v.tri is Tri.TRUE:
                    unconditional = True      # the Deny definitely applies
                elif v.tri is Tri.UNKNOWN:
                    conditional = True
                    condition_keys.extend(v.unknown_keys)
                # FALSE: principal is exempt / deny avoidable -> rule does not block

        return unconditional, conditional, condition_keys

    def annotate_finding(self, finding: Any, ctx: EvalContext | None = None) -> Any:
        """
        Annotate a Finding based on SCP evaluation.
        Returns a new Finding with updated confidence if any step is SCP-blocked.
        Imports Finding locally to avoid circular imports.
        """
        from .domain import AssumptionCategory, ConfidenceLevelEnum
        from .findings import AssumptionRecord, ConfidenceAssessment

        blocked_steps: list[str] = []
        condition_keys: list[str] = []
        any_blocked = False

        for action in _actions_to_check(finding):
            unconditional, conditional, ckeys = self.is_blocked(action, ctx=ctx)
            if unconditional:
                blocked_steps.append(action)
                any_blocked = True
            elif conditional:
                condition_keys.extend(ckeys)

        if not any_blocked and not condition_keys:
            # The SCPs were evaluated and none of them stops this path: keep the score, but stop
            # reporting the SCP layer as unchecked.
            from .domain import PolicyType
            layers = [p for p in finding.confidence.unevaluated_policy_layers if p != PolicyType.SCP]
            checked = ConfidenceAssessment(
                score=finding.confidence.score,
                level=finding.confidence.level,
                unevaluated_policy_layers=layers,
                scp_evaluated=True,
                rationale=f"{finding.confidence.rationale} SCPs evaluated: no deny blocks this path.".strip(),
                step_confidence_floor=finding.confidence.step_confidence_floor,
            )
            return self._rebuild(finding, checked, list(finding.assumptions))

        # Build new confidence
        if any_blocked:
            new_score = 0.05  # THEORETICAL — SCP unconditionally blocks this
        elif condition_keys:
            new_score = min(finding.confidence.score, 0.4)  # LOW — conditional deny
        else:
            return finding

        new_level = ConfidenceLevelEnum.from_score(new_score)
        new_floor = min(finding.confidence.step_confidence_floor, new_score)

        new_confidence = ConfidenceAssessment(
            score=new_score,
            level=new_level,
            unevaluated_policy_layers=finding.confidence.unevaluated_policy_layers,
            scp_evaluated=True,
            rationale=(
                "SCP evaluated. "
                + (f"Unconditional deny blocks: {', '.join(blocked_steps)}. " if blocked_steps else "")
                + (f"Conditional deny found with keys: {', '.join(condition_keys)}" if condition_keys else "")
            ),
            step_confidence_floor=new_floor,
        )

        # Add SCP assumption record
        new_assumptions = list(finding.assumptions)
        if any_blocked:
            new_assumptions.append(AssumptionRecord(
                category=AssumptionCategory.NO_SCP_DATA,
                description=(
                    f"SCP unconditionally denies {', '.join(blocked_steps)}. "
                    f"This path is likely blocked by organizational policy."
                ),
                impact_if_wrong="If SCP is removed or modified, this path becomes viable.",
                affects_confidence=True,
            ))

        return self._rebuild(finding, new_confidence, new_assumptions)

    @staticmethod
    def _rebuild(finding: Any, confidence: Any, assumptions: list[Any]) -> Any:
        """Copy of `finding` with a new confidence/assumptions; the original if it cannot be rebuilt."""
        try:
            return finding.__class__.build(
                finding_type=finding.finding_type,
                analyzed_arn=finding.analyzed_arn,
                account_id=finding.account_id,
                title=finding.title,
                attack_path=list(finding.attack_path),
                confidence=confidence,
                assumptions=assumptions,
                remediation=list(finding.remediation),
                pattern_id=finding.pattern_id,
                detected_at=finding.detected_at,
                narrative=finding.narrative,
                data_complete=finding.data_complete,
                missing_data=list(finding.missing_data),
            )
        except Exception as e:
            logger.warning("Could not annotate finding with SCP data: %s", e)
            return finding


def _actions_to_check(finding: Any) -> list[str]:
    """
    Every concrete action the finding needs: the path's edge actions plus all permissions its
    pattern requires. A path edge such as iam:PassRole is only one of them; an SCP that denies
    lambda:CreateFunction breaks passrole_lambda just as well. Wildcard requirements are skipped
    (they describe "any of these", so one denied member does not block the pattern).
    """
    actions = [step.action for step in finding.attack_path]
    try:
        from .patterns import load_builtin_patterns
        pattern = next(
            (p for p in load_builtin_patterns() if p.pattern_id == finding.pattern_id), None
        )
    except Exception:  # pragma: no cover - pattern files are validated on load
        pattern = None
    if pattern is not None:
        for step in pattern.steps:
            for req in step.requirements:
                if "*" not in req.action and "?" not in req.action:
                    actions.append(req.action)
    return list(dict.fromkeys(actions))


def _as_policy_doc(content: Any) -> dict[str, Any] | None:
    """A policy body is either a JSON string or an already-parsed object."""
    if isinstance(content, str):
        try:
            content = json.loads(content)
        except Exception:
            return None
    return content if isinstance(content, dict) else None


def _extract_policy_doc(item: Any) -> dict[str, Any] | None:
    """Extract a policy document from various AWS formats."""
    if not isinstance(item, dict):
        return None
    # AWS Organizations format: {"PolicySummary": {...}, "Content": "...json..."}
    if "Content" in item:
        return _as_policy_doc(item["Content"])
    if "content" in item:
        return _as_policy_doc(item["content"])
    # Direct policy document
    if "Statement" in item:
        return item
    return None
