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
from typing import Any, Optional

from .conditions import EvalContext, Tri, context_for_identity, evaluate, get_default_context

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
    def from_file(cls, path: str | Path) -> "SCPEvaluator":
        raw = json.loads(Path(path).read_text())
        return cls.from_data(raw)

    @classmethod
    def from_data(cls, data: Any) -> "SCPEvaluator":
        """
        Parse SCP data in any of these formats:
        - Single policy document dict
        - List of policy document dicts
        - AWS Organizations format with "Content" or "content" field
        """
        docs: list[dict] = []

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
        ctx: Optional[EvalContext] = None,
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

    def annotate_finding(self, finding: Any, ctx: Optional[EvalContext] = None) -> Any:
        """
        Annotate a Finding based on SCP evaluation.
        Returns a new Finding with updated confidence if any step is SCP-blocked.
        Imports Finding locally to avoid circular imports.
        """
        from .findings import AssumptionRecord, ConfidenceAssessment
        from .domain import AssumptionCategory, ConfidenceLevelEnum

        blocked_steps: list[str] = []
        condition_keys: list[str] = []
        any_blocked = False

        for step in finding.attack_path:
            unconditional, conditional, ckeys = self.is_blocked(step.action, ctx=ctx)
            if unconditional:
                blocked_steps.append(step.action)
                any_blocked = True
            elif conditional:
                condition_keys.extend(ckeys)

        if not any_blocked and not condition_keys:
            return finding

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
                f"SCP evaluated. "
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

        # Return new Finding using build()
        try:
            return finding.__class__.build(
                finding_type=finding.finding_type,
                analyzed_arn=finding.analyzed_arn,
                account_id=finding.account_id,
                title=finding.title,
                attack_path=list(finding.attack_path),
                confidence=new_confidence,
                assumptions=new_assumptions,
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


def _extract_policy_doc(item: Any) -> Optional[dict]:
    """Extract a policy document from various AWS formats."""
    if not isinstance(item, dict):
        return None
    # AWS Organizations format: {"PolicySummary": {...}, "Content": "...json..."}
    if "Content" in item:
        content = item["Content"]
        if isinstance(content, str):
            try:
                return json.loads(content)
            except Exception:
                return None
        return content
    if "content" in item:
        content = item["content"]
        if isinstance(content, str):
            try:
                return json.loads(content)
            except Exception:
                return None
        return content
    # Direct policy document
    if "Statement" in item:
        return item
    return None
