"""
trustblast v1 — Finding schema.
Frozen Pydantic v2 models. finding_id is deterministic SHA-256.
model_validator enforces all invariants at construction time.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

from pydantic import BaseModel, field_validator, model_validator

from .domain import (
    AssumptionCategory,
    ConfidenceLevelEnum,
    FindingType,
    PolicyType,
)


class EvidenceRecord(BaseModel, frozen=True):
    """Immutable slice of an AWS API response proving a permission claim."""
    source_api:   str              # IAM-action form e.g. "iam:GetPolicyVersion"
    raw_data:     dict[str, Any]
    account_id:   str
    retrieved_at: str              # ISO-8601 UTC


class PolicyStatementRef(BaseModel, frozen=True):
    """Unambiguous pointer to a specific statement in a specific policy version."""
    policy_arn:        str          # or "inline:<resource-arn>/<policy-name>"
    policy_type:       PolicyType
    policy_version_id: str          # e.g. "v3"; empty string for inline
    statement_index:   int          # 0-based
    effect:            str          # "Allow" | "Deny"
    actions_matched:   list[str]
    resources_matched: list[str]
    conditions:        dict[str, Any]
    evidence:          EvidenceRecord


class AttackStep(BaseModel, frozen=True):
    """One IAM action in the escalation path."""
    step_number:         int
    action:              str           # e.g. "iam:PassRole"
    target_arn:          str
    grants_new_identity: bool
    new_identity_arn:    str | None = None
    policy_ref:          PolicyStatementRef
    requires_conditions: list[str]     # unevaluated condition keys
    step_confidence:     float         # 0.0-1.0
    step_confidence_level: ConfidenceLevelEnum

    @field_validator("step_confidence_level", mode="before")
    @classmethod
    def derive_level(cls, v: Any, info: Any) -> ConfidenceLevelEnum:
        score = info.data.get("step_confidence")
        if score is not None:
            derived = ConfidenceLevelEnum.from_score(score)
            if isinstance(v, ConfidenceLevelEnum) and v != derived:
                raise ValueError(
                    f"step_confidence_level {v!r} inconsistent with "
                    f"step_confidence {score}; expected {derived!r}"
                )
            return derived
        return ConfidenceLevelEnum(v)

    @model_validator(mode="after")
    def validate_identity_chain(self) -> AttackStep:
        if self.grants_new_identity and self.new_identity_arn is None:
            raise ValueError("new_identity_arn required when grants_new_identity=True")
        if not self.grants_new_identity and self.new_identity_arn is not None:
            raise ValueError("new_identity_arn must be None when grants_new_identity=False")
        return self


class ConfidenceAssessment(BaseModel, frozen=True):
    """Numeric + qualitative confidence for a complete finding."""
    score:                     float
    level:                     ConfidenceLevelEnum
    unevaluated_policy_layers: list[PolicyType]
    scp_evaluated:             bool
    rationale:                 str
    step_confidence_floor:     float   # min(step.step_confidence) across path

    @model_validator(mode="after")
    def validate_consistency(self) -> ConfidenceAssessment:
        expected = ConfidenceLevelEnum.from_score(self.score)
        if self.level != expected:
            raise ValueError(
                f"level={self.level!r} inconsistent with score={self.score}; "
                f"expected {expected!r}"
            )
        if self.score > self.step_confidence_floor + 1e-9:
            raise ValueError(
                f"score={self.score} cannot exceed "
                f"step_confidence_floor={self.step_confidence_floor}"
            )
        return self


class AssumptionRecord(BaseModel, frozen=True):
    """Explicit assumption made during analysis with impact disclosure."""
    category:           AssumptionCategory
    description:        str
    impact_if_wrong:    str
    affects_confidence: bool


class RemediationStep(BaseModel, frozen=True):
    priority:             int    # 1 = highest
    action:               str
    breaks_functionality: bool
    verification:         str


class Finding(BaseModel, frozen=True):
    """One concrete path to administrative access. Use Finding.build() as constructor."""
    finding_id:   str              # deterministic SHA-256
    finding_type: FindingType
    analyzed_arn: str
    account_id:   str
    title:        str
    path_length:  int
    attack_path:  list[AttackStep]
    confidence:   ConfidenceAssessment
    assumptions:  list[AssumptionRecord]
    remediation:  list[RemediationStep]
    pattern_id:   str
    detected_at:  str              # ISO-8601 UTC
    # Human-readable attacker narrative — NOT part of finding_id
    narrative:    str = ""
    # Collection completeness — False when evidence for this finding is incomplete
    data_complete:  bool      = True
    missing_data:   list[str] = []

    @model_validator(mode="after")
    def validate_consistency(self) -> Finding:
        if self.path_length != len(self.attack_path):
            raise ValueError(
                f"path_length={self.path_length} != len(attack_path)={len(self.attack_path)}"
            )
        expected_id = Finding._compute_id(
            self.analyzed_arn, self.finding_type, self.attack_path, self.pattern_id
        )
        if self.finding_id != expected_id:
            raise ValueError(
                f"finding_id mismatch: stored={self.finding_id!r} "
                f"computed={expected_id!r}"
            )
        for step in self.attack_path:
            if self.confidence.score > step.step_confidence + 1e-9:
                raise ValueError(
                    f"Finding confidence {self.confidence.score} exceeds "
                    f"step {step.step_number} confidence {step.step_confidence}"
                )
        # Every unevaluated layer must have a corresponding AssumptionRecord
        layer_to_cat: dict[PolicyType, AssumptionCategory] = {
            PolicyType.SCP:                AssumptionCategory.NO_SCP_DATA,
            PolicyType.PERMISSION_BOUNDARY: AssumptionCategory.NO_PERMISSION_BOUNDARY,
            PolicyType.RESOURCE_BASED:      AssumptionCategory.NO_RESOURCE_POLICY,
        }
        assumption_cats = {a.category for a in self.assumptions}
        for layer, cat in layer_to_cat.items():
            if layer in self.confidence.unevaluated_policy_layers and cat not in assumption_cats:
                raise ValueError(
                    f"PolicyType.{layer.value} is unevaluated but no "
                    f"AssumptionRecord with category={cat.value}"
                )
        return self

    @staticmethod
    def _compute_id(
        analyzed_arn: str,
        finding_type: FindingType,
        attack_path: list[AttackStep],
        pattern_id: str = "",
    ) -> str:
        # pattern_id included so two findings with identical path steps but
        # different patterns (e.g. passrole_lambda vs passrole_ec2) get
        # distinct IDs — as seen when AdministratorAccess fires all passrole patterns.
        path_tuples = [
            (step.step_number, step.action, step.target_arn)
            for step in attack_path
        ]
        payload = json.dumps(
            [analyzed_arn, finding_type.value, pattern_id, path_tuples],
            sort_keys=True,
        )
        return hashlib.sha256(payload.encode()).hexdigest()

    @classmethod
    def build(
        cls,
        *,
        finding_type: FindingType,
        analyzed_arn: str,
        account_id: str,
        title: str,
        attack_path: list[AttackStep],
        confidence: ConfidenceAssessment,
        assumptions: list[AssumptionRecord],
        remediation: list[RemediationStep],
        pattern_id: str,
        detected_at: str,
        narrative: str = "",
        data_complete: bool = True,
        missing_data: list[str] | None = None,
    ) -> Finding:
        return cls(
            finding_id=cls._compute_id(analyzed_arn, finding_type, attack_path, pattern_id),
            finding_type=finding_type,
            analyzed_arn=analyzed_arn,
            account_id=account_id,
            title=title,
            path_length=len(attack_path),
            attack_path=attack_path,
            confidence=confidence,
            assumptions=assumptions,
            remediation=remediation,
            pattern_id=pattern_id,
            detected_at=detected_at,
            narrative=narrative,
            data_complete=data_complete,
            missing_data=missing_data or [],
        )


class FindingSet(BaseModel, frozen=True):
    """Top-level envelope returned by one analysis run."""
    run_id:               str
    account_id:           str
    analyzed_arn:         str
    scan_started_at:      str
    scan_completed_at:    str
    findings:             list[Finding]
    total_findings:       int  = 0
    has_high_confidence:  bool = False
    policy_layers_evaluated: list[PolicyType] = []
    incomplete_apis:      list[str] = []   # API calls that returned AccessDenied
    scan_complete:        bool = True      # False when incomplete_apis is non-empty
    pattern_file_version: str = ""         # Version of the pattern file used
    # Identity metadata — always populated, shown even when findings=0
    identity_metadata:    dict[str, Any] = {}        # node_type, user credentials, service_role, etc.
    # SCP auto-collection notes — populated when org_collector is used
    scp_collection_notes: list[str] = []
    # Blast radius score — populated by analyzer after findings are assembled
    blast_radius_score:   float      = 0.0   # 1.0–10.0; 0.0 = not computed
    blast_radius_level:   str        = ""    # CRITICAL/HIGH/MEDIUM/LOW/MINIMAL/""
    blast_radius_factors: list[str]  = []
    # Suppression count — populated by analyzer after suppression filtering
    suppressed_findings_count: int   = 0

    @model_validator(mode="after")
    def populate_derived(self) -> FindingSet:
        high = [
            f for f in self.findings
            if f.confidence.level in (ConfidenceLevelEnum.HIGH, ConfidenceLevelEnum.MEDIUM)
        ]
        all_unevaluated: set[PolicyType] = set()
        for f in self.findings:
            all_unevaluated.update(f.confidence.unevaluated_policy_layers)
        evaluated = [p for p in PolicyType if p not in all_unevaluated]
        object.__setattr__(self, "total_findings", len(self.findings))
        object.__setattr__(self, "has_high_confidence", bool(high))
        object.__setattr__(self, "policy_layers_evaluated", evaluated)
        object.__setattr__(self, "scan_complete", not bool(self.incomplete_apis))
        return self
