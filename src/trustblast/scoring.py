"""
Blast radius scoring — single 1–10 score per IAM identity.

Aggregates across all findings for an identity to produce one number
that is legible to engineers, managers, and auditors.

Scale:
  8.0–10.0  CRITICAL — direct path to admin, confidence HIGH
  6.0–7.9   HIGH     — escalation paths with confidence MEDIUM+
  4.0–5.9   MEDIUM   — escalation paths with low confidence or partial
  2.0–3.9   LOW      — minimal escalation capability
  1.0–1.9   MINIMAL  — no meaningful escalation paths

Score factors (additive):
  Base: 1.0
  + Highest-confidence direct admin (path_length=1, HIGH confidence): +4.0
  + Any direct admin path: +2.0
  + Any MEDIUM or higher confidence finding: +2.5
  + Any LOW confidence finding (if no MEDIUM): +1.0
  + CRITICAL-severity pattern count (≥5): +1.5, (≥3): +1.0, (≥1): +0.5
  + Defense evasion patterns present: +1.0
  + Supply chain patterns present: +0.5
  + Many findings (≥20): +1.0, (≥10): +0.5
  - Permission boundary applied: −0.5
  - Service role (trust policy service-only): −1.0
  Clamped: max(1.0, min(10.0, score))
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

DEFENSE_EVASION_PATTERNS = frozenset({
    "cloudtrail_stop_logging", "guardduty_delete_detector", "config_stop_recording",
    "securityhub_disable_controls", "macie_disable", "access_analyzer_delete",
    "cloudwatch_delete_alarms", "waf_delete_protection",
})

SUPPLY_CHAIN_PATTERNS = frozenset({
    "codecommit_git_push", "ecr_put_image_supply_chain",
    "s3_batch_operations_with_passrole",
})

CRITICAL_SEVERITY_PATTERNS = frozenset({
    "attach_policy", "attach_user_policy", "put_role_inline_policy", "put_user_inline_policy",
    "put_group_policy", "attach_group_policy", "create_policy_version", "update_assume_role_policy",
    "create_login_profile", "update_login_profile", "add_user_to_group",
    "create_user_and_attach_policy", "create_role_and_attach_policy",
    "sagemaker_presigned_notebook_url", "sts_get_federation_token",
    "passrole_lambda", "passrole_ec2", "passrole_cloudformation", "passrole_stepfunctions",
    "passrole_eventbridge", "passrole_codepipeline", "passrole_codestar", "passrole_rolesanywhere",
    "create_saml_provider", "update_saml_provider", "create_oidc_provider",
    "cloudtrail_stop_logging", "guardduty_delete_detector",
    "organizations_create_account", "organizations_leave_org", "organizations_modify_policies",
    "acm_export_private_key", "route53_modify_records", "lakeformation_grant_permissions",
    "codecommit_git_push", "ecr_put_image_supply_chain",
})


@dataclass
class BlastRadiusScore:
    score: float              # 1.0–10.0
    risk_level: str           # CRITICAL / HIGH / MEDIUM / LOW / MINIMAL
    factors: list[str]        # human-readable factor list
    finding_count: int
    suppressed_count: int = 0


def compute_blast_radius(
    findings: list[Any],           # list[Finding]
    is_service_role: bool = False,
    has_permission_boundary: bool = False,
    suppressed_count: int = 0,
) -> BlastRadiusScore:
    """
    Compute blast radius score from a list of Finding objects.
    Returns BlastRadiusScore with score, risk_level, and human-readable factors.
    """
    score = 1.0
    factors: list[str] = []

    if not findings:
        return BlastRadiusScore(
            score=1.0, risk_level="MINIMAL",
            factors=["No escalation paths found"],
            finding_count=0, suppressed_count=suppressed_count,
        )

    from .domain import ConfidenceLevelEnum

    confidences = [f.confidence.score for f in findings]
    max_conf = max(confidences)
    pattern_ids = {f.pattern_id for f in findings}
    direct_admin = [f for f in findings if f.path_length == 1]
    high_conf_direct = [f for f in direct_admin if f.confidence.score >= 0.85]

    # Highest-confidence direct admin (worst case)
    if high_conf_direct:
        score += 4.0
        factors.append(f"Direct admin path (HIGH confidence): +4.0")
    elif direct_admin:
        score += 2.0
        factors.append(f"Direct admin path (lower confidence): +2.0")

    # Confidence level of best non-direct finding
    best_non_direct = [f for f in findings if f.path_length > 1]
    if best_non_direct:
        best_conf = max(f.confidence.score for f in best_non_direct)
        if best_conf >= 0.5:
            score += 2.5
            factors.append(f"Multi-hop escalation path (MEDIUM+ confidence): +2.5")
        elif best_conf >= 0.2:
            score += 1.0
            factors.append(f"Multi-hop escalation path (LOW confidence): +1.0")

    # CRITICAL-severity pattern count
    critical_count = len(pattern_ids & CRITICAL_SEVERITY_PATTERNS)
    if critical_count >= 5:
        score += 1.5
        factors.append(f"{critical_count} CRITICAL-severity patterns: +1.5")
    elif critical_count >= 3:
        score += 1.0
        factors.append(f"{critical_count} CRITICAL-severity patterns: +1.0")
    elif critical_count >= 1:
        score += 0.5
        factors.append(f"{critical_count} CRITICAL-severity pattern(s): +0.5")

    # Defense evasion
    evasion = pattern_ids & DEFENSE_EVASION_PATTERNS
    if evasion:
        score += 1.0
        factors.append(f"Defense evasion capability ({len(evasion)} pattern(s)): +1.0")

    # Supply chain
    supply = pattern_ids & SUPPLY_CHAIN_PATTERNS
    if supply:
        score += 0.5
        factors.append(f"Supply chain attack capability: +0.5")

    # Volume
    n = len(findings)
    if n >= 20:
        score += 1.0
        factors.append(f"{n} total findings (high volume): +1.0")
    elif n >= 10:
        score += 0.5
        factors.append(f"{n} total findings (moderate volume): +0.5")

    # Mitigations
    if has_permission_boundary:
        score -= 0.5
        factors.append("Permission boundary applied: −0.5")

    if is_service_role:
        score -= 1.0
        factors.append("Service role (service-only trust policy — harder to exploit directly): −1.0")

    score = round(max(1.0, min(10.0, score)), 1)

    if score >= 8.0:
        risk_level = "CRITICAL"
    elif score >= 6.0:
        risk_level = "HIGH"
    elif score >= 4.0:
        risk_level = "MEDIUM"
    elif score >= 2.0:
        risk_level = "LOW"
    else:
        risk_level = "MINIMAL"

    return BlastRadiusScore(
        score=score,
        risk_level=risk_level,
        factors=factors,
        finding_count=len(findings),
        suppressed_count=suppressed_count,
    )
