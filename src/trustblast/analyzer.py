"""
trustblast v1 — Analyzer
Orchestrates: collector → graph → pathfinder → findings
"""

from __future__ import annotations

import json
import logging
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from . import patterns as _patterns_module
from .audit import AuditTrail
from .collector import (
    EDGE_TYPE_TO_PATTERN,
    IdentityNotFoundError,
    collect,
    normalize_identity_arn,
)
from .conditions import EvalContext, context_for_identity, get_default_context
from .domain import AssumptionCategory, ConfidenceLevelEnum, FindingType, NodeType, PolicyType
from .findings import (
    AssumptionRecord,
    ConfidenceAssessment,
    Finding,
    FindingSet,
    RemediationStep,
)
from .graph import AttackPath, IdentityGraph, IdentityNode
from .pathfinder import PathFinder
from .patterns import EscalationPattern, load_builtin_patterns

logger = logging.getLogger(__name__)


@dataclass
class IdentityResult:
    arn:                str
    name:               str
    node_type:          str
    finding_count:      int
    highest_confidence: float
    findings:           list[Any]  # list[Finding]
    blast_radius_score: float = 0.0
    blast_radius_level: str   = ""


@dataclass
class AccountScanResult:
    run_id:                       str
    account_id:                   str
    scan_started_at:              str
    scan_completed_at:            str
    total_identities_analyzed:    int
    identities_with_findings:     int
    results:                      list[Any]  # list[IdentityResult]
    incomplete_apis:              list[Any]  # list[str]
    scan_complete:                bool
    pattern_file_version:         str

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "account_id": self.account_id,
            "scan_started_at": self.scan_started_at,
            "scan_completed_at": self.scan_completed_at,
            "total_identities_analyzed": self.total_identities_analyzed,
            "identities_with_findings": self.identities_with_findings,
            "scan_complete": self.scan_complete,
            "pattern_file_version": self.pattern_file_version,
            "incomplete_apis": self.incomplete_apis,
            "results": [
                {
                    "arn": r.arn,
                    "name": r.name,
                    "node_type": r.node_type,
                    "finding_count": r.finding_count,
                    "highest_confidence": r.highest_confidence,
                    "blast_radius_score": r.blast_radius_score,
                    "blast_radius_level": r.blast_radius_level,
                    "findings": [
                        json.loads(f.model_dump_json()) for f in r.findings
                    ],
                }
                for r in self.results
            ],
        }


def _utcnow() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# V1: we never evaluate SCP or PERMISSION_BOUNDARY
_UNEVALUATED_LAYERS = [PolicyType.SCP, PolicyType.PERMISSION_BOUNDARY]

_DEFAULT_ASSUMPTIONS = [
    AssumptionRecord(
        category=AssumptionCategory.NO_SCP_DATA,
        description="AWS Organizations SCP data was not collected or evaluated.",
        impact_if_wrong="An SCP could restrict the actions in this escalation path, "
                        "making one or more steps impossible.",
        affects_confidence=True,
    ),
    AssumptionRecord(
        category=AssumptionCategory.NO_PERMISSION_BOUNDARY,
        description="Permission boundaries were not evaluated for this identity.",
        impact_if_wrong="A permission boundary could restrict the actions available "
                        "to this identity, preventing escalation.",
        affects_confidence=True,
    ),
]

_REMEDIATION_BY_PATTERN: dict[str, list[RemediationStep]] = {
    "passrole_lambda": [
        RemediationStep(
            priority=1,
            action="Restrict iam:PassRole to specific execution role ARNs. "
                   "Remove lambda:CreateFunction or lambda:InvokeFunction if not needed.",
            breaks_functionality=True,
            verification="Run iam:SimulatePrincipalPolicy to confirm iam:PassRole is denied "
                         "for privileged role ARNs.",
        )
    ],
    "passrole_ec2": [
        RemediationStep(
            priority=1,
            action="Restrict iam:PassRole resource to specific instance profile role ARNs. "
                   "Enable IMDSv2 on all EC2 instances.",
            breaks_functionality=True,
            verification="Attempt ec2:RunInstances with privileged instance profile "
                         "and confirm the API call is denied.",
        )
    ],
    "create_policy_version": [
        RemediationStep(
            priority=1,
            action="Remove iam:CreatePolicyVersion and iam:SetDefaultPolicyVersion "
                   "from this identity's policies.",
            breaks_functionality=False,
            verification="Run iam:SimulatePrincipalPolicy for iam:CreatePolicyVersion "
                         "and confirm denied.",
        )
    ],
    "attach_policy": [
        RemediationStep(
            priority=1,
            action="Remove iam:AttachRolePolicy and iam:AttachUserPolicy from "
                   "non-administrator identities. Consider an SCP deny for AdministratorAccess attachment.",
            breaks_functionality=False,
            verification="Attempt to attach AdministratorAccess policy and confirm deny.",
        )
    ],
    "create_access_key": [
        RemediationStep(
            priority=1,
            action="Remove iam:CreateAccessKey or restrict it to the identity's own ARN "
                   "using aws:RequestedRegion and iam:TargetedLoggedInUser conditions.",
            breaks_functionality=False,
            verification="Attempt iam:CreateAccessKey on another user and confirm deny.",
        )
    ],
    "update_assume_role_policy": [
        RemediationStep(
            priority=1,
            action="Remove iam:UpdateAssumeRolePolicy from non-administrator identities. "
                   "Apply SCP to protect critical role trust policies.",
            breaks_functionality=False,
            verification="Attempt iam:UpdateAssumeRolePolicy on admin roles and confirm deny.",
        )
    ],
}

_DEFAULT_REMEDIATION = RemediationStep(
    priority=1,
    action="Review and restrict the IAM permissions identified in this finding. "
           "Apply least-privilege principles.",
    breaks_functionality=False,
    verification="Run iam:SimulatePrincipalPolicy to confirm the escalation path is blocked.",
)

# ---------------------------------------------------------------------------
# Narrative templates — attacker-perspective, references actual names
# ---------------------------------------------------------------------------

def _generate_narrative(
    pattern_id: str,
    attack_path: list[Any],
    analyzed_arn: str,
) -> str:
    """
    Generate a plain-English attacker narrative for a finding.
    References actual ARNs and role names from the attack path.
    """
    identity_name = analyzed_arn.split("/")[-1]

    _narratives: dict[str, str] = {
        "passrole_lambda": (
            f"An attacker with access to {identity_name} can call iam:PassRole to assign "
            f"an admin execution role to a new Lambda function, then invoke that function "
            f"to execute arbitrary code under the passed role's permissions. "
            f"If the passed role has AdministratorAccess, full account compromise is achieved "
            f"in two API calls: lambda:CreateFunction followed by lambda:InvokeFunction."
        ),
        "passrole_ec2": (
            f"An attacker with access to {identity_name} can launch an EC2 instance "
            f"with an admin IAM instance profile attached. Once the instance is running, "
            f"the attacker retrieves admin credentials from the instance metadata service "
            f"(IMDSv1: no authentication required; IMDSv2: requires session token). "
            f"Full account access is achieved via the instance profile's permissions."
        ),
        "passrole_ecs": (
            f"An attacker with access to {identity_name} can register an ECS task definition "
            f"that references an admin execution role, then run a task using that definition. "
            f"The task container can retrieve admin credentials from the ECS credential endpoint "
            f"(169.254.170.2), achieving full account access from within the container."
        ),
        "passrole_cloudformation": (
            f"An attacker with access to {identity_name} can create a CloudFormation stack "
            f"with an admin service role. Any resources created by the stack — IAM users, "
            f"roles, policies — are created with the permissions of that admin role, "
            f"not the attacker's own permissions. This effectively launders privileges "
            f"through CloudFormation."
        ),
        "passrole_codebuild": (
            f"An attacker with access to {identity_name} can create a CodeBuild project "
            f"with an admin service role and start a build. The build environment runs "
            f"with the admin role's credentials, enabling arbitrary AWS API calls. "
            f"The attacker can exfiltrate credentials via build logs or create persistent "
            f"backdoor resources during the build."
        ),
        "passrole_glue": (
            f"An attacker with access to {identity_name} can create a Glue job with an "
            f"admin service role and trigger a run. The job script executes with the admin "
            f"role's permissions, enabling arbitrary data access, resource creation, "
            f"or credential exfiltration via Glue job logs."
        ),
        "create_policy_version": (
            f"An attacker with access to {identity_name} can create a new version of any "
            f"existing IAM managed policy and set it as the default, replacing the policy's "
            f"current permissions with anything — including Action:* Resource:*. "
            f"Any identity with that policy attached immediately gains the new permissions. "
            f"This requires no new resource creation and leaves minimal trace compared to "
            f"attaching a new policy."
        ),
        "attach_policy": (
            f"An attacker with access to {identity_name} can call iam:AttachRolePolicy to "
            f"attach the AWS-managed AdministratorAccess policy "
            f"(arn:aws:iam::aws:policy/AdministratorAccess) to any IAM role, including "
            f"their own. This grants unrestricted access to every AWS service and resource "
            f"in the account with a single API call."
        ),
        "attach_user_policy": (
            f"An attacker with access to {identity_name} can call iam:AttachUserPolicy to "
            f"attach AdministratorAccess to any IAM user, including themselves. "
            f"This grants unrestricted access to every AWS service and resource "
            f"in the account with a single API call."
        ),
        "put_role_inline_policy": (
            f"An attacker with access to {identity_name} can call iam:PutRolePolicy to "
            f"inject an arbitrary inline policy into any IAM role, including their own. "
            f"Inline policies are attached directly to the role and can grant any permissions "
            f"including Action:* Resource:*. Unlike managed policy changes, inline policy "
            f"injection does not create a new policy version, making it slightly harder to "
            f"detect via policy change notifications."
        ),
        "put_user_inline_policy": (
            f"An attacker with access to {identity_name} can call iam:PutUserPolicy to "
            f"inject an arbitrary inline policy into any IAM user, including themselves. "
            f"The inline policy can grant any permissions including Action:* Resource:*. "
            f"Effective immediately upon the API call with no additional steps required."
        ),
        "create_access_key": (
            f"An attacker with access to {identity_name} can call iam:CreateAccessKey "
            f"to generate new long-term credentials for another IAM user — including users "
            f"with higher privileges or AdministratorAccess. The new access key is active "
            f"immediately and persists until manually revoked. This provides persistent "
            f"access that survives session expiry of the original compromise."
        ),
        "update_assume_role_policy": (
            f"An attacker with access to {identity_name} can call iam:UpdateAssumeRolePolicy "
            f"to modify the trust policy of any IAM role. By adding themselves as a trusted "
            f"principal, they can then assume that role — including admin roles — without "
            f"requiring any existing trust relationship. This is a two-step escalation: "
            f"modify trust policy, then call sts:AssumeRole."
        ),
    }

    return _narratives.get(
        pattern_id,
        f"An attacker with access to {identity_name} can follow this {len(attack_path)}-step "
        f"path to reach administrative access. Review each attack step and the associated "
        f"policy evidence to understand the specific escalation mechanism."
    )


def _derive_pattern_id(path: AttackPath) -> str:
    """
    Return pattern_id from the first escalation edge.
    Prefers matched_pattern_id stored on the edge; falls back to edge_type reverse-map.
    """
    for edge in path.steps:
        if edge.matched_pattern_id:
            return edge.matched_pattern_id
        pid = EDGE_TYPE_TO_PATTERN.get(edge.edge_type)
        if pid:
            return pid
    return "unknown_escalation"


def _scp_context(node: IdentityNode | None, arn: str) -> EvalContext:
    """Principal context (plus any user-supplied --context) for SCP condition evaluation."""
    return context_for_identity(
        arn,
        node.node_type.value if node is not None else "",
        node.account_id if node is not None else "",
        extra=get_default_context(),
    )


def _path_to_finding(
    path: AttackPath,
    analyzed_arn: str,
    account_id: str,
    pattern_id: str,
    detected_at: str,
    denied_apis: list[str] | None = None,
    source_node: IdentityNode | None = None,
) -> Finding | None:
    """Convert an AttackPath from the graph into a Finding."""
    from .findings import AttackStep, EvidenceRecord, PolicyStatementRef

    # Determine finding type
    if pattern_id == "cross_account_assume_role":
        finding_type = FindingType.CROSS_ACCOUNT_ESCALATION
    elif path.hops == 1 and pattern_id == "direct_admin":
        # Only an identity that already holds admin permissions is "direct admin". A one-hop path
        # created by an escalation pattern (e.g. passrole_lambda) is still a privilege escalation.
        finding_type = FindingType.DIRECT_ADMIN
    else:
        finding_type = FindingType.PRIVILEGE_ESCALATION

    # Build AttackStep objects from graph edges using real evidence_refs
    attack_steps = []
    for i, edge in enumerate(path.steps, start=1):
        if edge.evidence_refs:
            ref = edge.evidence_refs[0]
            evidence = EvidenceRecord(
                source_api=ref.get("source_api", "iam:GetRolePolicy"),
                raw_data=ref.get("raw_statement", {}),
                account_id=account_id,
                retrieved_at=ref.get("retrieved_at", detected_at),
            )
            policy_type_val = ref.get("policy_type", "identity_managed")
            try:
                policy_type_obj = PolicyType(policy_type_val)
            except ValueError:
                policy_type_obj = PolicyType.IDENTITY_MANAGED
            policy_ref = PolicyStatementRef(
                policy_arn=ref.get("source", edge.policy_arns[0] if edge.policy_arns else "unknown"),
                policy_type=policy_type_obj,
                policy_version_id=ref.get("policy_version_id", ""),
                statement_index=ref.get("statement_index", 0),
                effect="Allow",
                actions_matched=[ref.get("action", edge.required_actions[0] if edge.required_actions else "unknown")],
                resources_matched=[ref.get("resource", "*")],
                conditions=ref.get("raw_statement", {}).get("Condition", {}),
                evidence=evidence,
            )
        else:
            # Fallback for edges without evidence refs (e.g. ASSUME_ROLE edges)
            evidence = EvidenceRecord(
                source_api="iam:GetRole",
                raw_data={"note": "AssumeRole edge — see trust policy of target role",
                          "target": edge.target_node_id},
                account_id=account_id,
                retrieved_at=detected_at,
            )
            policy_ref = PolicyStatementRef(
                policy_arn=edge.policy_arns[0] if edge.policy_arns else "unknown",
                policy_type=PolicyType.IDENTITY_MANAGED,
                policy_version_id="",
                statement_index=0,
                effect="Allow",
                actions_matched=edge.required_actions or ["sts:AssumeRole"],
                resources_matched=[edge.target_node_id],
                conditions={},
                evidence=evidence,
            )
        step_conf = edge.confidence
        step = AttackStep(
            step_number=i,
            action=edge.required_actions[0] if edge.required_actions else "unknown",
            target_arn=edge.target_node_id,
            grants_new_identity=edge.edge_type.value in ("assume_role",),
            new_identity_arn=edge.target_node_id if edge.edge_type.value == "assume_role" else None,
            policy_ref=policy_ref,
            requires_conditions=edge.conditions,
            step_confidence=step_conf,
            step_confidence_level=ConfidenceLevelEnum.from_score(step_conf),
        )
        attack_steps.append(step)

    if not attack_steps:
        return None

    # Collect all condition keys across all steps
    all_condition_keys: list[str] = []
    for step in attack_steps:
        for ckey in step.requires_conditions:
            if ckey not in all_condition_keys:
                all_condition_keys.append(ckey)

    floor = min(s.step_confidence for s in attack_steps)
    confidence = ConfidenceAssessment(
        score=floor,
        level=ConfidenceLevelEnum.from_score(floor),
        unevaluated_policy_layers=_UNEVALUATED_LAYERS,
        scp_evaluated=False,
        rationale="v1 analyzer: SCP and permission boundaries not evaluated. "
                  "Confidence = weakest link of edge confidences.",
        step_confidence_floor=floor,
    )

    # Build assumption list — start with defaults, add per-condition assumptions
    assumptions = list(_DEFAULT_ASSUMPTIONS)
    if all_condition_keys:
        keys_str = ", ".join(all_condition_keys)
        assumptions.append(AssumptionRecord(
            category=AssumptionCategory.CONDITION_NOT_EVALUATED,
            description=(
                f"One or more policy statements granting permissions in this path "
                f"have IAM conditions that were not evaluated: {keys_str}. "
                f"If these conditions are restrictive (e.g. MFA required, IP allowlist, "
                f"iam:PassedToService scoping), the path may not be viable without "
                f"satisfying them."
            ),
            impact_if_wrong=(
                "If conditions block the required actions, this finding is a false positive. "
                "Manually verify each condition key listed above against the actual "
                "policy statement before acting on this finding."
            ),
            affects_confidence=True,
        ))

    # Cross-account: add explicit assumption about unverified target
    if pattern_id == "cross_account_assume_role":
        # Extract target account from the last step's target ARN
        target_step_arn = attack_steps[-1].target_arn if attack_steps else ""
        target_acct = target_step_arn.split(":")[4] if ":" in target_step_arn else "unknown"
        assumptions.append(AssumptionRecord(
            category=AssumptionCategory.CROSS_ACCOUNT_UNVERIFIED,
            description=(
                f"Target role is in account {target_acct}. trustblast does not analyze "
                f"cross-account roles. The target role's permissions are unknown — it may "
                f"or may not have escalation paths."
            ),
            impact_if_wrong=(
                "If the target role has admin permissions or its own escalation paths, "
                "the actual blast radius is higher than reported."
            ),
            affects_confidence=True,
        ))

    # Service role annotation (Part 1B)
    service_role_prefix = ""
    if source_node is not None and source_node.is_service_role:
        assumptions.append(AssumptionRecord(
            category=AssumptionCategory.CONDITION_NOT_EVALUATED,
            description=(
                "This is an AWS service role — its trust policy only allows AWS service principals. "
                "Direct assumption by a human attacker requires first compromising the AWS service "
                "(e.g., via malicious Lambda code, ECS task, or SSM command execution)."
            ),
            impact_if_wrong=(
                "If the service itself can be compromised (code injection, dependency confusion), "
                "this escalation path becomes viable."
            ),
            affects_confidence=True,
        ))
        # Reduce confidence by 0.1 (service compromise is harder than direct credential compromise)
        new_score = max(0.0, floor - 0.1)
        new_floor = new_score
        confidence = ConfidenceAssessment(
            score=new_score,
            level=ConfidenceLevelEnum.from_score(new_score),
            unevaluated_policy_layers=_UNEVALUATED_LAYERS,
            scp_evaluated=False,
            rationale="v1 analyzer: SCP and permission boundaries not evaluated. "
                      "Confidence = weakest link of edge confidences. Reduced by 0.1 for service role.",
            step_confidence_floor=new_floor,
        )
        service_role_prefix = "[service role] "

    # User credential annotation (Part 1A)
    extra_narrative = ""
    if source_node is not None and source_node.node_type == NodeType.USER:
        if not source_node.mfa_enabled and source_node.has_active_access_key:
            extra_narrative = (
                " Note: this user has an active access key and no MFA — "
                "these escalation paths are immediately exploitable via the access key without MFA."
            )
        elif not source_node.has_active_access_key and not source_node.has_login_profile:
            assumptions.append(AssumptionRecord(
                category=AssumptionCategory.CONDITION_NOT_EVALUATED,
                description=(
                    "User has no access keys and no console password — "
                    "escalation paths require re-enabling credentials first."
                ),
                impact_if_wrong=(
                    "If credentials are re-enabled (access key created or console access granted), "
                    "this escalation path becomes immediately viable."
                ),
                affects_confidence=True,
            ))

    remediation = _REMEDIATION_BY_PATTERN.get(pattern_id, [_DEFAULT_REMEDIATION])

    title = (
        f"{service_role_prefix}{analyzed_arn.split('/')[-1]} → AdministratorAccess "
        f"via {path.hops}-hop path (pattern: {pattern_id})"
    )

    narrative = _generate_narrative(pattern_id, attack_steps, analyzed_arn)
    if extra_narrative:
        narrative += extra_narrative

    # Per-finding data completeness
    data_complete = not bool(denied_apis)
    missing_data = list(denied_apis) if denied_apis else []

    try:
        return Finding.build(
            finding_type=finding_type,
            analyzed_arn=analyzed_arn,
            account_id=account_id,
            title=title,
            attack_path=attack_steps,
            confidence=confidence,
            assumptions=assumptions,
            remediation=remediation,
            pattern_id=pattern_id,
            detected_at=detected_at,
            narrative=narrative,
            data_complete=data_complete,
            missing_data=missing_data,
        )
    except Exception:
        return None


_CROSS_SERVICE_PATTERNS = {
    "ssm_send_command",
    "lambda_update_function_code",
    "ec2_modify_instance_attribute",
    "ec2_replace_iam_instance_profile",
}


def _validate_findings_with_resources(
    findings: list[Any],
    profile: str | None,
    regions: list[str],
    account_id: str,
    detected_at: str,
) -> list[Any]:
    """
    For cross-service escalation findings, validate against real resources.
    Downgrades confidence to THEORETICAL if no targets exist; adds confirmation if they do.
    Returns updated findings list.
    """
    try:
        from .resource_collector import collect_admin_execution_resources
        # Collect all admin resources across specified regions
        admin_resources = collect_admin_execution_resources(
            profile=profile,
            regions=regions,
            admin_role_arns=None,  # collect all, caller determines admin status
        )
    except Exception:
        return findings

    updated = []
    for finding in findings:
        if finding.pattern_id not in _CROSS_SERVICE_PATTERNS:
            updated.append(finding)
            continue

        # Find target resources for this pattern
        ec2_count = sum(
            1 for resources in admin_resources.values()
            for r in resources
            if r.resource_type == "ec2_instance"
        )
        lambda_count = sum(
            1 for resources in admin_resources.values()
            for r in resources
            if r.resource_type == "lambda_function"
        )

        has_targets = False
        confirmation = ""
        if finding.pattern_id in ("ssm_send_command", "ec2_modify_instance_attribute",
                                   "ec2_replace_iam_instance_profile") and ec2_count > 0:
            has_targets = True
            confirmation = f"Confirmed targets: {ec2_count} EC2 instance(s) with admin instance profiles"
        elif finding.pattern_id == "lambda_update_function_code" and lambda_count > 0:
            has_targets = True
            confirmation = f"Confirmed targets: {lambda_count} Lambda function(s)"

        if has_targets:
            # Add confirmation to narrative — rebuild finding with updated narrative
            new_narrative = finding.narrative + f" {confirmation}."
            updated.append(finding.model_copy(update={"narrative": new_narrative}))
        else:
            # Downgrade to THEORETICAL
            from .findings import ConfidenceAssessment
            new_score = 0.15
            new_confidence = ConfidenceAssessment(
                score=new_score,
                level=ConfidenceLevelEnum.from_score(new_score),
                unevaluated_policy_layers=finding.confidence.unevaluated_policy_layers,
                scp_evaluated=finding.confidence.scp_evaluated,
                rationale=finding.confidence.rationale + " Downgraded: no real target resources found.",
                step_confidence_floor=new_score,
            )
            pattern_desc = {
                "ssm_send_command": "SSM-reachable EC2 instances with admin instance profiles",
                "lambda_update_function_code": "Lambda functions with admin execution roles",
                "ec2_modify_instance_attribute": "EC2 instances with admin instance profiles",
                "ec2_replace_iam_instance_profile": "EC2 instances with admin instance profiles",
            }.get(finding.pattern_id, "admin execution resources")
            new_assumption = AssumptionRecord(
                category=AssumptionCategory.CONDITION_NOT_EVALUATED,
                description=(
                    f"No {pattern_desc} found in analyzed regions ({', '.join(regions)}). "
                    f"This path requires creating such a resource first."
                ),
                impact_if_wrong=(
                    "If such resources exist or are created, this escalation path becomes viable."
                ),
                affects_confidence=True,
            )
            updated.append(finding.model_copy(update={
                "confidence": new_confidence,
                "assumptions": list(finding.assumptions) + [new_assumption],
            }))

    return updated


def analyze(
    arn: str,
    region: str = "us-east-1",
    profile: str | None = None,
    max_hops: int = 5,
    min_confidence: float = 0.1,
    audit_file: str | None = None,
    scp_file: str | None = None,
    regions: list[str] | None = None,
    resource_policies: bool = False,
    auto_collect_scps: bool = True,
    show_suppressed: bool = False,
    snapshot_file: str | None = None,
) -> FindingSet:
    """
    Run a complete IAM blast-radius analysis on the given ARN.

    Calls collector → graph → pathfinder → findings.
    Returns a FindingSet.
    If audit_file is set, writes an API call audit trail to that path.
    """
    arn = normalize_identity_arn(arn)      # raises InvalidIdentityArnError before any AWS call
    run_id = str(uuid.uuid4())
    started_at = _utcnow()
    account_id = arn.split(":")[4] if ":" in arn else ""

    patterns = load_builtin_patterns()

    audit: AuditTrail | None = None
    if audit_file:
        audit = AuditTrail(run_id=run_id, started_at=started_at)

    scp_evaluator = None
    scp_notes: list[str] = []
    if scp_file:
        from .scp import SCPEvaluator
        scp_evaluator = SCPEvaluator.from_file(scp_file)
    elif auto_collect_scps:
        try:
            from .org_collector import collect_scps_for_account
            from .scp import SCPEvaluator
            scp_docs, scp_notes = collect_scps_for_account(
                account_id, profile=profile, region=region
            )
            if scp_docs:
                scp_evaluator = SCPEvaluator.from_data(scp_docs)
                logger.info("SCP auto-collection: %s", "; ".join(scp_notes))
            else:
                for note in scp_notes:
                    logger.debug("SCP: %s", note)
        except Exception as exc:
            logger.debug("SCP auto-collection failed: %s", exc)

    graph, denied_apis = collect(arn, profile=profile, region=region, audit=audit,
                                  resource_policies=resource_policies)
    if snapshot_file:
        # Replay later with: trustblast analyze ARN --from-snapshot FILE
        from .snapshot import save_snapshot
        save_snapshot(graph, arn, account_id, snapshot_file)

    pf = PathFinder()
    paths = pf.find_paths(
        source_arn=arn,
        graph=graph,
        patterns=patterns,
        max_hops=max_hops,
        min_confidence=min_confidence,
    )

    # Get source node for credential/service-role annotations
    source_node = graph.get_node(arn)

    findings = []
    for path in paths:
        pattern_id = _derive_pattern_id(path)
        finding = _path_to_finding(
            path=path,
            analyzed_arn=arn,
            account_id=account_id,
            pattern_id=pattern_id,
            detected_at=started_at,
            denied_apis=denied_apis,
            source_node=source_node,
        )
        if finding is not None:
            if scp_evaluator is not None:
                finding = scp_evaluator.annotate_finding(
                    finding, ctx=_scp_context(source_node, arn)
                )
            if finding is not None:
                findings.append(finding)

    # Regional resource validation (Part 1C)
    if regions and findings:
        findings = _validate_findings_with_resources(
            findings, profile=profile, regions=regions,
            account_id=account_id, detected_at=started_at,
        )

    # Suppression filtering
    from .suppressions import SuppressionStore
    store = SuppressionStore()
    active_findings, suppressed_findings, _expired_count = store.filter_findings(findings)
    if not show_suppressed:
        findings = active_findings
    suppressed_count = len(suppressed_findings)

    # Blast radius scoring
    from .scoring import compute_blast_radius
    is_service_role = getattr(source_node, "is_service_role", False) if source_node else False
    has_boundary = getattr(source_node, "permission_boundary_evaluated", False) if source_node else False
    br = compute_blast_radius(findings, is_service_role=is_service_role, has_permission_boundary=has_boundary)

    completed_at = _utcnow()

    if audit is not None and audit_file:
        audit.save(audit_file)

    finding_set = FindingSet(
        run_id=run_id,
        account_id=account_id,
        analyzed_arn=arn,
        scan_started_at=started_at,
        scan_completed_at=completed_at,
        findings=findings,
        incomplete_apis=denied_apis,
        pattern_file_version=_patterns_module.PATTERN_FILE_VERSION,
        identity_metadata=_build_identity_metadata(source_node),
        scp_collection_notes=scp_notes,
        blast_radius_score=br.score,
        blast_radius_level=br.risk_level,
        blast_radius_factors=br.factors,
        suppressed_findings_count=suppressed_count,
    )

    # Auto-save to history (fire-and-forget — never crash the main flow)
    try:
        from .history import HistoryStore
        HistoryStore().record_finding_set(finding_set)
    except Exception as e:
        logger.debug("History save failed (non-fatal): %s", e)

    return finding_set


def _build_identity_metadata(node: Any | None) -> dict[str, Any]:
    """Extract identity metadata from a graph node for display in FindingSet."""
    if node is None:
        return {}
    from .domain import NodeType
    meta: dict[str, Any] = {
        "node_type": node.node_type.value,
        "name":      node.name,
        "is_admin":  node.is_admin,
    }
    if node.node_type == NodeType.USER:
        meta.update({
            "has_active_access_key": node.has_active_access_key,
            "access_key_count":      node.access_key_count,
            "access_key_last_used":  node.access_key_last_used,
            "has_login_profile":     node.has_login_profile,
            "password_last_used":    node.password_last_used,
            "mfa_enabled":           node.mfa_enabled,
            "mfa_device_count":      node.mfa_device_count,
        })
    elif node.node_type == NodeType.ROLE:
        meta.update({
            "is_service_role":    node.is_service_role,
            "permission_boundary": node.permission_boundary_arn or "",
            "boundary_evaluated":  node.permission_boundary_evaluated,
        })

    # Add permission summary for all node types
    perms = node.effective_permissions
    if perms:
        meta["permission_summary"] = _build_permission_summary(node)

    return meta


_NOTABLE_ACTIONS: dict[str, str] = {
    # Data exfiltration
    "s3:getobject":                     "can read S3 objects — data exfiltration risk",
    "s3:listallmybuckets":              "can enumerate all S3 buckets — recon",
    "secretsmanager:getsecretvalue":    "can read secrets from Secrets Manager",
    "ssm:getparameter":                 "can read SSM Parameter Store values (may contain passwords/keys)",
    "ssm:getparameters":                "can read SSM Parameter Store values",
    "ssm:getparametersbypath":          "can read SSM Parameter Store values by path",
    "kms:decrypt":                      "can decrypt KMS-protected data",
    "lambda:getfunction":               "can download Lambda function code (may contain secrets)",
    "ecr:getdownloadurlforlayer":       "can download container images (may contain secrets)",
    # Recon
    "iam:listroles":                    "can enumerate all IAM roles — useful for attack planning",
    "iam:listusers":                    "can enumerate all IAM users",
    "iam:listpolicies":                 "can enumerate all IAM policies",
    "iam:getpolicy":                    "can read IAM policy documents",
    "iam:getpolicyversion":             "can read IAM policy document versions",
    "iam:listattachedrolepolicies":     "can read role policy attachments",
    "sts:getcalleridentity":            "can identify the current IAM identity",
    # Lateral movement enablers (not full escalation)
    "sts:assumerole":                   "can assume specific IAM roles (check resource scope)",
    "sts:assumerolewebidentity":        "can assume roles via web identity federation",
    "iam:passrole":                     ("can pass IAM roles to AWS services "
                                         "(check resource scope — key escalation component)"),
    # Dangerous writes
    "s3:putobject":                     "can write to S3 buckets — data integrity / supply chain risk",
    "s3:deleteobject":                  "can delete S3 objects — data destruction risk",
    "ec2:runinstances":                 "can launch EC2 instances",
    "ssm:sendcommand":                  "can execute commands on EC2 instances via SSM",
    "lambda:updatefunctioncode":        "can modify existing Lambda function code",
    "lambda:invokefunction":            "can invoke Lambda functions",
    "ecr:putimage":                     "can push container images — supply chain risk",
    "ecr:initiatelayerupload":          "can push container image layers — supply chain risk",
    # Data exfiltration - databases
    "dynamodb:getitem":                 "can read individual DynamoDB items",
    "dynamodb:scan":                    "can scan entire DynamoDB tables — bulk data exfiltration",
    "dynamodb:query":                   "can query DynamoDB tables",
    "dynamodb:batchgetitem":            "can bulk-read DynamoDB items",
    "rds:createdbsnapshot":             "can create RDS snapshots — data exfiltration via snapshot copy",
    "rds:copydbsnapshot":               "can copy RDS snapshots cross-account — data exfiltration",
    "rds:restoredbinstancefromsnapshot": "can restore a database from any snapshot",
    "redshift:getclustercredentials":   "can get temporary Redshift credentials — database access",
    # Data exfiltration - storage and secrets
    "s3:getobjecttorrent":              "can download S3 objects via BitTorrent",
    "glacier:getjoboutput":             "can retrieve Glacier archive data",
    "backup:getbackupvaultaccesspolicy": "can read AWS Backup vault policies",
    "backup:listrecoverypoints":        "can enumerate backup recovery points",
    # Compute recon
    "ec2:describeinstances":            "can enumerate all EC2 instances — infrastructure mapping",
    "ec2:describevpcs":                 "can enumerate VPCs — network topology mapping",
    "ec2:describesecuritygroups":       "can enumerate security groups — network exposure mapping",
    "ec2:describesubnets":              "can enumerate subnets",
    "lambda:listfunctions":             "can enumerate all Lambda functions — attack surface mapping",
    "ecs:listclusters":                 "can enumerate ECS clusters",
    "ecs:describetasks":                "can enumerate running ECS tasks",
    "eks:listclusters":                 "can enumerate EKS clusters",
    # Identity and auth
    "iam:simulateprincipalpolicy":      "can test what permissions an identity has — escalation planning",
    "iam:getaccountauthorizationdetails": ("can dump ALL IAM policies, roles, users in one call "
                                         "— most comprehensive recon action"),
    "iam:getaccountsummary":            "can read high-level account IAM statistics",
    "iam:listinstanceprofiles":         "can enumerate EC2 instance profiles — PassRole target discovery",
    "iam:listgroups":                   "can enumerate IAM groups",
    "iam:getgroup":                     "can read IAM group membership",
    "iam:listentitiesforpolicy":        "can find all identities attached to a policy",
    "sts:getfederationtoken":           "can obtain long-lived federated credentials (up to 36h)",
    # Secrets and credentials
    "secretsmanager:putsecretvalue":    "can overwrite existing secret values",
    "ssm:getparameterhistory":          "can read historical SSM parameter values",
    "kms:generatedatakey":              "can generate data encryption keys",
    "kms:creategrant":                  "can grant KMS key access to external principals",
    "acm:exportcertificate":            "can export private key material from ACM certificates",
    "acm-pca:issuecertificate":         "can issue certificates from private CA — PKI escalation",
    # Network
    "route53:changeresourcerecordsets": "can modify DNS records — potential for phishing/redirect",
    "wafv2:deletewebacl":               "can delete WAF rules — disable security controls",
    "ec2:deletevpc":                    "can delete VPCs — destructive",
    "ec2:terminateinstances":           "can terminate EC2 instances — destructive",
    "ec2:deleteinternetgateway":        "can delete internet gateways — network disruption",
    # Monitoring and logging (detection evasion)
    "cloudtrail:stoplogging":           "can disable CloudTrail logging — hides all subsequent activity",
    "cloudtrail:deletetrail":           "can permanently delete CloudTrail trail",
    "cloudtrail:updatetrail":           "can redirect CloudTrail logs or disable log file validation",
    "guardduty:deletedetector":         "can delete GuardDuty detector — disables threat detection",
    "guardduty:updatedetector":         "can disable GuardDuty threat detection",
    "config:stopconfigurationrecorder": "can stop Config recording — hides resource changes",
    "config:deleteconfigurationrecorder": "can permanently delete Config recorder",
    "securityhub:batchdisablestandards": "can disable Security Hub compliance frameworks",
    "macie2:disablemacie":              "can disable Macie sensitive data discovery",
    "access-analyzer:deleteanalyzer":   "can delete Access Analyzer — removes external access monitoring",
    "logs:deleteloggroup":              "can delete CloudWatch log groups — destroys evidence",
    "logs:deletelogstream":             "can delete individual log streams — destroys evidence",
    # Supply chain
    "codecommit:gitpush":               "can push code to CodeCommit — supply chain attack via CI/CD pipelines",
    "codeartifact:publishpackageversion": "can publish malicious package versions",
    # Data lake and analytics
    "lakeformation:grantpermissions":   "can grant data lake permissions — bypasses IAM/S3 for governed data",
    "athena:startqueryexecution":       "can query any data in Athena (subject to Lake Formation/S3 permissions)",
    "glue:getcrawler":                  "can read Glue crawler configuration — data source mapping",
    "glue:gettable":                    "can read Glue Data Catalog table metadata",
    # IoT and edge
    "iot:createtopicrule":              "can create IoT rules that trigger admin Lambda functions",
    "greengrass:createdeployment":      "can deploy code to IoT Greengrass devices",
    # AI/ML
    "sagemaker:createpresignednotebookinstanceurl": ("can get direct URL to running notebook with "
                                                      "attached IAM role — CRITICAL"),
    "bedrock:invokemodel":              ("can invoke AI models — may enable prompt injection "
                                    "or data exfiltration via model"),
    "comprehend:startentitiesdetectionjob": "can start Comprehend jobs with admin data access role",
    # Organizations and accounts
    "organizations:createaccount":      "can create new AWS accounts in the organization",
    "organizations:inviteaccounttoorganization": "can invite external accounts — trust expansion",
    "organizations:enablepolicytype":   "can enable new SCP/ABAC policy types in organization",
    "s3:putbucketpolicy":               ("can modify S3 bucket policies — enables data "
                                   "exfiltration without IAM escalation"),
}

_READ_PREFIXES = frozenset({
    "get", "list", "describe", "head", "query", "scan",
    "check", "test", "validate", "preview", "batch_get", "batchget",
})


def _build_permission_summary(node: Any) -> dict[str, Any]:
    """
    Analyze effective_permissions and return a structured summary:
    - actions_by_service: dict[service -> list[action]]
    - writable_services: list[str] — services with non-read actions
    - notable_permissions: list[dict] — high-risk individual actions present
    - partial_pattern_matches: list[dict] — patterns where 1+ but not all steps satisfied
    - total_action_count: int
    - total_service_count: int
    """
    perms = node.effective_permissions
    if not perms:
        return {}

    # Group by service
    actions_by_service: dict[str, list[str]] = {}
    for p in perms:
        if ":" in p.action:
            service = p.action.split(":", 1)[0].lower()
        else:
            service = p.action.lower()
        actions = actions_by_service.setdefault(service, [])
        if p.action not in actions:
            actions.append(p.action)

    # Writable services — has non-read actions or wildcards
    writable_services: list[str] = []
    for service, svc_actions in actions_by_service.items():
        is_writable = False
        for act in svc_actions:
            act_lower = act.lower()
            name = act_lower.split(":", 1)[-1] if ":" in act_lower else act_lower
            if name == "*" or act_lower == "*":
                is_writable = True
                break
            if not any(name.startswith(pfx) for pfx in _READ_PREFIXES):
                is_writable = True
                break
        if is_writable:
            writable_services.append(service)

    # Build a lowercase set for fast matching (including wildcard expansion)
    action_set_lower = {p.action.lower() for p in perms}
    has_full_wildcard = "*" in action_set_lower

    # Determine which service wildcards are present  e.g. "s3:*"
    service_wildcards: set[str] = set()
    for act_lower in action_set_lower:
        if ":" in act_lower:
            svc, name = act_lower.split(":", 1)
            if name == "*":
                service_wildcards.add(svc)

    # Notable permissions — high-risk single actions worth flagging
    if has_full_wildcard:
        notable: list[dict[str, Any]] = [{
            "action":      "*",
            "description": "Full admin wildcard — all actions available",
            "present":     True,
        }]
    else:
        notable = []
        for act_lower, description in _NOTABLE_ACTIONS.items():
            svc = act_lower.split(":")[0]
            if act_lower in action_set_lower or svc in service_wildcards:
                notable.append({
                    "action":      act_lower,
                    "description": description,
                    "present":     True,
                })

    # Partial pattern matches
    # We check at the requirement level (individual permissions), not just step level,
    # so that a pattern with multi-requirement steps can still show as a near-miss
    # when some but not all individual requirements are present.
    from .patterns import load_builtin_patterns
    patterns = load_builtin_patterns()
    partial_matches: list[dict[str, Any]] = []
    for pattern in patterns:
        # Collect all individual requirements across all steps
        all_reqs: list[Any] = []
        for step in pattern.steps:
            for req in step.requirements:
                all_reqs.append(req)

        total_reqs = len(all_reqs)
        if total_reqs == 0:
            continue

        satisfied_reqs = sum(1 for req in all_reqs if req.is_satisfied_by(perms))
        missing_actions: list[str] = [
            req.action for req in all_reqs if not req.is_satisfied_by(perms)
        ]
        # Deduplicate while preserving order
        seen: set[str] = set()
        deduped_missing: list[str] = []
        for act in missing_actions:
            if act not in seen:
                seen.add(act)
                deduped_missing.append(act)

        # Also compute step-level satisfaction for display
        satisfied_steps = sum(1 for step in pattern.steps if step.is_satisfied_by(perms))
        total_steps = len(pattern.steps)

        if satisfied_reqs > 0 and satisfied_reqs < total_reqs:
            partial_matches.append({
                "pattern_id":      pattern.pattern_id,
                "pattern_name":    pattern.name,
                "severity":        pattern.severity,
                "satisfied_steps": satisfied_steps,
                "total_steps":     total_steps,
                "missing_actions": deduped_missing[:3],
                "pct_complete":    round(satisfied_reqs / total_reqs * 100),
            })

    # Sort by severity then completeness (most complete first)
    _sev_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    partial_matches.sort(
        key=lambda x: (_sev_order.get(x["severity"], 99), -x["pct_complete"])
    )

    return {
        "actions_by_service":      actions_by_service,
        "writable_services":       sorted(set(writable_services)),
        "notable_permissions":     notable,
        "partial_pattern_matches": partial_matches[:10],
        "total_action_count":      sum(len(v) for v in actions_by_service.values()),
        "total_service_count":     len(actions_by_service),
    }


def analyze_graph(
    arn: str,
    graph: IdentityGraph,
    patterns: list[EscalationPattern] | None = None,
    max_hops: int = 5,
    min_confidence: float = 0.1,
    show_suppressed: bool = False,
    scp_file: str | None = None,
) -> FindingSet:
    """
    Analyze a pre-built IdentityGraph (a saved snapshot, or a graph built by a test).
    No AWS calls. `scp_file` applies an SCP JSON file to the replayed findings.
    """
    arn = normalize_identity_arn(arn)
    if graph.get_node(arn) is None:
        raise IdentityNotFoundError(f"{arn} is not in this graph/snapshot, so nothing can be analyzed.")
    run_id = str(uuid.uuid4())
    started_at = _utcnow()
    account_id = arn.split(":")[4] if ":" in arn else ""

    if patterns is None:
        patterns = load_builtin_patterns()

    pf = PathFinder()
    paths = pf.find_paths(
        source_arn=arn,
        graph=graph,
        patterns=patterns,
        max_hops=max_hops,
        min_confidence=min_confidence,
    )

    # Get source node for credential/service-role annotations
    source_node = graph.get_node(arn)

    scp_evaluator = None
    if scp_file:
        from .scp import SCPEvaluator
        scp_evaluator = SCPEvaluator.from_file(scp_file)

    findings = []
    for path in paths:
        pattern_id = _derive_pattern_id(path)
        finding = _path_to_finding(
            path=path,
            analyzed_arn=arn,
            account_id=account_id,
            pattern_id=pattern_id,
            detected_at=started_at,
            denied_apis=[],
            source_node=source_node,
        )
        if finding is not None and scp_evaluator is not None:
            finding = scp_evaluator.annotate_finding(finding, ctx=_scp_context(source_node, arn))
        if finding is not None:
            findings.append(finding)

    # Suppression filtering
    from .suppressions import SuppressionStore
    store = SuppressionStore()
    active_findings, suppressed_findings, _expired_count = store.filter_findings(findings)
    if not show_suppressed:
        findings = active_findings
    suppressed_count = len(suppressed_findings)

    # Blast radius scoring
    from .scoring import compute_blast_radius
    source_node = graph.get_node(arn)
    is_service_role = getattr(source_node, "is_service_role", False) if source_node else False
    has_boundary = getattr(source_node, "permission_boundary_evaluated", False) if source_node else False
    br = compute_blast_radius(findings, is_service_role=is_service_role, has_permission_boundary=has_boundary)

    completed_at = _utcnow()

    finding_set = FindingSet(
        run_id=run_id,
        account_id=account_id,
        analyzed_arn=arn,
        scan_started_at=started_at,
        scan_completed_at=completed_at,
        findings=findings,
        pattern_file_version=_patterns_module.PATTERN_FILE_VERSION,
        blast_radius_score=br.score,
        blast_radius_level=br.risk_level,
        blast_radius_factors=br.factors,
        suppressed_findings_count=suppressed_count,
    )

    # Auto-save to history (fire-and-forget — never crash the main flow)
    try:
        from .history import HistoryStore
        HistoryStore().record_finding_set(finding_set)
    except Exception as e:
        logger.debug("History save failed (non-fatal): %s", e)

    return finding_set


def scan_account(
    profile: str | None = None,
    region: str = "us-east-1",
    max_hops: int = 5,
    min_confidence: float = 0.1,
    audit_file: str | None = None,
    scp_file: str | None = None,
    regions: list[str] | None = None,
    resource_policies: bool = True,
    auto_collect_scps: bool = True,
    show_suppressed: bool = False,
    snapshot_file: str | None = None,
    workers: int = 6,
    progress_callback: Any | None = None,
    scp_docs: list[dict[str, Any]] | None = None,
) -> AccountScanResult:
    """
    Analyze ALL identities in the account for escalation paths.
    Returns AccountScanResult with per-identity findings sorted by blast radius score.
    """
    from .audit import AuditTrail
    from .collector import collect_account

    run_id = str(uuid.uuid4())
    started_at = _utcnow()

    audit: AuditTrail | None = None
    if audit_file:
        audit = AuditTrail(run_id=run_id, started_at=started_at)

    scp_evaluator = None
    if scp_file:
        from .scp import SCPEvaluator
        scp_evaluator = SCPEvaluator.from_file(scp_file)
    elif scp_docs:
        # Already collected by the caller (scan-org reads them with the management credentials).
        from .scp import SCPEvaluator
        scp_evaluator = SCPEvaluator.from_data(scp_docs)

    graph, denied_apis = collect_account(profile=profile, region=region, audit=audit,
                                          resource_policies=resource_policies,
                                          workers=workers, progress_callback=progress_callback)

    # Determine account_id from graph nodes
    account_id = ""
    for nid in graph.node_ids():
        if nid != "ADMIN_TERMINAL" and ":" in nid:
            account_id = nid.split(":")[4]
            break

    if snapshot_file:
        # Replay any identity later with: trustblast analyze ARN --from-snapshot FILE
        from .snapshot import save_snapshot
        save_snapshot(graph, "", account_id, snapshot_file)

    # Auto-collect SCPs if no scp_file and auto_collect_scps is enabled
    if scp_evaluator is None and auto_collect_scps and account_id:
        try:
            from .org_collector import collect_scps_for_account
            from .scp import SCPEvaluator
            scp_docs, scp_notes = collect_scps_for_account(
                account_id, profile=profile, region=region
            )
            if scp_docs:
                scp_evaluator = SCPEvaluator.from_data(scp_docs)
                logger.info("SCP auto-collection (scan-account): %s", "; ".join(scp_notes))
            else:
                for note in scp_notes:
                    logger.debug("SCP: %s", note)
        except Exception as exc:
            logger.debug("SCP auto-collection failed: %s", exc)

    patterns = load_builtin_patterns()
    pf = PathFinder()

    identity_results: list[IdentityResult] = []
    total_identities = 0

    for node_id in graph.node_ids():
        if node_id == "ADMIN_TERMINAL":
            continue
        node = graph.get_node(node_id)
        if node is None:
            continue
        # Only analyze USER and ROLE nodes (not MANAGED_POLICY nodes)
        if node.node_type not in (NodeType.USER, NodeType.ROLE):
            continue

        total_identities += 1

        paths = pf.find_paths(
            source_arn=node_id,
            graph=graph,
            patterns=patterns,
            max_hops=max_hops,
            min_confidence=min_confidence,
        )

        findings = []
        for path in paths:
            pid = _derive_pattern_id(path)
            finding = _path_to_finding(
                path=path,
                analyzed_arn=node_id,
                account_id=node_id.split(":")[4] if ":" in node_id else "",
                pattern_id=pid,
                detected_at=started_at,
                denied_apis=denied_apis,
                source_node=node,
            )
            if finding is None:
                continue
            # Apply SCP filtering if evaluator available
            if scp_evaluator is not None:
                finding = scp_evaluator.annotate_finding(
                    finding, ctx=_scp_context(node, node_id)
                )
            if finding is not None:
                findings.append(finding)

        # Regional resource validation (Part 1C)
        if regions and findings:
            findings = _validate_findings_with_resources(
                findings, profile=profile, regions=regions,
                account_id=account_id, detected_at=started_at,
            )

        # Suppression filtering
        from .suppressions import SuppressionStore as _SuppressionStore
        _store = _SuppressionStore()
        active_findings, suppressed_findings, _expired = _store.filter_findings(findings)
        if not show_suppressed:
            findings = active_findings

        if findings:
            blast_score = max(f.confidence.score for f in findings)
            from .scoring import compute_blast_radius as _compute_br
            br = _compute_br(
                findings,
                is_service_role=node.is_service_role,
                has_permission_boundary=node.permission_boundary_evaluated,
            )
            identity_results.append(IdentityResult(
                arn=node_id,
                name=node.name,
                node_type=node.node_type.value,
                finding_count=len(findings),
                highest_confidence=blast_score,
                findings=findings,
                blast_radius_score=br.score,
                blast_radius_level=br.risk_level,
            ))

    # Sort by blast_radius_score descending
    identity_results.sort(key=lambda r: (-r.blast_radius_score, -r.finding_count))

    completed_at = _utcnow()
    if audit and audit_file:
        audit.save(audit_file)

    result = AccountScanResult(
        run_id=run_id,
        account_id=account_id,
        scan_started_at=started_at,
        scan_completed_at=completed_at,
        total_identities_analyzed=total_identities,
        identities_with_findings=len(identity_results),
        results=identity_results,
        incomplete_apis=denied_apis,
        scan_complete=not bool(denied_apis),
        pattern_file_version=_patterns_module.PATTERN_FILE_VERSION,
    )

    # Auto-save to history (fire-and-forget — never crash the main flow)
    try:
        from .history import HistoryStore
        HistoryStore().record_account_scan(result)
    except Exception as e:
        logger.debug("History save failed (non-fatal): %s", e)

    return result
