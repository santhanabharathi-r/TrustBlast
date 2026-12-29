"""
PathFinder — BFS over the IdentityGraph to find all paths to ADMIN_TERMINAL.
AdminAccessChecker — determines if a node is already admin-equivalent.
PatternMatcher — checks if a node's effective_permissions match escalation patterns.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .domain import Permission
from .graph import ADMIN_TERMINAL_ID, AttackPath, IdentityGraph, IdentityNode, PermissionEdge
from .patterns import EscalationPattern


# ---------------------------------------------------------------------------
# AdminCheckResult + AdminAccessChecker
# ---------------------------------------------------------------------------

@dataclass
class AdminCheckResult:
    is_admin:   bool
    evidence:   list[str]  # policy names or ARNs that grant admin
    confidence: float
    # Structured form of `evidence`: one dict per granting permission, shaped like the edge
    # evidence_refs used elsewhere (source, action, resource, raw_statement, ...).
    grants: list[dict] = field(default_factory=list)


class AdminAccessChecker:
    """Determines if a node is already admin-equivalent by inspecting its permissions."""

    ADMIN_POLICY_ARN = "arn:aws:iam::aws:policy/AdministratorAccess"

    def check(self, node: IdentityNode) -> AdminCheckResult:
        evidence: list[str] = []
        grants: list[dict] = []

        # Check attached managed policies
        if self.ADMIN_POLICY_ARN in node.attached_policy_arns:
            evidence.append(self.ADMIN_POLICY_ARN)
            grants.append({"source": self.ADMIN_POLICY_ARN, "action": "*", "resource": "*",
                           "policy_type": "identity_managed", "source_api": "iam:ListAttachedRolePolicies"})

        # Check effective permissions for wildcard admin
        for perm in node.effective_permissions:
            if perm.not_actions or perm.not_resources:
                continue  # "Allow everything except X" is not full admin; patterns assess the gap
            if perm.action == "*" and perm.resource == "*":
                evidence.append(f"wildcard from {perm.source}")
            elif perm.action.lower() == "iam:*" and perm.resource == "*":
                evidence.append(f"iam:* from {perm.source}")
            else:
                continue
            grants.append({
                "action": perm.action, "resource": perm.resource, "source": perm.source,
                "statement_index": perm.statement_index, "raw_statement": perm.raw_statement,
                "source_api": perm.source_api, "policy_type": perm.policy_type,
                "policy_version_id": perm.policy_version_id, "retrieved_at": perm.retrieved_at,
                "conditional_denies": perm.conditional_denies,
            })

        if evidence:
            return AdminCheckResult(is_admin=True, evidence=evidence, confidence=0.95, grants=grants)
        return AdminCheckResult(is_admin=False, evidence=[], confidence=0.0)


# ---------------------------------------------------------------------------
# PathFinder
# ---------------------------------------------------------------------------

class PathFinder:
    """BFS-based path finder from a source identity to ADMIN_TERMINAL."""

    def find_paths(
        self,
        source_arn: str,
        graph: IdentityGraph,
        patterns: list[EscalationPattern],
        max_hops: int = 5,
        min_confidence: float = 0.1,
    ) -> list[AttackPath]:
        """
        Find all paths from source_arn to ADMIN_TERMINAL.

        Algorithm:
        1. Check if source is already admin → return direct-admin path
        2. Use graph.find_admin_paths() for BFS with weakest-link confidence
        3. Deduplicate and sort by (-confidence, hop_count)
        """
        source_node = graph.get_node(source_arn)
        if source_node is None:
            return []

        checker = AdminAccessChecker()

        # Step 1: check direct admin
        result = checker.check(source_node)
        if result.is_admin:
            # Mark in graph and return direct path
            graph.mark_admin_terminal(
                source_arn, reason="; ".join(result.evidence), grants=result.grants
            )
            direct_paths = graph.find_admin_paths(source_arn, max_hops=1, min_confidence=min_confidence)
            if direct_paths:
                return direct_paths

        # Step 2: BFS via graph
        paths = graph.find_admin_paths(
            source_arn,
            max_hops=max_hops,
            min_confidence=min_confidence,
        )

        # Deduplicate by step sequence
        seen: set[tuple[str, ...]] = set()
        unique_paths: list[AttackPath] = []
        for path in paths:
            key = tuple(e.edge_id for e in path.steps)
            if key not in seen:
                seen.add(key)
                unique_paths.append(path)

        # Sort by (-confidence, hop_count)
        unique_paths.sort(key=lambda p: (-p.path_confidence, p.hops))
        return unique_paths
