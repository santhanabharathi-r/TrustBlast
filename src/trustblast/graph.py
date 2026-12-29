"""
trustblast v1 — Identity Graph
Adjacency-list graph of IAM nodes and permission edges.
No networkx dependency — pure Python adjacency lists.
"""

from __future__ import annotations

import threading

import json
from dataclasses import dataclass, field
from typing import Any, Optional

from .domain import ConfidenceLevelEnum, EdgeType, NodeType, Permission


# ---------------------------------------------------------------------------
# Node / Edge types
# ---------------------------------------------------------------------------

ADMIN_TERMINAL_ID = "ADMIN_TERMINAL"


@dataclass
class IdentityNode:
    node_id:              str          # ARN or "ADMIN_TERMINAL"
    node_type:            NodeType
    name:                 str
    arn:                  str
    account_id:           str
    effective_permissions: list[Permission] = field(default_factory=list)
    denied_permissions:    list[Permission] = field(default_factory=list)
    attached_policy_arns:  list[str]   = field(default_factory=list)
    tags:                  dict[str, str] = field(default_factory=dict)
    is_admin:              bool         = False
    permission_boundary_arn:        Optional[str] = None
    permission_boundary_evaluated:  bool          = False
    trust_policy:          Optional[dict] = None
    # IAM User credential fields (populated only for USER nodes)
    has_active_access_key:  bool       = False
    access_key_count:       int        = 0
    access_key_last_used:   str        = ""   # ISO timestamp, most recent active key
    has_login_profile:      bool       = False  # console password exists
    password_last_used:     str        = ""   # ISO timestamp from iam:GetUser
    mfa_enabled:            bool       = False
    mfa_device_count:       int        = 0
    # Service role flag (populated only for ROLE nodes)
    is_service_role:        bool       = False  # trust policy only has *.amazonaws.com principals

    def _perm_to_dict(self, p: Permission) -> dict[str, Any]:
        return {
            "action":            p.action,
            "resource":          p.resource,
            "conditions":        p.conditions,
            "source":            p.source,
            "statement_index":   p.statement_index,
            "raw_statement":     p.raw_statement,
            "source_api":        p.source_api,
            "policy_type":       p.policy_type,
            "policy_version_id": p.policy_version_id,
            "retrieved_at":      p.retrieved_at,
            "not_actions":       p.not_actions,
            "not_resources":     p.not_resources,
            "conditional_denies": p.conditional_denies,
        }

    def to_dict(self) -> dict[str, Any]:
        return {
            "node_id":    self.node_id,
            "node_type":  self.node_type.value,
            "name":       self.name,
            "arn":        self.arn,
            "account_id": self.account_id,
            "effective_permissions": [self._perm_to_dict(p) for p in self.effective_permissions],
            "denied_permissions":    [self._perm_to_dict(p) for p in self.denied_permissions],
            "attached_policy_arns": self.attached_policy_arns,
            "tags":     self.tags,
            "is_admin": self.is_admin,
            "permission_boundary_arn":       self.permission_boundary_arn,
            "permission_boundary_evaluated": self.permission_boundary_evaluated,
            "trust_policy": self.trust_policy,
            # User credential fields
            "has_active_access_key": self.has_active_access_key,
            "access_key_count":      self.access_key_count,
            "access_key_last_used":  self.access_key_last_used,
            "has_login_profile":     self.has_login_profile,
            "password_last_used":    self.password_last_used,
            "mfa_enabled":           self.mfa_enabled,
            "mfa_device_count":      self.mfa_device_count,
            # Service role flag
            "is_service_role":       self.is_service_role,
        }

    @staticmethod
    def _perm_from_dict(p: dict[str, Any]) -> "Permission":
        return Permission(
            action=p["action"],
            resource=p["resource"],
            conditions=p.get("conditions", {}),
            source=p.get("source", ""),
            statement_index=p.get("statement_index", 0),
            raw_statement=p.get("raw_statement", {}),
            source_api=p.get("source_api", ""),
            policy_type=p.get("policy_type", "identity_managed"),
            policy_version_id=p.get("policy_version_id", ""),
            retrieved_at=p.get("retrieved_at", ""),
            not_actions=p.get("not_actions", []),
            not_resources=p.get("not_resources", []),
            conditional_denies=p.get("conditional_denies", []),
        )

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "IdentityNode":
        perms = [cls._perm_from_dict(p) for p in d.get("effective_permissions", [])]
        denied = [cls._perm_from_dict(p) for p in d.get("denied_permissions", [])]
        return cls(
            node_id=d["node_id"],
            node_type=NodeType(d["node_type"]),
            name=d["name"],
            arn=d["arn"],
            account_id=d["account_id"],
            effective_permissions=perms,
            denied_permissions=denied,
            attached_policy_arns=d.get("attached_policy_arns", []),
            tags=d.get("tags", {}),
            is_admin=d.get("is_admin", False),
            permission_boundary_arn=d.get("permission_boundary_arn"),
            permission_boundary_evaluated=d.get("permission_boundary_evaluated", False),
            trust_policy=d.get("trust_policy"),
            # User credential fields — default False/0/"" for backward compat with old snapshots
            has_active_access_key=d.get("has_active_access_key", False),
            access_key_count=d.get("access_key_count", 0),
            access_key_last_used=d.get("access_key_last_used", ""),
            has_login_profile=d.get("has_login_profile", False),
            password_last_used=d.get("password_last_used", ""),
            mfa_enabled=d.get("mfa_enabled", False),
            mfa_device_count=d.get("mfa_device_count", 0),
            # Service role flag
            is_service_role=d.get("is_service_role", False),
        )


@dataclass
class PermissionEdge:
    """A directed edge representing a privilege path between two nodes."""
    edge_id:        str            # unique identifier e.g. "<src>-><dst>:<type>"
    source_node_id: str
    target_node_id: str
    edge_type:      EdgeType
    required_actions: list[str]    # IAM actions required to traverse this edge
    confidence:     float          # 0.0-1.0 (weakest-link propagated)
    confidence_level: ConfidenceLevelEnum
    scp_unresolved:     bool = False
    conditions:         list[str] = field(default_factory=list)  # unevaluated conditions
    policy_arns:        list[str] = field(default_factory=list)  # source policies
    evidence_refs:      list[dict] = field(default_factory=list) # serialized Permission dicts
    matched_pattern_id: str = ""   # escalation pattern that created this edge

    def __post_init__(self) -> None:
        # D1: cap confidence at 0.7 when SCP is unresolved
        if self.scp_unresolved and self.confidence > 0.7:
            self.confidence = 0.7
        self.confidence_level = ConfidenceLevelEnum.from_score(self.confidence)

    def to_dict(self) -> dict[str, Any]:
        return {
            "edge_id":        self.edge_id,
            "source_node_id": self.source_node_id,
            "target_node_id": self.target_node_id,
            "edge_type":      self.edge_type.value,
            "required_actions": self.required_actions,
            "confidence":     self.confidence,
            "confidence_level": self.confidence_level.value,
            "scp_unresolved": self.scp_unresolved,
            "conditions":          self.conditions,
            "policy_arns":         self.policy_arns,
            "evidence_refs":       self.evidence_refs,
            "matched_pattern_id":  self.matched_pattern_id,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "PermissionEdge":
        obj = cls(
            edge_id=d["edge_id"],
            source_node_id=d["source_node_id"],
            target_node_id=d["target_node_id"],
            edge_type=EdgeType(d["edge_type"]),
            required_actions=d.get("required_actions", []),
            confidence=d["confidence"],
            confidence_level=ConfidenceLevelEnum(d.get("confidence_level", "HIGH")),
            scp_unresolved=d.get("scp_unresolved", False),
            conditions=d.get("conditions", []),
            policy_arns=d.get("policy_arns", []),
            evidence_refs=d.get("evidence_refs", []),
            matched_pattern_id=d.get("matched_pattern_id", ""),
        )
        return obj


@dataclass
class AttackPath:
    """A path through the graph to ADMIN_TERMINAL."""
    source_arn:       str
    steps:            list[PermissionEdge]
    path_confidence:  float   # weakest-link: min(edge.confidence)
    hops:             int

    def __post_init__(self) -> None:
        if self.steps:
            self.path_confidence = min(e.confidence for e in self.steps)
            self.hops = len(self.steps)


# ---------------------------------------------------------------------------
# IdentityGraph
# ---------------------------------------------------------------------------


class IdentityGraph:
    """
    Adjacency-list graph of IAM identity nodes and permission edges.
    One special synthetic node ADMIN_TERMINAL is created at initialization.
    """

    def __init__(self) -> None:
        self._nodes: dict[str, IdentityNode] = {}
        self._adj:   dict[str, list[PermissionEdge]] = {}   # source → edges
        self._radj:  dict[str, list[PermissionEdge]] = {}   # target → edges
        # Account scans collect identities from several threads; guard structural writes.
        self._lock = threading.RLock()

        # Create the synthetic ADMIN_TERMINAL node (D3)
        admin = IdentityNode(
            node_id=ADMIN_TERMINAL_ID,
            node_type=NodeType.ADMIN_TERMINAL,
            name="admin_terminal",
            arn=ADMIN_TERMINAL_ID,
            account_id="",
            is_admin=True,
        )
        self._add_node_internal(admin)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _add_node_internal(self, node: IdentityNode) -> None:
        self._nodes[node.node_id] = node
        if node.node_id not in self._adj:
            self._adj[node.node_id] = []
        if node.node_id not in self._radj:
            self._radj[node.node_id] = []

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def add_node(self, node: IdentityNode) -> None:
        with self._lock:
            self._add_node_internal(node)

    def normalize_order(self, preferred: Optional[list[str]] = None) -> None:
        """
        Make iteration order independent of collection order (threads finish in any order):
        ADMIN_TERMINAL first, then `preferred` node ids in the given order, then the rest sorted;
        adjacency lists sorted by edge_id. Does not change graph content.
        """
        with self._lock:
            ordered: list[str] = [ADMIN_TERMINAL_ID] if ADMIN_TERMINAL_ID in self._nodes else []
            seen = set(ordered)
            for nid in preferred or []:
                if nid in self._nodes and nid not in seen:
                    ordered.append(nid)
                    seen.add(nid)
            ordered += sorted(n for n in self._nodes if n not in seen)
            self._nodes = {n: self._nodes[n] for n in ordered}
            for table in (self._adj, self._radj):
                for key in table:
                    table[key].sort(key=lambda e: e.edge_id)

    def add_edge(self, edge: PermissionEdge) -> None:
        with self._lock:
            self._add_edge_unlocked(edge)

    def _add_edge_unlocked(self, edge: PermissionEdge) -> None:
        src = edge.source_node_id
        dst = edge.target_node_id
        if src not in self._adj:
            self._adj[src] = []
        if dst not in self._radj:
            self._radj[dst] = []
        # Deduplicate by edge_id — prevents duplicate findings when both
        # collector and pathfinder call mark_admin_terminal on the same node.
        existing_ids = {e.edge_id for e in self._adj[src]}
        if edge.edge_id in existing_ids:
            return
        self._adj[src].append(edge)
        self._radj[dst].append(edge)

    def get_node(self, node_id: str) -> Optional[IdentityNode]:
        return self._nodes.get(node_id)

    def get_edges_from(self, node_id: str) -> list[PermissionEdge]:
        return self._adj.get(node_id, [])

    def get_edges_to(self, node_id: str) -> list[PermissionEdge]:
        return self._radj.get(node_id, [])

    def node_ids(self) -> list[str]:
        return list(self._nodes.keys())

    def mark_admin_terminal(
        self, node_id: str, reason: str = "", grants: Optional[list[dict]] = None
    ) -> None:
        """
        Mark a node as having admin access by adding a HAS_POLICY edge to ADMIN_TERMINAL.

        `grants` are the permissions that make the node admin; they become the edge's evidence so
        a finding can cite the exact policy (e.g. IAMFullAccess) instead of "unknown".
        """
        node = self._nodes.get(node_id)
        if node is None:
            return
        node.is_admin = True
        edge = PermissionEdge(
            edge_id=f"{node_id}->ADMIN_TERMINAL:has_policy",
            source_node_id=node_id,
            target_node_id=ADMIN_TERMINAL_ID,
            edge_type=EdgeType.HAS_POLICY,
            required_actions=["*"],
            confidence=0.95,
            confidence_level=ConfidenceLevelEnum.HIGH,
            scp_unresolved=False,
            conditions=[],           # no IAM conditions — this is confirmed admin access
            policy_arns=[g["source"] for g in grants or [] if g.get("source")],
            evidence_refs=list(grants or []),
            matched_pattern_id="direct_admin",
        )
        self.add_edge(edge)

    def find_admin_paths(
        self,
        source_node_id: str,
        max_hops: int = 5,
        min_confidence: float = 0.1,
    ) -> list[AttackPath]:
        """
        BFS from source_node_id to ADMIN_TERMINAL.
        Uses path-local frozenset for cycle detection (D7).
        Confidence = weakest-link (D1).
        """
        if source_node_id not in self._nodes:
            return []

        results: list[AttackPath] = []
        # Queue items: (current_node_id, path_edges, visited_node_ids, min_conf_so_far)
        queue: list[tuple[str, list[PermissionEdge], frozenset[str], float]] = [
            (source_node_id, [], frozenset([source_node_id]), 1.0)
        ]

        while queue:
            cur_id, path_edges, visited, path_conf = queue.pop(0)

            if cur_id == ADMIN_TERMINAL_ID and path_edges:
                ap = AttackPath(
                    source_arn=source_node_id,
                    steps=list(path_edges),
                    path_confidence=path_conf,
                    hops=len(path_edges),
                )
                results.append(ap)
                continue

            if len(path_edges) >= max_hops:
                continue

            for edge in self._adj.get(cur_id, []):
                nxt = edge.target_node_id
                if nxt in visited:
                    continue  # cycle detection (D7)
                new_conf = min(path_conf, edge.confidence)
                if new_conf < min_confidence:
                    continue  # prune low-confidence paths
                queue.append((
                    nxt,
                    path_edges + [edge],
                    visited | frozenset([nxt]),
                    new_conf,
                ))

        return results

    # ------------------------------------------------------------------
    # Serialization
    # ------------------------------------------------------------------

    def to_dict(self) -> dict[str, Any]:
        all_edges: list[dict[str, Any]] = []
        for edges in self._adj.values():
            for e in edges:
                all_edges.append(e.to_dict())
        return {
            "nodes": [n.to_dict() for n in self._nodes.values()],
            "edges": all_edges,
        }

    @classmethod
    def from_dict(cls, d: dict[str, Any]) -> "IdentityGraph":
        g = cls()
        for nd in d.get("nodes", []):
            node = IdentityNode.from_dict(nd)
            if node.node_id != ADMIN_TERMINAL_ID:
                g.add_node(node)
            else:
                # Restore admin terminal attrs without duplicating
                g._nodes[ADMIN_TERMINAL_ID] = node
        for ed in d.get("edges", []):
            edge = PermissionEdge.from_dict(ed)
            g.add_edge(edge)
        return g

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    @classmethod
    def from_json(cls, s: str) -> "IdentityGraph":
        return cls.from_dict(json.loads(s))
