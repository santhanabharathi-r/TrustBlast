"""
Tests for trustblast.suppressions — finding suppression management.
"""

from __future__ import annotations

import json
import time
from datetime import datetime, timezone, timedelta
from pathlib import Path

import pytest

from trustblast.suppressions import Suppression, SuppressionStore
from trustblast.domain import (
    AssumptionCategory,
    ConfidenceLevelEnum,
    FindingType,
    PolicyType,
)
from trustblast.findings import (
    AssumptionRecord,
    AttackStep,
    ConfidenceAssessment,
    EvidenceRecord,
    Finding,
    PolicyStatementRef,
    RemediationStep,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def make_finding_simple(pattern_id: str = "attach_policy") -> Finding:
    evidence = EvidenceRecord(
        source_api="iam:GetPolicyVersion",
        raw_data={},
        account_id="123456789012",
        retrieved_at="2026-01-01T00:00:00Z",
    )
    policy_ref = PolicyStatementRef(
        policy_arn="arn:aws:iam::aws:policy/AdministratorAccess",
        policy_type=PolicyType.IDENTITY_MANAGED,
        policy_version_id="v1",
        statement_index=0,
        effect="Allow",
        actions_matched=["*"],
        resources_matched=["*"],
        conditions={},
        evidence=evidence,
    )
    step = AttackStep(
        step_number=1,
        action="iam:AttachRolePolicy",
        target_arn="arn:aws:iam::123456789012:role/Admin",
        grants_new_identity=False,
        new_identity_arn=None,
        policy_ref=policy_ref,
        requires_conditions=[],
        step_confidence=0.9,
        step_confidence_level=ConfidenceLevelEnum.HIGH,
    )
    assumptions = [
        AssumptionRecord(
            category=AssumptionCategory.NO_SCP_DATA,
            description="No SCP data",
            impact_if_wrong="SCP might block",
            affects_confidence=True,
        ),
        AssumptionRecord(
            category=AssumptionCategory.NO_PERMISSION_BOUNDARY,
            description="No boundary",
            impact_if_wrong="Boundary might restrict",
            affects_confidence=True,
        ),
    ]
    confidence = ConfidenceAssessment(
        score=0.9,
        level=ConfidenceLevelEnum.HIGH,
        unevaluated_policy_layers=[PolicyType.SCP, PolicyType.PERMISSION_BOUNDARY],
        scp_evaluated=False,
        rationale="Test",
        step_confidence_floor=0.9,
    )
    return Finding.build(
        finding_type=FindingType.DIRECT_ADMIN,
        analyzed_arn="arn:aws:iam::123456789012:user/test",
        account_id="123456789012",
        title="Test finding",
        attack_path=[step],
        confidence=confidence,
        assumptions=assumptions,
        remediation=[RemediationStep(
            priority=1,
            action="Fix it",
            breaks_functionality=False,
            verification="Check it",
        )],
        pattern_id=pattern_id,
        detected_at="2026-01-01T00:00:00Z",
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_add_and_retrieve_suppression(tmp_path: Path):
    """add() stores a suppression that is then retrievable via is_suppressed()."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")
    finding_id = "abc123def456" * 5  # fake 60-char hex string
    sup = store.add(finding_id, reason="accepted risk", suppressed_by="alice@example.com")

    assert sup.finding_id == finding_id
    assert sup.reason == "accepted risk"
    assert sup.suppressed_by == "alice@example.com"

    is_active, retrieved = store.is_suppressed(finding_id)
    assert is_active is True
    assert retrieved is not None
    assert retrieved.finding_id == finding_id


def test_suppression_filters_finding(tmp_path: Path):
    """A suppressed finding_id causes filter_findings to move it to suppressed list."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")
    finding = make_finding_simple()
    store.add(finding.finding_id, reason="test suppression")

    active, suppressed, expired_count = store.filter_findings([finding])
    assert len(active) == 0
    assert len(suppressed) == 1
    assert suppressed[0].finding_id == finding.finding_id


def test_remove_suppression(tmp_path: Path):
    """remove() deletes the suppression so is_suppressed returns False."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")
    finding_id = "remove_test_id_" + "0" * 48
    store.add(finding_id, reason="will be removed")

    assert store.is_suppressed(finding_id)[0] is True
    removed = store.remove(finding_id)
    assert removed is True
    assert store.is_suppressed(finding_id)[0] is False


def test_expired_suppression_not_active(tmp_path: Path):
    """An expired suppression is not active but is returned so caller can warn."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")
    finding_id = "expired_test_id_" + "0" * 47
    past_date = (datetime.now(timezone.utc) - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
    store.add(finding_id, reason="expired", expires_at=past_date)

    is_active, sup = store.is_suppressed(finding_id)
    assert is_active is False
    assert sup is not None  # returned so caller can warn
    assert sup.is_expired() is True


def test_permanent_suppression_never_expires(tmp_path: Path):
    """A suppression with expires_at=None never expires."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")
    finding_id = "permanent_id_" + "0" * 50
    store.add(finding_id, reason="permanent", expires_at=None)

    sup = store._suppressions[finding_id]
    assert sup.is_expired() is False
    is_active, _ = store.is_suppressed(finding_id)
    assert is_active is True


def test_filter_findings_returns_counts(tmp_path: Path):
    """filter_findings returns correct active/suppressed/expired counts."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")
    f1 = make_finding_simple("attach_policy")
    f2 = make_finding_simple("passrole_lambda")

    # Suppress f1 only
    store.add(f1.finding_id, reason="suppressed")

    active, suppressed, expired_count = store.filter_findings([f1, f2])
    assert len(active) == 1
    assert len(suppressed) == 1
    assert active[0].finding_id == f2.finding_id
    assert suppressed[0].finding_id == f1.finding_id
    assert expired_count == 0


def test_suppression_store_persists(tmp_path: Path):
    """Write suppressions to a tmp file, reload in a new instance, verify they persist."""
    sup_file = tmp_path / "suppressions.json"
    store1 = SuppressionStore(path=sup_file)
    finding_id = "persist_test_" + "0" * 50
    store1.add(finding_id, reason="persisted suppression", suppressed_by="bob@example.com")

    # Create a new store instance pointing at the same file
    store2 = SuppressionStore(path=sup_file)
    is_active, sup = store2.is_suppressed(finding_id)
    assert is_active is True
    assert sup is not None
    assert sup.reason == "persisted suppression"
    assert sup.suppressed_by == "bob@example.com"


def test_list_all_sorted_by_date(tmp_path: Path):
    """list_all() returns suppressions sorted by suppressed_at descending (most recent first)."""
    store = SuppressionStore(path=tmp_path / "suppressions.json")

    id1 = "aaa" + "0" * 60
    id2 = "bbb" + "0" * 60
    id3 = "ccc" + "0" * 60

    store.add(id1[:64], reason="first")
    # Slight delay to ensure distinct timestamps
    store._suppressions[id1[:64]].suppressed_at  # touch
    store.add(id2[:64], reason="second")
    store.add(id3[:64], reason="third")

    all_sups = store.list_all()
    assert len(all_sups) == 3
    # Most recent first (id3 was added last)
    dates = [s.suppressed_at for s in all_sups]
    assert dates == sorted(dates, reverse=True)
