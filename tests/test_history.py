"""
Tests for trustblast.history — SQLite-backed scan history.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest

from trustblast.history import HistoryStore

# ---------------------------------------------------------------------------
# Minimal mock objects for tests
# ---------------------------------------------------------------------------

def _make_finding_set_dict(
    run_id: str = "run-001",
    account_id: str = "123456789012",
    analyzed_arn: str = "arn:aws:iam::123456789012:role/test-role",
    findings: int = 2,
    blast_radius_score: float = 7.5,
    blast_radius_level: str = "HIGH",
    scanned_at: str | None = None,
) -> dict:
    if scanned_at is None:
        scanned_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    flist = []
    for i in range(findings):
        flist.append({
            "finding_id": f"abc{i:04x}" * 8,
            "analyzed_arn": analyzed_arn,
            "pattern_id": f"pattern_{i}",
            "confidence": {"score": 0.8, "level": "HIGH"},
            "path_length": 2,
            "finding_type": "PRIVILEGE_ESCALATION",
        })
    return {
        "run_id": run_id,
        "account_id": account_id,
        "analyzed_arn": analyzed_arn,
        "scan_started_at": scanned_at,
        "scan_completed_at": scanned_at,
        "findings": flist,
        "total_findings": findings,
        "suppressed_findings_count": 0,
        "blast_radius_score": blast_radius_score,
        "blast_radius_level": blast_radius_level,
        "pattern_file_version": "v1.0",
        "scan_complete": True,
    }


def _make_account_scan_dict(
    run_id: str = "run-acct-001",
    account_id: str = "123456789012",
    total_identities: int = 10,
    identities_with_findings: int = 2,
    scanned_at: str | None = None,
) -> dict:
    if scanned_at is None:
        scanned_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    results = []
    for i in range(identities_with_findings):
        results.append({
            "arn": f"arn:aws:iam::123456789012:role/role-{i}",
            "name": f"role-{i}",
            "node_type": "role",
            "finding_count": 2,
            "highest_confidence": 0.8,
            "blast_radius_score": 7.0 + i,
            "blast_radius_level": "HIGH",
            "findings": [
                {
                    "finding_id": f"def{i:04x}" * 8,
                    "pattern_id": "attach_policy",
                    "confidence": {"score": 0.8, "level": "HIGH"},
                    "path_length": 1,
                    "finding_type": "PRIVILEGE_ESCALATION",
                }
            ],
        })
    return {
        "run_id": run_id,
        "account_id": account_id,
        "scan_started_at": scanned_at,
        "scan_completed_at": scanned_at,
        "total_identities_analyzed": total_identities,
        "identities_with_findings": identities_with_findings,
        "results": results,
        "incomplete_apis": [],
        "scan_complete": True,
        "pattern_file_version": "v1.0",
    }


def _make_finding_set_ns(
    run_id: str = "run-ns-001",
    account_id: str = "123456789012",
    analyzed_arn: str = "arn:aws:iam::123456789012:role/ns-role",
    findings: int = 1,
    blast_radius_score: float = 5.0,
    blast_radius_level: str = "MEDIUM",
) -> SimpleNamespace:
    """Create a minimal FindingSet-like SimpleNamespace (Pydantic object substitute)."""
    scanned_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")

    conf = SimpleNamespace(score=0.6, level=SimpleNamespace(value="MEDIUM"))
    flist = []
    for i in range(findings):
        f = SimpleNamespace(
            finding_id=f"ns{i:04x}" * 8,
            analyzed_arn=analyzed_arn,
            pattern_id=f"ns_pattern_{i}",
            confidence=conf,
            path_length=1,
            finding_type=SimpleNamespace(value="PRIVILEGE_ESCALATION"),
        )
        flist.append(f)

    return SimpleNamespace(
        run_id=run_id,
        account_id=account_id,
        analyzed_arn=analyzed_arn,
        scan_started_at=scanned_at,
        scan_completed_at=scanned_at,
        findings=flist,
        total_findings=findings,
        suppressed_findings_count=0,
        blast_radius_score=blast_radius_score,
        blast_radius_level=blast_radius_level,
        pattern_file_version="v1.0",
        scan_complete=True,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_history_store_creates_db(tmp_path: Path) -> None:
    """HistoryStore creates the SQLite file at the specified path."""
    db_path = tmp_path / "test_history.db"
    assert not db_path.exists()

    store = HistoryStore(db_path)
    assert db_path.exists()
    assert store.path == db_path


def test_record_finding_set(tmp_path: Path) -> None:
    """record_finding_set inserts a scan row and returns a positive scan_id."""
    store = HistoryStore(tmp_path / "h.db")
    fs = _make_finding_set_dict(findings=3, blast_radius_score=8.0, blast_radius_level="HIGH")

    scan_id = store.record_finding_set(fs)
    assert isinstance(scan_id, int)
    assert scan_id > 0

    scans = store.list_scans()
    assert len(scans) == 1
    assert scans[0]["scan_type"] == "single"
    assert scans[0]["account_id"] == "123456789012"
    assert scans[0]["total_findings"] == 3
    assert scans[0]["blast_radius_score"] == pytest.approx(8.0)


def test_record_account_scan(tmp_path: Path) -> None:
    """record_account_scan inserts a scan row for an account-wide scan."""
    store = HistoryStore(tmp_path / "h.db")
    result = _make_account_scan_dict(total_identities=15, identities_with_findings=3)

    scan_id = store.record_account_scan(result)
    assert isinstance(scan_id, int)
    assert scan_id > 0

    scans = store.list_scans()
    assert len(scans) == 1
    assert scans[0]["scan_type"] == "account"
    assert scans[0]["identities_analyzed"] == 15
    assert scans[0]["identities_with_findings"] == 3


def test_list_scans_returns_results(tmp_path: Path) -> None:
    """list_scans returns all inserted scans (up to limit) newest first."""
    store = HistoryStore(tmp_path / "h.db")

    t1 = "2026-06-01T10:00:00Z"
    t2 = "2026-06-02T10:00:00Z"
    t3 = "2026-06-03T10:00:00Z"

    store.record_finding_set(_make_finding_set_dict(run_id="r1", scanned_at=t1))
    store.record_finding_set(_make_finding_set_dict(run_id="r2", scanned_at=t2))
    store.record_finding_set(_make_finding_set_dict(run_id="r3", scanned_at=t3))

    scans = store.list_scans(limit=20)
    assert len(scans) == 3
    # Newest first
    assert scans[0]["run_id"] == "r3"
    assert scans[2]["run_id"] == "r1"


def test_list_scans_filters_by_arn(tmp_path: Path) -> None:
    """list_scans with analyzed_arn filter returns only matching scans."""
    store = HistoryStore(tmp_path / "h.db")

    arn_a = "arn:aws:iam::123456789012:role/role-a"
    arn_b = "arn:aws:iam::123456789012:role/role-b"
    arn_c = "arn:aws:iam::123456789012:role/role-c"

    store.record_finding_set(_make_finding_set_dict(run_id="r1", analyzed_arn=arn_a))
    store.record_finding_set(_make_finding_set_dict(run_id="r2", analyzed_arn=arn_b))
    store.record_finding_set(_make_finding_set_dict(run_id="r3", analyzed_arn=arn_c))

    scans = store.list_scans(analyzed_arn=arn_b)
    assert len(scans) == 1
    assert scans[0]["run_id"] == "r2"
    assert scans[0]["analyzed_arn"] == arn_b


def test_trend_returns_data(tmp_path: Path) -> None:
    """trend() returns scans within the specified days window, in chronological order."""
    store = HistoryStore(tmp_path / "h.db")
    arn = "arn:aws:iam::123456789012:role/trend-role"

    # Insert scans at various points in the last 30 days
    now = datetime.now(UTC)
    for days_ago in [25, 15, 5]:
        ts = (now - timedelta(days=days_ago)).strftime("%Y-%m-%dT%H:%M:%SZ")
        store.record_finding_set(
            _make_finding_set_dict(
                run_id=f"r-{days_ago}",
                analyzed_arn=arn,
                scanned_at=ts,
                blast_radius_score=float(days_ago),
            )
        )

    data = store.trend(analyzed_arn=arn, days=30)
    assert len(data) == 3
    # Should be oldest first
    assert data[0]["blast_radius_score"] == pytest.approx(25.0)
    assert data[-1]["blast_radius_score"] == pytest.approx(5.0)


def test_compare_weeks(tmp_path: Path) -> None:
    """compare_weeks returns one entry per week for the last N weeks."""
    store = HistoryStore(tmp_path / "h.db")
    arn = "arn:aws:iam::123456789012:role/weekly-role"

    now = datetime.now(UTC)
    # Insert one scan in each of the last 4 weeks
    for w in range(4):
        ts = (now - timedelta(weeks=w, days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        store.record_finding_set(
            _make_finding_set_dict(
                run_id=f"rw-{w}",
                analyzed_arn=arn,
                scanned_at=ts,
                blast_radius_score=float(w + 1),
            )
        )

    result = store.compare_weeks(analyzed_arn=arn, weeks=4)
    assert len(result) == 4
    # Entries with scans should have blast_radius_score filled in
    filled = [e for e in result if e.get("blast_radius_score") is not None]
    assert len(filled) == 4


def test_history_auto_save_nonfatal(tmp_path: Path, monkeypatch) -> None:
    """
    Even if HistoryStore raises an exception, the analyzer does not crash.
    We patch HistoryStore to raise and confirm analyze_graph still returns a FindingSet.
    """
    from trustblast.analyzer import analyze_graph
    from trustblast.domain import NodeType
    from trustblast.graph import IdentityGraph, IdentityNode

    # Patch HistoryStore to always raise
    class BrokenStore:
        def __init__(self, *a, **kw):
            raise OSError("Simulated read-only DB path")

    monkeypatch.setattr("trustblast.analyzer.HistoryStore", BrokenStore, raising=False)

    # Build a minimal graph with no escalation paths
    graph = IdentityGraph()
    arn = "arn:aws:iam::999999999999:role/safe-role"
    node = IdentityNode(
        node_id=arn,
        node_type=NodeType.ROLE,
        name="safe-role",
        arn=arn,
        account_id="999999999999",
    )
    graph.add_node(node)

    # Should NOT raise even though HistoryStore is broken
    result = analyze_graph(arn=arn, graph=graph)
    assert result is not None
    assert result.analyzed_arn == arn


def test_record_finding_set_accepts_namespace(tmp_path: Path) -> None:
    """record_finding_set also accepts SimpleNamespace / Pydantic-like objects."""
    store = HistoryStore(tmp_path / "h.db")
    fs = _make_finding_set_ns(findings=2, blast_radius_score=6.0)

    scan_id = store.record_finding_set(fs)
    assert scan_id > 0

    scans = store.list_scans()
    assert len(scans) == 1
    assert scans[0]["blast_radius_score"] == pytest.approx(6.0)


def test_compare_weeks_includes_a_scan_made_just_now(tmp_path: Path) -> None:
    """A scan stamped in the same second as the comparison belongs to "This week"."""
    store = HistoryStore(tmp_path / "h.db")
    arn = "arn:aws:iam::123456789012:role/now-role"
    now = datetime(2026, 12, 29, 21, 0, 0, tzinfo=UTC)
    store.record_finding_set(_make_finding_set_dict(
        run_id="r-now", analyzed_arn=arn, scanned_at="2026-12-29T21:00:00Z", blast_radius_score=4.0))
    this_week = store.compare_weeks(analyzed_arn=arn, weeks=2, now=now)[-1]
    assert this_week["week_label"] == "This week" and this_week["blast_radius_score"] == 4.0


def test_compare_weeks_boundary_scan_counts_once(tmp_path: Path) -> None:
    store = HistoryStore(tmp_path / "h.db")
    arn = "arn:aws:iam::123456789012:role/edge-role"
    now = datetime(2026, 12, 29, 21, 0, 0, tzinfo=UTC)
    boundary = (now - timedelta(weeks=1)).strftime("%Y-%m-%dT%H:%M:%SZ")   # end of last week
    store.record_finding_set(_make_finding_set_dict(
        run_id="r-edge", analyzed_arn=arn, scanned_at=boundary, blast_radius_score=2.0))
    weeks = store.compare_weeks(analyzed_arn=arn, weeks=3, now=now)
    scored = [w["week_label"] for w in weeks if w.get("blast_radius_score") is not None]
    assert scored == ["Week -1"]
