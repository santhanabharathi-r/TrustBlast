"""
trustblast scan history — SQLite-backed trend tracking.

Database location (in order of precedence):
  1. Path passed explicitly
  2. .trustblast-history.db  (project-local, if exists)
  3. ~/.trustblast/history.db (global default)

Schema:
  scans    — one row per analysis run
  findings — one row per finding per scan (for trend queries)
"""

from __future__ import annotations

import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

GLOBAL_HISTORY_DB = Path.home() / ".trustblast" / "history.db"
LOCAL_HISTORY_DB = Path(".trustblast-history.db")

_SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id                       INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id                   TEXT NOT NULL,
    account_id               TEXT NOT NULL,
    analyzed_arn             TEXT,
    scan_type                TEXT NOT NULL,
    scanned_at               TEXT NOT NULL,
    total_findings           INTEGER NOT NULL DEFAULT 0,
    suppressed_count         INTEGER NOT NULL DEFAULT 0,
    blast_radius_score       REAL    NOT NULL DEFAULT 0.0,
    blast_radius_level       TEXT    NOT NULL DEFAULT '',
    identities_analyzed      INTEGER NOT NULL DEFAULT 0,
    identities_with_findings INTEGER NOT NULL DEFAULT 0,
    pattern_file_version     TEXT    NOT NULL DEFAULT '',
    scan_complete            INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS findings (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id            INTEGER NOT NULL REFERENCES scans(id),
    finding_id         TEXT NOT NULL,
    identity_arn       TEXT NOT NULL,
    identity_name      TEXT NOT NULL,
    pattern_id         TEXT NOT NULL,
    confidence         REAL NOT NULL,
    confidence_level   TEXT NOT NULL,
    path_length        INTEGER NOT NULL DEFAULT 1,
    finding_type       TEXT NOT NULL DEFAULT '',
    blast_radius_score REAL NOT NULL DEFAULT 0.0
);

CREATE INDEX IF NOT EXISTS idx_scans_account  ON scans(account_id);
CREATE INDEX IF NOT EXISTS idx_scans_arn      ON scans(analyzed_arn);
CREATE INDEX IF NOT EXISTS idx_scans_at       ON scans(scanned_at);
CREATE INDEX IF NOT EXISTS idx_findings_scan  ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_id    ON findings(finding_id);
CREATE INDEX IF NOT EXISTS idx_findings_arn   ON findings(identity_arn);
"""


def _resolve_path(path: Path | None) -> Path:
    if path is not None:
        return Path(path)
    if LOCAL_HISTORY_DB.exists():
        return LOCAL_HISTORY_DB
    return GLOBAL_HISTORY_DB


def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
    return dict(row)


class HistoryStore:
    def __init__(self, path: Path | None = None) -> None:
        self._path = _resolve_path(path)
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(str(self._path))
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_SCHEMA)
        self._conn.commit()

    @property
    def path(self) -> Path:
        return self._path

    def record_finding_set(self, fs: Any) -> int:
        """Record a FindingSet (from trustblast analyze). Returns scan_id."""
        # Support both Pydantic objects and plain dicts
        if isinstance(fs, dict):
            run_id = fs.get("run_id", "")
            account_id = fs.get("account_id", "")
            analyzed_arn = fs.get("analyzed_arn", None)
            scanned_at = fs.get("scan_completed_at") or fs.get("scan_started_at", "")
            findings = fs.get("findings", [])
            total_findings = fs.get("total_findings", len(findings))
            suppressed_count = fs.get("suppressed_findings_count", 0)
            blast_radius_score = fs.get("blast_radius_score", 0.0)
            blast_radius_level = fs.get("blast_radius_level", "")
            pattern_file_version = fs.get("pattern_file_version", "")
            scan_complete = 1 if fs.get("scan_complete", True) else 0
        else:
            run_id = getattr(fs, "run_id", "")
            account_id = getattr(fs, "account_id", "")
            analyzed_arn = getattr(fs, "analyzed_arn", None)
            scanned_at = getattr(fs, "scan_completed_at", None) or getattr(fs, "scan_started_at", "")
            findings_list = getattr(fs, "findings", [])
            findings = findings_list
            total_findings = getattr(fs, "total_findings", len(findings_list))
            suppressed_count = getattr(fs, "suppressed_findings_count", 0)
            blast_radius_score = getattr(fs, "blast_radius_score", 0.0)
            blast_radius_level = getattr(fs, "blast_radius_level", "")
            pattern_file_version = getattr(fs, "pattern_file_version", "")
            scan_complete_raw = getattr(fs, "scan_complete", True)
            scan_complete = 1 if scan_complete_raw else 0

        cur = self._conn.execute(
            """
            INSERT INTO scans (
                run_id, account_id, analyzed_arn, scan_type, scanned_at,
                total_findings, suppressed_count, blast_radius_score,
                blast_radius_level, identities_analyzed, identities_with_findings,
                pattern_file_version, scan_complete
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                run_id, account_id, analyzed_arn, "single", scanned_at,
                total_findings, suppressed_count, blast_radius_score,
                blast_radius_level, 1, 1 if total_findings > 0 else 0,
                pattern_file_version, scan_complete,
            ),
        )
        scan_id = cur.lastrowid
        if scan_id is None:  # pragma: no cover - sqlite always sets it after an INSERT
            raise RuntimeError("scan insert returned no row id")

        # Insert individual findings
        for f in findings:
            if isinstance(f, dict):
                finding_id = f.get("finding_id", "")
                identity_arn = f.get("analyzed_arn", analyzed_arn or "")
                identity_name = (identity_arn or "").split("/")[-1]
                pattern_id = f.get("pattern_id", "")
                confidence = f.get("confidence", {})
                if isinstance(confidence, dict):
                    conf_score = confidence.get("score", 0.0)
                    conf_level = confidence.get("level", "")
                else:
                    conf_score = getattr(confidence, "score", 0.0)
                    conf_level = getattr(confidence, "level", "")
                    if hasattr(conf_level, "value"):
                        conf_level = conf_level.value
                path_length = f.get("path_length", 1)
                finding_type = f.get("finding_type", "")
            else:
                finding_id = getattr(f, "finding_id", "")
                identity_arn = getattr(f, "analyzed_arn", analyzed_arn or "")
                identity_name = (identity_arn or "").split("/")[-1]
                pattern_id = getattr(f, "pattern_id", "")
                conf_obj = getattr(f, "confidence", None)
                conf_score = getattr(conf_obj, "score", 0.0) if conf_obj else 0.0
                conf_level_raw = getattr(conf_obj, "level", "") if conf_obj else ""
                conf_level = conf_level_raw.value if hasattr(conf_level_raw, "value") else str(conf_level_raw)
                path_length = getattr(f, "path_length", 1)
                finding_type_raw = getattr(f, "finding_type", "")
                finding_type = finding_type_raw.value if hasattr(finding_type_raw, "value") else str(finding_type_raw)

            self._conn.execute(
                """
                INSERT INTO findings (
                    scan_id, finding_id, identity_arn, identity_name,
                    pattern_id, confidence, confidence_level, path_length,
                    finding_type, blast_radius_score
                ) VALUES (?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    scan_id, finding_id, identity_arn, identity_name,
                    pattern_id, conf_score, conf_level, path_length,
                    finding_type, blast_radius_score,
                ),
            )

        self._conn.commit()
        return scan_id

    def record_account_scan(self, result: Any) -> int:
        """Record an AccountScanResult (from trustblast scan-account). Returns scan_id."""
        if isinstance(result, dict):
            run_id = result.get("run_id", "")
            account_id = result.get("account_id", "")
            scanned_at = result.get("scan_completed_at") or result.get("scan_started_at", "")
            total_identities = result.get("total_identities_analyzed", 0)
            identities_with_findings = result.get("identities_with_findings", 0)
            pattern_file_version = result.get("pattern_file_version", "")
            scan_complete_raw = result.get("scan_complete", True)
            scan_complete = 1 if scan_complete_raw else 0
            results_list = result.get("results", [])

            # Compute aggregate stats
            total_findings = sum(r.get("finding_count", 0) for r in results_list)
            blast_scores = [r.get("blast_radius_score", 0.0) for r in results_list]
            best_score = max(blast_scores) if blast_scores else 0.0
            best_level = ""
            if results_list:
                top_r = max(results_list, key=lambda r: r.get("blast_radius_score", 0.0))
                best_level = top_r.get("blast_radius_level", "")
        else:
            run_id = getattr(result, "run_id", "")
            account_id = getattr(result, "account_id", "")
            scanned_at = getattr(result, "scan_completed_at", None) or getattr(result, "scan_started_at", "")
            total_identities = getattr(result, "total_identities_analyzed", 0)
            identities_with_findings = getattr(result, "identities_with_findings", 0)
            pattern_file_version = getattr(result, "pattern_file_version", "")
            scan_complete_raw = getattr(result, "scan_complete", True)
            scan_complete = 1 if scan_complete_raw else 0
            results_list = getattr(result, "results", [])

            total_findings = sum(getattr(r, "finding_count", 0) for r in results_list)
            blast_scores = [getattr(r, "blast_radius_score", 0.0) for r in results_list]
            best_score = max(blast_scores) if blast_scores else 0.0
            best_level = ""
            if results_list:
                top_r = max(results_list, key=lambda r: getattr(r, "blast_radius_score", 0.0))
                best_level = getattr(top_r, "blast_radius_level", "")

        cur = self._conn.execute(
            """
            INSERT INTO scans (
                run_id, account_id, analyzed_arn, scan_type, scanned_at,
                total_findings, suppressed_count, blast_radius_score,
                blast_radius_level, identities_analyzed, identities_with_findings,
                pattern_file_version, scan_complete
            ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
            """,
            (
                run_id, account_id, None, "account", scanned_at,
                total_findings, 0, best_score,
                best_level, total_identities, identities_with_findings,
                pattern_file_version, scan_complete,
            ),
        )
        scan_id = cur.lastrowid
        if scan_id is None:  # pragma: no cover - sqlite always sets it after an INSERT
            raise RuntimeError("scan insert returned no row id")

        # Insert findings per identity result
        for r in results_list:
            if isinstance(r, dict):
                identity_arn = r.get("arn", "")
                identity_name = r.get("name", identity_arn.split("/")[-1])
                r_score = r.get("blast_radius_score", 0.0)
                findings = r.get("findings", [])
            else:
                identity_arn = getattr(r, "arn", "")
                identity_name = getattr(r, "name", identity_arn.split("/")[-1])
                r_score = getattr(r, "blast_radius_score", 0.0)
                findings = getattr(r, "findings", [])

            for f in findings:
                if isinstance(f, dict):
                    finding_id = f.get("finding_id", "")
                    pattern_id = f.get("pattern_id", "")
                    confidence = f.get("confidence", {})
                    if isinstance(confidence, dict):
                        conf_score = confidence.get("score", 0.0)
                        conf_level = confidence.get("level", "")
                    else:
                        conf_score = getattr(confidence, "score", 0.0)
                        conf_level = getattr(confidence, "level", "")
                        if hasattr(conf_level, "value"):
                            conf_level = conf_level.value
                    path_length = f.get("path_length", 1)
                    finding_type = f.get("finding_type", "")
                else:
                    finding_id = getattr(f, "finding_id", "")
                    pattern_id = getattr(f, "pattern_id", "")
                    conf_obj = getattr(f, "confidence", None)
                    conf_score = getattr(conf_obj, "score", 0.0) if conf_obj else 0.0
                    conf_level_raw = getattr(conf_obj, "level", "") if conf_obj else ""
                    conf_level = conf_level_raw.value if hasattr(conf_level_raw, "value") else str(conf_level_raw)
                    path_length = getattr(f, "path_length", 1)
                    finding_type_raw = getattr(f, "finding_type", "")
                    finding_type = (
                        finding_type_raw.value if hasattr(finding_type_raw, "value") else str(finding_type_raw)
                    )

                self._conn.execute(
                    """
                    INSERT INTO findings (
                        scan_id, finding_id, identity_arn, identity_name,
                        pattern_id, confidence, confidence_level, path_length,
                        finding_type, blast_radius_score
                    ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        scan_id, finding_id, identity_arn, identity_name,
                        pattern_id, conf_score, conf_level, path_length,
                        finding_type, r_score,
                    ),
                )

        self._conn.commit()
        return scan_id

    def list_scans(
        self,
        account_id: str | None = None,
        analyzed_arn: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Return list of recent scans, newest first."""
        conditions = []
        params: list[Any] = []
        if account_id:
            conditions.append("account_id = ?")
            params.append(account_id)
        if analyzed_arn:
            conditions.append("analyzed_arn = ?")
            params.append(analyzed_arn)

        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""
        params.append(limit)

        rows = self._conn.execute(
            f"SELECT * FROM scans {where} ORDER BY scanned_at DESC LIMIT ?",
            params,
        ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def trend(
        self,
        analyzed_arn: str | None = None,
        account_id: str | None = None,
        days: int = 30,
    ) -> list[dict[str, Any]]:
        """Return scan-level trend for an identity or account over N days."""
        cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        conditions = ["scanned_at >= ?"]
        params: list[Any] = [cutoff]
        if analyzed_arn:
            conditions.append("analyzed_arn = ?")
            params.append(analyzed_arn)
        if account_id:
            conditions.append("account_id = ?")
            params.append(account_id)

        where = "WHERE " + " AND ".join(conditions)
        rows = self._conn.execute(
            f"SELECT * FROM scans {where} ORDER BY scanned_at ASC",
            params,
        ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def finding_trend(
        self,
        finding_id: str,
        days: int = 90,
    ) -> list[dict[str, Any]]:
        """Track a specific finding_id over time — when it appeared, disappeared."""
        cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self._conn.execute(
            """
            SELECT f.*, s.scanned_at, s.scan_type, s.account_id
            FROM findings f
            JOIN scans s ON f.scan_id = s.id
            WHERE f.finding_id = ?
              AND s.scanned_at >= ?
            ORDER BY s.scanned_at ASC
            """,
            (finding_id, cutoff),
        ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def compare_weeks(
        self,
        account_id: str | None = None,
        analyzed_arn: str | None = None,
        weeks: int = 4,
        now: datetime | None = None,
    ) -> list[dict[str, Any]]:
        """Compare most recent scan per week for the last N weeks. `now` is for tests."""
        result = []
        now = (now or datetime.now(UTC)).replace(microsecond=0)
        for w in range(weeks):
            week_end = now - timedelta(weeks=w)
            week_start = now - timedelta(weeks=w + 1)
            start_str = week_start.strftime("%Y-%m-%dT%H:%M:%SZ")
            end_str = week_end.strftime("%Y-%m-%dT%H:%M:%SZ")

            # (start, end]: a scan stamped in the same second as "now" belongs to this week, and a
            # scan exactly on a boundary belongs to exactly one week.
            conditions = ["scanned_at > ?", "scanned_at <= ?"]
            params: list[Any] = [start_str, end_str]
            if account_id:
                conditions.append("account_id = ?")
                params.append(account_id)
            if analyzed_arn:
                conditions.append("analyzed_arn = ?")
                params.append(analyzed_arn)

            where = "WHERE " + " AND ".join(conditions)
            row = self._conn.execute(
                f"SELECT * FROM scans {where} ORDER BY scanned_at DESC LIMIT 1",
                params,
            ).fetchone()

            if row:
                entry = _row_to_dict(row)
                entry["week_label"] = f"Week -{w}" if w > 0 else "This week"
                entry["week_start"] = start_str
                entry["week_end"] = end_str
            else:
                entry = {
                    "week_label": f"Week -{w}" if w > 0 else "This week",
                    "week_start": start_str,
                    "week_end": end_str,
                    "total_findings": None,
                    "blast_radius_score": None,
                    "blast_radius_level": None,
                }
            result.append(entry)

        return list(reversed(result))

    def score_history(
        self,
        analyzed_arn: str,
        days: int = 30,
    ) -> list[dict[str, Any]]:
        """Return blast_radius_score over time for an identity."""
        cutoff = (datetime.now(UTC) - timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")
        rows = self._conn.execute(
            """
            SELECT scanned_at, blast_radius_score, blast_radius_level, total_findings
            FROM scans
            WHERE analyzed_arn = ?
              AND scanned_at >= ?
            ORDER BY scanned_at ASC
            """,
            (analyzed_arn, cutoff),
        ).fetchall()
        return [_row_to_dict(r) for r in rows]

    def close(self) -> None:
        self._conn.close()

    def __del__(self) -> None:
        try:
            self._conn.close()
        except Exception:
            pass
