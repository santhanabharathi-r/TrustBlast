"""
trustblast snapshot — save and load IAM graph state.

Enables:
  trustblast analyze ARN --save-snapshot snapshot.json
  trustblast analyze --from-snapshot snapshot.json

The snapshot contains the full IdentityGraph plus metadata so findings
can be reproduced offline after IAM state has changed.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__
from .graph import IdentityGraph


SNAPSHOT_FORMAT_VERSION = "1"


def save_snapshot(
    graph: IdentityGraph,
    arn: str,
    account_id: str,
    path: str | Path,
) -> None:
    """
    Serialize the IdentityGraph and metadata to a JSON file.
    The snapshot is self-contained — no AWS access required to replay it.
    """
    snapshot: dict[str, Any] = {
        "trustblast_version": __version__,
        "snapshot_format":   SNAPSHOT_FORMAT_VERSION,
        "captured_at":       datetime.now(timezone.utc).isoformat(),
        "analyzed_arn":      arn,
        "account_id":        account_id,
        "graph":             graph.to_dict(),
    }
    Path(path).write_text(json.dumps(snapshot, indent=2, default=str))


def load_snapshot(path: str | Path) -> tuple[IdentityGraph, dict[str, Any]]:
    """
    Load an IdentityGraph from a snapshot file.
    Returns (graph, metadata) where metadata contains captured_at, analyzed_arn, etc.
    Raises ValueError if format version is unsupported.
    """
    raw = json.loads(Path(path).read_text())
    fmt = raw.get("snapshot_format")
    if fmt != SNAPSHOT_FORMAT_VERSION:
        raise ValueError(
            f"Unsupported snapshot format version: {fmt!r}. "
            f"Expected {SNAPSHOT_FORMAT_VERSION!r}. "
            f"Re-capture with the current trustblast version."
        )
    graph = IdentityGraph.from_dict(raw["graph"])
    metadata: dict[str, Any] = {
        "trustblast_version": raw.get("trustblast_version", "unknown"),
        "captured_at":       raw.get("captured_at", ""),
        "analyzed_arn":      raw.get("analyzed_arn", ""),
        "account_id":        raw.get("account_id", ""),
    }
    return graph, metadata
