"""
Full IAM-Vulnerable benchmark as a regression test. Skipped unless IAM_VULNERABLE_DIR points at a
local clone of https://github.com/BishopFox/iam-vulnerable (not vendored: it is never run or copied,
only parsed). Thresholds are floors, set below the published result to catch regressions.
"""

import os
from pathlib import Path

import pytest

REPO = os.environ.get("IAM_VULNERABLE_DIR")

pytestmark = pytest.mark.skipif(not REPO, reason="set IAM_VULNERABLE_DIR to run the benchmark")


def test_benchmark_floors():
    pytest.importorskip("moto")
    from benchmarks.iam_vulnerable.run import run

    labels = Path(__file__).parent.parent / "benchmarks" / "iam_vulnerable" / "labels.yaml"
    data = run(Path(REPO), labels, 0.1)
    s = data["metrics"]
    assert s["recall"] >= 0.95
    assert s["pattern_hit_rate"] >= 0.95
    assert s["false_positives"] == 0
