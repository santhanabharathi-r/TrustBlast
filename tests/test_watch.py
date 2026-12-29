"""
Tests for trustblast.watch — parse_interval.
"""

from __future__ import annotations

import pytest

from trustblast.watch import parse_interval


def test_parse_interval_seconds():
    """'30s' → 30."""
    assert parse_interval("30s") == 30


def test_parse_interval_minutes():
    """'5m' → 300."""
    assert parse_interval("5m") == 300


def test_parse_interval_hours():
    """'2h' → 7200."""
    assert parse_interval("2h") == 7200


def test_parse_interval_days():
    """'1d' → 86400."""
    assert parse_interval("1d") == 86400


def test_parse_interval_invalid():
    """'abc' → ValueError."""
    with pytest.raises(ValueError):
        parse_interval("abc")


# ---- the watch loop: which new findings alert --------------------------------------------

class _StopLoopError(Exception):
    pass


def _finding(fid, pattern):
    return {"finding_id": fid * 64, "pattern_id": pattern, "title": "t", "finding_type": "privilege_escalation",
            "confidence": {"score": 0.9, "level": "HIGH"}}


def _run_two_scans(tmp_path, monkeypatch, second_findings, min_severity):
    """Run the loop for two scans (clean, then `second_findings`); return webhook payload severities."""
    import signal

    from trustblast import alerts, watch

    scans = iter([[], second_findings])
    monkeypatch.setattr(watch, "_run_analyze", lambda arn, **kw: {
        "analyzed_arn": arn, "account_id": "123456789012", "findings": next(scans),
        "blast_radius_score": 1.0, "blast_radius_level": "LOW"})
    sent = []
    monkeypatch.setattr(alerts, "send_generic_webhook", lambda url, diff, account_id="": sent.append(diff) or True)
    calls = []

    def fake_sleep(seconds, stop):
        calls.append(seconds)
        if len(calls) >= 2:
            raise _StopLoopError

    monkeypatch.setattr(watch, "_sleep", fake_sleep)
    names = iter(f"scan-{i:02d}.json" for i in range(10))     # two scans can land in the same second
    monkeypatch.setattr(watch, "_scan_filename", lambda out_dir, ts: out_dir / next(names))
    old = {s: signal.getsignal(s) for s in (signal.SIGINT, signal.SIGTERM)}
    try:
        with pytest.raises(_StopLoopError):
            watch.run_watch(target_arn="arn:aws:iam::123456789012:role/R", output_dir=str(tmp_path / "scans"),
                            interval_str="1h", webhook_url="https://hooks.example.test/x",
                            webhook_type="generic", min_severity=min_severity)
    finally:
        for s, h in old.items():
            signal.signal(s, h)
    return sent


def test_watch_alerts_on_new_finding_at_or_above_min_severity(tmp_path, monkeypatch):
    sent = _run_two_scans(tmp_path, monkeypatch, [_finding("1", "passrole_lambda")], "HIGH")
    assert len(sent) == 1 and sent[0].severity_summary == "CRITICAL"


def test_watch_does_not_alert_below_min_severity(tmp_path, monkeypatch):
    from trustblast.export import severity_for_pattern
    assert severity_for_pattern("passrole_lambda") == "CRITICAL"
    # same confidence (0.9) but a pattern whose severity is below the threshold must stay quiet
    sent = _run_two_scans(tmp_path, monkeypatch, [_finding("2", "passrole_lambda")], "CRITICAL")
    assert len(sent) == 1
    low = _low_severity_pattern()
    sent = _run_two_scans(tmp_path / "again", monkeypatch, [_finding("3", low)], "CRITICAL")
    assert sent == []


def _low_severity_pattern():
    from trustblast.export import severity_for_pattern
    from trustblast.patterns import load_builtin_patterns
    return next(p.pattern_id for p in load_builtin_patterns() if severity_for_pattern(p.pattern_id) != "CRITICAL")
