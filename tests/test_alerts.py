"""
Tests for trustblast.alerts — webhook alerting.
Mocks urllib HTTP calls — no network required.
"""

from __future__ import annotations

import json
import urllib.error
from dataclasses import dataclass, field
from unittest.mock import MagicMock, patch

import pytest

from trustblast.alerts import (
    SEVERITY_EMOJI,
    send_slack_alert,
    send_generic_webhook,
    _post_webhook,
)
from trustblast.diff import FindingChange, ScanDiff


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _make_diff(
    new_findings: list[FindingChange] | None = None,
    remediated: list[FindingChange] | None = None,
) -> ScanDiff:
    return ScanDiff(
        baseline_file="baseline.json",
        current_file="current.json",
        baseline_time="2024-01-01T00:00:00Z",
        current_time="2024-01-02T00:00:00Z",
        scan_type="single",
        new_findings=new_findings or [],
        remediated_findings=remediated or [],
    )


def _make_finding_change(
    finding_id: str = "abc123",
    identity_name: str = "TestRole",
    pattern_id: str = "PRIVESC_ROLE",
    confidence: float = 0.75,
    confidence_level: str = "HIGH",
) -> FindingChange:
    return FindingChange(
        finding_id=finding_id,
        arn="arn:aws:iam::123456789012:role/TestRole",
        identity_name=identity_name,
        pattern_id=pattern_id,
        confidence=confidence,
        confidence_level=confidence_level,
        title="Test finding",
        finding_type="PRIVILEGE_ESCALATION",
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------

def test_slack_payload_structure():
    """Verify Slack payload has required fields (attachments, color, title, fields)."""
    fc = _make_finding_change()
    diff = _make_diff(new_findings=[fc])

    captured = {}

    def fake_post(url, payload):
        captured.update(payload)
        return True

    with patch("trustblast.alerts._post_webhook", side_effect=fake_post):
        send_slack_alert("https://hooks.slack.com/test", diff, account_id="123456789012")

    assert "attachments" in captured
    att = captured["attachments"][0]
    assert "color" in att
    assert "title" in att
    assert "fields" in att
    assert "footer" in att
    assert att["footer"] == "trustblast"

    # fields should have Account, Severity, New findings, Remediated
    field_titles = {f["title"] for f in att["fields"]}
    assert "Account" in field_titles
    assert "Severity" in field_titles
    assert "New findings" in field_titles
    assert "Remediated" in field_titles


def test_generic_webhook_payload():
    """Verify generic payload structure has required keys."""
    fc = _make_finding_change(confidence=0.90, confidence_level="CRITICAL")
    diff = _make_diff(new_findings=[fc])

    captured = {}

    def fake_post(url, payload):
        captured.update(payload)
        return True

    with patch("trustblast.alerts._post_webhook", side_effect=fake_post):
        send_generic_webhook("https://example.com/hook", diff, account_id="111222333")

    assert captured["event"] == "trustblast_scan_diff"
    assert captured["account_id"] == "111222333"
    assert captured["has_regressions"] is True
    assert captured["new_findings_count"] == 1
    assert "severity" in captured
    assert "new_findings" in captured
    assert len(captured["new_findings"]) == 1
    nf = captured["new_findings"][0]
    assert nf["identity"] == "TestRole"
    assert nf["pattern"] == "PRIVESC_ROLE"
    assert nf["confidence_level"] == "CRITICAL"


def test_post_webhook_success():
    """Mock urllib returns 200 → returns True."""
    mock_response = MagicMock()
    mock_response.getcode.return_value = 200
    mock_response.__enter__ = lambda s: s
    mock_response.__exit__ = MagicMock(return_value=False)

    with patch("urllib.request.urlopen", return_value=mock_response):
        result = _post_webhook("https://example.com/hook", {"key": "value"})

    assert result is True


def test_post_webhook_failure():
    """Mock urllib raises URLError → returns False."""
    with patch("urllib.request.urlopen", side_effect=urllib.error.URLError("connection refused")):
        result = _post_webhook("https://example.com/hook", {"key": "value"})

    assert result is False


def test_severity_emoji_mapping():
    """Verify CRITICAL maps to 🔴."""
    assert SEVERITY_EMOJI["CRITICAL"] == "🔴"
    assert SEVERITY_EMOJI["HIGH"] == "🟠"
    assert SEVERITY_EMOJI["MEDIUM"] == "🟡"
    assert SEVERITY_EMOJI["LOW"] == "🔵"
    assert SEVERITY_EMOJI["NONE"] == "✅"
