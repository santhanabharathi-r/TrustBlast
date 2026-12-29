"""
Alerting for trustblast watch mode.

Supports:
  - Slack webhooks (incoming webhook format)
  - Generic webhooks (POST JSON payload)
  - Console-only (default when no webhook configured)
"""

from __future__ import annotations

import json
import logging
import urllib.error
import urllib.request
from datetime import UTC
from typing import Any

logger = logging.getLogger(__name__)

SEVERITY_EMOJI = {
    "CRITICAL": "🔴",
    "HIGH":     "🟠",
    "MEDIUM":   "🟡",
    "LOW":      "🔵",
    "NONE":     "✅",
}

SEVERITY_COLOR = {
    "CRITICAL": "danger",
    "HIGH":     "warning",
    "MEDIUM":   "warning",
    "LOW":      "good",
    "NONE":     "good",
}


def send_slack_alert(
    webhook_url: str,
    diff: Any,  # ScanDiff
    account_id: str = "",
    profile: str = "",
) -> bool:
    """
    Post a Slack incoming webhook message for a scan diff.
    Returns True on success.
    Uses Slack's legacy attachment format (compatible with all workspaces).
    """

    sev = diff.severity_summary
    emoji = SEVERITY_EMOJI.get(sev, "⚪")
    color = SEVERITY_COLOR.get(sev, "good")

    title = f"{emoji} trustblast: {len(diff.new_findings)} new escalation path(s) detected"
    if not diff.has_regressions:
        title = "✅ trustblast: scan complete — no new findings"

    # Build fields
    fields = [
        {"title": "Account", "value": account_id or "unknown", "short": True},
        {"title": "Severity", "value": sev, "short": True},
        {"title": "New findings", "value": str(len(diff.new_findings)), "short": True},
        {"title": "Remediated", "value": str(len(diff.remediated_findings)), "short": True},
    ]

    # Top new findings
    text_lines = []
    for f in diff.new_findings[:5]:
        text_lines.append(
            f"• `{f.identity_name}` — `{f.pattern_id}` [{f.severity}, {f.confidence_level} confidence]"
        )
    if len(diff.new_findings) > 5:
        text_lines.append(f"... and {len(diff.new_findings) - 5} more")

    attachment_text = "\n".join(text_lines) if text_lines else "No new findings."

    payload = {
        "attachments": [
            {
                "color":       color,
                "title":       title,
                "text":        attachment_text,
                "fields":      fields,
                "footer":      "trustblast",
                "ts":          _utc_timestamp(),
                "mrkdwn_in":   ["text"],
            }
        ]
    }

    return _post_webhook(webhook_url, payload)


def send_generic_webhook(
    webhook_url: str,
    diff: Any,
    account_id: str = "",
) -> bool:
    """
    POST a generic JSON webhook payload.
    Compatible with Teams (via Power Automate), PagerDuty, OpsGenie, custom endpoints.
    """
    payload = {
        "event":       "trustblast_scan_diff",
        "severity":    diff.severity_summary,
        "account_id":  account_id,
        "has_regressions": diff.has_regressions,
        "new_findings_count": len(diff.new_findings),
        "remediated_count":   len(diff.remediated_findings),
        "new_findings": [
            {
                "identity": f.identity_name,
                "pattern":  f.pattern_id,
                "severity": f.severity,
                "confidence_level": f.confidence_level,
                "confidence": f.confidence,
                "finding_id": f.finding_id,
            }
            for f in diff.new_findings[:10]
        ],
        "baseline_time": diff.baseline_time,
        "current_time":  diff.current_time,
    }
    return _post_webhook(webhook_url, payload)


def _post_webhook(url: str, payload: dict[str, Any]) -> bool:
    try:
        data = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            url,
            data=data,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=10) as resp:
            status = resp.getcode()
            if status == 200:
                logger.info("Webhook delivered successfully: %s", url[:50])
                return True
            logger.warning("Webhook returned status %d", status)
            return False
    except urllib.error.URLError as e:
        logger.error("Webhook delivery failed: %s", e)
        return False


def _utc_timestamp() -> int:
    from datetime import datetime
    return int(datetime.now(UTC).timestamp())
