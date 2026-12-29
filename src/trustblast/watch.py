"""
trustblast watch mode — continuous scanning with diff-based alerting.

Runs trustblast scan-account (or analyze) on a schedule.
On each run, diffs against the previous scan.
Sends webhook alert when new HIGH/CRITICAL findings appear.
"""

from __future__ import annotations

import json
import logging
import signal
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from types import FrameType
from typing import Any

logger = logging.getLogger(__name__)


def parse_interval(interval_str: str) -> int:
    """
    Parse interval string to seconds.
    Supports: 30s, 5m, 2h, 1d
    """
    interval_str = interval_str.strip().lower()
    if interval_str.endswith("s"):
        return int(interval_str[:-1])
    if interval_str.endswith("m"):
        return int(interval_str[:-1]) * 60
    if interval_str.endswith("h"):
        return int(interval_str[:-1]) * 3600
    if interval_str.endswith("d"):
        return int(interval_str[:-1]) * 86400
    # Default: try as plain integer seconds
    return int(interval_str)


def _scan_filename(output_dir: Path, timestamp: str) -> Path:
    """Generate timestamped scan filename."""
    safe_ts = timestamp.replace(":", "-").replace("T", "_").replace("Z", "")
    return output_dir / f"scan-{safe_ts}.json"


def _find_latest_scan(output_dir: Path) -> Path | None:
    """Find the most recently created scan file in output_dir."""
    scans = sorted(output_dir.glob("scan-*.json"))
    return scans[-1] if scans else None


def run_watch(
    profile: str | None = None,
    region: str = "us-east-1",
    interval_str: str = "6h",
    output_dir: str = "./trustblast-scans",
    webhook_url: str | None = None,
    webhook_type: str = "slack",     # "slack" or "generic"
    min_severity: str = "HIGH",      # minimum severity to alert on
    max_hops: int = 5,
    min_confidence: float = 0.1,
    scp_file: str | None = None,
    target_arn: str | None = None,   # None = scan-account, ARN = analyze single
    on_diff_callback: Callable[..., Any] | None = None,  # for testing
) -> None:
    """
    Main watch loop. Runs indefinitely until SIGINT/SIGTERM.
    """
    from .alerts import send_generic_webhook, send_slack_alert
    from .diff import compute_diff

    interval_secs = parse_interval(interval_str)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    severity_order = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    min_sev_val = severity_order.get(min_severity.upper(), 3)

    # Handle graceful shutdown
    shutdown_requested = [False]
    def _handle_signal(signum: int, frame: FrameType | None) -> None:
        logger.info("Shutdown signal received — stopping watch loop after current scan")
        shutdown_requested[0] = True
    signal.signal(signal.SIGINT, _handle_signal)
    signal.signal(signal.SIGTERM, _handle_signal)

    scan_count = 0

    logger.info(
        "trustblast watch started — interval=%s, output=%s, alert_on=%s+",
        interval_str, out_dir, min_severity
    )

    while not shutdown_requested[0]:
        scan_count += 1
        now = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        scan_file = _scan_filename(out_dir, now)

        logger.info("Running scan #%d at %s → %s", scan_count, now, scan_file)

        # Run the scan
        try:
            if target_arn:
                scan_data = _run_analyze(
                    target_arn, profile=profile, region=region,
                    max_hops=max_hops, min_confidence=min_confidence,
                    scp_file=scp_file,
                )
            else:
                scan_data = _run_scan_account(
                    profile=profile, region=region,
                    max_hops=max_hops, min_confidence=min_confidence,
                    scp_file=scp_file,
                )

            scan_file.write_text(json.dumps(scan_data, indent=2))
            logger.info("Scan #%d complete — %d findings", scan_count,
                       _count_findings(scan_data))

        except Exception as exc:
            logger.error("Scan #%d failed: %s", scan_count, exc)
            _sleep(60, shutdown_requested)  # brief pause before retry, still stoppable with Ctrl+C
            continue

        # Find previous scan for diff
        all_scans = sorted(out_dir.glob("scan-*.json"))
        previous_scan = None
        for s in reversed(all_scans):
            if s != scan_file:
                previous_scan = s
                break

        if previous_scan is None:
            logger.info("No baseline scan found — this is the first scan, no diff available")
        else:
            try:
                diff = compute_diff(previous_scan, scan_file)

                if on_diff_callback:
                    on_diff_callback(diff)

                # Alert if regressions meet min severity
                if diff.has_regressions:
                    high_sev_new = [
                        f for f in diff.new_findings
                        if severity_order.get(f.severity, 0) >= min_sev_val
                    ]
                    if high_sev_new:
                        account_id = _extract_account_id(scan_data)
                        logger.warning(
                            "ALERT: %d new %s+ finding(s) in account %s",
                            len(high_sev_new), min_severity, account_id
                        )
                        if webhook_url:
                            if webhook_type == "slack":
                                sent = send_slack_alert(webhook_url, diff, account_id, profile or "")
                            else:
                                sent = send_generic_webhook(webhook_url, diff, account_id)
                            if sent:
                                logger.info("Alert sent to webhook")
                            else:
                                logger.error("Failed to send alert to webhook")
                    else:
                        logger.info(
                            "New findings detected but below %s threshold — not alerting",
                            min_severity
                        )
                else:
                    logger.info("No new findings in this scan")

                    # Optional: send "all clear" on first clean scan after regressions
                    # Currently not implemented — would require tracking state

            except Exception as exc:
                logger.error("Diff failed: %s", exc)

        if shutdown_requested[0]:
            break

        logger.info("Next scan in %s — press Ctrl+C to stop", interval_str)
        # Sleep in small increments so Ctrl+C is responsive
        _sleep(interval_secs, shutdown_requested)

    logger.info("trustblast watch stopped after %d scan(s)", scan_count)


def _sleep(seconds: float, stop: list[bool]) -> None:
    """Sleep up to `seconds`, waking every few seconds so a shutdown request is honoured."""
    deadline = time.monotonic() + seconds
    while not stop[0]:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(5.0, remaining))


def _run_analyze(arn: str, **kwargs: Any) -> dict[str, Any]:
    """Run trustblast analyze and return the FindingSet as a dict."""
    from .analyzer import analyze
    fs = analyze(arn=arn, **{k: v for k, v in kwargs.items() if k in
                              ['profile', 'region', 'max_hops', 'min_confidence', 'scp_file']})
    data: dict[str, Any] = json.loads(fs.model_dump_json())
    return data


def _run_scan_account(**kwargs: Any) -> dict[str, Any]:
    """Run trustblast scan-account and return the AccountScanResult as a dict."""
    from .analyzer import scan_account
    result = scan_account(**{k: v for k, v in kwargs.items() if k in
                              ['profile', 'region', 'max_hops', 'min_confidence', 'scp_file']})
    out: dict[str, Any] = result.to_dict()
    return out


def _count_findings(scan_data: dict[str, Any]) -> int:
    if "findings" in scan_data:
        return len(scan_data["findings"])
    total = 0
    for r in scan_data.get("results", []):
        total += r.get("finding_count", 0)
    return total


def _extract_account_id(scan_data: dict[str, Any]) -> str:
    return str(scan_data.get("account_id", "unknown"))
