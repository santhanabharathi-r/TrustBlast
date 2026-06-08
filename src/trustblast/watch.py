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
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, Callable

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


def _find_latest_scan(output_dir: Path) -> Optional[Path]:
    """Find the most recently created scan file in output_dir."""
    scans = sorted(output_dir.glob("scan-*.json"))
    return scans[-1] if scans else None


def run_watch(
    profile: Optional[str] = None,
    region: str = "us-east-1",
    interval_str: str = "6h",
    output_dir: str = "./trustblast-scans",
    webhook_url: Optional[str] = None,
    webhook_type: str = "slack",     # "slack" or "generic"
    min_severity: str = "HIGH",      # minimum severity to alert on
    max_hops: int = 5,
    min_confidence: float = 0.1,
    scp_file: Optional[str] = None,
    target_arn: Optional[str] = None,   # None = scan-account, ARN = analyze single
    on_diff_callback: Optional[Callable] = None,  # for testing
) -> None:
    """
    Main watch loop. Runs indefinitely until SIGINT/SIGTERM.
    """
    from .alerts import send_slack_alert, send_generic_webhook
    from .diff import compute_diff

    interval_secs = parse_interval(interval_str)
    out_dir = Path(output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    SEVERITY_ORDER = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    min_sev_val = SEVERITY_ORDER.get(min_severity, 3)

    # Handle graceful shutdown
    shutdown_requested = [False]
    def _handle_signal(signum, frame):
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
        now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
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
            time.sleep(60)  # brief pause before retry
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
                        if SEVERITY_ORDER.get(f.confidence_level, 0) >= min_sev_val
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
        elapsed = 0
        while elapsed < interval_secs and not shutdown_requested[0]:
            time.sleep(min(10, interval_secs - elapsed))
            elapsed += 10

    logger.info("trustblast watch stopped after %d scan(s)", scan_count)


def _run_analyze(arn: str, **kwargs) -> dict:
    """Run trustblast analyze and return the FindingSet as a dict."""
    from .analyzer import analyze
    fs = analyze(arn=arn, **{k: v for k, v in kwargs.items() if k in
                              ['profile', 'region', 'max_hops', 'min_confidence', 'scp_file']})
    return json.loads(fs.model_dump_json())


def _run_scan_account(**kwargs) -> dict:
    """Run trustblast scan-account and return the AccountScanResult as a dict."""
    from .analyzer import scan_account
    result = scan_account(**{k: v for k, v in kwargs.items() if k in
                              ['profile', 'region', 'max_hops', 'min_confidence', 'scp_file']})
    return result.to_dict()


def _count_findings(scan_data: dict) -> int:
    if "findings" in scan_data:
        return len(scan_data["findings"])
    total = 0
    for r in scan_data.get("results", []):
        total += r.get("finding_count", 0)
    return total


def _extract_account_id(scan_data: dict) -> str:
    return scan_data.get("account_id", "unknown")
