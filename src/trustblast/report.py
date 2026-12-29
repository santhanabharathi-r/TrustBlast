"""
trustblast HTML report generator.

Generates a self-contained, single-file HTML report from:
  - FindingSet (trustblast analyze output)
  - AccountScanResult (trustblast scan-account output)
  - Both combined with history data

No external dependencies — pure Python stdlib.
Output is a single .html file readable in any browser.
"""

from __future__ import annotations

import html
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

try:
    from . import __version__ as _blast_version
except ImportError:
    _blast_version = "unknown"

_CSS = """
:root {
    --bg: #0f1117;
    --card-bg: #1a1f2e;
    --border: #2d3748;
    --text: #e2e8f0;
    --muted: #718096;
    --accent: #667eea;
    --critical-fg: #fc8181;
    --critical-bg: #9b2335;
    --high-fg: #f6ad55;
    --high-bg: #744210;
    --medium-fg: #f6e05e;
    --medium-bg: #5a4000;
    --low-fg: #63b3ed;
    --low-bg: #2a4365;
    --minimal-fg: #68d391;
    --minimal-bg: #22543d;
}
* { box-sizing: border-box; margin: 0; padding: 0; }
body {
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, monospace;
    background: var(--bg);
    color: var(--text);
    font-size: 14px;
    line-height: 1.6;
}
a { color: var(--accent); text-decoration: none; }
.container { max-width: 1200px; margin: 0 auto; padding: 24px; }

/* Header */
.header {
    background: linear-gradient(135deg, #1a1f2e 0%, #0f1117 100%);
    border-bottom: 1px solid var(--border);
    padding: 32px 0;
    margin-bottom: 32px;
}
.header-inner { max-width: 1200px; margin: 0 auto; padding: 0 24px; }
.logo {
    font-size: 28px;
    font-weight: 800;
    letter-spacing: -1px;
    color: var(--accent);
}
.logo span { color: var(--critical-fg); }
.header-meta { color: var(--muted); margin-top: 8px; font-size: 13px; }
.header-meta strong { color: var(--text); }

/* Section titles */
h2 {
    font-size: 18px;
    font-weight: 700;
    color: var(--text);
    border-left: 3px solid var(--accent);
    padding-left: 12px;
    margin-bottom: 16px;
    margin-top: 32px;
}

/* Stat cards */
.stat-grid {
    display: grid;
    grid-template-columns: repeat(auto-fill, minmax(180px, 1fr));
    gap: 16px;
    margin-bottom: 32px;
}
.stat-card {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px;
    text-align: center;
}
.stat-card .value {
    font-size: 36px;
    font-weight: 800;
    line-height: 1;
    margin-bottom: 6px;
}
.stat-card .label {
    font-size: 12px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.5px;
}
.stat-critical .value { color: var(--critical-fg); }
.stat-high     .value { color: var(--high-fg); }
.stat-medium   .value { color: var(--medium-fg); }
.stat-ok       .value { color: var(--minimal-fg); }
.stat-accent   .value { color: var(--accent); }
.stat-warn     .value { color: var(--high-fg); }

/* Score bar */
.score-bar-container { margin: 4px 0 12px; }
.score-bar {
    height: 6px;
    border-radius: 3px;
    background: var(--border);
    overflow: hidden;
}
.score-bar-fill { height: 100%; border-radius: 3px; }
.score-critical { background: var(--critical-fg); }
.score-high     { background: var(--high-fg); }
.score-medium   { background: var(--medium-fg); }
.score-low      { background: var(--low-fg); }
.score-minimal  { background: var(--minimal-fg); }

/* Badge */
.badge {
    display: inline-block;
    padding: 2px 8px;
    border-radius: 4px;
    font-size: 11px;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}
.badge-CRITICAL { background: var(--critical-bg); color: var(--critical-fg); }
.badge-HIGH     { background: var(--high-bg);     color: var(--high-fg); }
.badge-MEDIUM   { background: var(--medium-bg);   color: var(--medium-fg); }
.badge-LOW      { background: var(--low-bg);       color: var(--low-fg); }
.badge-MINIMAL  { background: var(--minimal-bg);   color: var(--minimal-fg); }
.badge-PASS     { background: var(--minimal-bg);   color: var(--minimal-fg); }

/* Tables */
table {
    width: 100%;
    border-collapse: collapse;
    background: var(--card-bg);
    border-radius: 8px;
    overflow: hidden;
    margin-bottom: 24px;
    font-size: 13px;
}
thead { background: #252b3b; }
th {
    padding: 10px 12px;
    text-align: left;
    font-weight: 600;
    color: var(--muted);
    text-transform: uppercase;
    font-size: 11px;
    letter-spacing: 0.5px;
    border-bottom: 1px solid var(--border);
}
td {
    padding: 10px 12px;
    border-bottom: 1px solid var(--border);
    vertical-align: top;
}
tr:last-child td { border-bottom: none; }
tr:hover td { background: rgba(102, 126, 234, 0.04); }

/* Heatmap row colors */
.row-CRITICAL td { background: rgba(155, 35, 53, 0.15); }
.row-HIGH     td { background: rgba(116, 66, 16, 0.15); }
.row-MEDIUM   td { background: rgba(116, 66, 16, 0.08); }
.row-LOW      td { background: rgba(42, 67, 101, 0.15); }
.row-MINIMAL  td { background: rgba(34, 84, 61, 0.10); }

/* Identity cards */
.identity-card {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    margin-bottom: 20px;
    overflow: hidden;
}
.identity-card-header {
    padding: 14px 18px;
    border-bottom: 1px solid var(--border);
    display: flex;
    align-items: center;
    gap: 12px;
    flex-wrap: wrap;
}
.identity-card-header .arn {
    font-family: monospace;
    font-size: 13px;
    color: var(--muted);
    word-break: break-all;
}
.identity-card-body { padding: 16px 18px; }
.finding-mini {
    border-left: 3px solid var(--border);
    padding: 8px 12px;
    margin-bottom: 10px;
    background: rgba(0,0,0,0.2);
    border-radius: 0 4px 4px 0;
}
.finding-mini .title { font-weight: 600; margin-bottom: 4px; }
.finding-mini .narrative {
    color: var(--muted);
    font-size: 12px;
    margin-top: 4px;
}

/* Mono */
.mono { font-family: monospace; }
.muted { color: var(--muted); }

/* Alert / info boxes */
.alert {
    padding: 14px 18px;
    border-radius: 6px;
    margin-bottom: 20px;
    border-left: 4px solid;
}
.alert-ok { background: rgba(34,84,61,0.2); border-color: var(--minimal-fg); }
.alert-warn { background: rgba(155,35,53,0.15); border-color: var(--critical-fg); }

/* Methodology */
.methodology {
    background: var(--card-bg);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 20px 24px;
    margin-bottom: 24px;
}
.methodology h3 { color: var(--muted); font-size: 13px; margin-bottom: 8px; text-transform: uppercase; }
.methodology ul { padding-left: 18px; }
.methodology li { margin-bottom: 4px; color: var(--muted); font-size: 13px; }

/* Footer */
.footer {
    border-top: 1px solid var(--border);
    padding: 24px 0;
    margin-top: 40px;
    text-align: center;
    color: var(--muted);
    font-size: 12px;
}

/* Responsive */
@media (max-width: 768px) {
    .stat-grid { grid-template-columns: repeat(2, 1fr); }
    table { font-size: 12px; }
}
"""


def _esc(s: Any) -> str:
    return html.escape(str(s) if s is not None else "")


def _badge(level: str) -> str:
    lv = str(level).upper()
    return f'<span class="badge badge-{lv}">{_esc(lv)}</span>'


def _score_bar(score: float, level: str) -> str:
    pct = min(100, max(0, score * 10))
    cls = f"score-{level.lower()}" if level else "score-minimal"
    return (
        f'<div class="score-bar-container">'
        f'<div class="score-bar"><div class="score-bar-fill {cls}" style="width:{pct}%"></div></div>'
        f'</div>'
    )


def _level_for_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score >= 1.0:
        return "LOW"
    return "MINIMAL"


def _is_account_scan(data: dict[str, Any]) -> bool:
    return "results" in data and "total_identities_analyzed" in data


def _format_ts(ts: str) -> str:
    if not ts:
        return "—"
    try:
        dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
        return dt.strftime("%Y-%m-%d %H:%M UTC")
    except Exception:
        return ts[:19]


def _render_header(data: dict[str, Any], is_account: bool) -> str:
    if is_account:
        account_id = _esc(data.get("account_id", "unknown"))
        ts = _format_ts(data.get("scan_completed_at") or data.get("scan_started_at", ""))
        subtitle = f"Account-Wide Scan &mdash; {account_id}"
    else:
        analyzed_arn = _esc(data.get("analyzed_arn", "unknown"))
        account_id = _esc(data.get("account_id", "unknown"))
        ts = _format_ts(data.get("scan_completed_at") or data.get("scan_started_at", ""))
        subtitle = f"Identity Analysis &mdash; {analyzed_arn}"

    pattern_ver = _esc(data.get("pattern_file_version", "—"))
    run_id = _esc((data.get("run_id") or "")[:16])

    return f"""
<div class="header">
  <div class="header-inner">
    <div class="logo">blast<span>-</span>iam</div>
    <div style="font-size:16px; margin-top:6px; font-weight:600;">{subtitle}</div>
    <div class="header-meta">
      <strong>Scanned:</strong> {ts} &nbsp;&bull;&nbsp;
      <strong>Account:</strong> {account_id} &nbsp;&bull;&nbsp;
      <strong>Pattern file:</strong> {pattern_ver} &nbsp;&bull;&nbsp;
      <strong>Run ID:</strong> {run_id}&hellip;
    </div>
  </div>
</div>
"""


def _render_exec_summary_finding_set(data: dict[str, Any]) -> str:
    findings = data.get("findings", [])
    total = data.get("total_findings", len(findings))
    score = data.get("blast_radius_score", 0.0)
    level = data.get("blast_radius_level", "") or _level_for_score(score)
    scan_complete = data.get("scan_complete", True)

    critical_count = sum(
        1 for f in findings
        if isinstance(f, dict) and
           (f.get("confidence", {}) or {}).get("level", "").upper() in ("HIGH",)
    )
    high_count = sum(
        1 for f in findings
        if isinstance(f, dict) and
           (f.get("confidence", {}) or {}).get("level", "").upper() == "MEDIUM"
    )

    completeness = "Complete" if scan_complete else "Partial (some APIs denied)"
    comp_class = "stat-ok" if scan_complete else "stat-warn"

    return f"""
<h2>Executive Summary</h2>
<div class="stat-grid">
  <div class="stat-card stat-accent">
    <div class="value">1</div>
    <div class="label">Identity Analyzed</div>
  </div>
  <div class="stat-card {'stat-critical' if total > 0 else 'stat-ok'}">
    <div class="value">{total}</div>
    <div class="label">Total Findings</div>
  </div>
  <div class="stat-card {'stat-critical' if critical_count > 0 else 'stat-ok'}">
    <div class="value">{critical_count}</div>
    <div class="label">High Confidence</div>
  </div>
  <div class="stat-card {'stat-high' if high_count > 0 else 'stat-ok'}">
    <div class="value">{high_count}</div>
    <div class="label">Medium Confidence</div>
  </div>
  <div class="stat-card {'stat-critical' if score >= 7 else 'stat-high' if score >= 4 else 'stat-ok'}">
    <div class="value">{score:.1f}</div>
    <div class="label">Blast Radius Score</div>
  </div>
  <div class="stat-card {comp_class}">
    <div class="value" style="font-size:14px;line-height:1.4;">{completeness}</div>
    <div class="label">Scan Status</div>
  </div>
</div>
{_score_bar(score, level)}
<p style="text-align:center; margin-bottom:24px;">
  Overall Blast Radius: {_badge(level)} &nbsp; Score: <strong>{score:.1f} / 10</strong>
  &nbsp;{"&mdash; <span style='color:var(--critical-fg)'>Immediate remediation required</span>" if score >= 7 else ""}
</p>
"""


def _render_exec_summary_account(data: dict[str, Any]) -> str:
    results = data.get("results", [])
    total_identities = data.get("total_identities_analyzed", 0)
    identities_with_findings = data.get("identities_with_findings", 0)
    scan_complete = data.get("scan_complete", True)

    total_findings = sum(r.get("finding_count", 0) for r in results if isinstance(r, dict))
    scores = [r.get("blast_radius_score", 0.0) for r in results if isinstance(r, dict)]
    max_score = max(scores) if scores else 0.0
    level = _level_for_score(max_score)

    critical_ids = sum(1 for s in scores if s >= 9.0)
    high_ids = sum(1 for s in scores if 7.0 <= s < 9.0)

    completeness = "Complete" if scan_complete else "Partial (some APIs denied)"
    comp_class = "stat-ok" if scan_complete else "stat-warn"

    return f"""
<h2>Executive Summary</h2>
<div class="stat-grid">
  <div class="stat-card stat-accent">
    <div class="value">{total_identities}</div>
    <div class="label">Identities Analyzed</div>
  </div>
  <div class="stat-card {'stat-high' if identities_with_findings > 0 else 'stat-ok'}">
    <div class="value">{identities_with_findings}</div>
    <div class="label">With Findings</div>
  </div>
  <div class="stat-card {'stat-critical' if critical_ids > 0 else 'stat-ok'}">
    <div class="value">{critical_ids}</div>
    <div class="label">CRITICAL Identities</div>
  </div>
  <div class="stat-card {'stat-high' if high_ids > 0 else 'stat-ok'}">
    <div class="value">{high_ids}</div>
    <div class="label">HIGH Identities</div>
  </div>
  <div class="stat-card {'stat-critical' if total_findings > 0 else 'stat-ok'}">
    <div class="value">{total_findings}</div>
    <div class="label">Total Findings</div>
  </div>
  <div class="stat-card {comp_class}">
    <div class="value" style="font-size:14px;line-height:1.4;">{completeness}</div>
    <div class="label">Scan Status</div>
  </div>
</div>
{_score_bar(max_score, level)}
<p style="text-align:center; margin-bottom:24px;">
  Highest Blast Radius: {_badge(level)} &nbsp; Max Score: <strong>{max_score:.1f} / 10</strong>
</p>
"""


def _render_heatmap_account(data: dict[str, Any]) -> str:
    results = data.get("results", [])
    if not results:
        return '<div class="alert alert-ok">No identities with findings detected.</div>'

    rows_html = ""
    for r in results:
        if not isinstance(r, dict):
            continue
        arn = _esc(r.get("arn", "—"))
        name = _esc(r.get("name", arn.split("/")[-1]))
        node_type = _esc(r.get("node_type", "—"))
        score = r.get("blast_radius_score", 0.0)
        level = r.get("blast_radius_level", "") or _level_for_score(score)
        finding_count = r.get("finding_count", 0)
        findings = r.get("findings", [])
        patterns = ", ".join({f.get("pattern_id", "") for f in findings if isinstance(f, dict)})
        # Detect service role from first finding assumption or node type
        is_service = "role" in node_type.lower()

        rows_html += f"""
<tr class="row-{level.upper()}">
  <td><strong>{name}</strong><br><span class="mono muted" style="font-size:11px;">{arn}</span></td>
  <td>{node_type}</td>
  <td><strong>{score:.1f}</strong></td>
  <td>{_badge(level)}</td>
  <td>{finding_count}</td>
  <td class="muted" style="font-size:12px;">{_esc(patterns[:80])}</td>
  <td>{'Yes' if is_service else 'No'}</td>
</tr>"""

    return f"""
<h2>Risk Heatmap</h2>
<table>
  <thead>
    <tr>
      <th>Identity</th>
      <th>Type</th>
      <th>Score</th>
      <th>Level</th>
      <th>Findings</th>
      <th>Patterns</th>
      <th>Service Role</th>
    </tr>
  </thead>
  <tbody>{rows_html}</tbody>
</table>
"""


def _render_heatmap_finding_set(data: dict[str, Any]) -> str:
    analyzed_arn = data.get("analyzed_arn", "—")
    score = data.get("blast_radius_score", 0.0)
    level = data.get("blast_radius_level", "") or _level_for_score(score)
    findings = data.get("findings", [])
    patterns = ", ".join({f.get("pattern_id", "") for f in findings if isinstance(f, dict)})
    meta = data.get("identity_metadata", {})
    node_type = meta.get("node_type", "role") if meta else "role"
    is_service = (meta or {}).get("is_service_role", False)

    row = f"""
<tr class="row-{level.upper()}">
  <td><strong>{_esc(analyzed_arn.split('/')[-1])}</strong><br>
      <span class="mono muted" style="font-size:11px;">{_esc(analyzed_arn)}</span></td>
  <td>{_esc(node_type)}</td>
  <td><strong>{score:.1f}</strong></td>
  <td>{_badge(level)}</td>
  <td>{len(findings)}</td>
  <td class="muted" style="font-size:12px;">{_esc(patterns[:80])}</td>
  <td>{'Yes' if is_service else 'No'}</td>
</tr>"""

    return f"""
<h2>Risk Heatmap</h2>
<table>
  <thead>
    <tr>
      <th>Identity</th><th>Type</th><th>Score</th><th>Level</th>
      <th>Findings</th><th>Patterns</th><th>Service Role</th>
    </tr>
  </thead>
  <tbody>{row}</tbody>
</table>
"""


def _render_top_identities_account(data: dict[str, Any], top_n: int = 10) -> str:
    results = data.get("results", [])
    if not results:
        return ""

    top = results[:top_n]
    cards = ""
    for r in top:
        if not isinstance(r, dict):
            continue
        arn = _esc(r.get("arn", "—"))
        name = _esc(r.get("name", ""))
        score = r.get("blast_radius_score", 0.0)
        level = r.get("blast_radius_level", "") or _level_for_score(score)
        findings = r.get("findings", [])[:3]

        findings_html = ""
        for f in findings:
            if not isinstance(f, dict):
                continue
            title = _esc(str(f.get("title") or f.get("pattern_id") or "—")[:120])
            pattern = _esc(f.get("pattern_id", "—"))
            conf = f.get("confidence", {})
            conf_level = conf.get("level", "—") if isinstance(conf, dict) else "—"
            narrative = _esc((f.get("narrative", "") or "")[:200])
            findings_html += f"""
<div class="finding-mini" style="border-color:var(--{conf_level.lower()}-fg, var(--border));">
  <div class="title">{title}</div>
  <div style="margin-top:4px;">{_badge(conf_level)} &nbsp; Pattern: <code>{pattern}</code></div>
  {"<div class='narrative'>"+narrative+"</div>" if narrative else ""}
</div>"""

        cards += f"""
<div class="identity-card">
  <div class="identity-card-header">
    {_badge(level)}
    <strong>{name}</strong>
    <span class="arn">{arn}</span>
    <span style="margin-left:auto;font-size:20px;font-weight:800;color:var(--{'critical' if score>=9 else 'high' if score>=7 else 'medium' if score>=4 else 'low'}-fg)">
      {score:.1f}/10
    </span>
  </div>
  <div class="identity-card-body">
    {_score_bar(score, level)}
    {findings_html if findings_html else '<p class="muted">No findings detail available.</p>'}
  </div>
</div>"""

    return f"<h2>Top {len(top)} Highest-Risk Identities</h2>\n{cards}"


def _render_top_identities_finding_set(data: dict[str, Any]) -> str:
    analyzed_arn = data.get("analyzed_arn", "—")
    score = data.get("blast_radius_score", 0.0)
    level = data.get("blast_radius_level", "") or _level_for_score(score)
    findings = data.get("findings", [])[:3]

    findings_html = ""
    for f in findings:
        if not isinstance(f, dict):
            continue
        title = _esc(str(f.get("title") or f.get("pattern_id") or "—")[:120])
        pattern = _esc(f.get("pattern_id", "—"))
        conf = f.get("confidence", {})
        conf_level = conf.get("level", "—") if isinstance(conf, dict) else "—"
        narrative = _esc((f.get("narrative", "") or "")[:200])
        findings_html += f"""
<div class="finding-mini" style="border-color:var(--{conf_level.lower()}-fg, var(--border));">
  <div class="title">{title}</div>
  <div style="margin-top:4px;">{_badge(conf_level)} &nbsp; Pattern: <code>{pattern}</code></div>
  {"<div class='narrative'>"+narrative+"</div>" if narrative else ""}
</div>"""

    name = _esc(analyzed_arn.split("/")[-1])
    card = f"""
<div class="identity-card">
  <div class="identity-card-header">
    {_badge(level)}
    <strong>{name}</strong>
    <span class="arn">{_esc(analyzed_arn)}</span>
    <span style="margin-left:auto;font-size:20px;font-weight:800;">{score:.1f}/10</span>
  </div>
  <div class="identity-card-body">
    {_score_bar(score, level)}
    {findings_html if findings_html else '<p class="muted">No escalation paths found.</p>'}
  </div>
</div>"""

    return f"<h2>Identity Analysis Detail</h2>\n{card}"


def _render_all_findings_table(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return '<div class="alert alert-ok"><strong>No escalation paths found.</strong> This identity has no privilege escalation vectors detected by the loaded patterns.</div>'

    rows = ""
    for f in findings:
        if not isinstance(f, dict):
            continue
        identity = _esc(f.get("analyzed_arn", "—").split("/")[-1])
        pattern = _esc(f.get("pattern_id", "—"))
        conf = f.get("confidence", {})
        conf_level = conf.get("level", "—") if isinstance(conf, dict) else "—"
        path_len = f.get("path_length", "—")
        fid = _esc((f.get("finding_id") or "—")[:20])
        detected = _format_ts(f.get("detected_at", ""))

        rows += f"""
<tr>
  <td class="mono" style="font-size:12px;">{identity}</td>
  <td><code>{pattern}</code></td>
  <td>{_badge(conf_level)}</td>
  <td style="text-align:center;">{path_len}</td>
  <td class="mono muted" style="font-size:11px;">{fid}&hellip;</td>
  <td class="muted">{detected}</td>
</tr>"""

    return f"""
<h2>All Findings</h2>
<table>
  <thead>
    <tr>
      <th>Identity</th><th>Pattern</th><th>Confidence</th>
      <th>Path Length</th><th>Finding ID</th><th>Detected At</th>
    </tr>
  </thead>
  <tbody>{rows}</tbody>
</table>
"""


def _render_notable_permissions(data: dict[str, Any]) -> str:
    meta = data.get("identity_metadata", {})
    if not meta:
        return ""
    summary = meta.get("permission_summary", {})
    if not summary:
        return ""

    notable = summary.get("notable_permissions", [])
    partial = summary.get("partial_pattern_matches", [])
    if not notable and not partial:
        return ""

    rows = ""
    for n in notable[:20]:
        rows += f"""
<tr>
  <td class="mono" style="font-size:12px;">{_esc(n.get("action",""))}</td>
  <td class="muted">{_esc(n.get("description",""))}</td>
</tr>"""

    partial_html = ""
    if partial:
        partial_rows = ""
        for p in partial[:5]:
            missing = ", ".join(p.get("missing_actions", []))
            partial_rows += f"""
<tr>
  <td><code>{_esc(p.get("pattern_id",""))}</code></td>
  <td>{_badge(p.get("severity","LOW"))}</td>
  <td>{p.get("satisfied_steps",0)}/{p.get("total_steps",0)} steps</td>
  <td class="muted" style="font-size:12px;">{_esc(missing)}</td>
</tr>"""
        partial_html = f"""
<h2>Near-Miss Escalation Patterns</h2>
<table>
  <thead><tr><th>Pattern</th><th>Severity</th><th>Progress</th><th>Missing Actions</th></tr></thead>
  <tbody>{partial_rows}</tbody>
</table>"""

    return f"""
<h2>Notable Permissions</h2>
<table>
  <thead><tr><th>Action</th><th>Risk Description</th></tr></thead>
  <tbody>{rows}</tbody>
</table>
{partial_html}
"""


def _render_methodology() -> str:
    return """
<h2>Methodology &amp; Limitations</h2>
<div class="methodology">
  <h3>What was evaluated</h3>
  <ul>
    <li>Identity-based policies attached to the analyzed IAM identity (users and roles)</li>
    <li>Inline policies and group policies (for IAM users)</li>
    <li>Trust policies of assumable roles (for assume-role escalation paths)</li>
    <li>Multi-hop escalation paths up to the configured hop limit</li>
    <li>Cross-service escalation patterns (PassRole to Lambda, EC2, ECS, etc.)</li>
  </ul>
  <h3 style="margin-top:12px;">What was NOT evaluated</h3>
  <ul>
    <li><strong>Service Control Policies (SCPs)</strong> — may restrict actions even if identity policies allow them</li>
    <li><strong>Permission boundaries</strong> — may restrict effective permissions below what identity policies allow</li>
    <li><strong>Resource-based policies</strong> — unless --resource-policies flag was used</li>
    <li><strong>Session policies</strong> — for assumed-role sessions</li>
    <li><strong>IAM condition keys</strong> — conditions are flagged but not fully evaluated</li>
  </ul>
  <h3 style="margin-top:12px;">Confidence model</h3>
  <ul>
    <li><strong>HIGH (&ge;0.85)</strong>: Direct, unconditional escalation path with strong evidence</li>
    <li><strong>MEDIUM (0.50–0.84)</strong>: Likely escalation path; minor conditions or assumptions</li>
    <li><strong>LOW (0.20–0.49)</strong>: Possible escalation path; significant conditions or assumptions</li>
    <li><strong>THEORETICAL (&lt;0.20)</strong>: Theoretical path; multiple conditions must be satisfied</li>
  </ul>
</div>
"""


def _render_footer(generated_at: str) -> str:
    return f"""
<div class="footer">
  <strong>trustblast</strong> v{_esc(_blast_version)} &nbsp;&bull;&nbsp;
  Report generated {_esc(generated_at)} &nbsp;&bull;&nbsp;
  This report is confidential — contains security-sensitive findings
</div>
"""


def generate_html_report(scan_data: dict[str, Any], output_path: str) -> None:
    """
    Generate a self-contained HTML report from scan data.

    Accepts either FindingSet dict (has 'findings' + 'analyzed_arn')
    or AccountScanResult dict (has 'results' + 'total_identities_analyzed').
    """
    is_account = _is_account_scan(scan_data)
    generated_at = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")

    # Collect all findings for the findings table
    if is_account:
        all_findings: list[dict[str, Any]] = []
        for r in scan_data.get("results", []):
            if isinstance(r, dict):
                for f in r.get("findings", []):
                    if isinstance(f, dict):
                        merged = dict(f)
                        merged.setdefault("analyzed_arn", r.get("arn", ""))
                        all_findings.append(merged)
    else:
        all_findings = [f for f in scan_data.get("findings", []) if isinstance(f, dict)]

    body_parts = [
        _render_header(scan_data, is_account),
        '<div class="container">',
        _render_exec_summary_account(scan_data) if is_account else _render_exec_summary_finding_set(scan_data),
        _render_heatmap_account(scan_data) if is_account else _render_heatmap_finding_set(scan_data),
        _render_top_identities_account(scan_data) if is_account else _render_top_identities_finding_set(scan_data),
        _render_all_findings_table(all_findings),
        "" if is_account else _render_notable_permissions(scan_data),
        _render_methodology(),
        _render_footer(generated_at),
        '</div>',
    ]

    html_content = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>trustblast Security Report</title>
<style>
{_CSS}
</style>
</head>
<body>
{"".join(body_parts)}
</body>
</html>"""

    Path(output_path).write_text(html_content, encoding="utf-8")


# ---------------------------------------------------------------------------
# Anonymization
# ---------------------------------------------------------------------------

def anonymize_scan_data(data: dict[str, Any]) -> dict[str, Any]:
    """
    Replace real AWS account IDs, ARNs, and identity names with generic placeholders.
    Returns a deep copy — original data is not modified.
    Safe to share externally (demos, README, blog posts).

    Replacements:
      - 12-digit account IDs → XXXXXXXXXXXX
      - ARNs → arn:aws:iam::XXXXXXXXXXXX:role/example-role-N
      - Identity names → example-role-N / example-user-N
    """
    import copy
    import re

    data = copy.deepcopy(data)

    # Collect all real account IDs from the data
    acct_pattern = re.compile(r'\b(\d{12})\b')
    raw = json.dumps(data)
    real_accounts = sorted(set(acct_pattern.findall(raw)))

    # Map each real account ID to XXXXXXXXXXXX (or YYYYYYYYYYYY for second, etc.)
    account_map: dict[str, str] = {}
    placeholders = ["XXXXXXXXXXXX", "YYYYYYYYYYYY", "ZZZZZZZZZZZZ"]
    for i, acct in enumerate(real_accounts):
        account_map[acct] = placeholders[i] if i < len(placeholders) else f"ACCT{i:010d}"

    def _replace_in_str(s: str, name_map: dict[str, str]) -> str:
        # Replace account IDs
        for real, fake in account_map.items():
            s = s.replace(real, fake)
        # Replace known role/user names
        for real, fake in name_map.items():
            s = s.replace(real, fake)
        return s

    # Build name map from results
    name_map: dict[str, str] = {}
    role_counter, user_counter = 1, 1

    results = data.get("results", [])
    if results:
        for r in results:
            name = r.get("name", "")
            if name and name not in name_map:
                node_type = r.get("node_type", "role")
                if node_type == "user":
                    name_map[name] = f"example-user-{user_counter}"
                    user_counter += 1
                else:
                    name_map[name] = f"example-role-{role_counter}"
                    role_counter += 1

    # For single-identity scans
    analyzed_arn = data.get("analyzed_arn", "")
    if analyzed_arn:
        name = analyzed_arn.split("/")[-1] if "/" in analyzed_arn else analyzed_arn
        if name and name not in name_map:
            name_map[name] = "example-role-1"

    # Re-serialize, replace, re-parse
    serialized = json.dumps(data)
    serialized = _replace_in_str(serialized, name_map)
    result: dict[str, Any] = json.loads(serialized)
    return result

