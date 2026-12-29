"""
trustblast v1 — Click CLI entry point.
Commands: analyze, patterns list, diff, watch
"""

from __future__ import annotations

import contextlib
import json
import sys
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any, TypeVar

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from . import __version__
from .analyzer import analyze, analyze_graph, scan_account
from .collector import IdentityNotFoundError, InvalidIdentityArnError, normalize_identity_arn
from .export import (
    EXIT_FINDINGS,
    FORMATS,
    SEVERITIES,
    all_findings,
    breaches_threshold,
    clear_custom_patterns,
    filter_account_scan,
    filter_finding_set,
    register_patterns,
    write_outputs,
)
from .findings import FindingSet
from .patterns import load_builtin_patterns
from .snapshot import load_snapshot

console = Console()


@click.group()
@click.version_option(version=__version__, prog_name="trustblast")
@click.option(
    "--config", "config_path", type=click.Path(dir_okay=False), envvar="TRUSTBLAST_CONFIG",
    help="YAML config file with option defaults (default: ./trustblast.yaml if present). "
         "Command-line flags override it.",
)
@click.pass_context
def main(ctx: click.Context, config_path: str | None) -> None:
    """AWS IAM blast radius analyzer — map escalation paths, detect privilege escalation."""
    from .config import build_default_map, find_config, load_config

    path = find_config(config_path)
    if path is not None:
        ctx.default_map = build_default_map(main, load_config(path), path)
        if ctx.invoked_subcommand not in (None, "patterns"):
            console.print(f"[dim]Using config: {path}[/dim]")


# ---------------------------------------------------------------------------
# analyze command
# ---------------------------------------------------------------------------

def _resolve_arn(profile: str | None, region: str) -> str:
    """
    Call sts:GetCallerIdentity and return the caller's IAM ARN.
    Converts assumed-role session ARNs to the underlying IAM role ARN.
      arn:aws:sts::ACCT:assumed-role/ROLE/SESSION
      → arn:aws:iam::ACCT:role/ROLE
    """
    from .awsauth import make_session
    session = make_session(profile, region)
    sts = session.client("sts")
    resp = sts.get_caller_identity()
    arn = resp["Arn"]
    return normalize_identity_arn(arn)


F = TypeVar("F", bound=Callable[..., Any])


def _context_option(f: F) -> F:
    return click.option(
        "--context", "context_items", multiple=True, metavar="KEY=VALUE",
        help="Assume an attacker/request context for IAM condition evaluation, e.g. "
             "--context aws:SourceIp=203.0.113.5 --context aws:MultiFactorAuthPresent=true. "
             "Repeat for multiple keys (or repeat a key for multi-valued keys); use "
             "KEY=<absent> for a key that is not present. Undecidable conditions otherwise "
             "lower finding confidence.",
    )(f)


@contextlib.contextmanager
def _progress_bar() -> Iterator[Callable[[int, int, str], None] | None]:
    """
    Progress bar on stderr while identities are collected. Yields a callback(done, total, name),
    or None when stderr is not a terminal (CI logs, pipes) so output stays clean.
    """
    err = Console(stderr=True)
    if not err.is_terminal:
        yield None
        return
    from rich.progress import (
        BarColumn,
        MofNCompleteColumn,
        Progress,
        TextColumn,
        TimeRemainingColumn,
    )

    with Progress(
        TextColumn("[cyan]Collecting identities[/cyan]"), BarColumn(), MofNCompleteColumn(),
        TimeRemainingColumn(), TextColumn("{task.fields[name]}", style="dim"),
        console=err, transient=True,
    ) as progress:
        task = progress.add_task("collect", total=None, name="")

        def callback(done: int, total: int, name: str) -> None:
            progress.update(task, total=total, completed=done, name=name[:40])

        yield callback


def _auth_options(f: F) -> F:
    """Role-assumption options shared by analyze and scan-account."""
    opts = [
        click.option(
            "--role", "role", default=None, metavar="ROLE_ARN",
            help="Assume this IAM role (on top of --profile) for all AWS calls, e.g. a read-only "
                 "audit role in the target account.",
        ),
        click.option("--external-id", default=None, help="External ID for --role."),
        click.option(
            "--role-session-name", default="trustblast", show_default=True,
            help="Session name for --role (shows up in CloudTrail).",
        ),
        click.option(
            "--session-duration", default=3600, show_default=True, type=click.IntRange(900, 43200),
            help="Lifetime in seconds of the assumed-role session. Without MFA it renews itself.",
        ),
        click.option(
            "--mfa-serial", default=None, metavar="ARN",
            help="MFA device ARN required to assume --role; you are prompted for the code "
                 "(or pass --mfa-code). Sessions with MFA cannot renew: finish within --session-duration.",
        ),
        click.option(
            "--mfa-code", default=None, help="One-time MFA code (prompted, hidden, if omitted).",
        ),
    ]
    for opt in reversed(opts):
        f = opt(f)
    return f


def _pattern_options(f: F) -> F:
    return click.option(
        "--custom-patterns", "custom_patterns", multiple=True, type=click.Path(),
        metavar="PATH",
        help="Extra escalation patterns: a YAML file or a directory of .yaml/.yml files in the same "
             "format as the built-in set (see docs/patterns.md). Repeatable.",
    )(f)


def _apply_custom_patterns(paths: tuple[str, ...] | list[str]) -> None:
    """Load --custom-patterns and register them for detection and for severity lookups."""
    from .patterns import PatternFileError, load_custom_patterns, set_extra_patterns

    clear_custom_patterns()
    if not paths:
        set_extra_patterns([])
        return
    try:
        custom = load_custom_patterns(paths)
    except PatternFileError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(2)
    set_extra_patterns(custom)
    register_patterns(custom)
    console.print(f"[dim]Custom patterns: {len(custom)} loaded[/dim]")


def _apply_auth(kw: dict[str, Any]) -> None:
    """Install --role/--mfa settings process-wide before any AWS call is made."""
    from .awsauth import AuthConfig, set_auth

    serial = kw.get("mfa_serial")
    code = kw.get("mfa_code")
    if serial and not code:
        code = click.prompt("MFA code", hide_input=True)
    cfg = AuthConfig(
        role_arn=kw.get("role"),
        external_id=kw.get("external_id"),
        session_name=kw.get("role_session_name") or "trustblast",
        duration=kw.get("session_duration") or 3600,
        mfa_serial=serial,
        mfa_code=code,
    )
    try:
        set_auth(cfg)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(2)
    if cfg.role_arn:
        console.print(f"[dim]Assuming role {cfg.role_arn} (session {cfg.session_name})[/dim]")


def _report_options(f: F) -> F:
    """Shared output, filter and exit-code options for analyze and scan-account."""
    opts = [
        click.option(
            "--output-formats", "-M", "output_formats", multiple=True,
            type=click.Choice(FORMATS), metavar="FORMAT",
            help=f"Also write results to files in this format; repeatable. One of: "
                 f"{', '.join(FORMATS)}. sarif loads into GitHub code scanning, json-asff into "
                 f"AWS Security Hub, json-ocsf into OCSF tools such as Amazon Security Lake.",
        ),
        click.option(
            "--output-directory", default=".", show_default=True, type=click.Path(),
            help="Directory for files written by --output-formats (created if missing).",
        ),
        click.option(
            "--output-filename", default=None,
            help="File name without extension for --output-formats "
                 "(default: trustblast-ACCOUNT-TIMESTAMP).",
        ),
        click.option(
            "--severity", "severities", multiple=True,
            type=click.Choice(SEVERITIES, case_sensitive=False),
            help="Only report findings of this severity (pattern severity); repeatable.",
        ),
        click.option(
            "--pattern", "patterns", multiple=True, metavar="GLOB",
            help="Only report findings from patterns matching this glob, e.g. 'passrole_*'; repeatable.",
        ),
        click.option(
            "--exclude-pattern", "exclude_patterns", multiple=True, metavar="GLOB",
            help="Drop findings from patterns matching this glob; repeatable.",
        ),
        click.option(
            "--category", "categories", multiple=True,
            help="Only report this pattern category (direct_iam, compute_passrole, "
                 "credential_access, cross_service, defense_evasion); repeatable.",
        ),
        click.option(
            "--suppressions-file", type=click.Path(dir_okay=False), default=None,
            help="YAML suppression rules (identity/pattern globs with a required reason and optional "
                 "expiry). Default: ./trustblast-suppressions.yaml if present. Meant to be committed "
                 "and reviewed; unlike finding IDs, rules survive path changes.",
        ),
        click.option(
            "--fail-on", type=click.Choice(SEVERITIES, case_sensitive=False), default=None,
            help=f"Exit with code {EXIT_FINDINGS} if any reported finding is at or above this "
                 "severity (for CI gates). Applied after the filters above.",
        ),
    ]
    for opt in reversed(opts):
        f = opt(f)
    return f


def _apply_suppression_rules(kw: dict[str, Any]) -> None:
    """Point the suppression engine at --suppressions-file and fail loudly if it is invalid."""
    from .suppressions import SuppressionRulesError, active_rules, set_rules_file

    try:
        set_rules_file(kw.get("suppressions_file"))
        path, rules = active_rules()
    except SuppressionRulesError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(2)
    if path is not None:
        console.print(f"[dim]Suppression rules: {path} ({len(rules)} rule(s))[/dim]")


_REPORT_KEYS = (
    "output_formats", "output_directory", "output_filename", "severities", "patterns",
    "exclude_patterns", "categories", "fail_on",
)


def _filters(kw: dict[str, Any]) -> dict[str, Any]:
    return {
        "severities": tuple(kw.get("severities", ())),
        "patterns": tuple(kw.get("patterns", ())),
        "exclude_patterns": tuple(kw.get("exclude_patterns", ())),
        "categories": tuple(kw.get("categories", ())),
    }


def _apply_filters(result: Any, kw: dict[str, Any]) -> Any:
    flt = _filters(kw)
    if not any(flt.values()):
        return result
    if isinstance(result, FindingSet):
        return filter_finding_set(result, **flt)
    return filter_account_scan(result, **flt)


def _finish(result: Any, kw: dict[str, Any], region: str = "us-east-1") -> None:
    """Write --output-formats files, then exit with EXIT_FINDINGS if --fail-on is breached."""
    if kw.get("output_formats"):
        try:
            paths = write_outputs(
                result, kw["output_formats"], kw.get("output_directory") or ".",
                kw.get("output_filename"), region=region,
            )
        except OSError as exc:
            console.print(f"[bold red]Error writing output:[/] {exc}")
            sys.exit(1)
        for path in paths:
            console.print(f"[green]Wrote {path}[/]")
    fail_on = kw.get("fail_on")
    if fail_on and breaches_threshold(all_findings(result), fail_on):
        console.print(f"[bold red]Findings at or above {fail_on.upper()} found: exiting {EXIT_FINDINGS}.[/]")
        sys.exit(EXIT_FINDINGS)


def _apply_context(context_items: tuple[str, ...], replay: bool = False) -> None:
    """Parse --context into the process-wide default evaluation context."""
    from .conditions import parse_context_args, set_default_context

    try:
        ctx = parse_context_args(context_items)
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(2)
    set_default_context(ctx)
    if context_items:
        console.print(f"[dim]Assumed context: {ctx.describe()}[/dim]")
        if replay:
            console.print(
                "[yellow]Note:[/] --from-snapshot replays stored edges; --context only affects "
                "SCP evaluation on replay. Re-collect to re-evaluate IAM conditions."
            )


@main.command("analyze")
@click.argument("arn", required=False, default=None)
@click.option(
    "--region", "-r", default="us-east-1", show_default=True,
    help="AWS region for API calls",
)
@click.option("--profile", "-p", default=None, help="AWS CLI profile name")
@click.option(
    "--output", "-o",
    type=click.Choice(["terminal", "json"]),
    default="terminal",
    show_default=True,
    help="Output format",
)
@click.option(
    "--output-file",
    type=click.Path(),
    default=None,
    help="Write JSON output to this file path",
)
@click.option(
    "--max-hops", default=5, show_default=True,
    help="Maximum escalation path length",
)
@click.option(
    "--min-confidence", default=0.1, show_default=True,
    help="Minimum path confidence to report (0.0-1.0)",
)
@click.option(
    "--save-snapshot",
    type=click.Path(),
    default=None,
    help="Save collected IAM graph to this file for offline replay.",
)
@click.option(
    "--from-snapshot",
    type=click.Path(exists=True),
    default=None,
    help="Replay analysis from a previously saved snapshot (no AWS calls).",
)
@click.option(
    "--audit-file",
    type=click.Path(),
    default=None,
    help="Write API call audit trail to this file.",
)
@click.option(
    "--scp-file",
    type=click.Path(exists=True),
    default=None,
    help="SCP JSON file to evaluate against findings. Eliminates SCP-blocked paths.",
)
@click.option(
    "--regions",
    default=None,
    help="Comma-separated AWS regions for resource validation (e.g. us-east-1,eu-west-1). "
         "When provided, cross-service findings are validated against real resources.",
)
@click.option(
    "--resource-policies",
    is_flag=True,
    default=False,
    help="Collect resource-based policies (Lambda, S3, SQS, SNS) as additional permission sources. "
         "Requires additional API permissions.",
)
@click.option(
    "--no-auto-scp",
    is_flag=True,
    default=False,
    help="Disable automatic SCP collection from AWS Organizations.",
)
@click.option(
    "--show-suppressed",
    is_flag=True,
    default=False,
    help="Include suppressed findings in output.",
)
@_context_option
@_auth_options
@_pattern_options
@_report_options
def analyze_cmd(
    arn: str | None,
    region: str,
    profile: str | None,
    output: str,
    output_file: str | None,
    max_hops: int,
    min_confidence: float,
    save_snapshot: str | None,
    from_snapshot: str | None,
    audit_file: str | None,
    scp_file: str | None,
    regions: str | None,
    resource_policies: bool,
    no_auto_scp: bool,
    show_suppressed: bool,
    context_items: tuple[str, ...],
    **report_kw: Any,
) -> None:
    """Analyze an IAM role or user ARN for privilege escalation paths."""
    _apply_context(context_items, replay=bool(from_snapshot))
    _apply_auth(report_kw)
    _apply_custom_patterns(report_kw.get("custom_patterns") or ())
    _apply_suppression_rules(report_kw)
    # Parse regions
    parsed_regions = [r.strip() for r in regions.split(",")] if regions else None

    if from_snapshot:
        # Offline replay — no AWS calls
        try:
            graph, meta = load_snapshot(from_snapshot)
            replay_arn = arn or meta["analyzed_arn"]
            if not replay_arn:
                console.print(
                    "[bold red]Error:[/] --from-snapshot requires an ARN or the snapshot must "
                    "contain one."
                )
                sys.exit(2)
            console.print(
                f"[dim]Replaying snapshot captured at {meta['captured_at']} for {replay_arn}[/dim]"
            )
            finding_set = analyze_graph(
                arn=replay_arn, graph=graph, max_hops=max_hops, min_confidence=min_confidence,
                show_suppressed=show_suppressed, scp_file=scp_file,
            )
        except InvalidIdentityArnError as exc:
            console.print(f"[bold red]Error:[/] {exc}")
            sys.exit(2)
        except IdentityNotFoundError as exc:
            console.print(f"[bold red]Error:[/] {exc}")
            sys.exit(1)
        except Exception as exc:
            console.print(f"[bold red]Error loading snapshot:[/] {exc}")
            sys.exit(1)
    else:
        if arn is None:
            try:
                arn = _resolve_arn(profile, region)
            except Exception as exc:
                console.print(f"[bold red]Error resolving caller identity:[/] {exc}")
                sys.exit(1)
        console.print(f"[dim]Using caller identity: {arn}[/dim]")
        try:
            finding_set = analyze(
                arn=arn, region=region, profile=profile,
                max_hops=max_hops, min_confidence=min_confidence,
                audit_file=audit_file,
                scp_file=scp_file,
                regions=parsed_regions,
                resource_policies=resource_policies,
                auto_collect_scps=not no_auto_scp,
                show_suppressed=show_suppressed,
                snapshot_file=save_snapshot,
            )
            if save_snapshot:
                console.print(f"[dim]Snapshot saved to {save_snapshot}[/dim]")
        except InvalidIdentityArnError as exc:
            console.print(f"[bold red]Error:[/] {exc}")
            sys.exit(2)
        except Exception as exc:
            console.print(f"[bold red]Error:[/] {exc}")
            sys.exit(1)

    finding_set = _apply_filters(finding_set, report_kw)

    if output == "json":
        json_out = finding_set.model_dump_json(indent=2)
        if output_file:
            Path(output_file).write_text(json_out)
            console.print(f"[green]Results written to {output_file}[/]")
        else:
            click.echo(json_out)
    else:
        _render_terminal(finding_set)
        if output_file:
            Path(output_file).write_text(finding_set.model_dump_json(indent=2))
            console.print(f"[dim]JSON also written to {output_file}[/dim]")

    _finish(finding_set, report_kw, region)


def _render_permission_summary(meta: dict[str, Any]) -> None:
    """Render the effective permissions summary panel."""
    summary = meta.get("permission_summary")
    if not summary:
        return

    total_actions = summary["total_action_count"]
    total_services = summary["total_service_count"]
    writable = summary.get("writable_services", [])

    lines = [
        f"[bold]{total_services} service(s) · {total_actions} action(s) · {len(writable)} writable[/bold]"
    ]

    # Services table (compact)
    if summary.get("actions_by_service"):
        lines.append("")
        lines.append("[bold underline]Services:[/bold underline]")
        for service, actions in sorted(summary["actions_by_service"].items()):
            is_writable = service in writable
            write_tag = " [yellow][W][/yellow]" if is_writable else ""
            shown = actions[:4]
            truncated = len(actions) - 4
            action_str = ", ".join(a.split(":")[-1] if ":" in a else a for a in shown)
            if truncated > 0:
                action_str += f" +{truncated} more"
            lines.append(f"  [cyan]{service:15}[/cyan]{write_tag}  {action_str}")

    # Notable permissions
    notable = summary.get("notable_permissions", [])
    if notable:
        lines.append("")
        lines.append("[bold underline]Notable:[/bold underline]")
        for n in notable[:8]:
            lines.append(f"  [yellow]{n['action']:40}[/yellow] {n['description']}")

    # Near-miss patterns
    partial = summary.get("partial_pattern_matches", [])
    if partial:
        lines.append("")
        lines.append("[bold underline]Near-miss patterns (partial match — not full escalation):[/bold underline]")
        for p in partial[:5]:
            sev_color = (
                "red" if p["severity"] == "CRITICAL"
                else "yellow" if p["severity"] == "HIGH"
                else "blue"
            )
            missing_str = ", ".join(p["missing_actions"])
            lines.append(
                f"  [{sev_color}]{p['pattern_id']:30}[/{sev_color}] "
                f"{p['satisfied_steps']}/{p['total_steps']} steps  "
                f"missing: [dim]{missing_str}[/dim]"
            )

    console.print(Panel(
        "\n".join(lines),
        title=f"[bold]Effective Permissions: {meta.get('name', '')}[/bold]",
        border_style="dim",
    ))


def _render_terminal(fs: FindingSet) -> None:
    """Rich terminal renderer for a FindingSet."""
    # Header
    console.print(Panel(
        f"[bold cyan]trustblast Analysis[/bold cyan]\n"
        f"ARN:      {fs.analyzed_arn}\n"
        f"Account:  {fs.account_id}\n"
        f"Run ID:   {fs.run_id}\n"
        f"Started:  {fs.scan_started_at}\n"
        f"Completed: {fs.scan_completed_at}",
        title="[bold]Scan Details[/bold]",
        border_style="cyan",
    ))

    # Identity metadata panel — always shown (even with 0 findings)
    meta = fs.identity_metadata
    if meta:
        node_type = meta.get("node_type", "unknown")
        meta_lines = [f"[bold]Type:[/bold]   {node_type.upper()}"]

        if node_type == "user":
            key_status = "[bold red]YES[/bold red]" if meta.get("has_active_access_key") else "[green]NO[/green]"
            mfa_status = "[green]YES[/green]" if meta.get("mfa_enabled") else "[bold red]NO ⚠[/bold red]"
            console_status = "YES" if meta.get("has_login_profile") else "NO"
            key_last = meta.get("access_key_last_used", "never")[:10] or "never"
            pwd_last = meta.get("password_last_used", "never")[:10] or "never"
            key_count = meta.get("access_key_count", 0)

            meta_lines += [
                f"[bold]Active access key:[/bold]  {key_status}  ({key_count} total, last used: {key_last})",
                f"[bold]MFA enabled:[/bold]        {mfa_status}  ({meta.get('mfa_device_count', 0)} device(s))",
                f"[bold]Console access:[/bold]     {console_status}  (password last used: {pwd_last})",
            ]

            # Risk context
            if meta.get("has_active_access_key") and not meta.get("mfa_enabled"):
                meta_lines.append("[bold yellow]⚠ Risk:[/bold yellow] Active key with no MFA — "
                                  "credential compromise immediately exploitable")
            if not meta.get("has_active_access_key") and not meta.get("has_login_profile"):
                meta_lines.append("[dim]ℹ  No active credentials — escalation requires re-enabling access first[/dim]")

        elif node_type == "role":
            if meta.get("is_service_role"):
                meta_lines.append("[bold yellow]Service role:[/bold yellow] YES — trust policy restricted "
                                  "to AWS service principals only")
                meta_lines.append("[dim]  Attacker must compromise the AWS service before assuming this role[/dim]")
            else:
                meta_lines.append("[bold]Service role:[/bold] NO — can be assumed by IAM principals directly")
            boundary = meta.get("permission_boundary", "")
            if boundary:
                evaluated = meta.get("boundary_evaluated", False)
                state = "evaluated" if evaluated else "NOT evaluated"
                meta_lines.append(f"[bold]Permission boundary:[/bold] {boundary.split('/')[-1]} ({state})")

        console.print(Panel(
            "\n".join(meta_lines),
            title=f"[bold]Identity: {meta.get('name', fs.analyzed_arn.split('/')[-1])}[/bold]",
            border_style="blue",
        ))

        # Permission summary panel — shown even when findings == 0
        _render_permission_summary(meta)

    # SCP status line
    scp_notes = fs.scp_collection_notes
    if scp_notes:
        # Determine if SCPs were actually loaded
        loaded = any("policies loaded" in n for n in scp_notes)
        if loaded:
            # Find summary note
            summary = next((n for n in scp_notes if "policies loaded" in n), "")
            console.print(f"[green]SCP auto-collected: {summary}[/green]")
        else:
            skip_note = next((n for n in scp_notes if "skipped" in n), "")
            if skip_note:
                console.print(
                    "[dim]SCPs not evaluated (no Org access) — "
                    "pass --scp-file to improve confidence[/dim]"
                )

    # Summary

    # Blast radius display
    br_score = fs.blast_radius_score
    br_level = fs.blast_radius_level
    suppressed_note = ""
    if fs.suppressed_findings_count > 0:
        suppressed_note = f"  ({fs.suppressed_findings_count} suppressed — use --show-suppressed)"

    summary_lines = []
    if br_score > 0.0:
        filled = int(round(br_score))
        bar = "█" * filled + "░" * (10 - filled)
        level_colors = {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "blue",
            "MINIMAL": "dim green",
        }
        lc = level_colors.get(br_level, "white")
        summary_lines.append(
            f"Blast Radius:   [{lc}]{br_score} / 10  {bar}  {br_level}[/{lc}]"
        )
    summary_lines.append(
        f"Total findings: [bold]{fs.total_findings}[/bold]{suppressed_note}"
    )
    summary_lines.append(
        f"Has high-confidence findings: [bold]{'YES' if fs.has_high_confidence else 'NO'}[/bold]"
    )

    console.print(Panel(
        "\n".join(summary_lines),
        title="[bold]Summary[/bold]",
        border_style="green" if fs.total_findings == 0 else "red",
    ))

    # Score breakdown panel (shown when score >= 4.0)
    if br_score >= 4.0 and fs.blast_radius_factors:
        factor_lines = list(fs.blast_radius_factors)
        factor_lines.append("─" * 50)
        lvl_style = level_colors.get(br_level, "white")
        factor_lines.append(f"Final score: {br_score} / 10  [{lvl_style}]{br_level}[/{lvl_style}]")
        console.print(Panel(
            "\n".join(factor_lines),
            title="[bold]Score Breakdown[/bold]",
            border_style="dim",
        ))

    if fs.total_findings == 0:
        console.print("[green]No escalation paths found.[/green]")
        return

    # Findings
    for i, finding in enumerate(fs.findings, start=1):
        conf_color = {
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "blue",
            "THEORETICAL": "dim",
        }.get(finding.confidence.level.value, "white")

        incomplete_warn = ""
        if not finding.data_complete:
            incomplete_warn = (
                f"\n[bold yellow]⚠ Incomplete data:[/bold yellow] "
                f"[dim]{', '.join(finding.missing_data[:3])} returned AccessDenied — "
                f"findings may be missing permissions.[/dim]"
            )

        finding_text = (
            f"[bold]Type:[/bold] {finding.finding_type.value}\n"
            f"[bold]Confidence:[/bold] [{conf_color}]{finding.confidence.level.value}[/{conf_color}] "
            f"(score={finding.confidence.score:.2f})\n"
            f"[bold]Path length:[/bold] {finding.path_length} hop(s)\n"
            f"[bold]Pattern:[/bold] {finding.pattern_id}\n"
            f"[bold]ID:[/bold] {finding.finding_id[:16]}..."
            f"{incomplete_warn}"
        )

        if finding.narrative:
            finding_text += f"\n\n[bold]What an attacker does:[/bold]\n  {finding.narrative}"

        finding_text += "\n\n[bold]Attack Path:[/bold]"
        for step in finding.attack_path:
            cond_str = f" [yellow][conditions: {', '.join(step.requires_conditions)}][/yellow]" \
                       if step.requires_conditions else ""
            finding_text += (
                f"\n  Step {step.step_number}: {step.action} → {step.target_arn}"
                f" (conf={step.step_confidence:.2f}){cond_str}"
            )

        if finding.assumptions:
            finding_text += "\n\n[bold]Assumptions:[/bold]"
            for a in finding.assumptions:
                finding_text += f"\n  • [{a.category.value}] {a.description}"

        if finding.remediation:
            finding_text += "\n\n[bold]Remediation:[/bold]"
            for r in finding.remediation:
                finding_text += f"\n  {r.priority}. {r.action}"

        console.print(Panel(
            finding_text,
            title=f"[bold]Finding {i}: {finding.title}[/bold]",
            border_style=conf_color,
        ))


# ---------------------------------------------------------------------------
# patterns command group
# ---------------------------------------------------------------------------

@main.group("patterns")
def patterns_group() -> None:
    """Manage and inspect escalation patterns."""


@patterns_group.command("list")
@_pattern_options
@click.option("--output", "-o", type=click.Choice(["table", "json"]), default="table", show_default=True,
              help="json lists id, severity, category and ATT&CK ids for scripting.")
def patterns_list(custom_patterns: tuple[str, ...], output: str) -> None:
    """List all loaded escalation patterns."""
    _apply_custom_patterns(custom_patterns)
    patterns = load_builtin_patterns()
    if output == "json":
        click.echo(json.dumps([
            {"id": p.pattern_id, "name": p.name, "severity": p.severity, "category": p.category,
             "steps": len(p.steps), "confidence_base": p.base_confidence,
             "mitre_attack": list(p.attack_ids), "source": p.source}
            for p in sorted(patterns, key=lambda x: x.pattern_id)
        ], indent=2))
        return
    table = Table(title="Escalation Patterns", show_lines=True)
    table.add_column("ID", style="cyan", no_wrap=True)
    table.add_column("Name", style="bold")
    table.add_column("Severity", justify="center")
    table.add_column("Category")
    table.add_column("Steps", justify="right")
    table.add_column("Base Conf", justify="right")
    table.add_column("ATT&CK")

    severity_colors = {
        "CRITICAL": "red",
        "HIGH": "yellow",
        "MEDIUM": "blue",
        "LOW": "green",
    }

    for p in sorted(patterns, key=lambda x: (x.severity, x.pattern_id)):
        color = severity_colors.get(p.severity, "white")
        table.add_row(
            p.pattern_id,
            p.name,
            f"[{color}]{p.severity}[/{color}]",
            p.category,
            str(len(p.steps)),
            f"{p.base_confidence:.2f}",
            ", ".join(p.attack_ids),
        )

    console.print(table)
    console.print(f"\n[dim]Total: {len(patterns)} patterns loaded[/dim]")


# ---------------------------------------------------------------------------
# scan-account command
# ---------------------------------------------------------------------------

@main.command("scan-account")
@click.option("--region", "-r", default="us-east-1", show_default=True)
@click.option("--profile", "-p", default=None)
@click.option(
    "--output", "-o",
    type=click.Choice(["terminal", "json"]),
    default="terminal",
    show_default=True,
)
@click.option("--output-file", type=click.Path(), default=None)
@click.option(
    "--top-n",
    default=10,
    show_default=True,
    help="Show top N highest-risk identities",
)
@click.option("--max-hops", default=5, show_default=True)
@click.option("--min-confidence", default=0.1, show_default=True)
@click.option(
    "--workers", default=6, show_default=True, type=click.IntRange(1, 32),
    help="Identities collected in parallel. Results do not depend on this; lower it if AWS "
         "throttles IAM, use 1 to run sequentially.",
)
@click.option(
    "--scp-file",
    type=click.Path(exists=True),
    default=None,
    help="SCP JSON for evaluation",
)
@click.option("--audit-file", type=click.Path(), default=None)
@click.option(
    "--save-snapshot",
    type=click.Path(),
    default=None,
    help="Save account graph snapshot",
)
@click.option(
    "--regions",
    default=None,
    help="Comma-separated AWS regions for resource validation (e.g. us-east-1,eu-west-1). "
         "When provided, cross-service findings are validated against real resources.",
)
@click.option(
    "--resource-policies/--no-resource-policies",
    default=True,
    help="Collect resource-based policies (Lambda, S3, SQS, SNS) as additional permission sources "
         "(default: enabled). Use --no-resource-policies to skip.",
)
@click.option(
    "--no-auto-scp",
    is_flag=True,
    default=False,
    help="Disable automatic SCP collection from AWS Organizations.",
)
@click.option(
    "--show-suppressed",
    is_flag=True,
    default=False,
    help="Include suppressed findings in output.",
)
@_context_option
@_auth_options
@_pattern_options
@_report_options
def scan_account_cmd(
    region: str,
    profile: str | None,
    output: str,
    output_file: str | None,
    top_n: int,
    max_hops: int,
    min_confidence: float,
    workers: int,
    scp_file: str | None,
    audit_file: str | None,
    save_snapshot: str | None,
    regions: str | None,
    resource_policies: bool,
    no_auto_scp: bool,
    show_suppressed: bool,
    context_items: tuple[str, ...],
    **report_kw: Any,
) -> None:
    """Analyze ALL IAM identities in the account. Builds full permission graph."""
    _apply_context(context_items)
    _apply_auth(report_kw)
    _apply_custom_patterns(report_kw.get("custom_patterns") or ())
    _apply_suppression_rules(report_kw)
    parsed_regions = [r.strip() for r in regions.split(",")] if regions else None
    try:
        with _progress_bar() as progress_cb:
            result = scan_account(
                profile=profile,
                region=region,
                max_hops=max_hops,
                min_confidence=min_confidence,
                audit_file=audit_file,
                scp_file=scp_file,
                regions=parsed_regions,
                resource_policies=resource_policies,
                auto_collect_scps=not no_auto_scp,
                show_suppressed=show_suppressed,
                snapshot_file=save_snapshot,
                workers=workers,
                progress_callback=progress_cb,
            )
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)

    if save_snapshot:
        console.print(
            f"[dim]Snapshot saved to {save_snapshot}. Replay one identity offline with: "
            f"trustblast analyze ARN --from-snapshot {save_snapshot}[/dim]"
        )

    result = _apply_filters(result, report_kw)

    if output == "json":
        import json as _json
        json_out = _json.dumps(result.to_dict(), indent=2)
        if output_file:
            Path(output_file).write_text(json_out)
            console.print(f"[green]Results written to {output_file}[/]")
        else:
            click.echo(json_out)
    else:
        _render_account_scan_terminal(result, top_n=top_n)
        if output_file:
            import json as _json
            Path(output_file).write_text(_json.dumps(result.to_dict(), indent=2))
            console.print(f"[dim]JSON also written to {output_file}[/dim]")

    _finish(result, report_kw, region)


@main.command("scan-org")
@click.option("--region", "-r", default="us-east-1", show_default=True, help="AWS region for API calls")
@click.option("--profile", "-p", default=None,
              help="AWS CLI profile for the management account (or a delegated administrator)")
@click.option("--member-role", default="OrganizationAccountAccessRole", show_default=True, metavar="ROLE_NAME",
              help="Name of the role to assume in each member account. It needs read access to IAM "
                   "(for example SecurityAudit plus iam:Get*/List*).")
@click.option("--external-id", default=None, help="External ID for --member-role.")
@click.option("--role-session-name", default="trustblast", show_default=True,
              help="Session name for the assumed roles (shows up in CloudTrail).")
@click.option("--session-duration", default=3600, show_default=True, type=click.IntRange(900, 43200),
              help="Seconds each assumed-role session lasts.")
@click.option("--accounts", "accounts", multiple=True, metavar="ACCOUNT_ID",
              help="Scan only these accounts; repeatable.")
@click.option("--exclude-accounts", multiple=True, metavar="ACCOUNT_ID", help="Skip these accounts; repeatable.")
@click.option("--skip-management", is_flag=True, default=False, help="Do not scan the management account.")
@click.option("--allow-partial", is_flag=True, default=False,
              help="Exit 0 even if some accounts could not be scanned (by default that exits 1).")
@click.option("--no-auto-scp", is_flag=True, default=False,
              help="Do not read the organization's SCPs for each account.")
@click.option("--output", "-o", type=click.Choice(["terminal", "json"]), default="terminal", show_default=True)
@click.option("--output-file", type=click.Path(), default=None)
@click.option("--top-n", default=10, show_default=True, help="Show the top N highest-risk identities")
@click.option("--max-hops", default=5, show_default=True)
@click.option("--min-confidence", default=0.1, show_default=True)
@click.option("--workers", default=6, show_default=True, type=click.IntRange(1, 32),
              help="Identities collected in parallel inside each account.")
@click.option("--regions", default=None, help="Comma-separated regions for resource validation.")
@click.option("--resource-policies/--no-resource-policies", default=True,
              help="Collect resource-based policies as additional permission sources.")
@_context_option
@_pattern_options
@_report_options
def scan_org_cmd(
    region: str, profile: str | None, member_role: str, external_id: str | None,
    role_session_name: str, session_duration: int, accounts: tuple[str, ...],
    exclude_accounts: tuple[str, ...], skip_management: bool, allow_partial: bool, no_auto_scp: bool,
    output: str, output_file: str | None, top_n: int, max_hops: int, min_confidence: float,
    workers: int, regions: str | None, resource_policies: bool, context_items: tuple[str, ...],
    **report_kw: Any,
) -> None:
    """Scan every account of an AWS Organization (run with management-account credentials)."""
    from .orgscan import scan_org

    _apply_context(context_items)
    _apply_custom_patterns(report_kw.get("custom_patterns") or ())
    _apply_suppression_rules(report_kw)
    parsed_regions = [r.strip() for r in regions.split(",")] if regions else None

    def announce(i: int, n: int, account_id: str, name: str) -> None:
        console.print(f"[dim]({i}/{n}) scanning {account_id} {name}[/dim]")

    try:
        org = scan_org(
            profile=profile, region=region, member_role=member_role, external_id=external_id,
            session_name=role_session_name, duration=session_duration, accounts=accounts,
            exclude_accounts=exclude_accounts, include_management=not skip_management,
            auto_collect_scps=not no_auto_scp, on_account=announce,
            max_hops=max_hops, min_confidence=min_confidence, regions=parsed_regions,
            resource_policies=resource_policies, workers=workers,
        )
    except ValueError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(2)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)

    merged = _apply_filters(org.merged(), report_kw)
    payload = org.to_dict()

    if output == "json":
        import json as _json
        out = _json.dumps(payload, indent=2)
        if output_file:
            Path(output_file).write_text(out)
            console.print(f"[green]Results written to {output_file}[/]")
        else:
            click.echo(out)
    else:
        s = payload["summary"]
        console.print(Panel(
            f"[bold cyan]trustblast Organization Scan[/bold cyan]\n"
            f"Management account: {org.management_account_id}\n"
            f"Accounts: {s['accounts_scanned']} scanned, {s['accounts_failed']} failed, "
            f"{s['accounts_skipped']} skipped, {s['accounts_incomplete']} with incomplete data\n"
            f"Identities: {s['identities_analyzed']} analyzed, {s['identities_with_findings']} with findings",
            title="[bold]Organization Scan[/bold]", border_style="cyan",
        ))
        _render_account_scan_terminal(merged, top_n=top_n)
        if output_file:
            import json as _json
            Path(output_file).write_text(_json.dumps(payload, indent=2))
            console.print(f"[dim]JSON also written to {output_file}[/dim]")
    if org.failures:
        console.print(f"[bold red]{len(org.failures)} account(s) could NOT be scanned (not clean):[/]")
        for f in org.failures:
            console.print(f"  {f['account_id']} {f['name']}: {f['error']}")
    if org.incomplete_accounts:
        console.print(f"[yellow]Incomplete data (some APIs denied) in: {', '.join(org.incomplete_accounts)}[/yellow]")

    _finish(merged, report_kw, region)            # exits 3 if --fail-on is breached
    if org.failures and not allow_partial:
        sys.exit(1)


def _render_account_scan_terminal(result: Any, top_n: int = 10) -> None:
    """Rich terminal renderer for an AccountScanResult."""

    console.print(Panel(
        f"[bold cyan]trustblast Account-Wide Scan[/bold cyan]\n"
        f"Account:    {result.account_id or '(unknown)'}\n"
        f"Run ID:     {result.run_id}\n"
        f"Started:    {result.scan_started_at}\n"
        f"Completed:  {result.scan_completed_at}\n"
        f"Identities: {result.total_identities_analyzed} analyzed, "
        f"{result.identities_with_findings} with findings",
        title="[bold]Account Scan Details[/bold]",
        border_style="cyan",
    ))

    if not result.incomplete_apis:
        console.print("[green]Data complete — all APIs accessible.[/green]")
    else:
        console.print(
            f"[yellow]Warning: {len(result.incomplete_apis)} API(s) returned AccessDenied. "
            f"Results may be incomplete.[/yellow]"
        )

    if not result.results:
        console.print("[green]No escalation paths found in any identity.[/green]")
        return

    # Top-N table
    top_results = result.results[:top_n]
    table = Table(
        title=f"Top {min(top_n, len(result.results))} Highest-Risk Identities",
        show_lines=True,
    )
    table.add_column("Rank", justify="right", style="dim")
    table.add_column("Identity", style="bold")
    table.add_column("Type", justify="center")
    table.add_column("Score", justify="center")
    table.add_column("Level", justify="center")
    table.add_column("Findings", justify="right")
    table.add_column("Patterns Found")

    def conf_color(s: float) -> str:
        return "red" if s >= 0.85 else "yellow" if s >= 0.50 else "blue" if s >= 0.20 else "dim"

    def level_color(lv: str) -> str:
        return {
            "CRITICAL": "bold red",
            "HIGH": "red",
            "MEDIUM": "yellow",
            "LOW": "blue",
            "MINIMAL": "dim green",
        }.get(lv, "white")

    for i, r in enumerate(top_results, start=1):
        patterns_found = ", ".join(
            {f.pattern_id for f in r.findings}
        )
        br_score = r.blast_radius_score
        br_level = r.blast_radius_level
        lc = level_color(br_level)
        score_str = f"[{lc}]{br_score}[/{lc}]" if br_score > 0.0 else "—"
        level_str = f"[{lc}]{br_level}[/{lc}]" if br_level else "—"
        table.add_row(
            str(i),
            r.name,
            r.node_type,
            score_str,
            level_str,
            str(r.finding_count),
            patterns_found,
        )

    console.print(table)

    # Brief finding summary for each top identity
    for i, r in enumerate(top_results, start=1):
        titles = [f.title for f in r.findings[:5]]
        summary = "\n".join(f"  • {t}" for t in titles)
        if len(r.findings) > 5:
            summary += f"\n  ... and {len(r.findings) - 5} more"
        console.print(Panel(
            summary,
            title=f"[bold]#{i}: {r.arn}[/bold]",
            border_style=conf_color(r.highest_confidence),
        ))


# ---------------------------------------------------------------------------
# suppress command group
# ---------------------------------------------------------------------------

@main.group("suppress")
def suppress_group() -> None:
    """Manage finding suppressions."""


@suppress_group.command("add")
@click.argument("finding_id")
@click.option("--reason", required=True, help="Why this finding is suppressed.")
@click.option("--expires", default=None, help="Expiry date ISO-8601 (e.g. 2026-12-31). Omit = permanent.")
@click.option("--by", "suppressed_by", default="", help="Your name or email.")
def suppress_add(finding_id: str, reason: str, expires: str | None, suppressed_by: str) -> None:
    """Suppress a finding by ID."""
    from .suppressions import SuppressionStore
    store = SuppressionStore()
    sup = store.add(finding_id, reason=reason, suppressed_by=suppressed_by, expires_at=expires)
    console.print(f"[green]✓[/green] Suppressed {finding_id[:16]}...")
    console.print(f"  Reason:  {sup.reason}")
    if sup.expires_at:
        console.print(f"  Expires: {sup.expires_at}")
    console.print(f"  Stored in: {store.path}")


@suppress_group.command("remove")
@click.argument("finding_id")
def suppress_remove(finding_id: str) -> None:
    """Remove a suppression by finding ID."""
    from .suppressions import SuppressionStore
    store = SuppressionStore()
    if store.remove(finding_id):
        console.print(f"[green]✓[/green] Suppression removed for {finding_id[:16]}...")
    else:
        console.print(f"[yellow]No suppression found for {finding_id[:16]}...[/yellow]")


@suppress_group.command("list")
def suppress_list() -> None:
    """List all active suppressions."""
    from .suppressions import SuppressionStore
    store = SuppressionStore()
    suppressions = store.list_all()
    from .suppressions import SuppressionRulesError, active_rules

    try:
        rules_file, rules = active_rules()
    except SuppressionRulesError as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(2)
    if rules:
        rtable = Table(title=f"Suppression rules ({rules_file})", show_lines=True)
        for col in ("Rule", "Identity", "Pattern", "Reason", "Owner", "Expires"):
            rtable.add_column(col)
        for r in rules:
            tag = " [red](EXPIRED)[/red]" if r.is_expired() else ""
            rtable.add_row(r.label, r.identity or "any", r.pattern or "any", r.reason,
                           r.owner or "—", (str(r.expires) if r.expires else "permanent") + tag)
        console.print(rtable)
    if not suppressions:
        if not rules:
            console.print("[dim]No active suppressions.[/dim]")
        console.print(f"[dim]Store: {store.path}[/dim]")
        return
    table = Table(title=f"Suppressions ({store.path})", show_lines=True)
    table.add_column("Finding ID (prefix)", style="cyan", width=20)
    table.add_column("Reason", width=45)
    table.add_column("By", width=20)
    table.add_column("Suppressed At", width=22)
    table.add_column("Expires", width=12)
    for s in suppressions:
        expired_tag = " [red](EXPIRED)[/red]" if s.is_expired() else ""
        table.add_row(
            s.finding_id[:16] + "...",
            s.reason,
            s.suppressed_by or "—",
            s.suppressed_at[:19] if s.suppressed_at else "—",
            (s.expires_at[:10] if s.expires_at else "permanent") + expired_tag,
        )
    console.print(table)
    console.print(f"\n[dim]Total: {len(suppressions)} suppression(s)[/dim]")


# ---------------------------------------------------------------------------
# diff command
# ---------------------------------------------------------------------------

def _render_diff(diff: Any) -> None:
    import rich.box as box

    level_colors = {"CRITICAL": "bold red", "HIGH": "red", "MEDIUM": "yellow",
                    "LOW": "blue", "MINIMAL": "dim green"}

    # Header
    console.print()
    console.rule("[bold]trustblast diff[/bold]")
    b_time = diff.baseline_time[:19] if diff.baseline_time else ""
    c_time = diff.current_time[:19] if diff.current_time else ""
    console.print(f"  [dim]Baseline:[/dim] {diff.baseline_file}  ({b_time})")
    console.print(f"  [dim]Current: [/dim] {diff.current_file}  ({c_time})")
    console.print()

    # Summary panel
    new_count = len(diff.new_findings)
    rem_count = len(diff.remediated_findings)
    summary_text = (
        f"[{'bold red' if new_count else 'green'}]New findings:      {new_count}[/]\n"
        f"[{'green' if rem_count else 'dim'}]Remediated:        {rem_count}[/]\n"
        f"Score regressions: {len([s for s in diff.score_changes if s.delta > 0])}\n"
        f"Score improvements:{len([s for s in diff.score_changes if s.delta < 0])}"
    )
    if diff.new_identities:
        summary_text += f"\n[yellow]New identities with findings: {len(diff.new_identities)}[/]"
    if diff.cleared_identities:
        summary_text += f"\n[green]Identities fully cleared: {len(diff.cleared_identities)}[/]"

    border = "red" if diff.has_regressions else "green"
    console.print(Panel(summary_text, title="[bold]Diff Summary[/bold]", border_style=border))

    # New findings table
    filtered_new = list(diff.new_findings)
    if filtered_new:
        console.print()
        console.print(f"[bold red]▲ NEW escalation paths ({len(filtered_new)}):[/bold red]")
        table = Table(box=box.SIMPLE, show_header=True, header_style="bold dim")
        table.add_column("Identity",   min_width=30)
        table.add_column("Pattern",    min_width=25)
        table.add_column("Severity",   justify="center", min_width=8)
        table.add_column("Confidence", justify="center", min_width=10)
        table.add_column("Finding ID", min_width=18, style="dim")
        for f in filtered_new:
            sc = level_colors.get(f.severity, "white")
            table.add_row(
                f.identity_name,
                f.pattern_id,
                f"[{sc}]{f.severity}[/{sc}]",
                f"{f.confidence_level} ({f.confidence:.2f})",
                f.finding_id[:16] + "...",
            )
        console.print(table)

    # Remediated findings
    if diff.remediated_findings:
        console.print()
        console.print(f"[bold green]✓ REMEDIATED paths ({len(diff.remediated_findings)}):[/bold green]")
        for f in diff.remediated_findings:
            console.print(f"  [dim]{f.identity_name:30} {f.pattern_id}[/dim]")

    # Score changes
    if diff.score_changes:
        console.print()
        console.print("[bold]Score changes:[/bold]")
        for s in diff.score_changes[:10]:
            direction = "▲" if s.delta > 0 else "▼"
            color = "red" if s.delta > 0 else "green"
            console.print(
                f"  [{color}]{direction} {s.identity_name:35} "
                f"{s.before_score:.1f} → {s.after_score:.1f} ({s.delta:+.1f})[/{color}]"
            )

    # Final verdict
    console.print()
    if not diff.has_regressions:
        console.print("[bold green]✓ PASS — no new escalation paths[/bold green]")
    else:
        console.print(f"[bold red]✗ FAIL — {len(diff.new_findings)} new escalation path(s) detected[/bold red]")


@main.command("diff")
@click.argument("baseline", type=click.Path(exists=True))
@click.argument("current", type=click.Path(exists=True))
@click.option("--output", type=click.Choice(["terminal", "json"]), default="terminal", show_default=True)
@click.option("--output-file", type=click.Path(), default=None)
@click.option("--min-severity", type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW"], case_sensitive=False),
              default=None,
              help="Only report new findings whose pattern severity is at or above this level.")
@click.option("--fail-on-new", is_flag=True, default=False,
              help="Exit code 1 if any new findings (for CI gates).")
def diff_cmd(baseline: str, current: str, output: str, output_file: str | None,
             min_severity: str | None, fail_on_new: bool) -> None:
    """
    Diff two trustblast scan results.

    BASELINE: path to older scan JSON file
    CURRENT:  path to newer scan JSON file

    Works with both single-identity (trustblast analyze) and
    account-wide (trustblast scan-account) JSON output files.
    """
    from .diff import compute_diff
    try:
        diff = compute_diff(baseline, current)
    except Exception as exc:
        console.print(f"[bold red]Error:[/] {exc}")
        sys.exit(1)

    # --min-severity (pattern severity) applies to terminal output, JSON output and --fail-on-new
    diff = diff.at_or_above(min_severity)

    if output == "json":
        json_out = json.dumps(diff.to_dict(), indent=2)
        if output_file:
            Path(output_file).write_text(json_out)
            console.print(f"[green]Diff written to {output_file}[/]")
        else:
            click.echo(json_out)
    else:
        _render_diff(diff)

    if fail_on_new and diff.has_regressions:
        sys.exit(1)


# ---------------------------------------------------------------------------
# watch command
# ---------------------------------------------------------------------------

@main.command("watch")
@click.argument("arn", required=False, default=None)
@click.option("--interval",    default="6h", show_default=True,
              help="Scan interval. Formats: 30s, 5m, 2h, 1d")
@click.option("--output-dir",  default="./trustblast-scans", show_default=True,
              help="Directory to save scan files (timestamped JSON)")
@click.option("--webhook",     default=None,
              help="Webhook URL for alerts (Slack incoming webhook or generic HTTP endpoint)")
@click.option("--webhook-type", type=click.Choice(["slack", "generic"]),
              default="slack", show_default=True)
@click.option("--min-severity", type=click.Choice(["CRITICAL", "HIGH", "MEDIUM", "LOW"], case_sensitive=False),
              default="HIGH", show_default=True,
              help="Minimum pattern severity of a new finding to trigger an alert")
@click.option("--region", "-r", default="us-east-1", show_default=True)
@click.option("--profile", "-p", default=None)
@click.option("--max-hops",     default=5, show_default=True)
@click.option("--min-confidence", default=0.1, show_default=True)
@click.option("--scp-file",     type=click.Path(exists=True), default=None)
def watch_cmd(
    arn: str | None, interval: str, output_dir: str, webhook: str | None, webhook_type: str,
    min_severity: str, region: str, profile: str | None, max_hops: int, min_confidence: float,
    scp_file: str | None,
) -> None:
    """
    Continuously scan on a schedule and alert on new escalation paths.

    If ARN is provided, watches a single identity (trustblast analyze mode).
    If ARN is omitted, watches the entire account (trustblast scan-account mode).

    Each scan is saved to --output-dir with a timestamp.
    On new HIGH/CRITICAL findings, sends an alert to --webhook.

    Press Ctrl+C to stop.

    Examples:

      # Watch entire account every 6 hours, alert to Slack
      trustblast watch --profile prod-readonly \\
        --interval 6h \\
        --webhook https://hooks.slack.com/services/... \\
        --output-dir ./security/scans/

      # Watch a specific role every 30 minutes
      trustblast watch arn:aws:iam::123:role/deploy-role \\
        --profile prod-readonly --interval 30m
    """
    import logging
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%Y-%m-%dT%H:%M:%SZ",
    )

    from .watch import parse_interval, run_watch

    try:
        parse_interval(interval)  # validate format early
    except ValueError:
        console.print(f"[bold red]Error:[/] Invalid interval format '{interval}'. Use: 30s, 5m, 2h, 1d")
        sys.exit(1)

    # Show startup info
    target = arn or "entire account"
    console.print("[bold]trustblast watch[/bold]")
    console.print(f"  Target:   {target}")
    console.print(f"  Interval: {interval}")
    console.print(f"  Output:   {output_dir}")
    console.print(f"  Alert on: {min_severity}+ confidence findings")
    if webhook:
        console.print(f"  Webhook:  {webhook_type} → {webhook[:50]}...")
    else:
        console.print("  Webhook:  [dim]none — console logging only[/dim]")
    console.print("  [dim]Press Ctrl+C to stop[/dim]")
    console.print()

    run_watch(
        profile=profile,
        region=region,
        interval_str=interval,
        output_dir=output_dir,
        webhook_url=webhook,
        webhook_type=webhook_type,
        min_severity=min_severity,
        max_hops=max_hops,
        min_confidence=min_confidence,
        scp_file=scp_file,
        target_arn=arn,
    )


# ---------------------------------------------------------------------------
# history command group
# ---------------------------------------------------------------------------

@main.group("history")
def history_group() -> None:
    """View scan history and trend data."""


@history_group.command("show")
@click.option("--account", "account_id", default=None, help="Filter by AWS account ID.")
@click.option("--arn", "analyzed_arn", default=None, help="Filter by analyzed identity ARN.")
@click.option("--limit", default=20, show_default=True, help="Maximum number of scans to show.")
def history_show(account_id: str | None, analyzed_arn: str | None, limit: int) -> None:
    """Show recent scans from history."""
    from .history import HistoryStore
    store = HistoryStore()
    scans = store.list_scans(account_id=account_id, analyzed_arn=analyzed_arn, limit=limit)

    if not scans:
        console.print("[dim]No scan history found.[/dim]")
        console.print(f"[dim]History database: {store.path}[/dim]")
        return

    table = Table(title=f"Recent Scans (last {limit})", show_lines=True)
    table.add_column("Scanned At", style="dim", width=20)
    table.add_column("Type", width=8)
    table.add_column("Identity", width=30)
    table.add_column("Findings", justify="right", width=9)
    table.add_column("Score", justify="right", width=8)
    table.add_column("Level", width=10)

    level_colors = {
        "CRITICAL": "bold red",
        "HIGH": "red",
        "MEDIUM": "yellow",
        "LOW": "blue",
        "MINIMAL": "dim green",
    }

    for s in scans:
        ts = (s.get("scanned_at") or "")[:16].replace("T", " ")
        scan_type = s.get("scan_type", "—")
        identity = (s.get("analyzed_arn") or s.get("account_id") or "—").split("/")[-1]
        if scan_type == "account":
            identity = s.get("account_id", "—")
        findings = s.get("total_findings", 0)
        score = s.get("blast_radius_score", 0.0)
        level = s.get("blast_radius_level", "") or "—"
        lc = level_colors.get(level, "white")
        table.add_row(
            ts,
            scan_type,
            identity,
            str(findings),
            f"[{lc}]{score:.1f}[/{lc}]" if score else "—",
            f"[{lc}]{level}[/{lc}]",
        )

    console.print(table)
    console.print(f"[dim]History database: {store.path}[/dim]")


def _sparkline(values: list[float], height: int = 6) -> str:
    """Generate a simple 6-row ASCII bar chart using block characters."""
    if not values:
        return "(no data)"

    max_val = max(values) if max(values) > 0 else 10.0
    lines = []
    for row in range(height, 0, -1):
        threshold = (row / height) * max_val
        label = f"{threshold:4.0f} "
        bar_row = ""
        for v in values:
            bar_row += "█" if v >= threshold else " "
        lines.append(label + "┤" + bar_row)
    return "\n".join(lines)


@history_group.command("trend")
@click.argument("arn", required=False, default=None)
@click.option("--days", default=30, show_default=True, help="Number of days to look back.")
@click.option("--account", "account_id", default=None, help="Filter by AWS account ID.")
def history_trend(arn: str | None, days: int, account_id: str | None) -> None:
    """Show blast radius trend over time for an identity or account."""
    from .history import HistoryStore
    store = HistoryStore()
    data = store.trend(analyzed_arn=arn, account_id=account_id, days=days)

    if not data:
        console.print("[dim]No trend data found for the specified parameters.[/dim]")
        return

    label = arn or account_id or "account"
    console.print(f"\n[bold]Blast Radius Trend: {label} (last {days} days)[/bold]\n")

    scores = [s.get("blast_radius_score", 0.0) or 0.0 for s in data]
    spark = _sparkline(scores)
    console.print(spark)

    # Date labels
    if len(data) > 1:
        first_dt = (data[0].get("scanned_at") or "")[:10]
        last_dt = (data[-1].get("scanned_at") or "")[:10]
        console.print(f"\n[dim]Date: {first_dt} ... {last_dt}[/dim]")

    avg = sum(scores) / len(scores) if scores else 0.0
    max_s = max(scores) if scores else 0.0
    min_s = min(scores) if scores else 0.0

    # Finding deltas
    console.print(
        f"\nScans: [bold]{len(data)}[/bold]   "
        f"Avg score: [bold]{avg:.1f}[/bold]   "
        f"Max: [bold]{max_s:.1f}[/bold]   "
        f"Min: [bold]{min_s:.1f}[/bold]"
    )


@history_group.command("compare")
@click.option("--weeks", default=4, show_default=True, help="Number of weeks to compare.")
@click.option("--arn", "analyzed_arn", default=None, help="Filter by identity ARN.")
@click.option("--account", "account_id", default=None, help="Filter by AWS account ID.")
def history_compare(weeks: int, analyzed_arn: str | None, account_id: str | None) -> None:
    """Compare scan results week by week."""
    from .history import HistoryStore
    store = HistoryStore()
    weekly = store.compare_weeks(account_id=account_id, analyzed_arn=analyzed_arn, weeks=weeks)

    table = Table(title=f"Week-by-Week Comparison (last {weeks} weeks)", show_lines=True)
    table.add_column("Week", width=12)
    table.add_column("Period", width=24)
    table.add_column("Findings", justify="right", width=9)
    table.add_column("Score", justify="right", width=8)
    table.add_column("Level", width=10)

    level_colors = {
        "CRITICAL": "bold red", "HIGH": "red",
        "MEDIUM": "yellow", "LOW": "blue", "MINIMAL": "dim green",
    }

    for w in weekly:
        label = w.get("week_label", "—")
        start = (w.get("week_start") or "")[:10]
        end = (w.get("week_end") or "")[:10]
        findings = w.get("total_findings")
        score = w.get("blast_radius_score")
        level = w.get("blast_radius_level") or "—"
        lc = level_colors.get(level, "white")

        table.add_row(
            label,
            f"{start} – {end}",
            str(findings) if findings is not None else "[dim]no scan[/dim]",
            f"[{lc}]{score:.1f}[/{lc}]" if score is not None else "[dim]—[/dim]",
            f"[{lc}]{level}[/{lc}]",
        )

    console.print(table)


# ---------------------------------------------------------------------------
# report command group
# ---------------------------------------------------------------------------

@main.group("report")
def report_group() -> None:
    """Generate reports from scan results."""


@report_group.command("generate")
@click.argument("scan_file", type=click.Path(exists=True))
@click.option("--output", "-o", default=None, help="Output file path. Defaults to <scan_file>.html")
@click.option("--format", "fmt", type=click.Choice(["html"]), default="html", show_default=True)
@click.option("--open", "open_browser", is_flag=True, default=False,
              help="Open the generated report in the default browser.")
@click.option("--anonymize", is_flag=True, default=False,
              help="Mask AWS account IDs, ARNs, and role names before generating. "
                   "Use when sharing reports externally.")
def report_generate(scan_file: str, output: str | None, fmt: str, open_browser: bool, anonymize: bool) -> None:
    """Generate an HTML report from a scan JSON file.

    Use --anonymize to redact account IDs and role names before sharing externally.
    """
    import json as _json

    scan_path = Path(scan_file)
    try:
        scan_data = _json.loads(scan_path.read_text(encoding="utf-8"))
    except Exception as exc:
        console.print(f"[bold red]Error reading scan file:[/] {exc}")
        sys.exit(1)

    if anonymize:
        from .report import anonymize_scan_data
        scan_data = anonymize_scan_data(scan_data)
        console.print("[dim]Account IDs and ARNs anonymized.[/dim]")

    out_path = Path(output) if output else scan_path.with_suffix(".html")

    try:
        from .report import generate_html_report
        generate_html_report(scan_data, str(out_path))
    except Exception as exc:
        console.print(f"[bold red]Error generating report:[/] {exc}")
        sys.exit(1)

    size_kb = out_path.stat().st_size // 1024
    abs_path = out_path.resolve()
    console.print(f"[green]Report written to {out_path}[/green]")
    console.print(f"  File size: {size_kb} KB")
    console.print(f"  Open: file://{abs_path}")

    if open_browser:
        import webbrowser
        webbrowser.open(f"file://{abs_path}")
