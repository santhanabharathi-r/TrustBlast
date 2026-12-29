"""
IAM-Vulnerable benchmark for trustblast.

    python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable \
        [--json results.json] [--markdown report.md] [--min-confidence 0.1]

Recreates every IAM-Vulnerable privesc-paths and tool-testing scenario inside a moto-mocked AWS
account (no real AWS calls, no credentials), runs trustblast's real `analyze()` on each principal
and scores the result against `labels.yaml`.

What this does and does not measure
-----------------------------------
* It measures IAM-policy reasoning: does the engine report an escalation for identities that
  have one, and stay quiet for identities that do not?
* It does NOT exercise real AWS behaviour (service quotas, eventual consistency, resource
  existence such as an actual admin instance profile). Moto mirrors IAM data, not AWS runtime.
* The labels are this project's judgement (see labels.yaml); they are not published by
  BishopFox. Read them before trusting the numbers.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from dataclasses import asdict, dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml

from .world import World, load_world, materialise

HERE = Path(__file__).parent
MEDIUM = 0.5


@dataclass
class Result:
    principal: str
    kind: str                      # role | user
    scenario: str
    status: str
    expected: list[str]
    expect_any: bool
    findings: list[dict[str, Any]] = field(default_factory=list)   # pattern_id, score, level
    outcome: str = ""             # TP | FN | TN | FP | skipped
    pattern_hit: bool = False
    note: str = ""

    @property
    def patterns(self) -> set[str]:
        return {f["pattern_id"] for f in self.findings}


def load_labels(path: Path) -> dict[str, dict[str, Any]]:
    return yaml.safe_load(path.read_text())["scenarios"]


def principals_for(world: World, scenario: str, spec: dict[str, Any]) -> list[tuple[str, str]]:
    """Return [(iam_name, 'role'|'user')] for a scenario."""
    names = spec.get("principals") or [f"{scenario}-role", f"{scenario}-user"]
    out = []
    for n in names:
        if n in world.roles:
            out.append((n, "role"))
        elif n in world.users:
            out.append((n, "user"))
    return out


def score(r: Result, min_conf: float) -> None:
    flagged = [f for f in r.findings if f["score"] >= min_conf]
    if r.status in ("admin", "out_of_scope"):
        r.outcome = "skipped"
        return
    if r.status == "vulnerable":
        r.outcome = "TP" if flagged else "FN"
        if r.expect_any:
            r.pattern_hit = bool(flagged)
        else:
            r.pattern_hit = any(f["pattern_id"] in r.expected for f in flagged)
    elif r.status == "safe":
        r.outcome = "FP" if flagged else "TN"


def _analyse_all(
    world: World, labels: dict[str, Any], min_conf: float, profile: str | None,
) -> tuple[list[Result], set[str]]:
    from trustblast.analyzer import analyze

    results: list[Result] = []
    labelled: set[str] = set()
    for scenario, spec in labels.items():
        for name, kind in principals_for(world, scenario, spec):
            labelled.add(name)
            arn = world.role_arn(name) if kind == "role" else world.user_arn(name)
            fs = analyze(arn, profile=profile, min_confidence=min_conf, auto_collect_scps=False)
            res = Result(
                principal=name, kind=kind, scenario=scenario, status=spec["status"],
                expected=list(spec.get("expected", [])),
                expect_any=bool(spec.get("expect_any", False)),
                findings=[
                    {"pattern_id": f.pattern_id, "score": round(f.confidence.score, 3),
                     "level": f.confidence.level.value}
                    for f in fs.findings
                ],
                note=spec.get("note", ""),
            )
            score(res, min_conf)
            results.append(res)
    return results, labelled


def run(
    repo: Path, labels_path: Path, min_conf: float, live_profile: str | None = None,
) -> dict[str, Any]:
    """
    Default: recreate the scenarios in moto (no real AWS). With `live_profile`: analyse an
    account where IAM-Vulnerable is ALREADY deployed, read-only, using that AWS profile.
    """
    import boto3

    labels = load_labels(labels_path)

    if live_profile:
        sts = boto3.Session(profile_name=live_profile).client("sts")
        world = load_world(repo, account_id=sts.get_caller_identity()["Account"])
        results, labelled = _analyse_all(world, labels, min_conf, live_profile)
        env = f"LIVE AWS account via profile {live_profile!r} (read-only IAM calls)"
    else:
        os.environ.setdefault("AWS_ACCESS_KEY_ID", "testing")
        os.environ.setdefault("AWS_SECRET_ACCESS_KEY", "testing")
        os.environ.setdefault("AWS_DEFAULT_REGION", "us-east-1")
        from moto import mock_aws

        with mock_aws():
            iam = boto3.client("iam")
            # moto's default account id; rebuild the world's ARNs against it
            real_account = boto3.client("sts").get_caller_identity()["Account"]
            world = load_world(repo, account_id=real_account)
            materialise(world, iam)
            results, labelled = _analyse_all(world, labels, min_conf, None)
        env = "moto (mocked AWS); no real AWS calls"

    unlabelled = sorted(
        (set(world.roles) | set(world.users)) - labelled - {"benchmark-foothold"}
    )
    return {
        "meta": summarise_meta(world, min_conf) | {"environment": env},
        "metrics": metrics(results),
        "unlabelled_principals": unlabelled,
        "warnings": world.warnings,
        "results": [asdict(r) | {"patterns": sorted(r.patterns)} for r in results],
    }


def summarise_meta(world: World, min_conf: float) -> dict[str, Any]:
    import trustblast
    from trustblast.patterns import load_builtin_patterns

    return {
        "iam_vulnerable_commit": world.commit,
        "trustblast_version": getattr(trustblast, "__version__", "unknown"),
        "pattern_count": len(load_builtin_patterns()),
        "min_confidence": min_conf,
        "run_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "environment": "moto (mocked AWS); no real AWS calls",
    }


def _ratio(n: int, d: int) -> float | None:
    return round(n / d, 3) if d else None


def metrics(results: list[Result]) -> dict[str, Any]:
    vuln = [r for r in results if r.status == "vulnerable"]
    safe = [r for r in results if r.status == "safe"]
    tp = sum(r.outcome == "TP" for r in vuln)
    fn = sum(r.outcome == "FN" for r in vuln)
    fp = sum(r.outcome == "FP" for r in safe)
    tn = sum(r.outcome == "TN" for r in safe)
    medium_plus = sum(
        any(f["score"] >= MEDIUM for f in r.findings) for r in vuln
    )
    pat = sum(r.pattern_hit for r in vuln)
    return {
        "vulnerable_identities": len(vuln),
        "safe_identities": len(safe),
        "true_positives": tp, "false_negatives": fn,
        "false_positives": fp, "true_negatives": tn,
        "recall": _ratio(tp, tp + fn),
        "recall_medium_plus": _ratio(medium_plus, len(vuln)),
        "precision": _ratio(tp, tp + fp),
        "false_positive_rate": _ratio(fp, fp + tn),
        "pattern_hit_rate": _ratio(pat, len(vuln)),
        "pattern_hits": pat,
    }


def render_markdown(data: dict[str, Any]) -> str:
    m, meta = data["metrics"], data["meta"]

    def pct(x: float | None) -> str:
        return "n/a" if x is None else f"{x * 100:.1f}%"

    lines = [
        "# trustblast vs IAM-Vulnerable benchmark",
        "",
        f"- IAM-Vulnerable commit: `{meta['iam_vulnerable_commit']}`",
        f"- trustblast {meta['trustblast_version']} ({meta['pattern_count']} patterns), "
        f"min confidence {meta['min_confidence']}",
        f"- Run: {meta['run_at']} - {meta['environment']}",
        "",
        "> Labels are this project's judgement (`benchmarks/iam_vulnerable/labels.yaml`), not "
        "BishopFox's. Moto mocks IAM data, not AWS runtime. Treat the numbers as IAM-policy "
        "reasoning accuracy on a small, public, deliberately-vulnerable set - not as real-world "
        "detection rates.",
        "",
        "## Summary",
        "",
        "| Metric | Value |",
        "|---|---|",
        f"| Vulnerable identities (role + user variants) | {m['vulnerable_identities']} |",
        f"| Safe identities (IAM-Vulnerable fp cases) | {m['safe_identities']} |",
        f"| **Recall** (vulnerable identity has any finding) | **{pct(m['recall'])}** "
        f"({m['true_positives']}/{m['vulnerable_identities']}) |",
        f"| Recall at MEDIUM+ confidence | {pct(m['recall_medium_plus'])} |",
        f"| **Pattern hit rate** (the expected technique was named) | **{pct(m['pattern_hit_rate'])}** "
        f"({m['pattern_hits']}/{m['vulnerable_identities']}) |",
        f"| **False positives** on safe identities | **{m['false_positives']}/{m['safe_identities']}** "
        f"({pct(m['false_positive_rate'])}) |",
        f"| Precision (identity level) | {pct(m['precision'])} |",
        "",
        "## Per scenario",
        "",
        "| Scenario | Status | Role | User | Expected | Found |",
        "|---|---|---|---|---|---|",
    ]
    by_scn: dict[str, list[dict[str, Any]]] = {}
    for r in data["results"]:
        by_scn.setdefault(r["scenario"], []).append(r)
    for scn, rows in by_scn.items():
        status = rows[0]["status"]
        cells = {r["kind"]: r for r in rows}

        def mark(r: dict[str, Any] | None) -> str:
            if r is None:
                return "-"
            if r["outcome"] == "skipped":
                return "skip"
            if r["status"] == "vulnerable":
                if r["pattern_hit"]:
                    return "hit"
                return "found, wrong pattern" if r["outcome"] == "TP" else "**MISS**"
            return "**FALSE POSITIVE**" if r["outcome"] == "FP" else "clean"

        exp = ", ".join(rows[0]["expected"]) or ("any path" if rows[0]["expect_any"] else "-")
        found = ", ".join(sorted({p for r in rows for p in r["patterns"]}))[:90] or "-"
        lines.append(
            f"| `{scn}` | {status} | {mark(cells.get('role'))} | {mark(cells.get('user'))} "
            f"| {exp} | {found} |"
        )
    if data.get("warnings"):
        lines += ["", "## Environment warnings", ""] + [f"- {w}" for w in data["warnings"]]
    if data["unlabelled_principals"]:
        lines += ["", "## Unlabelled principals (not scored)", ""]
        lines += [f"- `{p}`" for p in data["unlabelled_principals"]]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawTextHelpFormatter)
    ap.add_argument("--repo", required=True, type=Path, help="local clone of BishopFox/iam-vulnerable")
    ap.add_argument("--labels", type=Path, default=HERE / "labels.yaml")
    ap.add_argument("--min-confidence", type=float, default=0.1)
    ap.add_argument(
        "--live-profile", help="AWS profile of an account where IAM-Vulnerable is already "
        "deployed; runs read-only against it instead of moto (account IDs stay local)",
    )
    ap.add_argument("--json", type=Path)
    ap.add_argument("--markdown", type=Path)
    args = ap.parse_args(argv)

    data = run(args.repo, args.labels, args.min_confidence, args.live_profile)
    if args.json:
        args.json.write_text(json.dumps(data, indent=2))
    md = render_markdown(data)
    if args.markdown:
        args.markdown.write_text(md)
    print(md)
    return 0


if __name__ == "__main__":
    sys.exit(main())
