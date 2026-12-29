"""CLI reporting features: SARIF/CSV export, filters, --fail-on exit codes, config file."""

from __future__ import annotations

import csv
import io
import json

import boto3
import pytest
import yaml
from click.testing import CliRunner
from moto import mock_aws

from trustblast.cli import main
from trustblast.config import ConfigError, build_default_map
from trustblast.export import (
    EXIT_FINDINGS,
    breaches_threshold,
    severity_of,
    to_csv,
    to_sarif,
)

ACCT = "123456789012"
TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}
POLICY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*",
    "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction",
               "ecs:RegisterTaskDefinition", "ecs:RunTask"]}]}
ARN = f"arn:aws:iam::{ACCT}:role/Dev"


@pytest.fixture
def aws(monkeypatch):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    with mock_aws():
        iam = boto3.client("iam")
        iam.create_role(RoleName="Dev", AssumeRolePolicyDocument=json.dumps(TRUST))
        iam.put_role_policy(RoleName="Dev", PolicyName="p", PolicyDocument=json.dumps(POLICY))
        yield iam


def run(*args, cwd=None):
    r = CliRunner()
    return r.invoke(main, list(args), catch_exceptions=False)


def analyze_json(*extra):
    res = run("analyze", ARN, "--no-auto-scp", "--output", "json", *extra)
    body = res.output[res.output.index("{"): res.output.rindex("}") + 1]
    return res, json.loads(body)


# ---- severity / threshold ---------------------------------------------------------------

def test_severity_comes_from_pattern_library(aws):
    res, data = analyze_json()
    ids = {f["pattern_id"] for f in data["findings"]}
    assert {"passrole_lambda", "passrole_ecs"} <= ids


def test_filter_by_severity_and_pattern(aws):
    _, crit = analyze_json("--severity", "critical")
    assert crit["findings"] and all(f["pattern_id"] != "passrole_ecs" for f in crit["findings"])
    _, high = analyze_json("--severity", "high")
    assert {f["pattern_id"] for f in high["findings"]} >= {"passrole_ecs"}
    _, only = analyze_json("--pattern", "passrole_lam*")
    assert {f["pattern_id"] for f in only["findings"]} == {"passrole_lambda"}
    _, none = analyze_json("--exclude-pattern", "passrole_*")
    assert all(not f["pattern_id"].startswith("passrole_") for f in none["findings"])


def test_filter_by_category(aws):
    _, d = analyze_json("--category", "compute_passrole")
    assert d["findings"] and d["total_findings"] == len(d["findings"])


# ---- exit codes -------------------------------------------------------------------------

def test_fail_on_exits_3_when_threshold_met(aws):
    res = run("analyze", ARN, "--no-auto-scp", "--fail-on", "critical")
    assert res.exit_code == EXIT_FINDINGS


def test_fail_on_zero_when_filtered_out(aws):
    # filters apply before the threshold: nothing critical left -> pass
    res = run("analyze", ARN, "--no-auto-scp", "--severity", "high", "--fail-on", "critical")
    assert res.exit_code == 0


def test_no_fail_on_means_exit_zero(aws):
    assert run("analyze", ARN, "--no-auto-scp").exit_code == 0


def test_breaches_threshold_ordering():
    class F:  # minimal stand-in; severity_of reads pattern_id
        def __init__(self, pid):
            self.pattern_id = pid
    assert breaches_threshold([F("passrole_ecs")], "high")          # HIGH >= HIGH
    assert not breaches_threshold([F("passrole_ecs")], "critical")  # HIGH < CRITICAL
    assert not breaches_threshold([F("passrole_ecs")], None)
    assert severity_of(F("direct_admin")) == "CRITICAL"
    assert severity_of(F("some_custom_unknown")) == "MEDIUM"


# ---- formats ----------------------------------------------------------------------------

def test_output_formats_write_sarif_csv_json(aws, tmp_path):
    res = run("analyze", ARN, "--no-auto-scp", "-M", "sarif", "-M", "csv", "-M", "json",
              "--output-directory", str(tmp_path / "out"), "--output-filename", "r")
    assert res.exit_code == 0
    d = tmp_path / "out"
    assert {p.name for p in d.iterdir()} == {"r.sarif", "r.csv", "r.json"}
    sarif = json.loads((d / "r.sarif").read_text())
    assert sarif["version"] == "2.1.0"
    run0 = sarif["runs"][0]
    assert run0["tool"]["driver"]["name"] == "trustblast"
    rule_ids = {r["id"] for r in run0["tool"]["driver"]["rules"]}
    assert {r["ruleId"] for r in run0["results"]} <= rule_ids
    r0 = run0["results"][0]
    assert r0["level"] in {"error", "warning", "note"}
    assert r0["partialFingerprints"]["trustBlastFindingId/v1"]
    assert r0["locations"][0]["logicalLocations"][0]["fullyQualifiedName"] == ARN
    rows = list(csv.DictReader(io.StringIO((d / "r.csv").read_text())))
    assert rows and rows[0]["identity_arn"] == ARN and rows[0]["severity"] in {"CRITICAL", "HIGH"}


def test_exports_respect_filters(aws, tmp_path):
    run("analyze", ARN, "--no-auto-scp", "--severity", "high", "-M", "csv",
        "--output-directory", str(tmp_path), "--output-filename", "f")
    rows = list(csv.DictReader(io.StringIO((tmp_path / "f.csv").read_text())))
    assert rows and {r["severity"] for r in rows} == {"HIGH"}


def test_scan_account_formats_and_fail_on(aws, tmp_path):
    res = run("scan-account", "--no-auto-scp", "-M", "sarif", "--output-directory", str(tmp_path),
              "--output-filename", "acct", "--fail-on", "high", "--output", "json")
    assert res.exit_code == EXIT_FINDINGS
    sarif = json.loads((tmp_path / "acct.sarif").read_text())
    assert any(r["ruleId"] == "passrole_lambda" for r in sarif["runs"][0]["results"])


def test_empty_findings_produce_valid_empty_outputs():
    assert to_sarif([])["runs"][0]["results"] == []
    assert to_csv([]).strip().startswith("account_id,")


# ---- config file ------------------------------------------------------------------------

def _cfg(tmp_path, body):
    p = tmp_path / "trustblast.yaml"
    p.write_text(yaml.safe_dump(body))
    return str(p)


def test_config_supplies_defaults_and_cli_overrides(aws, tmp_path):
    cfg = _cfg(tmp_path, {"defaults": {"severity": ["high"], "fail_on": "high"}})
    # config: only HIGH shown, fail-on high -> exit 3
    res = run("--config", cfg, "analyze", ARN, "--no-auto-scp", "--output", "json")
    assert res.exit_code == EXIT_FINDINGS
    body = json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])
    ids = {f["pattern_id"] for f in body["findings"]}
    assert "passrole_ecs" in ids and "passrole_lambda" not in ids   # config severity=high applied
    # CLI flag beats config: ask for critical only
    res = run("--config", cfg, "analyze", ARN, "--no-auto-scp", "--severity", "critical",
              "--fail-on", "critical", "--output", "json")
    assert res.exit_code == EXIT_FINDINGS
    body = json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])
    assert body["findings"] and all(f["pattern_id"] != "passrole_ecs" for f in body["findings"])


def test_config_auto_discovered_in_cwd(aws, tmp_path, monkeypatch):
    _cfg(tmp_path, {"analyze": {"fail_on": "critical"}})
    monkeypatch.chdir(tmp_path)
    assert run("analyze", ARN, "--no-auto-scp").exit_code == EXIT_FINDINGS


def test_config_unknown_option_is_an_error(aws, tmp_path):
    cfg = _cfg(tmp_path, {"analyze": {"fial_on": "high"}})
    res = CliRunner().invoke(main, ["--config", cfg, "analyze", ARN])
    assert res.exit_code != 0 and "fial_on" in res.output


def test_config_unknown_section_and_defaults_key(tmp_path):
    with pytest.raises(ConfigError):
        build_default_map(main, {"analize": {}}, tmp_path / "x")
    with pytest.raises(ConfigError):
        build_default_map(main, {"defaults": {"nonsense": 1}}, tmp_path / "x")


def test_config_scalar_for_repeatable_option_is_wrapped(tmp_path):
    dm = build_default_map(main, {"defaults": {"severity": "high", "output-formats": "sarif"}}, tmp_path / "x")
    assert dm["analyze"]["severities"] == ["high"]
    assert dm["analyze"]["output_formats"] == ["sarif"]


def test_explicit_missing_config_fails():
    res = CliRunner().invoke(main, ["--config", "/nonexistent/blast.yaml", "patterns", "list"])
    assert res.exit_code != 0
