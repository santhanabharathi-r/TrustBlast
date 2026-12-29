"""Custom patterns at runtime, MITRE ATT&CK tags and short flags."""

from __future__ import annotations

import csv
import io
import json
import re

import boto3
import pytest
import yaml
from click.testing import CliRunner
from moto import mock_aws

from trustblast.cli import main
from trustblast.export import clear_custom_patterns
from trustblast.patterns import (
    EscalationPattern,
    PatternFileError,
    load_builtin_patterns,
    load_custom_patterns,
    set_extra_patterns,
)

ACCT = "123456789012"
TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}
ARN = f"arn:aws:iam::{ACCT}:role/Dev"


def _custom(**over):
    p = {
        "id": "acme_deploy_hook", "name": "Acme deploy hook abuse", "severity": "critical",
        "confidence_base": 0.7, "mitre": ["T1098.003"],
        "steps": [{"step_id": 1, "required_permissions": [{"action": "acme:CreateHook"}]}],
    }
    p.update(over)
    return p


def _write(tmp_path, *patterns, name="custom.yaml"):
    f = tmp_path / name
    f.write_text(yaml.safe_dump({"patterns": list(patterns)}))
    return f


@pytest.fixture(autouse=True)
def _reset():
    set_extra_patterns([])
    clear_custom_patterns()
    yield
    set_extra_patterns([])
    clear_custom_patterns()


@pytest.fixture
def dev_role():
    with mock_aws():
        iam = boto3.client("iam")
        iam.create_role(RoleName="Dev", AssumeRolePolicyDocument=json.dumps(TRUST))
        iam.put_role_policy(RoleName="Dev", PolicyName="p", PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Resource": "*", "Action": ["acme:CreateHook"]}]}))
        yield


def _json_out(res):
    return json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])


# ---- loading and validation -------------------------------------------------------------

def test_valid_file_and_directory_load(tmp_path):
    _write(tmp_path, _custom(), name="a.yaml")
    _write(tmp_path, _custom(id="acme_two", name="Two"), name="b.yml")
    (tmp_path / "ignored.txt").write_text("not yaml: [")
    pats = load_custom_patterns([str(tmp_path)])
    assert [p.pattern_id for p in pats] == ["acme_deploy_hook", "acme_two"]      # sorted, .txt skipped
    p = pats[0]
    assert p.severity == "CRITICAL" and p.category == "custom" and p.mitre == ("T1098.003",)
    assert p.source.endswith("a.yaml")


@pytest.mark.parametrize("override, needle", [
    ({"id": "Bad-Id"}, "lowercase"),
    ({"severity": "urgent"}, "severity"),
    ({"confidence_base": 1.5}, "confidence_base"),
    ({"confidence_base": "high"}, "confidence_base"),
    ({"mitre": ["T12"]}, "technique id"),
    ({"mitre": ["TA0004"]}, "technique id"),               # tactics are derived, not set
    ({"steps": []}, "'steps' is required"),
    ({"steps": [{"step_id": 1, "required_permissions": []}]}, "required_permissions"),
    ({"steps": [{"step_id": "x", "required_permissions": [{"action": "a:B"}]}]}, "step_id"),
    ({"steps": [{"step_id": 1, "required_permissions": [{"action": "CreateHook"}]}]}, "service:Action"),
    ({"steps": [{"step_id": 1, "required_permissions": [{"action": "a:B"}]},
                {"step_id": 1, "required_permissions": [{"action": "a:C"}]}]}, "duplicate step_id"),
])
def test_invalid_patterns_are_rejected(tmp_path, override, needle):
    with pytest.raises(PatternFileError, match=needle):
        load_custom_patterns([str(_write(tmp_path, _custom(**override)))])


def test_cannot_shadow_builtin_or_duplicate(tmp_path):
    builtin_id = load_builtin_patterns()[0].pattern_id
    with pytest.raises(PatternFileError, match="built-in"):
        load_custom_patterns([str(_write(tmp_path, _custom(id=builtin_id)))])
    a = _write(tmp_path, _custom(), name="a.yaml")
    b = _write(tmp_path, _custom(), name="b.yaml")
    with pytest.raises(PatternFileError, match="already defined"):
        load_custom_patterns([str(a), str(b)])


def test_missing_path_empty_dir_and_bad_yaml(tmp_path):
    with pytest.raises(PatternFileError, match="no such file"):
        load_custom_patterns([str(tmp_path / "nope.yaml")])
    empty = tmp_path / "empty"
    empty.mkdir()
    with pytest.raises(PatternFileError, match="no .yaml"):
        load_custom_patterns([str(empty)])
    bad = tmp_path / "bad.yaml"
    bad.write_text("patterns: [unclosed")
    with pytest.raises(PatternFileError, match="cannot read"):
        load_custom_patterns([str(bad)])
    notmap = tmp_path / "list.yaml"
    notmap.write_text("- a\n- b\n")
    with pytest.raises(PatternFileError, match="'patterns' list"):
        load_custom_patterns([str(notmap)])


# ---- CLI ---------------------------------------------------------------------------------

def test_custom_pattern_detected_with_severity_and_attack_tags(dev_role, tmp_path):
    f = _write(tmp_path, _custom())
    res = CliRunner().invoke(main, [
        "analyze", ARN, "--no-auto-scp", "--output", "json", "--custom-patterns", str(f),
        "-M", "sarif", "-M", "csv", "--output-directory", str(tmp_path / "out"),
        "--severity", "critical", "--fail-on", "critical"])
    assert res.exit_code == 3, res.output                       # custom CRITICAL counts for the gate
    assert "Custom patterns: 1 loaded" in res.output
    assert any(x["pattern_id"] == "acme_deploy_hook" for x in _json_out(res)["findings"])

    sarif = json.loads(next((tmp_path / "out").glob("*.sarif")).read_text())
    rule = next(r for r in sarif["runs"][0]["tool"]["driver"]["rules"] if r["id"] == "acme_deploy_hook")
    assert {"mitre-attack:TA0004", "mitre-attack:T1098.003"} <= set(rule["properties"]["tags"])
    rows = list(csv.DictReader(io.StringIO(next((tmp_path / "out").glob("*.csv")).read_text())))
    assert rows[0]["mitre_attack"] == "TA0004;T1098.003"


def test_without_flag_custom_pattern_is_not_used(dev_role):
    res = CliRunner().invoke(main, ["analyze", ARN, "--no-auto-scp", "--output", "json"])
    assert all(x["pattern_id"] != "acme_deploy_hook" for x in _json_out(res)["findings"])


def test_invalid_custom_file_fails_the_run(dev_role, tmp_path):
    f = _write(tmp_path, _custom(severity="nope"))
    res = CliRunner().invoke(main, ["analyze", ARN, "--no-auto-scp", "--custom-patterns", str(f)])
    assert res.exit_code == 2 and "severity" in res.output


def test_custom_patterns_via_config_file(dev_role, tmp_path):
    f = _write(tmp_path, _custom())
    cfg = tmp_path / "cfg.yaml"
    cfg.write_text(yaml.safe_dump({"defaults": {"custom_patterns": str(f)}}))
    res = CliRunner().invoke(main, ["--config", str(cfg), "analyze", ARN, "--no-auto-scp",
                                    "--output", "json"])
    assert any(x["pattern_id"] == "acme_deploy_hook" for x in _json_out(res)["findings"])


def test_patterns_list_json_includes_custom_and_attack(tmp_path):
    f = _write(tmp_path, _custom())
    res = CliRunner().invoke(main, ["patterns", "list", "-o", "json", "--custom-patterns", str(f)])
    data = json.loads(res.output[res.output.index("["):])
    row = next(p for p in data if p["id"] == "acme_deploy_hook")
    assert row["mitre_attack"] == ["TA0004", "T1098.003"] and row["severity"] == "CRITICAL"
    assert len(data) == len(EscalationPattern.load_yaml()) + 1      # built-ins plus the custom one


def test_patterns_list_table_has_attack_column():
    res = CliRunner().invoke(main, ["patterns", "list"], env={"COLUMNS": "220"})
    assert res.exit_code == 0 and "ATT&CK" in res.output and "T1098.003" in res.output


# ---- ATT&CK data -------------------------------------------------------------------------

def test_builtin_attack_ids_are_well_formed_and_tactic_matches_category():
    tech = re.compile(r"^T\d{4}(\.\d{3})?$")
    pats = EscalationPattern.load_yaml()
    tagged = [p for p in pats if p.mitre]
    assert len(tagged) >= 60
    for p in pats:
        assert all(tech.match(m) for m in p.mitre), p.pattern_id
        assert p.tactics == (("TA0005",) if p.category == "defense_evasion" else ("TA0004",))
    by_id = {p.pattern_id: p for p in pats}
    assert by_id["cloudtrail_stop_logging"].mitre == ("T1562.008",)
    assert by_id["create_access_key"].mitre == ("T1098.001",)
    assert by_id["passrole_lambda"].mitre == ("T1078.004",)


def test_pseudo_patterns_have_attack_ids():
    from trustblast.export import attack_ids_of
    assert attack_ids_of("direct_admin") == ("TA0004",)
    assert "T1078.004" in attack_ids_of("cross_account_assume_role")
    assert attack_ids_of("no_such_pattern") == ()


# ---- short flags -------------------------------------------------------------------------

@pytest.mark.parametrize("cmd", ["analyze", "scan-account", "watch"])
def test_short_flags_exist(cmd):
    out = CliRunner().invoke(main, [cmd, "--help"]).output
    assert "-r, --region" in out and "-p, --profile" in out
    if cmd != "watch":
        assert "-o, --output" in out


def test_short_flags_work(dev_role):
    res = CliRunner().invoke(main, ["analyze", ARN, "--no-auto-scp", "-r", "us-east-1", "-o", "json"])
    assert res.exit_code == 0 and _json_out(res)["findings"] is not None
