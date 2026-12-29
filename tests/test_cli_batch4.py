"""ASFF and OCSF output, and the GitHub Action definition."""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path

import boto3
import botocore.session
import pytest
import yaml
from botocore.validate import ParamValidator
from click.testing import CliRunner
from moto import mock_aws

from trustblast.asff import to_asff
from trustblast.cli import main
from trustblast.export import all_findings, attack_ids_of, severity_of, to_sarif
from trustblast.ocsf import OCSF_VERSION, to_ocsf

ACCT = "123456789012"
TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}
PASSROLE = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*",
    "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]}]}
EVASION = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*", "Action": ["cloudtrail:StopLogging"]}]}
USER_KEYS = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*", "Action": ["iam:CreateAccessKey"]}]}


@pytest.fixture
def account():
    with mock_aws():
        iam = boto3.client("iam")
        iam.create_role(RoleName="Dev", AssumeRolePolicyDocument=json.dumps(TRUST))
        iam.put_role_policy(RoleName="Dev", PolicyName="p", PolicyDocument=json.dumps(PASSROLE))
        iam.create_role(RoleName="Quiet", AssumeRolePolicyDocument=json.dumps(TRUST))
        iam.put_role_policy(RoleName="Quiet", PolicyName="p", PolicyDocument=json.dumps(EVASION))
        iam.create_user(UserName="alice")
        iam.put_user_policy(UserName="alice", PolicyName="p", PolicyDocument=json.dumps(USER_KEYS))
        yield


@pytest.fixture
def findings(account):
    from trustblast.analyzer import scan_account
    res = scan_account(auto_collect_scps=False, workers=1)
    out = all_findings(res)
    assert {"passrole_lambda", "cloudtrail_stop_logging", "create_access_key"} <= {f.pattern_id for f in out}
    return out


# ---- ASFF --------------------------------------------------------------------------------

def test_asff_passes_the_securityhub_request_validator(findings):
    asff = to_asff(findings, attack_ids_of, severity_of, "eu-west-1")
    model = botocore.session.get_session().get_service_model("securityhub")
    report = ParamValidator().validate({"Findings": asff}, model.operation_model("BatchImportFindings").input_shape)
    assert not report.has_errors(), report.generate_report()
    assert len(asff) == len(findings)


def test_asff_content(findings):
    asff = {a["GeneratorId"]: a for a in to_asff(findings, attack_ids_of, severity_of, "eu-west-1")}
    dev = asff["trustblast/passrole_lambda"]
    assert dev["ProductArn"] == f"arn:aws:securityhub:eu-west-1:{ACCT}:product/{ACCT}/default"
    assert dev["AwsAccountId"] == ACCT and dev["Severity"]["Label"] == "CRITICAL"
    assert dev["Resources"][0] == {"Type": "AwsIamRole", "Id": f"arn:aws:iam::{ACCT}:role/Dev", "Partition": "aws"}
    assert "TTPs/Privilege Escalation/T1078.004" in dev["Types"]
    assert 0 <= dev["Confidence"] <= 100 and dev["CreatedAt"].endswith("Z")
    assert dev["Id"].startswith("trustblast/") and len(dev["Id"]) <= 512
    assert asff["trustblast/cloudtrail_stop_logging"]["Types"][0] == "TTPs/Defense Evasion"
    assert asff["trustblast/create_access_key"]["Resources"][0]["Type"] in ("AwsIamRole", "AwsIamUser")


def test_asff_ids_are_stable_and_unique(findings):
    a = [x["Id"] for x in to_asff(findings, attack_ids_of, severity_of)]
    b = [x["Id"] for x in to_asff(findings, attack_ids_of, severity_of)]
    assert a == b and len(set(a)) == len(a)


def test_asff_truncates_long_text(findings):
    f = findings[0].model_copy(update={"title": "T" * 500, "narrative": "word " * 600})
    out = to_asff([f], attack_ids_of, severity_of)[0]
    assert len(out["Title"]) <= 256 and len(out["Description"]) <= 1024
    assert out["Title"].endswith("...") and out["Description"].endswith("...")


# ---- OCSF --------------------------------------------------------------------------------

# Required attributes of Detection Finding and its nested objects in OCSF 1.3.0 (profile attributes
# excluded), taken from https://schema.ocsf.io/1.3.0/classes/detection_finding
_REQUIRED = ["finding_info", "type_uid", "category_uid", "time", "metadata", "severity_id",
             "activity_id", "class_uid"]


def test_ocsf_required_fields_and_enums(findings):
    events = to_ocsf(findings, attack_ids_of, severity_of)
    assert len(events) == len(findings)
    for e in events:
        assert all(k in e for k in _REQUIRED) and "cloud" in e
        assert (e["class_uid"], e["category_uid"], e["activity_id"], e["type_uid"]) == (2004, 2, 1, 200401)
        assert e["severity_id"] in (1, 2, 3, 4, 5) and e["status_id"] in (0, 1, 2, 3, 4, 99)
        assert e["confidence_id"] in (0, 1, 2, 3, 99) and isinstance(e["time"], int)
        assert e["metadata"]["version"] == OCSF_VERSION == "1.3.0"
        assert e["metadata"]["product"]["vendor_name"] and e["cloud"]["provider"] == "AWS"
        assert e["finding_info"]["uid"] and e["finding_info"]["title"]
        assert e["resources"][0]["uid"].startswith("arn:aws:iam::")
        assert e["remediation"]["desc"]


def test_ocsf_attack_mapping(findings):
    by = {e["unmapped"]["pattern_id"]: e for e in to_ocsf(findings, attack_ids_of, severity_of)}
    atk = by["passrole_lambda"]["finding_info"]["attacks"][0]
    assert atk["tactics"] == [{"uid": "TA0004", "name": "Privilege Escalation"}]
    assert atk["technique"] == {"uid": "T1078", "name": "Valid Accounts"}
    assert atk["sub_technique"] == {"uid": "T1078.004", "name": "Cloud Accounts"}
    ev = by["cloudtrail_stop_logging"]["finding_info"]["attacks"][0]
    assert ev["tactics"][0]["uid"] == "TA0005" and ev["sub_technique"]["uid"] == "T1562.008"


def test_ocsf_unknown_technique_has_no_invented_name():
    from trustblast.ocsf import _attacks
    out = _attacks(["TA0004", "T9999.001"])
    assert out[0]["technique"] == {"uid": "T9999"} and out[0]["sub_technique"] == {"uid": "T9999.001"}


def test_ocsf_severity_and_confidence_mapping(findings):
    f = findings[0]
    for sev, sid in (("CRITICAL", 5), ("HIGH", 4), ("MEDIUM", 3), ("LOW", 2)):
        assert to_ocsf([f], attack_ids_of, lambda _x, s=sev: s)[0]["severity_id"] == sid


# ---- CLI ---------------------------------------------------------------------------------

def test_cli_writes_asff_and_ocsf_files(account, tmp_path):
    res = CliRunner().invoke(main, [
        "scan-account", "--no-auto-scp", "-r", "eu-west-1", "-M", "json-asff", "-M", "json-ocsf",
        "--output-directory", str(tmp_path), "--output-filename", "scan"])
    assert res.exit_code == 0, res.output
    asff = json.loads((tmp_path / "scan.asff.json").read_text())
    ocsf = json.loads((tmp_path / "scan.ocsf.json").read_text())
    assert isinstance(asff, list) and isinstance(ocsf, list) and len(asff) == len(ocsf) > 0
    assert all(":eu-west-1:" in a["ProductArn"] for a in asff)       # --region reaches ProductArn


def test_filters_apply_to_asff_and_ocsf(account, tmp_path):
    res = CliRunner().invoke(main, [
        "scan-account", "--no-auto-scp", "--pattern", "passrole_*", "-M", "json-asff", "-M", "json-ocsf",
        "--output-directory", str(tmp_path), "--output-filename", "f"])
    assert res.exit_code == 0
    gens = {a["GeneratorId"] for a in json.loads((tmp_path / "f.asff.json").read_text())}
    assert gens and all(g.startswith("trustblast/passrole_") for g in gens)


def test_unknown_format_still_rejected(account):
    res = CliRunner().invoke(main, ["scan-account", "--no-auto-scp", "-M", "xml"])
    assert res.exit_code == 2


def test_sarif_unchanged_by_new_formats(findings):
    assert to_sarif(findings)["runs"][0]["tool"]["driver"]["name"] == "trustblast"


# ---- GitHub Action -----------------------------------------------------------------------

ROOT = Path(__file__).resolve().parent.parent


def test_action_definition_is_well_formed():
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    assert action["runs"]["using"] == "composite"
    inputs = action["inputs"]
    for needed in ("command", "arn", "profile", "region", "role-to-assume", "fail-on", "severity",
                   "upload-sarif", "custom-patterns", "suppressions-file", "extra-args"):
        assert needed in inputs, needed
    steps = action["runs"]["steps"]
    assert all("uses" in s or "run" in s for s in steps)
    assert all(s.get("shell") == "bash" for s in steps if "run" in s)
    uploads = [s for s in steps if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@")]
    assert len(uploads) == 1 and "always()" in uploads[0]["if"]          # SARIF is uploaded even when gating fails
    text = (ROOT / "action.yml").read_text()
    assert "${{ inputs." not in "\n".join(s["run"] for s in steps if "run" in s), \
        "inputs must reach shell steps through env, never by interpolation into the script"
    assert "blast" + "-iam" not in text and "blast" + "_iam" not in text


def test_action_workflow_example_in_docs_is_valid_yaml():
    doc = (ROOT / "docs" / "github-action.md").read_text()
    blocks = [b.split("```", 1)[0] for b in doc.split("```yaml\n")[1:]]
    assert blocks
    for b in blocks:
        yaml.safe_load(b)


# ---- SARIF locations (GitHub requires a physicalLocation to display a result) -------------

def test_sarif_results_have_physical_location_and_fingerprints(findings):
    results = to_sarif(findings)["runs"][0]["results"]
    assert results
    for r in results:
        loc = r["locations"][0]
        phys = loc["physicalLocation"]
        assert phys["artifactLocation"]["uri"].startswith(f"aws/{ACCT}/iam/")
        assert not phys["artifactLocation"]["uri"].startswith("/") and phys["region"]["startLine"] == 1
        assert loc["logicalLocations"][0]["fullyQualifiedName"].startswith("arn:aws:iam::")
        fp = r["partialFingerprints"]
        assert fp["primaryLocationLineHash"].endswith(":1") and len(fp["primaryLocationLineHash"]) == 18
        assert fp["trustBlastFindingId/v1"]
    dev = next(r for r in results if r["ruleId"] == "passrole_lambda")
    assert dev["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] == f"aws/{ACCT}/iam/role/Dev"


def test_artifact_uri_handles_pathed_roles_and_missing_account():
    from trustblast.export import _artifact_uri
    assert _artifact_uri(f"arn:aws:iam::{ACCT}:role/service-role/Deep", "") == \
        f"aws/{ACCT}/iam/role/service-role/Deep"
    assert _artifact_uri("garbage", "") == "aws/unknown/iam/identity/garbage"


# ---- Action script behaviour -------------------------------------------------------------

_BASE_ENV = {
    "IN_COMMAND": "scan-account", "IN_ARN": "", "IN_PROFILE": "", "IN_REGION": "us-east-1",
    "IN_ROLE": "", "IN_EXTERNAL_ID": "", "IN_SEVERITY": "", "IN_FAIL_ON": "", "IN_MIN_CONFIDENCE": "",
    "IN_CUSTOM_PATTERNS": "", "IN_SUPPRESSIONS": "", "IN_CONFIG": "", "IN_FORMATS": "",
    "IN_OUT_DIR": "out", "IN_UPLOAD_SARIF": "true", "IN_EXTRA": "",
}


def _scan_script() -> str:
    action = yaml.safe_load((ROOT / "action.yml").read_text())
    return next(s["run"] for s in action["runs"]["steps"] if s.get("id") == "scan")


def _run_action_script(tmp_path, stub_exit=0, **env):
    """Run the action's scan step with a stub `trustblast` that records its arguments."""
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    stub = bin_dir / "trustblast"
    stub.write_text(
        '#!/bin/bash\nprintf "%s\\n" "$@" > "$STUB_ARGS"\n'
        'mkdir -p "$STUB_OUT"; [ "$STUB_WRITE_SARIF" = 1 ] && echo "{}" > "$STUB_OUT/trustblast.sarif"\n'
        f"exit {stub_exit}\n"
    )
    stub.chmod(0o755)
    gh_out = tmp_path / "gh_output"
    gh_out.write_text("")
    full = {**os.environ, **_BASE_ENV, **env}
    full.update(PATH=f"{bin_dir}:{os.environ['PATH']}", GITHUB_OUTPUT=str(gh_out),
                STUB_ARGS=str(tmp_path / "args"), STUB_OUT=str(tmp_path / full["IN_OUT_DIR"]),
                STUB_WRITE_SARIF=env.get("STUB_WRITE_SARIF", "1"))
    full["IN_OUT_DIR"] = str(tmp_path / full["IN_OUT_DIR"])
    proc = subprocess.run(["bash", "-c", _scan_script()], env=full, capture_output=True, text=True, cwd=tmp_path)
    args = (tmp_path / "args").read_text().splitlines() if (tmp_path / "args").exists() else []
    outputs = dict(line.split("=", 1) for line in gh_out.read_text().splitlines() if "=" in line)
    return proc, args, outputs


def test_action_script_builds_expected_arguments(tmp_path):
    proc, args, out = _run_action_script(
        tmp_path, IN_COMMAND="scan-account", IN_REGION="eu-west-1", IN_ROLE="arn:aws:iam::1:role/r",
        IN_EXTERNAL_ID="xid", IN_SEVERITY="critical, high", IN_FAIL_ON="high",
        IN_FORMATS="json-asff, csv", IN_CONFIG="t.yaml", IN_EXTRA="--workers 3")
    assert proc.returncode == 0, proc.stderr
    assert args[:2] == ["--config", "t.yaml"] and args[2] == "scan-account"
    joined = " ".join(args)
    for frag in ("--region eu-west-1", "--role arn:aws:iam::1:role/r", "--external-id xid",
                 "--fail-on high", "--severity critical --severity high", "-M sarif -M json-asff -M csv",
                 "--output-filename trustblast", "--workers 3"):
        assert frag in joined, frag
    assert out["exit-code"] == "0" and out["sarif-file"].endswith("trustblast.sarif")


def test_action_script_passes_hostile_input_as_data(tmp_path):
    marker = tmp_path / "pwned"
    evil = {k: f'{k} x"; touch {marker}; echo "$(touch {marker})`touch {marker}`' for k in ("arn", "profile", "ext")}
    proc, args, _ = _run_action_script(
        tmp_path, IN_COMMAND="analyze", IN_ARN=evil["arn"], IN_PROFILE=evil["profile"],
        IN_EXTERNAL_ID=evil["ext"], IN_ROLE="arn:aws:iam::1:role/r")
    assert proc.returncode == 0 and not marker.exists()
    for value in evil.values():
        assert args.count(value) == 1                     # each arrived intact as one argument


def test_action_script_records_exit_code_and_still_succeeds(tmp_path):
    proc, _, out = _run_action_script(tmp_path, stub_exit=3, IN_FAIL_ON="high")
    assert proc.returncode == 0 and out["exit-code"] == "3"     # re-raised by the last step, after upload


def test_action_script_without_sarif_file_reports_empty(tmp_path):
    _, _, out = _run_action_script(tmp_path, stub_exit=1, STUB_WRITE_SARIF="0")
    assert out["exit-code"] == "1" and out["sarif-file"] == ""


def test_action_script_validates_command_and_arn(tmp_path):
    proc, _, _ = _run_action_script(tmp_path, IN_COMMAND="delete-everything")
    assert proc.returncode == 2 and "must be analyze or scan-account" in proc.stdout
    proc, _, _ = _run_action_script(tmp_path, IN_COMMAND="analyze", IN_ARN="")
    assert proc.returncode == 2 and "needs the 'arn' input" in proc.stdout


def test_action_arguments_are_accepted_by_the_real_cli(account, tmp_path):
    proc, args, _ = _run_action_script(
        tmp_path, IN_REGION="us-east-1", IN_SEVERITY="critical,high", IN_FAIL_ON="critical",
        IN_FORMATS="json-asff,json-ocsf,csv", IN_MIN_CONFIDENCE="0.2")
    assert proc.returncode == 0
    res = CliRunner().invoke(main, ["--help"])      # sanity: group parses
    assert res.exit_code == 0
    res = CliRunner().invoke(main, [*args, "--no-auto-scp"])
    assert res.exit_code in (0, 3), res.output                    # parsed; 3 = gate tripped, as designed
    out_dir = Path(args[args.index("--output-directory") + 1])
    assert {p.name for p in out_dir.iterdir()} >= {"trustblast.sarif", "trustblast.asff.json",
                                                    "trustblast.ocsf.json", "trustblast.csv"}
