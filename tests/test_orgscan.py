"""scan-org: listing accounts, entering member accounts, failure handling, outputs."""

from __future__ import annotations

import json

import boto3
import pytest
from click.testing import CliRunner
from moto import mock_aws

from trustblast import awsauth, orgscan
from trustblast.cli import main
from trustblast.orgscan import OrgAccount, OrganizationAccessError, select_accounts

TRUST = json.dumps({"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "sts:AssumeRole"}]})


def _policy(*actions):
    return json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": list(actions), "Resource": "*"}]})


def _iam_in(account_id):
    c = boto3.client("sts").assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/OrganizationAccountAccessRole",
        RoleSessionName="setup")["Credentials"]
    return boto3.client("iam", aws_access_key_id=c["AccessKeyId"],
                        aws_secret_access_key=c["SecretAccessKey"], aws_session_token=c["SessionToken"])


@pytest.fixture
def org():
    """Management account + `dev` (has a PassRole+Lambda escalation path) + `prod` (read-only)."""
    with mock_aws():
        client = boto3.client("organizations")
        client.create_organization(FeatureSet="ALL")
        ids = {n: client.create_account(AccountName=n, Email=f"{n}@example.test")["CreateAccountStatus"]["AccountId"]
               for n in ("dev", "prod")}
        for name, actions in (("dev", ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]),
                              ("prod", ["s3:GetObject"])):
            iam = _iam_in(ids[name])
            iam.create_role(RoleName="Worker", AssumeRolePolicyDocument=TRUST)
            iam.put_role_policy(RoleName="Worker", PolicyName="p", PolicyDocument=_policy(*actions))
        yield {"mgmt": boto3.client("sts").get_caller_identity()["Account"], **ids, "client": client}


def _run(*args):
    return CliRunner().invoke(main, ["scan-org", "--no-auto-scp", *args])


def _json(res):
    return json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])


def test_each_account_is_entered_and_scanned_separately(org):
    res = _run("-o", "json")
    assert res.exit_code == 0, res.output
    data = _json(res)
    assert data["management_account_id"] == org["mgmt"]
    assert {a["account_id"] for a in data["accounts"]} == {org["mgmt"], org["dev"], org["prod"]}
    by_acct = {a["account_id"]: a for a in data["accounts"]}
    assert by_acct[org["prod"]]["identities_with_findings"] == 0
    dev = by_acct[org["dev"]]
    found = [(r["arn"], f["pattern_id"]) for r in dev["results"] for f in r["findings"]]
    assert found == [(f"arn:aws:iam::{org['dev']}:role/Worker", "passrole_lambda")]
    # the identities come from the member account, not from the management account
    assert all(f":{org['dev']}:" in r["arn"] for r in dev["results"])


def test_member_role_arn_and_external_id_are_used(org, monkeypatch):
    seen = []
    real = awsauth._assume_kwargs
    monkeypatch.setattr(awsauth, "_assume_kwargs", lambda cfg: seen.append(cfg) or real(cfg))
    res = _run("--accounts", org["dev"], "--member-role", "AuditRole", "--external-id", "ext-1",
               "--role-session-name", "audit-run", "-o", "json")
    assert res.exit_code == 0, res.output
    cfgs = [c for c in seen if c.role_arn]
    assert cfgs and all(c.role_arn == f"arn:aws:iam::{org['dev']}:role/AuditRole" for c in cfgs)
    assert all(c.external_id == "ext-1" and c.session_name == "audit-run" for c in cfgs)


def test_account_selection_flags(org):
    only = _json(_run("--accounts", org["prod"], "-o", "json"))
    assert [a["account_id"] for a in only["accounts"]] == [org["prod"]]
    assert {s["account_id"] for s in only["skipped"]} == {org["mgmt"], org["dev"]}
    excl = _json(_run("--exclude-accounts", org["dev"], "--skip-management", "-o", "json"))
    assert [a["account_id"] for a in excl["accounts"]] == [org["prod"]]
    reasons = {s["account_id"]: s["reason"] for s in excl["skipped"]}
    assert "exclude" in reasons[org["dev"]] and "management" in reasons[org["mgmt"]]


@pytest.mark.parametrize("args", [["--accounts", "12345"], ["--accounts", "999999999999"],
                                  ["--member-role", "arn:aws:iam::1:role/x"], ["--member-role", "bad role!"]])
def test_bad_selection_is_a_usage_error(org, args):
    res = _run(*args)
    assert res.exit_code == 2 and "Error" in res.output


def test_not_an_organization_is_an_error_not_an_empty_scan():
    with mock_aws():
        res = _run("-o", "json")
    assert res.exit_code == 1 and "organization" in res.output.lower()


def test_failed_account_is_reported_and_never_looks_clean(org, monkeypatch):
    real = orgscan.scan_account

    def flaky(**kw):
        if awsauth.get_auth().role_arn and org["dev"] in awsauth.get_auth().role_arn:
            raise RuntimeError("AccessDenied: cannot assume role")
        return real(**kw)

    monkeypatch.setattr(orgscan, "scan_account", flaky)
    res = _run("-o", "json")
    assert res.exit_code == 1
    data = _json(res)
    assert [f["account_id"] for f in data["failures"]] == [org["dev"]]
    assert "cannot assume role" in data["failures"][0]["error"]
    assert {a["account_id"] for a in data["accounts"]} == {org["mgmt"], org["prod"]}
    assert data["scan_complete"] is False and data["summary"]["accounts_failed"] == 1
    assert _run("--allow-partial", "-o", "json").exit_code == 0      # explicit opt-in to partial results


def test_fail_on_beats_partial_failure_exit_code(org, monkeypatch, tmp_path):
    real = orgscan.scan_account

    def flaky(**kw):
        if awsauth.get_auth().role_arn and org["prod"] in awsauth.get_auth().role_arn:
            raise RuntimeError("boom")
        return real(**kw)

    monkeypatch.setattr(orgscan, "scan_account", flaky)
    res = _run("--fail-on", "CRITICAL", "-o", "json")       # dev's passrole_lambda is CRITICAL
    assert res.exit_code == 3


def test_auth_configuration_is_restored_afterwards(org):
    before = awsauth.get_auth()
    _run("-o", "json")
    assert awsauth.get_auth() == before


def test_scps_are_read_with_management_credentials_and_applied(org):
    client = org["client"]
    root = client.list_roots()["Roots"][0]["Id"]
    pol = client.create_policy(
        Name="no-lambda", Description="d", Type="SERVICE_CONTROL_POLICY",
        Content=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Deny", "Action": "lambda:*", "Resource": "*"}]}))["Policy"]["PolicySummary"]["Id"]
    client.attach_policy(PolicyId=pol, TargetId=root)
    res = CliRunner().invoke(main, ["scan-org", "--accounts", org["dev"], "-o", "json"])
    assert res.exit_code == 0, res.output
    dev = _json(res)["accounts"][0]
    finding = dev["results"][0]["findings"][0]
    assert finding["confidence"]["scp_evaluated"] is True and finding["confidence"]["score"] <= 0.05


def test_combined_output_files_cover_all_accounts(org, tmp_path):
    res = _run("-M", "sarif", "-M", "json-asff", "--output-directory", str(tmp_path),
               "--output-filename", "org", "-o", "json")
    assert res.exit_code == 0, res.output
    sarif = json.loads((tmp_path / "org.sarif").read_text())
    uris = [r["locations"][0]["physicalLocation"]["artifactLocation"]["uri"] for r in sarif["runs"][0]["results"]]
    assert uris and all(org["dev"] in u for u in uris)
    asff = json.loads((tmp_path / "org.asff.json").read_text())
    findings = asff["Findings"] if isinstance(asff, dict) else asff
    assert {f["AwsAccountId"] for f in findings} == {org["dev"]}


def test_select_accounts_skips_inactive_accounts_with_a_reason():
    accts = [OrgAccount("111111111111", "a"), OrgAccount("222222222222", "b", "SUSPENDED")]
    chosen, skipped = select_accounts(accts, "111111111111")
    assert [a.account_id for a in chosen] == ["111111111111"]
    assert skipped == [{"account_id": "222222222222", "name": "b", "reason": "account status is SUSPENDED"}]


def test_list_accounts_denied_raises_a_clear_error():
    with mock_aws(), pytest.raises(OrganizationAccessError, match="organization"):
        orgscan.list_org_accounts()
