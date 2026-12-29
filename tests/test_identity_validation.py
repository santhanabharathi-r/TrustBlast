"""Regressions for bugs found in an end-to-end audit of the CLI."""

from __future__ import annotations

import json

import boto3
import pytest
from click.testing import CliRunner
from moto import mock_aws

from trustblast.analyzer import analyze, analyze_graph
from trustblast.cli import main
from trustblast.collector import (
    IdentityNotFoundError,
    InvalidIdentityArnError,
    normalize_identity_arn,
)
from trustblast.graph import IdentityGraph

ACCT = "123456789012"
TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}
PASSROLE = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*",
    "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]}]}
READ = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*", "Action": ["s3:GetObject"]}]}
DENY_LAMBDA_SCP = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Deny", "Action": ["lambda:*"], "Resource": "*"}]}
ROLE = f"arn:aws:iam::{ACCT}:role/Dev"


@pytest.fixture
def account():
    with mock_aws():
        iam = boto3.client("iam")
        for name, doc in (("Dev", PASSROLE), ("Reader", READ)):
            iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(TRUST))
            iam.put_role_policy(RoleName=name, PolicyName="p", PolicyDocument=json.dumps(doc))
        iam.create_user(UserName="bob")
        yield


def _json(res):
    return json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])


# ---- ARN validation -------------------------------------------------------------------

@pytest.mark.parametrize("arn", [
    "", "   ", "not-an-arn", f"arn:aws:iam::{ACCT}:group/Admins", f"arn:aws:iam::{ACCT}:root",
    "arn:aws:s3:::bucket", "arn:aws:iam::12345:role/Short", f"arn:aws:iam::{ACCT}:role/",
    f"arn:aws:iam::{ACCT}:policy/P", f"arn:aws:lambda:us-east-1:{ACCT}:function:f",
])
def test_non_identity_arns_are_rejected(arn):
    with pytest.raises(InvalidIdentityArnError, match="not an IAM role or user ARN"):
        normalize_identity_arn(arn)


@pytest.mark.parametrize("arn, expected", [
    (ROLE, ROLE),
    (f"arn:aws:iam::{ACCT}:user/bob", f"arn:aws:iam::{ACCT}:user/bob"),
    (f"arn:aws:iam::{ACCT}:role/aws-reserved/sso.amazonaws.com/R", f"arn:aws:iam::{ACCT}:role/aws-reserved/sso.amazonaws.com/R"),
    (f"arn:aws:sts::{ACCT}:assumed-role/Dev/session-1", ROLE),
    (f"  {ROLE}  ", ROLE),
    (f"arn:aws-cn:sts::{ACCT}:assumed-role/Dev/s", f"arn:aws-cn:iam::{ACCT}:role/Dev"),   # partition kept
    (f"arn:aws-us-gov:iam::{ACCT}:user/bob", f"arn:aws-us-gov:iam::{ACCT}:user/bob"),
])
def test_valid_identity_arns_are_normalized(arn, expected):
    assert normalize_identity_arn(arn) == expected


def test_cli_rejects_bad_arn_with_usage_exit_code_and_no_aws_call():
    res = CliRunner().invoke(main, ["analyze", "not-an-arn", "--no-auto-scp"])
    assert res.exit_code == 2 and "not an IAM role or user ARN" in res.output
    assert "No escalation paths" not in res.output          # no false "all clear"


def test_cli_nonexistent_identity_fails_instead_of_reporting_all_clear(account):
    res = CliRunner().invoke(main, ["analyze", f"arn:aws:iam::{ACCT}:role/Nope", "--no-auto-scp"])
    assert res.exit_code == 1 and "does not exist" in res.output
    assert "No escalation paths" not in res.output and "MINIMAL" not in res.output
    res = CliRunner().invoke(main, ["analyze", f"arn:aws:iam::{ACCT}:user/ghost", "--no-auto-scp"])
    assert res.exit_code == 1 and "does not exist" in res.output


def test_existing_identity_without_findings_is_still_a_clean_exit_zero(account):
    res = CliRunner().invoke(main, ["analyze", f"arn:aws:iam::{ACCT}:role/Reader", "--no-auto-scp"])
    assert res.exit_code == 0 and "No escalation paths found" in res.output


def test_fail_on_gate_cannot_pass_on_a_typo(account):
    res = CliRunner().invoke(main, ["analyze", f"arn:aws:iam::{ACCT}:role/Dve", "--no-auto-scp",
                                    "--fail-on", "high"])
    assert res.exit_code != 0                                # a gate on a typo must not pass green


def test_assumed_role_arn_is_analyzed_as_its_role(account):
    fs = analyze(f"arn:aws:sts::{ACCT}:assumed-role/Dev/sess", auto_collect_scps=False)
    assert fs.analyzed_arn == ROLE
    assert any(f.pattern_id == "passrole_lambda" for f in fs.findings)


def test_library_calls_validate_too(account):
    with pytest.raises(InvalidIdentityArnError):
        analyze("garbage", auto_collect_scps=False)
    with pytest.raises(IdentityNotFoundError):
        analyze(f"arn:aws:iam::{ACCT}:role/Nope", auto_collect_scps=False)


def test_replay_of_identity_missing_from_snapshot_fails(account, tmp_path):
    snap = tmp_path / "s.snap"
    r = CliRunner().invoke(main, ["analyze", ROLE, "--no-auto-scp", "--save-snapshot", str(snap)])
    assert r.exit_code == 0
    ok = CliRunner().invoke(main, ["analyze", ROLE, "--from-snapshot", str(snap)])
    assert ok.exit_code == 0 and "passrole_lambda" in ok.output
    miss = CliRunner().invoke(main, ["analyze", f"arn:aws:iam::{ACCT}:role/Other",
                                     "--from-snapshot", str(snap)])
    assert miss.exit_code == 1 and "not in this graph/snapshot" in miss.output
    bad = CliRunner().invoke(main, ["analyze", "junk", "--from-snapshot", str(snap)])
    assert bad.exit_code == 2


def test_analyze_graph_requires_the_identity_in_the_graph():
    with pytest.raises(IdentityNotFoundError):
        analyze_graph(ROLE, IdentityGraph())


# ---- --save-snapshot must not change the analysis ---------------------------------------

def _finding_ids(res):
    return sorted((f["pattern_id"], round(f["confidence"]["score"], 3)) for f in _json(res)["findings"])


def test_save_snapshot_does_not_drop_scp_file(account, tmp_path):
    scp = tmp_path / "scp.json"
    scp.write_text(json.dumps(DENY_LAMBDA_SCP))
    base = ["analyze", ROLE, "--no-auto-scp", "--scp-file", str(scp), "-o", "json"]
    plain = CliRunner().invoke(main, base)
    with_snap = CliRunner().invoke(main, [*base, "--save-snapshot", str(tmp_path / "x.snap")])
    unconstrained = CliRunner().invoke(main, ["analyze", ROLE, "--no-auto-scp", "-o", "json"])
    assert plain.exit_code == with_snap.exit_code == 0
    assert _finding_ids(plain) == _finding_ids(with_snap)
    assert _finding_ids(plain) != _finding_ids(unconstrained)      # the SCP really changes the result


def test_replay_applies_scp_file(account, tmp_path):
    scp = tmp_path / "scp.json"
    scp.write_text(json.dumps(DENY_LAMBDA_SCP))
    snap = tmp_path / "s.snap"
    CliRunner().invoke(main, ["analyze", ROLE, "--no-auto-scp", "--save-snapshot", str(snap)])
    plain = CliRunner().invoke(main, ["analyze", ROLE, "--from-snapshot", str(snap), "-o", "json"])
    scoped = CliRunner().invoke(main, ["analyze", ROLE, "--from-snapshot", str(snap), "-o", "json",
                                       "--scp-file", str(scp)])
    assert _finding_ids(plain) != _finding_ids(scoped)


# ---- SCP must consider every permission a pattern needs ----------------------------------

def _scp_file(tmp_path, actions):
    f = tmp_path / "scp.json"
    f.write_text(json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Action": actions, "Resource": "*"}]}))
    return str(f)


def test_scp_denying_a_required_non_path_action_blocks_the_finding(account, tmp_path):
    # passrole_lambda's path edge is iam:PassRole; lambda:CreateFunction is a second requirement.
    fs = analyze(ROLE, auto_collect_scps=False, scp_file=_scp_file(tmp_path, ["lambda:CreateFunction"]))
    f = fs.findings[0]
    assert f.confidence.scp_evaluated and f.confidence.score <= 0.05
    assert "lambda:CreateFunction" in f.confidence.rationale


def test_scp_denying_unrelated_actions_changes_nothing(account, tmp_path):
    base = analyze(ROLE, auto_collect_scps=False).findings[0]
    scoped = analyze(ROLE, auto_collect_scps=False, scp_file=_scp_file(tmp_path, ["s3:*", "ec2:*"])).findings[0]
    assert scoped.confidence.score == base.confidence.score


def test_scp_wildcard_pattern_requirements_are_not_over_claimed():
    from trustblast.scp import _actions_to_check

    class Step:
        action = "iam:PassRole"

    class F:
        pattern_id = "passrole_lambda"
        attack_path = [Step()]

    acts = _actions_to_check(F())
    assert acts[0] == "iam:PassRole" and "lambda:CreateFunction" in acts
    assert all("*" not in a for a in acts)


def test_scp_that_does_not_block_marks_the_scp_layer_as_checked(account, tmp_path):
    """An SCP was evaluated and allows the path: the finding must stop saying "SCP not evaluated"."""
    from trustblast.domain import PolicyType

    base = analyze(ROLE, auto_collect_scps=False).findings[0]
    assert base.confidence.scp_evaluated is False
    assert PolicyType.SCP in base.confidence.unevaluated_policy_layers

    scoped = analyze(ROLE, auto_collect_scps=False, scp_file=_scp_file(tmp_path, ["s3:*"])).findings[0]
    assert scoped.confidence.scp_evaluated is True
    assert PolicyType.SCP not in scoped.confidence.unevaluated_policy_layers
    assert scoped.confidence.score == base.confidence.score        # nothing blocked: score unchanged
