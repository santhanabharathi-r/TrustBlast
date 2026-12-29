"""Role assumption, parallel account scans and YAML suppression rules."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta

import boto3
import pytest
import yaml
from botocore.credentials import RefreshableCredentials
from click.testing import CliRunner
from moto import mock_aws

from trustblast.analyzer import scan_account
from trustblast.awsauth import AuthConfig, make_session, set_auth
from trustblast.cli import main
from trustblast.suppressions import (
    SuppressionRulesError,
    _rules_cache,
    load_rules,
    set_rules_file,
)

ACCT = "123456789012"
TRUST = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ACCT}:root"}, "Action": "sts:AssumeRole"}]}
PASSROLE = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*",
    "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"]}]}
BOTH = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*",
    "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction",
               "ecs:RegisterTaskDefinition", "ecs:RunTask"]}]}
READONLY = {"Version": "2012-10-17", "Statement": [{
    "Effect": "Allow", "Resource": "*", "Action": ["s3:GetObject"]}]}


@pytest.fixture(autouse=True)
def _reset_globals():
    set_auth(AuthConfig())
    set_rules_file(None)
    _rules_cache.clear()
    yield
    set_auth(AuthConfig())
    set_rules_file(None)
    _rules_cache.clear()


@pytest.fixture
def iam():
    with mock_aws():
        yield boto3.client("iam")


def _role(iam, name, policy=PASSROLE):
    iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(TRUST))
    iam.put_role_policy(RoleName=name, PolicyName="p", PolicyDocument=json.dumps(policy))
    return f"arn:aws:iam::{ACCT}:role/{name}"


# ---- role assumption --------------------------------------------------------------------

def test_auth_validation():
    with pytest.raises(ValueError):
        AuthConfig(external_id="x").validate()                       # needs --role
    with pytest.raises(ValueError):
        AuthConfig(role_arn="not-an-arn").validate()
    with pytest.raises(ValueError):
        AuthConfig(role_arn=f"arn:aws:iam::{ACCT}:role/r", duration=60).validate()
    with pytest.raises(ValueError):
        AuthConfig(role_arn=f"arn:aws:iam::{ACCT}:role/r", mfa_serial="arn:aws:iam::1:mfa/x").validate()
    AuthConfig(role_arn=f"arn:aws:iam::{ACCT}:role/r").validate()    # ok


def test_make_session_assumes_role_with_refreshable_credentials(iam):
    arn = _role(iam, "Audit")
    s = make_session(None, "us-east-1", AuthConfig(role_arn=arn, session_name="t1"))
    who = s.client("sts").get_caller_identity()["Arn"]
    assert "assumed-role/Audit/t1" in who
    assert isinstance(s.get_credentials(), RefreshableCredentials)


def test_make_session_mfa_uses_static_credentials(iam):
    arn = _role(iam, "Audit")
    cfg = AuthConfig(role_arn=arn, mfa_serial=f"arn:aws:iam::{ACCT}:mfa/me", mfa_code="123456")
    s = make_session(None, "us-east-1", cfg)
    assert "assumed-role/Audit" in s.client("sts").get_caller_identity()["Arn"]
    assert not isinstance(s.get_credentials(), RefreshableCredentials)   # a code cannot be replayed


def test_make_session_without_role_is_plain(iam):
    s = make_session(None, "us-east-1", AuthConfig())
    assert "assumed-role" not in s.client("sts").get_caller_identity()["Arn"]


def test_cli_role_flag_is_applied_and_bad_role_rejected(iam):
    target = _role(iam, "Dev")
    audit = _role(iam, "Audit", READONLY)
    res = CliRunner().invoke(main, ["analyze", target, "--no-auto-scp", "--role", audit,
                                    "--role-session-name", "cli-test"])
    assert res.exit_code == 0 and "Assuming role" in res.output
    bad = CliRunner().invoke(main, ["analyze", target, "--role", "garbage"])
    assert bad.exit_code == 2 and "--role must be an IAM role ARN" in bad.output
    no_role = CliRunner().invoke(main, ["analyze", target, "--external-id", "x"])
    assert no_role.exit_code == 2


# ---- parallel scan ----------------------------------------------------------------------

def _populate(iam, roles=24, users=8):
    for i in range(roles):
        _role(iam, f"role-{i:02d}", PASSROLE if i % 3 == 0 else READONLY)
    for i in range(users):
        iam.create_user(UserName=f"user-{i:02d}")
        iam.put_user_policy(UserName=f"user-{i:02d}", PolicyName="p",
                            PolicyDocument=json.dumps(PASSROLE if i % 2 == 0 else READONLY))


def _normalised(result):
    d = result.to_dict()
    for k in ("run_id", "scan_started_at", "scan_completed_at"):
        d.pop(k)
    for r in d["results"]:
        for f in r["findings"]:
            f.pop("detected_at", None)
            for step in f["attack_path"]:
                step["policy_ref"]["evidence"].pop("retrieved_at", None)
    return json.dumps(d, sort_keys=True)


def _jitter(monkeypatch):
    """
    moto answers so quickly that threads finish in submission order, which would hide ordering
    bugs. Delay each identity by a pseudo-random amount so completion order is shuffled.
    """
    import random
    import time

    from trustblast import collector

    rng = random.Random(7)
    real_role, real_user = collector._collect_role, collector._collect_user

    def slow(real):
        def wrapper(*a, **kw):
            time.sleep(rng.random() * 0.02)
            return real(*a, **kw)
        return wrapper

    monkeypatch.setattr(collector, "_collect_role", slow(real_role))
    monkeypatch.setattr(collector, "_collect_user", slow(real_user))


def test_parallel_scan_matches_sequential_scan(iam, monkeypatch):
    _populate(iam)
    seq = _normalised(scan_account(auto_collect_scps=False, workers=1))
    _jitter(monkeypatch)
    for _ in range(3):                               # repeat: thread timing differs run to run
        par = _normalised(scan_account(auto_collect_scps=False, workers=8))
        assert par == seq


def test_parallel_graph_order_is_stable(iam, monkeypatch):
    from trustblast.collector import collect_account

    _populate(iam, roles=16, users=6)
    base, _ = collect_account(workers=1)
    _jitter(monkeypatch)
    par, _ = collect_account(workers=8)
    assert par.node_ids() == base.node_ids()
    assert [e.edge_id for n in base.node_ids() for e in base.get_edges_from(n)] == \
           [e.edge_id for n in par.node_ids() for e in par.get_edges_from(n)]


def test_progress_callback_reports_every_identity(iam):
    _populate(iam, roles=6, users=3)
    seen: list[tuple[int, int]] = []
    scan_account(auto_collect_scps=False, workers=4,
                 progress_callback=lambda done, total, name: seen.append((done, total)))
    assert len(seen) == 9 and {t for _, t in seen} == {9}
    assert sorted(d for d, _ in seen) == list(range(1, 10))


def test_scan_account_workers_flag_via_cli(iam):
    _populate(iam, roles=4, users=2)
    res = CliRunner().invoke(main, ["scan-account", "--no-auto-scp", "--workers", "3", "--output", "json"])
    assert res.exit_code == 0
    assert json.loads(res.output[res.output.index("{"): res.output.rindex("}") + 1])[
        "total_identities_analyzed"] >= 6


# ---- suppression rules ------------------------------------------------------------------

def _rules(tmp_path, entries):
    p = tmp_path / "trustblast-suppressions.yaml"
    p.write_text(yaml.safe_dump({"suppressions": entries}))
    return p


@pytest.mark.parametrize("entry, needle", [
    ({"identity": "x"}, "reason"),                              # reason required
    ({"reason": "because"}, "at least one of"),                 # no matcher would hide everything
    ({"reason": "r", "pattern": "p", "colour": "red"}, "unknown key"),
    ({"reason": "r", "pattern": "p", "expires": "soonish"}, "bad expires"),
])
def test_invalid_rules_are_rejected(tmp_path, entry, needle):
    with pytest.raises(SuppressionRulesError, match=needle):
        load_rules(_rules(tmp_path, [entry]))


def test_rule_matching_semantics(tmp_path):
    rules = load_rules(_rules(tmp_path, [
        {"id": "a", "identity": "Dev", "pattern": "passrole_*", "reason": "r"},
    ]))
    rule = rules[0]

    class F:
        finding_id = "x"
        pattern_id = "passrole_lambda"
        analyzed_arn = f"arn:aws:iam::{ACCT}:role/Dev"

    assert rule.matches(F)                                       # by name and pattern glob
    F.pattern_id = "attach_policy"
    assert not rule.matches(F)                                   # AND: pattern must match too
    F.pattern_id = "passrole_ec2"
    F.analyzed_arn = f"arn:aws:iam::{ACCT}:role/Other"
    assert not rule.matches(F)


def test_rule_expiry():
    from trustblast.suppressions import SuppressionRule
    today = datetime.now(UTC).date()          # rule dates are UTC
    assert SuppressionRule(reason="r", pattern="p", expires=today - timedelta(days=1)).is_expired()
    assert not SuppressionRule(reason="r", pattern="p", expires=today).is_expired()
    assert not SuppressionRule(reason="r", pattern="p").is_expired()


def _analyze(*args):
    res = CliRunner().invoke(main, ["analyze", f"arn:aws:iam::{ACCT}:role/Dev", "--no-auto-scp",
                                    "--output", "json", *args])
    body = res.output[res.output.index("{"): res.output.rindex("}") + 1] if "{" in res.output else "{}"
    return res, json.loads(body)


def test_cli_rules_suppress_matching_findings_only(iam, tmp_path):
    _role(iam, "Dev", BOTH)
    _, base = _analyze()
    assert any(f["pattern_id"] == "passrole_lambda" for f in base["findings"])
    p = _rules(tmp_path, [{"identity": "Dev", "pattern": "passrole_lambda", "reason": "accepted"}])
    res, out = _analyze("--suppressions-file", str(p))
    assert res.exit_code == 0
    ids = {f["pattern_id"] for f in out["findings"]}
    assert "passrole_lambda" not in ids and "passrole_ecs" in ids   # others untouched
    assert out["suppressed_findings_count"] >= 1


def test_expired_rule_no_longer_suppresses(iam, tmp_path):
    _role(iam, "Dev")
    yesterday = (datetime.now(UTC).date() - timedelta(days=1)).isoformat()
    p = _rules(tmp_path, [{"identity": "Dev", "pattern": "passrole_lambda", "reason": "old",
                           "expires": yesterday}])
    _, out = _analyze("--suppressions-file", str(p))
    assert any(f["pattern_id"] == "passrole_lambda" for f in out["findings"])


def test_invalid_rules_file_fails_the_run(iam, tmp_path):
    _role(iam, "Dev")
    p = tmp_path / "bad.yaml"
    p.write_text("suppressions:\n  - reason: no matcher here\n")
    res, _ = _analyze("--suppressions-file", str(p))
    assert res.exit_code == 2 and "at least one of" in res.output


def test_rules_file_auto_discovered_in_cwd(iam, tmp_path, monkeypatch):
    _role(iam, "Dev")
    _rules(tmp_path, [{"identity": "Dev", "pattern": "passrole_lambda", "reason": "accepted"}])
    monkeypatch.chdir(tmp_path)
    _, out = _analyze()
    assert all(f["pattern_id"] != "passrole_lambda" for f in out["findings"])


def test_suppress_list_shows_rules(tmp_path, monkeypatch):
    _rules(tmp_path, [{"id": "sso", "identity": "AWSReservedSSO_*", "reason": "managed by SSO",
                       "owner": "secops"}])
    monkeypatch.chdir(tmp_path)
    res = CliRunner().invoke(main, ["suppress", "list"])
    assert res.exit_code == 0 and "sso" in res.output and "managed by SSO" in res.output
