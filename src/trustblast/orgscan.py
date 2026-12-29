"""
Multi-account scanning for an AWS Organization.

Run with credentials that can call Organizations (the management account or a delegated
administrator). The accounts are listed, each member account is entered by assuming a role in it
(default ``OrganizationAccountAccessRole``) and scanned with the normal account scan.

Accounts are scanned one after another; each scan is already parallel inside (`workers`), and the
assumed-role configuration is process-wide, so this keeps accounts from sharing credentials. An
account that cannot be entered or scanned is reported as failed and the rest carry on. A failed
account is never treated as a clean one.
"""

from __future__ import annotations

import logging
import re
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from botocore.exceptions import ClientError

from .analyzer import AccountScanResult, scan_account
from .awsauth import AuthConfig, make_session, set_auth

logger = logging.getLogger(__name__)

DEFAULT_MEMBER_ROLE = "OrganizationAccountAccessRole"
_ACCOUNT_ID = re.compile(r"^\d{12}$")
_ROLE_NAME = re.compile(r"^[\w+=,.@/-]{1,128}$")


class OrganizationAccessError(RuntimeError):
    """The caller cannot list the organization's accounts."""


@dataclass(frozen=True)
class OrgAccount:
    account_id: str
    name: str
    status: str = "ACTIVE"


@dataclass
class OrgScanResult:
    run_id: str
    management_account_id: str
    scan_started_at: str
    scan_completed_at: str
    accounts: list[AccountScanResult] = field(default_factory=list)
    failures: list[dict[str, str]] = field(default_factory=list)     # {account_id, name, error}
    skipped: list[dict[str, str]] = field(default_factory=list)      # {account_id, name, reason}

    @property
    def accounts_attempted(self) -> int:
        return len(self.accounts) + len(self.failures)

    @property
    def incomplete_accounts(self) -> list[str]:
        return [a.account_id for a in self.accounts if not a.scan_complete]

    def merged(self) -> AccountScanResult:
        """All identities of all scanned accounts as one result, for filters and output files."""
        results = sorted((r for a in self.accounts for r in a.results),
                         key=lambda r: (-r.blast_radius_score, -r.highest_confidence, r.arn))
        return AccountScanResult(
            run_id=self.run_id,
            account_id=f"org-{self.management_account_id}",
            scan_started_at=self.scan_started_at,
            scan_completed_at=self.scan_completed_at,
            total_identities_analyzed=sum(a.total_identities_analyzed for a in self.accounts),
            identities_with_findings=sum(1 for r in results if r.finding_count),
            results=results,
            incomplete_apis=[f"{a.account_id}: {api}" for a in self.accounts for api in a.incomplete_apis],
            scan_complete=not self.failures and not self.incomplete_accounts,
            pattern_file_version=self.accounts[0].pattern_file_version if self.accounts else "",
        )

    def to_dict(self) -> dict[str, Any]:
        merged = self.merged()
        return {
            "run_id": self.run_id,
            "management_account_id": self.management_account_id,
            "scan_started_at": self.scan_started_at,
            "scan_completed_at": self.scan_completed_at,
            "scan_complete": merged.scan_complete,
            "summary": {
                "accounts_scanned": len(self.accounts),
                "accounts_failed": len(self.failures),
                "accounts_skipped": len(self.skipped),
                "accounts_incomplete": len(self.incomplete_accounts),
                "identities_analyzed": merged.total_identities_analyzed,
                "identities_with_findings": merged.identities_with_findings,
            },
            "failures": self.failures,
            "skipped": self.skipped,
            "accounts": [a.to_dict() for a in self.accounts],
        }


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def list_org_accounts(profile: str | None = None, region: str = "us-east-1") -> tuple[str, str, list[OrgAccount]]:
    """(partition, management account id, every account in the organization, any status)."""
    session = make_session(profile, region)
    try:
        org = session.client("organizations", region_name=region)
        mgmt = org.describe_organization()["Organization"]["MasterAccountId"]
        accounts: list[OrgAccount] = []
        for page in org.get_paginator("list_accounts").paginate():
            for a in page.get("Accounts", []):
                accounts.append(OrgAccount(a["Id"], a.get("Name", ""), str(a.get("Status", "ACTIVE"))))
        arn = session.client("sts").get_caller_identity()["Arn"]
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        raise OrganizationAccessError(
            f"cannot list the organization's accounts ({code}); run with the management account or a "
            f"delegated administrator that may call organizations:DescribeOrganization and ListAccounts"
        ) from exc
    partition = arn.split(":")[1] if arn.startswith("arn:") else "aws"
    return partition, mgmt, sorted(accounts, key=lambda a: a.account_id)


def select_accounts(
    accounts: list[OrgAccount],
    management_id: str,
    include: tuple[str, ...] = (),
    exclude: tuple[str, ...] = (),
    include_management: bool = True,
) -> tuple[list[OrgAccount], list[dict[str, str]]]:
    """Apply --accounts / --exclude-accounts. Returns (to scan, skipped with the reason)."""
    for ident in (*include, *exclude):
        if not _ACCOUNT_ID.match(ident):
            raise ValueError(f"not a 12-digit account id: {ident!r}")
    known = {a.account_id for a in accounts}
    missing = [i for i in include if i not in known]
    if missing:
        raise ValueError(f"account(s) not in this organization: {', '.join(missing)}")
    chosen: list[OrgAccount] = []
    skipped: list[dict[str, str]] = []
    for a in accounts:
        reason = None
        if a.status != "ACTIVE":
            reason = f"account status is {a.status}"
        elif include and a.account_id not in include:
            reason = "not in --accounts"
        elif a.account_id in exclude:
            reason = "in --exclude-accounts"
        elif a.account_id == management_id and not include_management:
            reason = "management account skipped (--skip-management)"
        if reason:
            skipped.append({"account_id": a.account_id, "name": a.name, "reason": reason})
        else:
            chosen.append(a)
    return chosen, skipped


def scan_org(
    profile: str | None = None,
    region: str = "us-east-1",
    member_role: str = DEFAULT_MEMBER_ROLE,
    external_id: str | None = None,
    session_name: str = "trustblast",
    duration: int = 3600,
    accounts: tuple[str, ...] = (),
    exclude_accounts: tuple[str, ...] = (),
    include_management: bool = True,
    auto_collect_scps: bool = True,
    on_account: Callable[[int, int, str, str], None] | None = None,
    **scan_kwargs: Any,
) -> OrgScanResult:
    """Scan every selected account of the organization. `scan_kwargs` go to `scan_account`."""
    if not _ROLE_NAME.match(member_role) or member_role.startswith("arn:"):
        raise ValueError(f"--member-role must be a role name, not an ARN: {member_role!r}")
    started = _now()
    previous_auth = _current_auth()
    try:
        set_auth(AuthConfig())               # Organizations calls use the caller's own credentials
        partition, mgmt, everyone = list_org_accounts(profile, region)
        chosen, skipped = select_accounts(everyone, mgmt, accounts, exclude_accounts, include_management)
        result = OrgScanResult(str(uuid.uuid4()), mgmt, started, started, skipped=skipped)
        for i, acct in enumerate(chosen, start=1):
            if on_account:
                on_account(i, len(chosen), acct.account_id, acct.name)
            try:
                result.accounts.append(_scan_one(
                    acct, mgmt, partition, profile, region, member_role, external_id,
                    session_name, duration, auto_collect_scps, scan_kwargs))
            except Exception as exc:
                logger.warning("account %s failed: %s", acct.account_id, exc)
                result.failures.append({"account_id": acct.account_id, "name": acct.name,
                                        "error": _short(exc)})
    finally:
        set_auth(previous_auth)
    result.scan_completed_at = _now()
    return result


def _current_auth() -> AuthConfig:
    from .awsauth import get_auth
    return get_auth()


def _short(exc: Exception) -> str:
    if isinstance(exc, ClientError):
        err = exc.response["Error"]
        return f"{err.get('Code', 'ClientError')}: {err.get('Message', '')}"[:300]
    return f"{type(exc).__name__}: {exc}"[:300]


def _scan_one(
    acct: OrgAccount, mgmt: str, partition: str, profile: str | None, region: str, member_role: str,
    external_id: str | None, session_name: str, duration: int, auto_collect_scps: bool,
    scan_kwargs: dict[str, Any],
) -> AccountScanResult:
    scp_docs: list[dict[str, Any]] | None = None
    if auto_collect_scps and not scan_kwargs.get("scp_file"):
        # Needs Organizations access, so it happens before the member role is assumed.
        try:
            from .org_collector import collect_scps_for_account
            scp_docs, _notes = collect_scps_for_account(acct.account_id, profile=profile, region=region)
        except Exception as exc:
            logger.warning("SCP collection for %s failed: %s", acct.account_id, exc)
            scp_docs = None

    if acct.account_id == mgmt:
        set_auth(AuthConfig())
    else:
        set_auth(AuthConfig(
            role_arn=f"arn:{partition}:iam::{acct.account_id}:role/{member_role}",
            external_id=external_id, session_name=session_name, duration=duration))

    res = scan_account(profile=profile, region=region, auto_collect_scps=False,
                       scp_docs=scp_docs, **scan_kwargs)
    if not res.account_id:
        res.account_id = acct.account_id
    return res


__all__ = ["DEFAULT_MEMBER_ROLE", "OrgAccount", "OrgScanResult", "OrganizationAccessError",
           "list_org_accounts", "scan_org", "select_accounts"]
