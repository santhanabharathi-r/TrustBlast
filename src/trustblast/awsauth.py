"""
AWS session creation with optional role assumption.

Every collector builds its boto3 session through `make_session`, so `--role`, `--external-id`,
`--mfa-serial` and friends apply uniformly (IAM, Organizations, resource policies, ...). The CLI
sets the process-wide config once with `set_auth`.

Without MFA the assumed-role credentials refresh themselves before expiry, so a long scan does not
die when the first session ends. With MFA they cannot refresh (a new one-time code is needed), so a
scan must finish inside `--session-duration`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import boto3
from botocore.credentials import RefreshableCredentials
from botocore.session import get_session as _botocore_session

DEFAULT_SESSION_NAME = "trustblast"
DEFAULT_DURATION = 3600


@dataclass(frozen=True)
class AuthConfig:
    role_arn: str | None = None
    external_id: str | None = None
    session_name: str = DEFAULT_SESSION_NAME
    duration: int = DEFAULT_DURATION
    mfa_serial: str | None = None
    mfa_code: str | None = None

    def validate(self) -> None:
        if not self.role_arn:
            if self.external_id or self.mfa_serial:
                raise ValueError("--external-id and --mfa-serial require --role")
            return
        if not self.role_arn.startswith("arn:") or ":role/" not in self.role_arn:
            raise ValueError(f"--role must be an IAM role ARN, got {self.role_arn!r}")
        if not 900 <= self.duration <= 43200:
            raise ValueError("--session-duration must be between 900 and 43200 seconds")
        if self.mfa_serial and not self.mfa_code:
            raise ValueError("--mfa-serial needs a one-time code (--mfa-code or a prompt)")


_auth = AuthConfig()


def set_auth(cfg: AuthConfig) -> None:
    cfg.validate()
    global _auth
    _auth = cfg


def get_auth() -> AuthConfig:
    return _auth


def _assume_kwargs(cfg: AuthConfig) -> dict[str, Any]:
    kw: dict[str, Any] = {
        "RoleArn": cfg.role_arn,
        "RoleSessionName": cfg.session_name,
        "DurationSeconds": cfg.duration,
    }
    if cfg.external_id:
        kw["ExternalId"] = cfg.external_id
    if cfg.mfa_serial:
        kw["SerialNumber"] = cfg.mfa_serial
        kw["TokenCode"] = cfg.mfa_code
    return kw


def _creds_dict(resp: dict[str, Any]) -> dict[str, Any]:
    c = resp["Credentials"]
    return {
        "access_key": c["AccessKeyId"],
        "secret_key": c["SecretAccessKey"],
        "token": c["SessionToken"],
        "expiry_time": c["Expiration"].astimezone(UTC).isoformat()
        if isinstance(c["Expiration"], datetime) else c["Expiration"],
    }


def make_session(
    profile: str | None = None, region: str | None = None, cfg: AuthConfig | None = None
) -> boto3.Session:
    """boto3 Session for `profile`, assuming `--role` on top of it when configured."""
    cfg = cfg or _auth
    base = boto3.Session(profile_name=profile, region_name=region)
    if not cfg.role_arn:
        return base

    sts = base.client("sts")

    def fetch() -> dict[str, Any]:
        return _creds_dict(dict(sts.assume_role(**_assume_kwargs(cfg))))

    first = fetch()
    if cfg.mfa_serial:
        # A used one-time code cannot be replayed: static credentials, no refresh.
        creds: Any = None
        bs = _botocore_session()
        bs.set_credentials(first["access_key"], first["secret_key"], first["token"])
    else:
        creds = RefreshableCredentials.create_from_metadata(
            metadata=first, refresh_using=fetch, method="trustblast-assume-role"
        )
        bs = _botocore_session()
        bs._credentials = creds  # type: ignore[attr-defined]  # no public setter for refreshable creds
    if region:
        bs.set_config_variable("region", region)
    return boto3.Session(botocore_session=bs, region_name=region)
