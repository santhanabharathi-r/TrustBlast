"""
Load IAM-Vulnerable's Terraform into a plain-data "world" and materialise it in moto.

Reads a LOCAL CLONE of https://github.com/BishopFox/iam-vulnerable (MIT licensed) at run time.
Nothing from that repository is copied into this one.
"""

from __future__ import annotations

import json
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .tfparse import Block, Ref, parse_hcl

SCENARIO_DIRS = (
    "modules/free-resources/privesc-paths",
    "modules/free-resources/tool-testing",
)
FOOTHOLD_USER = "benchmark-foothold"


@dataclass
class World:
    account_id: str
    policies: dict[str, dict[str, Any]] = field(default_factory=dict)   # name -> {"doc", "tf"}
    roles: dict[str, dict[str, Any]] = field(default_factory=dict)      # name -> {"trust", "tf"}
    users: dict[str, dict[str, Any]] = field(default_factory=dict)
    groups: dict[str, dict[str, Any]] = field(default_factory=dict)
    role_attachments: list[tuple[str, str]] = field(default_factory=list)   # (role, policy_arn)
    user_attachments: list[tuple[str, str]] = field(default_factory=list)
    group_attachments: list[tuple[str, str]] = field(default_factory=list)
    memberships: list[tuple[str, str]] = field(default_factory=list)        # (user, group)
    source_files: dict[str, str] = field(default_factory=dict)              # principal -> tf file
    commit: str = ""
    warnings: list[str] = field(default_factory=list)   # e.g. AWS-managed policies moto lacks

    def role_arn(self, name: str) -> str:
        return f"arn:aws:iam::{self.account_id}:role/{name}"

    def user_arn(self, name: str) -> str:
        return f"arn:aws:iam::{self.account_id}:user/{name}"


def _git_commit(repo: Path) -> str:
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo), "rev-parse", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:  # noqa: BLE001
        return "unknown"


def _statement_from_block(stmt: Block, resolve: Any) -> dict[str, Any]:
    a = stmt.attrs
    out: dict[str, Any] = {"Effect": a.get("effect", "Allow")}
    for hcl_key, iam_key in (
        ("actions", "Action"), ("not_actions", "NotAction"),
        ("resources", "Resource"), ("not_resources", "NotResource"),
    ):
        if hcl_key in a:
            out[iam_key] = resolve(a[hcl_key])
    for blk in stmt.blocks:
        if blk.kind == "condition":
            cond = out.setdefault("Condition", {})
            cond.setdefault(blk.attrs["test"], {})[blk.attrs["variable"]] = resolve(
                blk.attrs["values"]
            )
    return out


def load_world(repo: Path, account_id: str = "123456789012") -> World:
    world = World(account_id=account_id, commit=_git_commit(repo))
    blocks: list[tuple[Block, str]] = []
    for rel in SCENARIO_DIRS:
        for tf in sorted((repo / rel).glob("*.tf")):
            if tf.name == "variables.tf":
                continue
            for blk in parse_hcl(tf.read_text()):
                blocks.append((blk, tf.name))

    # tf resource name -> real IAM name, by type
    names: dict[str, dict[str, str]] = {"aws_iam_role": {}, "aws_iam_user": {}, "aws_iam_group": {},
                                        "aws_iam_policy": {}}
    for blk, _ in blocks:
        if blk.kind == "resource" and blk.labels[0] in names:
            names[blk.labels[0]][blk.labels[1]] = blk.attrs.get("name", blk.labels[1])

    docs: dict[str, dict[str, Any]] = {}      # policy_document data blocks by tf name

    def ref_value(path: str) -> str:
        parts = path.split(".")
        if path == "var.aws_assume_role_arn":
            return world.user_arn(FOOTHOLD_USER)
        if path == "var.aws_root_user":
            return f"arn:aws:iam::{account_id}:root"
        if parts[0] == "data" and parts[1] == "aws_iam_policy_document":
            return json.dumps(docs[parts[2]])
        if parts[0] == "data" and parts[1] == "aws_iam_policy":
            return f"arn:aws:iam::aws:policy/{_data_policy_name(blocks, parts[2])}"
        rtype, rname, attr = parts[0], parts[1], parts[2] if len(parts) > 2 else ""
        if rtype in names and rname in names[rtype]:
            real = names[rtype][rname]
            if attr == "name":
                return real
            if attr == "arn":
                if rtype == "aws_iam_policy":
                    return f"arn:aws:iam::{account_id}:policy/{real}"
                kind = {"aws_iam_role": "role", "aws_iam_user": "user",
                        "aws_iam_group": "group"}[rtype]
                return f"arn:aws:iam::{account_id}:{kind}/{real}"
        raise KeyError(f"unresolvable reference {path!r}")

    def resolve(v: Any) -> Any:
        if isinstance(v, Ref):
            return ref_value(v.path)
        if isinstance(v, list):
            return [resolve(x) for x in v]
        if isinstance(v, dict):
            return {k: resolve(x) for k, x in v.items()}
        return v

    # policy documents first (other blocks reference them)
    for blk, _ in blocks:
        if blk.kind == "data" and blk.labels[0] == "aws_iam_policy_document":
            docs[blk.labels[1]] = {
                "Version": "2012-10-17",
                "Statement": [_statement_from_block(s, resolve)
                              for s in blk.blocks if s.kind == "statement"],
            }

    for blk, fname in blocks:
        if blk.kind != "resource":
            continue
        rtype, tfname = blk.labels
        a = blk.attrs
        if rtype == "aws_iam_policy":
            doc = resolve(a["policy"])
            world.policies[a["name"]] = {
                "doc": json.loads(doc) if isinstance(doc, str) else doc, "tf": fname,
            }
        elif rtype == "aws_iam_role":
            trust = resolve(a["assume_role_policy"])
            world.roles[a["name"]] = {
                "trust": json.loads(trust) if isinstance(trust, str) else trust, "tf": fname,
            }
            world.source_files[a["name"]] = fname
        elif rtype == "aws_iam_user":
            world.users[a["name"]] = {"tf": fname}
            world.source_files[a["name"]] = fname
        elif rtype == "aws_iam_group":
            world.groups[a["name"]] = {"tf": fname}
        elif rtype == "aws_iam_role_policy_attachment":
            world.role_attachments.append((resolve(a["role"]), resolve(a["policy_arn"])))
        elif rtype == "aws_iam_user_policy_attachment":
            world.user_attachments.append((resolve(a["user"]), resolve(a["policy_arn"])))
        elif rtype == "aws_iam_group_policy_attachment":
            world.group_attachments.append((resolve(a["group"]), resolve(a["policy_arn"])))
        elif rtype == "aws_iam_group_membership":
            group = resolve(a["group"])
            for u in resolve(a["users"]):
                world.memberships.append((u, group))
    return world


def _data_policy_name(blocks: list[tuple[Block, str]], tfname: str) -> str:
    for blk, _ in blocks:
        if blk.kind == "data" and blk.labels[:2] == ["aws_iam_policy", tfname]:
            return str(blk.attrs.get("name", tfname))
    raise KeyError(tfname)


def materialise(world: World, iam: Any) -> None:
    """Create the world in a (moto-mocked) account through the boto3 IAM client."""
    iam.create_user(UserName=FOOTHOLD_USER)
    policy_arns: dict[str, str] = {}
    for name, p in world.policies.items():
        resp = iam.create_policy(PolicyName=name, PolicyDocument=json.dumps(p["doc"]))
        policy_arns[name] = resp["Policy"]["Arn"]
    for name, r in world.roles.items():
        iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(r["trust"]))
    for name in world.users:
        iam.create_user(UserName=name)
        iam.create_access_key(UserName=name)
    for name in world.groups:
        iam.create_group(GroupName=name)
    def attach(fn: Any, arn: str, **who: str) -> None:
        try:
            fn(PolicyArn=arn, **who)
        except iam.exceptions.NoSuchEntityException:
            if not arn.startswith("arn:aws:iam::aws:policy/"):
                raise
            # moto bundles only a subset of AWS-managed policies; record, don't hide.
            world.warnings.append(f"skipped unavailable AWS-managed policy {arn} for {who}")

    for role, arn in world.role_attachments:
        attach(iam.attach_role_policy, arn, RoleName=role)
    for user, arn in world.user_attachments:
        attach(iam.attach_user_policy, arn, UserName=user)
    for group, arn in world.group_attachments:
        attach(iam.attach_group_policy, arn, GroupName=group)
    for user, group in world.memberships:
        iam.add_user_to_group(GroupName=group, UserName=user)
