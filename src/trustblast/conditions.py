"""
IAM policy-condition evaluation (three-valued).

trustblast does not know the attacker's runtime context (source IP, MFA, time...), so a
condition cannot always be decided. Every evaluation therefore returns one of:

    TRUE     the condition is satisfied
    FALSE    the condition cannot be satisfied
    UNKNOWN  depends on runtime context we do not have

Condition keys fall into four groups:

    IDENTITY  derivable from the analysed principal (aws:PrincipalArn, aws:PrincipalAccount,
              aws:PrincipalType, aws:username) -> decided exactly.
    FREE      chosen by whoever makes the request (aws:RequestedRegion, aws:SecureTransport,
              aws:RequestTag/*, aws:TagKeys, iam:PassedToService). The attacker picks the most
              favourable value, so an Allow is satisfiable and a Deny is avoidable.
    PROVIDED  supplied by the user as an assumed attacker context (`--context KEY=VALUE`).
    UNKNOWN   everything else (aws:SourceIp, aws:MultiFactorAuthPresent, aws:CurrentTime, ...).

Semantics follow AWS policy evaluation: operators AND together, keys AND together, the values
of one key OR together (negated operators: none may match), a missing key fails positive
operators and passes negated ones, `IfExists` passes on a missing key, `ForAnyValue` /
`ForAllValues` apply set semantics, `Null` tests presence, `${policy-variables}` are resolved
from the context or the result is UNKNOWN.

This module is deliberately conservative: anything it cannot model is UNKNOWN, never FALSE,
so a real escalation path is not hidden by an evaluator limitation.
"""

from __future__ import annotations

import ipaddress
import logging
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from itertools import product
from typing import Any

logger = logging.getLogger(__name__)


class Tri(StrEnum):
    TRUE = "TRUE"
    FALSE = "FALSE"
    UNKNOWN = "UNKNOWN"


def tri_and(values: Iterable[Tri]) -> Tri:
    vals = list(values)
    if any(v is Tri.FALSE for v in vals):
        return Tri.FALSE
    if any(v is Tri.UNKNOWN for v in vals):
        return Tri.UNKNOWN
    return Tri.TRUE


def tri_or(values: Iterable[Tri]) -> Tri:
    vals = list(values)
    if any(v is Tri.TRUE for v in vals):
        return Tri.TRUE
    if any(v is Tri.UNKNOWN for v in vals):
        return Tri.UNKNOWN
    return Tri.FALSE


# ---------------------------------------------------------------------------
# Context
# ---------------------------------------------------------------------------

FREE_KEYS = frozenset({
    "aws:requestedregion",
    "aws:securetransport",
    "aws:tagkeys",
    "iam:passedtoservice",
})
FREE_PREFIXES = ("aws:requesttag/",)

_OTHER = "__trustblast_other__"   # a value that matches nothing in the policy
_ABSENT = None                    # assignment sentinel: key not present
_MAX_ASSIGNMENTS = 512


class KeyKind(StrEnum):
    PRESENT = "present"
    ABSENT = "absent"
    UNKNOWN = "unknown"


@dataclass(frozen=True)
class KeyState:
    kind: KeyKind
    values: tuple[str, ...] = ()


_UNKNOWN_STATE = KeyState(KeyKind.UNKNOWN)
_ABSENT_STATE = KeyState(KeyKind.ABSENT)


@dataclass
class EvalContext:
    """
    Known request/principal context. Keys are stored lower-cased.
    A value of None means "known to be absent"; a missing key means "unknown".
    `choices` lists the few values the attacker can pick between for a key (None = absent);
    the evaluator tries each and takes the one most favourable to the attacker.
    """
    values: dict[str, list[str] | None] = field(default_factory=dict)
    choices: dict[str, list[str | None]] = field(default_factory=dict)

    @staticmethod
    def is_free(key: str) -> bool:
        k = key.lower()
        return k in FREE_KEYS or k.startswith(FREE_PREFIXES)

    def set(self, key: str, value: Any) -> None:
        k = key.lower()
        if value is None:
            self.values[k] = None
        elif isinstance(value, (list, tuple, set)):
            self.values[k] = [str(v) for v in value]
        else:
            self.values[k] = [str(value)]

    def state(self, key: str) -> KeyState:
        k = key.lower()
        if k in self.values:
            v = self.values[k]
            return _ABSENT_STATE if v is None else KeyState(KeyKind.PRESENT, tuple(v))
        return _UNKNOWN_STATE

    def merged(self, other: EvalContext | None) -> EvalContext:
        """New context with `other` taking precedence."""
        out = EvalContext(dict(self.values), {k: list(v) for k, v in self.choices.items()})
        if other is not None:
            out.values.update(other.values)
            out.choices.update(other.choices)
        return out

    def describe(self) -> dict[str, Any]:
        return {k: ("<absent>" if v is None else v) for k, v in sorted(self.values.items())}


ABSENT_TOKEN = "<absent>"


def parse_context_args(items: Iterable[str]) -> EvalContext:
    """Parse repeated `KEY=VALUE` CLI args. Repeating a key adds values; `KEY=<absent>` = absent."""
    ctx = EvalContext()
    for item in items:
        if "=" not in item:
            raise ValueError(f"Invalid --context {item!r}: expected KEY=VALUE")
        key, _, value = item.partition("=")
        key = key.strip()
        if not key:
            raise ValueError(f"Invalid --context {item!r}: empty key")
        lk = key.lower()
        if value == ABSENT_TOKEN:
            ctx.values[lk] = None
        else:
            ctx.values.setdefault(lk, [])
            if ctx.values[lk] is None:
                ctx.values[lk] = []
            ctx.values[lk].append(value)  # type: ignore[union-attr]
    return ctx


def _utc_now() -> datetime:
    return datetime.now(UTC)


_clock: Callable[[], datetime] = _utc_now


def set_clock(fn: Callable[[], datetime] | None) -> None:
    """Override the clock used for request-time keys (tests, reproducible runs)."""
    global _clock
    _clock = fn or _utc_now


def _iso(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def context_for_identity(
    arn: str,
    node_type: str = "",
    account_id: str = "",
    extra: EvalContext | None = None,
    now: datetime | None = None,
) -> EvalContext:
    """
    Context derivable from the analysed principal itself, overlaid with user-supplied `extra`.
    node_type is the NodeType value ("user"/"role"/...); anything else adds no type info.

    Request-time keys assume the attack happens NOW (`now`, default: the clock):
      aws:CurrentTime / aws:EpochTime  are the current time.
      aws:TokenIssueTime               is now for temporary credentials (always the case for a
                                       role; a user can obtain them via sts:GetSessionToken), and
                                       absent for a user's long-term access key.
    Results involving time therefore change as expiry dates pass; pin a time with
    `--context aws:CurrentTime=...` for a reproducible run.
    """
    ctx = EvalContext()
    now_dt = now or _clock()
    ctx.set("aws:CurrentTime", _iso(now_dt))
    ctx.set("aws:EpochTime", str(int(now_dt.timestamp())))
    if (node_type or "").lower() == "role":
        ctx.set("aws:TokenIssueTime", _iso(now_dt))
    else:
        ctx.choices["aws:tokenissuetime"] = [_iso(now_dt), None]
    if arn:
        ctx.set("aws:PrincipalArn", arn)
        if not account_id and arn.count(":") >= 4:
            account_id = arn.split(":")[4]
        resource = arn.split(":", 5)[5] if arn.count(":") >= 5 else ""
        name = resource.rsplit("/", 1)[-1] if "/" in resource else ""
        nt = (node_type or "").lower()
        if nt == "user":
            ctx.set("aws:PrincipalType", "User")
            if name:
                ctx.set("aws:username", name)
        elif nt == "role":
            ctx.set("aws:PrincipalType", "AssumedRole")
            ctx.set("aws:username", None)
    if account_id:
        ctx.set("aws:PrincipalAccount", account_id)
    return ctx.merged(extra)


_default_context: EvalContext = EvalContext()


def set_default_context(ctx: EvalContext | None) -> None:
    """Set the process-wide assumed attacker context (used by the CLI `--context` option)."""
    global _default_context
    _default_context = ctx or EvalContext()


def get_default_context() -> EvalContext:
    return _default_context


# ---------------------------------------------------------------------------
# Operators
# ---------------------------------------------------------------------------

_NEGATED = {
    "stringnotequals", "stringnotequalsignorecase", "stringnotlike",
    "numericnotequals", "datenotequals", "notipaddress",
    "arnnotequals", "arnnotlike",
}
_POSITIVE_FOR_NEGATED = {
    "stringnotequals": "stringequals",
    "stringnotequalsignorecase": "stringequalsignorecase",
    "stringnotlike": "stringlike",
    "numericnotequals": "numericequals",
    "datenotequals": "dateequals",
    "notipaddress": "ipaddress",
    "arnnotequals": "arnequals",
    "arnnotlike": "arnlike",
}


class _UndecidableError(Exception):
    """A value could not be parsed/compared; the whole condition becomes UNKNOWN."""


def _glob_match(value: str, pattern: str, ignore_case: bool = False) -> bool:
    if ignore_case:
        value, pattern = value.lower(), pattern.lower()
    regex = "".join(
        ".*" if ch == "*" else "." if ch == "?" else re.escape(ch) for ch in pattern
    )
    return re.fullmatch(regex, value, flags=re.DOTALL) is not None


def _to_number(s: str) -> float:
    try:
        return float(s)
    except ValueError as e:
        raise _UndecidableError(f"not numeric: {s!r}") from e


def _to_datetime(s: str) -> datetime:
    s = s.strip()
    try:
        return datetime.fromtimestamp(float(s), tz=UTC)
    except ValueError:
        pass
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError as e:
        raise _UndecidableError(f"not a date: {s!r}") from e
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


def _ip_match(ctx_value: str, policy_value: str) -> bool:
    try:
        addr = ipaddress.ip_address(ctx_value.strip())
    except ValueError:
        try:
            net_c = ipaddress.ip_network(ctx_value.strip(), strict=False)
        except ValueError as e:
            raise _UndecidableError(f"not an IP: {ctx_value!r}") from e
        try:
            net_p = ipaddress.ip_network(policy_value.strip(), strict=False)
        except ValueError as e:
            raise _UndecidableError(f"not a CIDR: {policy_value!r}") from e
        return net_c.version == net_p.version and net_c.subnet_of(net_p)  # type: ignore[arg-type]
    try:
        net = ipaddress.ip_network(policy_value.strip(), strict=False)
    except ValueError as e:
        raise _UndecidableError(f"not a CIDR: {policy_value!r}") from e
    return addr.version == net.version and addr in net


def _match_one(base_op: str, ctx_value: str, policy_value: str) -> bool:
    """Positive-form match of one context value against one policy value."""
    if base_op == "stringequals":
        return ctx_value == policy_value
    if base_op == "stringequalsignorecase":
        return ctx_value.lower() == policy_value.lower()
    if base_op in ("stringlike", "arnlike", "arnequals"):
        return _glob_match(ctx_value, policy_value)
    if base_op == "numericequals":
        return _to_number(ctx_value) == _to_number(policy_value)
    if base_op == "numericlessthan":
        return _to_number(ctx_value) < _to_number(policy_value)
    if base_op == "numericlessthanequals":
        return _to_number(ctx_value) <= _to_number(policy_value)
    if base_op == "numericgreaterthan":
        return _to_number(ctx_value) > _to_number(policy_value)
    if base_op == "numericgreaterthanequals":
        return _to_number(ctx_value) >= _to_number(policy_value)
    if base_op == "dateequals":
        return _to_datetime(ctx_value) == _to_datetime(policy_value)
    if base_op == "datelessthan":
        return _to_datetime(ctx_value) < _to_datetime(policy_value)
    if base_op == "datelessthanequals":
        return _to_datetime(ctx_value) <= _to_datetime(policy_value)
    if base_op == "dategreaterthan":
        return _to_datetime(ctx_value) > _to_datetime(policy_value)
    if base_op == "dategreaterthanequals":
        return _to_datetime(ctx_value) >= _to_datetime(policy_value)
    if base_op == "bool":
        return ctx_value.strip().lower() == policy_value.strip().lower()
    if base_op == "ipaddress":
        return _ip_match(ctx_value, policy_value)
    raise _UndecidableError(f"unsupported operator {base_op!r}")


_VAR = re.compile(r"\$\{([^}]+)\}")


def _as_str_list(values: Any) -> list[str]:
    if isinstance(values, (list, tuple)):
        return [_stringify(v) for v in values]
    return [_stringify(values)]


def _stringify(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


def _resolve_variables(value: str, state_of: Any) -> str:
    """Substitute ${key} policy variables from context; _UndecidableError if unresolvable."""
    def sub(m: re.Match[str]) -> str:
        name = m.group(1)
        if name in ("*", "?", "$"):
            return {"*": "*", "?": "?", "$": "$"}[name]
        st: KeyState = state_of(name)
        if st.kind is KeyKind.PRESENT and st.values:
            return st.values[0]
        raise _UndecidableError(f"unresolved policy variable {name!r}")
    return _VAR.sub(sub, value)


def _parse_operator(op: str) -> tuple[str, str, bool]:
    """Return (set_qualifier, base_operator, if_exists). set_qualifier: ''|'any'|'all'."""
    name = op.strip()
    qualifier = ""
    low = name.lower()
    if low.startswith("foranyvalue:"):
        qualifier, name = "any", name.split(":", 1)[1]
    elif low.startswith("forallvalues:"):
        qualifier, name = "all", name.split(":", 1)[1]
    if_exists = name.lower().endswith("ifexists")
    if if_exists:
        name = name[: -len("IfExists")]
    return qualifier, name.lower(), if_exists


def _eval_single(op: str, key: str, raw_values: Any, state_of: Any) -> Tri:
    qualifier, base, if_exists = _parse_operator(op)
    st: KeyState = state_of(key)

    if base == "null":
        want_absent = _as_str_list(raw_values)[0].strip().lower() == "true"
        if st.kind is KeyKind.UNKNOWN:
            return Tri.UNKNOWN
        return Tri.TRUE if (st.kind is KeyKind.ABSENT) == want_absent else Tri.FALSE

    if st.kind is KeyKind.UNKNOWN:
        return Tri.UNKNOWN

    negated = base in _NEGATED
    pos_op = _POSITIVE_FOR_NEGATED.get(base, base)

    if st.kind is KeyKind.ABSENT:
        if qualifier == "all":
            return Tri.TRUE
        if qualifier == "any":
            return Tri.FALSE
        return Tri.TRUE if (negated or if_exists) else Tri.FALSE

    try:
        policy_values = [_resolve_variables(v, state_of) for v in _as_str_list(raw_values)]
        ctx_values = list(st.values)

        def hit(c: str) -> bool:
            return any(_match_one(pos_op, c, v) for v in policy_values)

        if qualifier == "all":
            ok = all((not hit(c)) if negated else hit(c) for c in ctx_values)
        elif qualifier == "any":
            ok = any((not hit(c)) if negated else hit(c) for c in ctx_values)
        else:
            matched = any(hit(c) for c in ctx_values)
            ok = (not matched) if negated else matched
    except _UndecidableError as e:
        logger.debug("Condition %s %s undecidable: %s", op, key, e)
        return Tri.UNKNOWN
    return Tri.TRUE if ok else Tri.FALSE


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

@dataclass
class Verdict:
    tri: Tri
    unknown_keys: list[str] = field(default_factory=list)  # keys that made it UNKNOWN
    free_keys: list[str] = field(default_factory=list)     # attacker-chosen keys it relied on


def _iter_conditions(conditions: dict[str, Any]) -> Iterable[tuple[str, str, Any]]:
    for op, kv in (conditions or {}).items():
        if isinstance(kv, dict):
            for key, vals in kv.items():
                yield op, key, vals


def _candidates(conditions: dict[str, Any], key: str) -> list[str | None]:
    """Representative values an attacker could choose for a FREE key."""
    lk = key.lower()
    out: list[str | None] = []
    for op, k, vals in _iter_conditions(conditions):
        if k.lower() != lk:
            continue
        for v in _as_str_list(vals):
            if _VAR.search(v):
                continue
            sample = v.replace("*", "x").replace("?", "x")
            if sample not in out:
                out.append(sample)
    out.append(_OTHER)
    out.append(_ABSENT)
    return out


def _evaluate_once(
    conditions: dict[str, Any], ctx: EvalContext, assignment: dict[str, str | None]
) -> tuple[Tri, set[str]]:
    def state_of(key: str) -> KeyState:
        lk = key.lower()
        if lk in assignment:
            v = assignment[lk]
            return _ABSENT_STATE if v is None else KeyState(KeyKind.PRESENT, (v,))
        return ctx.state(key)

    results: list[Tri] = []
    unknown: set[str] = set()
    for op, key, vals in _iter_conditions(conditions):
        r = _eval_single(op, key, vals, state_of)
        if r is Tri.UNKNOWN:
            unknown.add(key)
        results.append(r)
    return tri_and(results), unknown


def evaluate(conditions: dict[str, Any], ctx: EvalContext, goal: str = "allow") -> Verdict:
    """
    Evaluate a policy `Condition` block under `ctx`.

    goal="allow": the attacker wants the condition TRUE (an Allow statement's condition).
                  TRUE if satisfiable, FALSE if provably not, else UNKNOWN.
    goal="deny":  the attacker wants the condition FALSE (a Deny statement's condition).
                  TRUE = the deny definitely applies, FALSE = it can be avoided, else UNKNOWN.
    """
    if not conditions:
        return Verdict(Tri.TRUE if goal == "allow" else Tri.FALSE)

    all_keys = {k for _, k, _ in _iter_conditions(conditions)}
    lower_keys = {x.lower() for x in all_keys}
    free = sorted(
        k for k in lower_keys
        if (EvalContext.is_free(k) or k in ctx.choices) and k not in ctx.values
    )
    pools = [
        list(ctx.choices[k]) if k in ctx.choices else _candidates(conditions, k) for k in free
    ]
    size = 1
    for p in pools:
        size *= len(p)

    if size > _MAX_ASSIGNMENTS:
        logger.debug("Too many free-key assignments (%d); treating free keys as unknown", size)
        free, pools = [], []

    results: list[Tri] = []
    unknown_keys: set[str] = set()
    for combo in product(*pools) if pools else [()]:
        tri, unk = _evaluate_once(conditions, ctx, dict(zip(free, combo)))
        results.append(tri)
        unknown_keys |= unk

    want = Tri.TRUE if goal == "allow" else Tri.FALSE
    if any(r is want for r in results):
        final = want
    elif any(r is Tri.UNKNOWN for r in results):
        final = Tri.UNKNOWN
    else:
        final = Tri.TRUE if want is Tri.FALSE else Tri.FALSE

    # Report only keys that matter for an UNKNOWN verdict.
    keys = sorted(unknown_keys) if final is Tri.UNKNOWN else []
    return Verdict(final, unknown_keys=keys, free_keys=free)
