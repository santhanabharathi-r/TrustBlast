"""
Minimal HCL parser for the Terraform subset used by BishopFox/iam-vulnerable.

Supports exactly what that repository uses: `resource`/`data` blocks, attribute assignments,
`jsonencode({...})`, nested `statement {}` / `condition {}` blocks, strings, lists, objects and
references (`var.x`, `aws_iam_role.name.arn`). It is NOT a general HCL parser: anything it
does not understand raises ParseError rather than being silently skipped.

The IAM-Vulnerable files are read from a local clone at benchmark time and are never copied
into this repository.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any


class ParseError(Exception):
    pass


@dataclass(frozen=True)
class Ref:
    """An unresolved reference such as aws_iam_role.foo.arn or var.aws_assume_role_arn."""
    path: str


@dataclass
class Block:
    kind: str                     # resource | data | statement | condition | ...
    labels: list[str]
    attrs: dict[str, Any] = field(default_factory=dict)
    blocks: list[Block] = field(default_factory=list)


_TOKEN = re.compile(
    r"""
    (?P<ws>\s+)
  | (?P<comment>\#[^\n]*|//[^\n]*|/\*.*?\*/)
  | (?P<string>"(?:\\.|[^"\\])*")
  | (?P<number>-?\d+(?:\.\d+)?)
  | (?P<ident>[A-Za-z_][A-Za-z0-9_\-]*(?:\.[A-Za-z0-9_\-\*]+|\[[^\]]*\])*)
  | (?P<punct>[{}\[\](),=:?])
  | (?P<op>!=|==|&&|\|\||<=|>=|<|>|!|\+|-|\*|/|%)
    """,
    re.VERBOSE | re.DOTALL,
)


def _tokenize(text: str) -> list[tuple[str, str]]:
    pos, out = 0, []
    while pos < len(text):
        m = _TOKEN.match(text, pos)
        if not m:
            raise ParseError(f"unexpected character {text[pos]!r} at offset {pos}")
        pos = m.end()
        kind = m.lastgroup or ""
        if kind in ("ws", "comment"):
            continue
        out.append((kind, m.group()))
    return out


def _unquote(s: str) -> str:
    body = s[1:-1]
    # Interpolations (${...}) are kept verbatim; callers treat them as opaque.
    return body.encode("utf-8").decode("unicode_escape") if "\\" in body else body


class _Parser:
    def __init__(self, tokens: list[tuple[str, str]]) -> None:
        self.t = tokens
        self.i = 0

    def peek(self, k: int = 0) -> tuple[str, str]:
        j = self.i + k
        return self.t[j] if j < len(self.t) else ("eof", "")

    def take(self) -> tuple[str, str]:
        tok = self.peek()
        self.i += 1
        return tok

    def expect(self, value: str) -> None:
        kind, v = self.take()
        if v != value:
            raise ParseError(f"expected {value!r}, got {v!r}")

    def parse_file(self) -> list[Block]:
        blocks = []
        while self.peek()[0] != "eof":
            blocks.append(self.parse_block())
        return blocks

    def parse_block(self) -> Block:
        kind, name = self.take()
        if kind != "ident":
            raise ParseError(f"expected block type, got {name!r}")
        labels = []
        while self.peek()[0] == "string":
            labels.append(_unquote(self.take()[1]))
        self.expect("{")
        blk = Block(name, labels)
        self.parse_body(blk)
        return blk

    def parse_body(self, blk: Block) -> None:
        while self.peek()[1] != "}":
            if self.peek()[0] == "eof":
                raise ParseError("unterminated block")
            kind, name = self.peek()
            nxt = self.peek(1)[1]
            if nxt == "=":
                self.take()
                self.take()
                blk.attrs[name] = self.parse_expr()
            else:
                blk.blocks.append(self.parse_block())
        self.expect("}")

    # ---- expressions -----------------------------------------------------
    def parse_expr(self) -> Any:
        val = self.parse_primary()
        # Conditional (cond ? a : b) and binary ops are not used in the scenario files.
        if self.peek()[1] in ("?",) or self.peek()[0] == "op":
            raise ParseError("conditional/binary expressions are not supported")
        return val

    def parse_primary(self) -> Any:
        kind, v = self.peek()
        if kind == "string":
            self.take()
            s = _unquote(v)
            return Ref(s) if "${" in s else s
        if kind == "number":
            self.take()
            return float(v) if "." in v else int(v)
        if v == "[":
            return self.parse_list()
        if v == "{":
            return self.parse_object()
        if kind == "ident":
            self.take()
            if v in ("true", "false"):
                return v == "true"
            if self.peek()[1] == "(":
                return self.parse_call(v)
            return Ref(v)
        raise ParseError(f"unexpected token {v!r}")

    def parse_list(self) -> list[Any]:
        self.expect("[")
        out = []
        while self.peek()[1] != "]":
            out.append(self.parse_expr())
            if self.peek()[1] == ",":
                self.take()
        self.expect("]")
        return out

    def parse_object(self) -> dict[str, Any]:
        self.expect("{")
        out: dict[str, Any] = {}
        while self.peek()[1] != "}":
            kind, key = self.take()
            if kind == "string":
                key = _unquote(key)
            elif kind != "ident":
                raise ParseError(f"bad object key {key!r}")
            if self.peek()[1] not in ("=", ":"):
                raise ParseError(f"expected = after key {key!r}")
            self.take()
            out[key] = self.parse_expr()
            if self.peek()[1] == ",":
                self.take()
        self.expect("}")
        return out

    def parse_call(self, fn: str) -> Any:
        self.expect("(")
        args = []
        while self.peek()[1] != ")":
            args.append(self.parse_expr())
            if self.peek()[1] == ",":
                self.take()
        self.expect(")")
        if fn == "jsonencode" and len(args) == 1:
            return args[0]
        return Ref(f"{fn}(...)")


def parse_hcl(text: str) -> list[Block]:
    return _Parser(_tokenize(text)).parse_file()
