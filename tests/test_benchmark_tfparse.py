"""Unit tests for the benchmark's HCL-subset parser, using small synthetic snippets (no vendor data)."""

import pytest
from benchmarks.iam_vulnerable.tfparse import Block, ParseError, Ref, parse_hcl


def test_parses_resource_with_attrs_and_ref():
    blocks = parse_hcl('''
resource "aws_iam_role" "r" {
  name = "role-r"
  path = "/"
  policy_arn = aws_iam_policy.p.arn
}
''')
    assert len(blocks) == 1
    b = blocks[0]
    assert isinstance(b, Block) and b.kind == "resource"
    assert b.labels == ["aws_iam_role", "r"]
    assert b.attrs["name"] == "role-r"
    assert b.attrs["policy_arn"] == Ref("aws_iam_policy.p.arn")


def test_parses_lists_nested_blocks_and_comments():
    blocks = parse_hcl('''
# comment
data "aws_iam_policy_document" "d" {
  statement {
    actions   = ["iam:PassRole", "lambda:*"]   // trailing
    resources = ["*"]
  }
}
''')
    stmt = blocks[0].blocks[0]
    assert stmt.kind == "statement"
    assert stmt.attrs["actions"] == ["iam:PassRole", "lambda:*"]


def test_unsupported_construct_raises_instead_of_guessing():
    with pytest.raises(ParseError):
        parse_hcl('resource "x" "y" { name = ')
