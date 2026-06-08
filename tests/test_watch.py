"""
Tests for trustblast.watch — parse_interval.
"""

from __future__ import annotations

import pytest

from trustblast.watch import parse_interval


def test_parse_interval_seconds():
    """'30s' → 30."""
    assert parse_interval("30s") == 30


def test_parse_interval_minutes():
    """'5m' → 300."""
    assert parse_interval("5m") == 300


def test_parse_interval_hours():
    """'2h' → 7200."""
    assert parse_interval("2h") == 7200


def test_parse_interval_days():
    """'1d' → 86400."""
    assert parse_interval("1d") == 86400


def test_parse_interval_invalid():
    """'abc' → ValueError."""
    with pytest.raises(ValueError):
        parse_interval("abc")
