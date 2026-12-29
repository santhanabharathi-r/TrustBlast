"""
MITRE ATT&CK names for the tactic and technique ids used by the pattern library.

Only ids that appear in `data/builtin.yaml` are named here. An id missing from this table is still
emitted (with no name) rather than given a guessed one.
"""

from __future__ import annotations

TACTICS: dict[str, str] = {
    "TA0004": "Privilege Escalation",
    "TA0005": "Defense Evasion",
}

TECHNIQUES: dict[str, str] = {
    "T1078": "Valid Accounts",
    "T1078.004": "Cloud Accounts",
    "T1098": "Account Manipulation",
    "T1098.001": "Additional Cloud Credentials",
    "T1098.003": "Additional Cloud Roles",
    "T1136": "Create Account",
    "T1136.003": "Cloud Account",
    "T1552": "Unsecured Credentials",
    "T1552.004": "Private Keys",
    "T1562": "Impair Defenses",
    "T1562.008": "Disable or Modify Cloud Logs",
}


def split_technique(tid: str) -> tuple[str, str | None]:
    """'T1098.003' -> ('T1098', 'T1098.003'); 'T1098' -> ('T1098', None)."""
    base, _, sub = tid.partition(".")
    return base, (tid if sub else None)
