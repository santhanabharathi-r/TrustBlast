#!/usr/bin/env python3
"""Print the "Escalation Patterns" tables for docs/patterns.md, generated from src/trustblast/data/builtin.yaml."""

from pathlib import Path

import yaml

DATA = Path(__file__).resolve().parent.parent / "src" / "trustblast" / "data" / "builtin.yaml"
TITLES = {
    "direct_iam": "Direct IAM Manipulation",
    "credential_access": "Credential Access",
    "compute_passrole": "PassRole + Service Execution",
    "cross_service": "Cross-Service Lateral Movement",
    "defense_evasion": "Defense Evasion",
}
SEV = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}


def main() -> None:
    patterns = yaml.safe_load(DATA.read_text())["patterns"]
    print(f"trustblast ships **{len(patterns)} built-in patterns** in {len(TITLES)} categories.\n")
    for cat, title in TITLES.items():
        ps = [p for p in patterns if p["category"] == cat]
        ps.sort(key=lambda p: SEV.get(p["severity"], 9))
        print(f"### {title} ({len(ps)} patterns)\n")
        print("| Pattern ID | Required actions | Severity |\n|---|---|---|")
        for p in ps:
            acts: list[str] = []
            for step in p["steps"]:
                for req in step["required_permissions"]:
                    if req["action"] not in acts:
                        acts.append(req["action"])
            print(f"| `{p['id']}` | " + ", ".join(f"`{a}`" for a in acts) + f" | {p['severity']} |")
        print()


if __name__ == "__main__":
    main()
