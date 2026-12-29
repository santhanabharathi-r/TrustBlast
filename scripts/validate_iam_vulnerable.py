#!/usr/bin/env python3
"""
Superseded by the benchmark harness in benchmarks/iam_vulnerable/.

The previous version of this script used role names that do not exist in BishopFox/iam-vulnerable.
Use instead:

    # offline, mocked AWS (no credentials needed)
    python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable

    # against an account where IAM-Vulnerable is already deployed (read-only IAM calls)
    python -m benchmarks.iam_vulnerable.run --repo /path/to/iam-vulnerable --live-profile PROFILE

See docs/benchmarks/iam-vulnerable.md for methodology and caveats.
"""

import sys

print(__doc__)
sys.exit(0)
