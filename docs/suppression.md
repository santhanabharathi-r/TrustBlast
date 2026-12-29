# Finding suppression

Suppress known-accepted-risk findings so they do not appear in future scans.

Suppressions are stored in `~/.trustblast/suppressions.json` (global) or `.trustblast-suppressions.json` in the current directory (project-local, takes precedence when present).

```bash
# Suppress a finding by ID
trustblast suppress add abc123def456789... \
  --reason "AWSServiceRoleForSSO — AWS-managed, cannot modify" \
  --by "security-engineer@example.com" \
  --expires 2026-12-31

# Suppress without expiry (permanent)
trustblast suppress add abc123def456789... \
  --reason "Accepted risk — isolated test account"

# List all active suppressions
trustblast suppress list

# Remove a suppression
trustblast suppress remove abc123def456789...

# Show suppressed findings in output (hidden by default)
trustblast analyze arn:aws:iam::123456789012:role/example-role --show-suppressed
trustblast scan-account --show-suppressed
```

When suppressions are active, the Summary panel reflects them:

```
Blast Radius:   6.5 / 10  HIGH
Total findings: 8  (3 suppressed — use --show-suppressed)
```

**Suppression file format:**

```json
{
  "version": "1",
  "suppressions": [
    {
      "finding_id": "abc123...",
      "reason": "Accepted risk — AWS-managed service role",
      "suppressed_by": "security-engineer@example.com",
      "suppressed_at": "2026-06-08T09:00:00Z",
      "expires_at": "2026-12-31T00:00:00Z"
    }
  ]
}
```

Best practices:
- Set expiry dates. Suppressions without expiry become stale.
- Use `--by` to record who accepted the risk — required for audit evidence.
- Review and re-evaluate all suppressions quarterly.
- Commit `.trustblast-suppressions.json` to your repo so the team shares accepted-risk decisions.

---
