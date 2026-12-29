# Lab: Improper Inventory Management (API9:2023) → Managed-Inventory Fix

Backs **[API-Versioning-Security.md](../../API-Versioning-Security.md)**. A patched v3 doesn't help while
an **unpatched deprecated v1**, an internet-exposed **staging** host, and **undocumented shadow**
endpoints stay reachable — attackers enumerate versions and use the weakest. The fix retires old
versions (410), keeps non-prod off the internet, and gates drift with a governance check.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ live unpatched v1 + exposed staging + shadow `/internal/debug` |
| `fixed_api.py` | ✅ v1 retired (410), staging not public, all reachable endpoints documented + patched |

```bash
python3 vulnerable_api.py   # enumerates reachable weak versions/hosts (CANARY-7F3A)
python3 fixed_api.py        # governance check: no reachable weak endpoints
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* — version-enumerate (`/v1`, `/v2`,
`/internal`) with `ffuf`/recon.

- **EVIDENCE:** VERIFIED in the lab (weak versions reachable pre-fix; none post-fix).
- **FACT:** maintain an authoritative API inventory (versions, hosts, environments); retire deprecated
  versions; keep non-prod off the public internet; catch shadow/zombie APIs with discovery + CI
  governance. **API9:2023** / CWE-1059 by name; verify before a report.
