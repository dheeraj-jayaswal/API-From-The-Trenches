# Lab: Unrestricted Resource Consumption (API4:2023) → Rate-Limit + Page-Cap Fix

Backs **[API-Rate-Limiting.md](../../API-Rate-Limiting.md)**. The vulnerable API has no rate limit and no
pagination cap, so one client can brute-force login and request an unbounded page size (DoS). The fix
adds auth lockout/rate-limiting and a server-enforced max page size.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ unlimited login attempts + unbounded `?limit=` |
| `fixed_api.py` | ✅ lockout/rate-limit + clamped max page size |

```bash
python3 vulnerable_api.py   # unlimited guesses crack the login; 1,000,000-record page served
python3 fixed_api.py        # locked after N fails; page clamped to the server max
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* — fuzz login and large `?limit`.

- **EVIDENCE:** VERIFIED in the lab (brute force + unbounded page pre-fix; throttled + capped post-fix).
- **FACT:** layer the controls — rate limits/quotas, max page size, request size/timeout/complexity caps,
  and spend controls for paid downstreams. **API4:2023** / CWE-770 / CWE-307 by name; verify before a report.
