# Lab: API SSRF (API7:2023) → Allow-List + Range-Block Fix

Backs **[API-SSRF.md](../../API-SSRF.md)**. A webhook/fetch-by-URL feature passes a client URL to a
server-side request with no validation, reaching internal-only targets (cloud metadata, internal KV).
The fix uses a scheme + host allow-list and blocks internal ranges. Fetch simulated against a fake
internal map — no real network.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no real network. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ no validation — reaches `169.254.169.254` metadata + internal `10.0.0.5` |
| `fixed_api.py` | ✅ https + host allow-list + private/loopback/link-local block |

```bash
python3 vulnerable_api.py   # returns cloud creds + DB password (CANARY-7F3A)
python3 fixed_api.py        # internal + non-allow-listed refused
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* — its `/fetch` endpoint (confined).

- **EVIDENCE:** VERIFIED in the lab (internal reach pre-fix; refused post-fix).
- **FACT:** a blocklist alone is bypassable (DNS rebinding, redirects, IP encodings) — prefer a positive
  allow-list and **re-validate the resolved IP after DNS and every redirect**. **API7:2023** / CWE-918
  by name; verify before a report.
