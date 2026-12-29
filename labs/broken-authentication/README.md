# Lab: Broken Authentication (API2:2023) → Verified-Token + Header-Key Fix

Backs **[API-Broken-Authentication.md](../../API-Broken-Authentication.md)**. API-specific auth failures:
the vulnerable service accepts an `alg:none` JWT (forge any identity) and an API key from the URL query
string (logged everywhere), with no expiry or verification. The fix pins the JWT algorithm + verifies
signature and `exp`, and accepts API keys only from a header.

> ⚠️ Lab only. Pure Python 3 stdlib (`hmac`/`hashlib`), offline. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ `alg:none` accepted + API key from query string + static/no-expiry |
| `fixed_api.py` | ✅ pinned-alg + signature + `exp` verified; header-only high-entropy key |

```bash
python3 vulnerable_api.py   # forged admin via alg:none; static key via URL
python3 fixed_api.py        # forged + query-key rejected; only verified server tokens pass
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* with Burp/Postman (JWT tooling,
key-in-URL).

- **EVIDENCE:** VERIFIED in the lab (forged identity + URL key pre-fix; rejected post-fix).
- **FACT:** verify alg+signature+`exp`+`aud`/`iss`; keys in headers (never URLs/logs); short-lived tokens;
  rate-limit auth. Overlaps the companion AppSec JWT lab but is API-framed. **API2:2023** / CWE-287 /
  CWE-345 by name; verify before a report.
