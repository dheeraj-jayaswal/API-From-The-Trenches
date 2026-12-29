# Lab: API Security Misconfiguration (API8:2023) → Hardened-Baseline Fix

Backs **[API-OWASP-7-to-10.md](../../API-OWASP-7-to-10.md)**. An auditor over an API deployment config
flagging the API-specific gaps — verbose stack traces to clients, CORS `*`+credentials, missing security
headers, debug on, TRACE enabled, unauthenticated management/metrics endpoints — vs a hardened baseline.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ debug + stack traces + CORS`*`+creds + no headers + TRACE + public `/actuator/env` |
| `fixed_api.py` | ✅ hardened: generic errors, explicit CORS, headers, no TRACE, authed mgmt endpoints |

```bash
python3 vulnerable_api.py   # lists each misconfig (e.g. /actuator/env leaks CANARY-7F3A-db-url)
python3 fixed_api.py        # audit clean
```

**Then verify for real** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* with `nikto`/`nuclei`/`curl -I`.

- **EVIDENCE:** VERIFIED in the lab (misconfigs pre-fix; clean post-fix).
- **FACT:** `Access-Control-Allow-Origin: *` **with** credentials is invalid — use an explicit origin
  allow-list. Harden the baseline (image/template) and **gate in CI**; disable TRACE and lock down
  actuator/metrics. **API8:2023** / CWE-16 by name; verify before a report.
