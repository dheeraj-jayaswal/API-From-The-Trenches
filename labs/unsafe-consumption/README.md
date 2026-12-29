# Lab: Unsafe Consumption of APIs (API10:2023) → Treat-Upstream-as-Untrusted Fix

Backs **[API-OWASP-7-to-10.md](../../API-OWASP-7-to-10.md)**. The service calls a third-party/upstream
API and trusts the response implicitly — so a malicious/compromised upstream sets the local role,
drives an SSRF via a redirect field, and feeds an oversized payload. The fix treats upstream data as
untrusted: schema-validate, derive authorization locally, don't follow upstream URLs, and cap size.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no real network (upstream modeled in-process). Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ trusts upstream — role from response, blind redirect-follow, no size/range checks |
| `fixed_api.py` | ✅ schema/range validation + local authorization + no redirect-follow + size cap |

```bash
python3 vulnerable_api.py   # upstream sets role=admin, drives SSRF, feeds 10MB field (CANARY-7F3A)
python3 fixed_api.py        # validated; role local; redirect not followed; oversized rejected
```

- **EVIDENCE:** VERIFIED in the lab (upstream drives the service pre-fix; neutralised post-fix).
- **FACT:** the trust boundary doesn't end at your own code — **validate data from every upstream** the
  same as client input; never let a third party decide your authorization; allow-list any redirect;
  enforce TLS, timeouts, and size limits on upstream calls. **API10:2023** / CWE-20 by name; verify before
  a report.
