# Lab: BFLA (API5:2023) → Deny-by-Default Role Check Fix

Backs **[Broken-Function-Level-Authorization.md](../../Broken-Function-Level-Authorization.md)**. The
function-level (vertical) authz gap, distinct from object-level [`../bola/`](../bola/): admin endpoints
check authentication but not role, so a regular token deletes users and changes roles. The fix enforces
per-function role checks, deny-by-default.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ admin functions, no role check — `user` token deletes/promotes |
| `fixed_api.py` | ✅ centralized role check, deny-by-default → `user` 403'd |

```bash
python3 vulnerable_api.py   # 'alice' (user) performs admin DELETE + self-promote
python3 fixed_api.py        # 'user' token 403'd on admin functions
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* — call admin routes with a low-priv
token and swap HTTP methods.

- **EVIDENCE:** VERIFIED in the lab (vertical priv-esc pre-fix; 403 post-fix).
- **FACT:** BOLA (object) and BFLA (function) are separate **API1** and **API5** categories — cover both.
  Test method-based gaps (GET allowed but PUT/DELETE unprotected). CWE-862 by name; verify before a report.
