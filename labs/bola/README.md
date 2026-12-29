# Lab: BOLA (API1:2023) → Object-Level Authorization Fix

Backs **[Broken-Object-Level-Authorization.md](../../Broken-Object-Level-Authorization.md)**. The #1 API
risk: `GET /api/orders/{id}` authenticates the bearer token but never checks object ownership, so any
user reads any order by changing the id. The fix enforces per-object authorization.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ authenticated, no ownership check — id change → another user's order |
| `fixed_api.py` | ✅ owner check → 404 for objects the caller doesn't own |

```bash
python3 vulnerable_api.py   # alice's token reads bob's order (CANARY-7F3A)
python3 fixed_api.py        # cross-user read is 404
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* by tampering ids in Burp/Postman
with two accounts.

- **EVIDENCE:** VERIFIED in the lab (cross-user read pre-fix; 404 post-fix).
- **FACT:** fix is authorization, not id obfuscation; test **every** method and nested route. Maps to
  **API1:2023 BOLA** / CWE-639 **by name** — confirm current category before a report.
