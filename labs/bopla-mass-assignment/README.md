# Lab: BOPLA — Mass Assignment + Excessive Data Exposure (API3:2023) → Allow-List Fix

Backs **[Mass-Assignment.md](../../Mass-Assignment.md)**. API3:2023 merged the old Excessive Data
Exposure and Mass Assignment into **Broken Object Property Level Authorization** — both halves are here:
the vulnerable `PATCH /api/users/{id}` binds the whole client body (mass assignment → set `role:admin`)
and returns the whole object (exposes `password_hash`). The fix uses a **write allow-list** (input) and a
**read allow-list / DTO** (output).

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ binds all input props + serializes all output props |
| `fixed_api.py` | ✅ write allow-list (ignore privileged fields) + read allow-list (DTO) |

```bash
python3 vulnerable_api.py   # client sets role=admin/balance; response leaks password_hash (CANARY-7F3A)
python3 fixed_api.py        # privileged fields ignored; internal fields never serialized
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* — send extra JSON properties and
inspect responses for over-exposure.

- **EVIDENCE:** VERIFIED in the lab (over-write + over-expose pre-fix; both closed post-fix).
- **FACT:** fix is **explicit property allow-lists both directions** (never bind/serialize whole objects);
  schema-validate requests. Maps to **API3:2023 BOPLA** / CWE-915 (mass assignment) / CWE-213 — named;
  verify before a report.
