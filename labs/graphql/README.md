# Lab: GraphQL Abuse (introspection + depth DoS + batching) → Limits Fix

Backs **[GraphQL.md](../../GraphQL.md)**. Three GraphQL-specific problems that cut across the OWASP API
Top 10: production **introspection** dumps the schema (incl. admin mutations + a sensitive field),
**no depth/cost limit** lets a nested query cause exponential resolver work (DoS), and **no batch/alias
cap** runs thousands of operations in one request (brute force/scraping). The fix disables introspection
and adds depth/cost/batch limits.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ introspection on + no depth/cost limit + unbounded batching |
| `fixed_api.py` | ✅ introspection off + depth/cost limits + batch cap (+ field authz note) |

```bash
python3 vulnerable_api.py   # schema dumped (CANARY-7F3A); depth=20 → ~1M calls; 5000-op batch
python3 fixed_api.py        # introspection disabled; deep/huge/batched queries rejected
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* if a GraphQL endpoint is exposed.

- **EVIDENCE:** VERIFIED in the lab (schema dump + DoS + batch abuse pre-fix; all bounded post-fix).
- **FACT:** GraphQL maps onto several API Top-10 categories (BOLA/BFLA via resolvers, API4 resource
  consumption via depth/batching, API3 via over-fetched fields). Add **field-level authorization** and
  **persisted queries**; disable introspection in prod. Named mappings — verify before a report.
