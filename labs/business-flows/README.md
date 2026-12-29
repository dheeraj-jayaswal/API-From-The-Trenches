# Lab: Unrestricted Access to Sensitive Business Flows (API6:2023) → Business-Logic Limits

Backs **[API-OWASP-7-to-10.md](../../API-OWASP-7-to-10.md)**. The subtle one: the endpoint is authed,
authorized, and injection-free — but a sensitive business flow has **no anti-automation**, so a bot
drains a one-per-customer launch and farms a single-use promo. The fix adds the missing business-logic
limits.

> ⚠️ Lab only. Pure Python 3 stdlib, offline, no deps. Dummy canary `CANARY-7F3A`.

| File | Role |
|---|---|
| `vulnerable_api.py` | ❌ no per-customer quota / single-use enforcement — abused at scale |
| `fixed_api.py` | ✅ per-customer purchase quota + single-use promo (+ anti-automation note) |

```bash
python3 vulnerable_api.py   # one bot buys the whole launch; promo redeemed thousands of times
python3 fixed_api.py        # bot capped to one unit / one redemption
```

**Then practise** against [`../vuln-api/`](../vuln-api/) *(Phase 2)* — script the flow and watch for the
missing limit.

- **EVIDENCE:** VERIFIED in the lab (scaled abuse pre-fix; capped post-fix).
- **FACT:** this is **not** a broken technical control — it's a missing *business-logic* limit; model the
  flow's intended rate/quantity and add device/velocity/bot checks + step-up on anomalies. **API6:2023**
  / CWE-799 by name; verify before a report.
