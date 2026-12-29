# Unrestricted Access to Sensitive Business Flows — Enterprise Penetration Testing Field Notes

> **Author:** Dheeraj Kumar Jayaswal — Principal Penetration Testing Consultant
>
> **Category:** OWASP **API6:2023 Unrestricted Access to Sensitive Business Flows** · **CWE:** CWE-799 *(named; verify before a report)*
>
> **Severity:** High — not a broken technical control, but a business-logic flow exposed to automation and abused at scale (inventory hoarding, fraud, spam, financial loss).

> 🧪 **Local practice target:** spin up **[`labs/vuln-api/`](labs/vuln-api/)** (`python3 labs/vuln-api/app.py` → http://127.0.0.1:5000/api/redeem) and practise against it — localhost only, host-safe.

---

## What It Is

API6 is the category people miss because the endpoint looks *secure*: it is authenticated, authorized,
and injection-free. The flaw is that a **sensitive business flow** — one the business assumes a human
performs at human speed and human quantity — has **no anti-automation**, so a script runs it thousands
of times. The weakness is the missing *business-logic limit*, not a broken control.

Typical sensitive flows: purchasing a limited/launch product, redeeming promo or referral codes, posting
content/comments, creating accounts, booking slots, submitting applications, transferring value,
"add to cart → checkout" at machine speed.

## Discovery

- Enumerate flows whose value depends on being rate/quantity-limited for a human (one-per-customer,
  single-use, first-come inventory, free credits).
- Ask: what stops one actor (or many fake accounts) from running this flow at scale? Look for the
  **absence** of per-account quotas, single-use enforcement, device/velocity checks, CAPTCHA/step-up.
- Script the flow and watch whether the Nth call still succeeds when business logic says it shouldn't.

## Exploitation (authorized testing only)

Demonstrate the missing limit with a conservative proof — e.g. redeem a single-use code twice, or buy
more than the per-customer cap — rather than actually draining a client's live inventory or farming real
value. Note that multi-account abuse (fake registrations) often compounds it.

## Remediation

1. **Model the intended business-logic limit** for each sensitive flow (quantity, rate, uniqueness per
   account/payment-instrument/device) and enforce it **server-side**.
2. Add **anti-automation**: device fingerprinting, velocity/behaviour checks, CAPTCHA or step-up on
   anomalies, and bot-management at the edge.
3. Tie limits to a stable identity (account + payment instrument + device), not just the session, to
   resist multi-account abuse.
4. Monitor and alert on flow-abuse signals (sudden velocity, many accounts from one source).

## Detection (defender's view)

Alert on single actors/sources completing a sensitive flow far above the human baseline, bursts of new
accounts feeding one flow, and single-use artefacts (codes, slots) consumed at scale.

## 🧑‍💻 Hands-On — Runnable Lab (vulnerable → prove → fixed)

> ▶ **Offline skill drill (pure-Python, no deps):** **[`labs/business-flows/`](labs/business-flows/)** — a one-per-customer launch and a single-use promo with no anti-automation are abused at scale (API6:2023); fixed = per-customer quota + single-use enforcement + anti-automation. Dummy `CANARY-7F3A`, non-weaponized. Then practise against `labs/vuln-api/`'s `/api/redeem`.

## 🔗 References (verify before quoting in client work)

- OWASP API Security Top 10 (2023) — **API6:2023 Unrestricted Access to Sensitive Business Flows**.
- CWE-799: Improper Control of Interaction Frequency.
- OWASP Automated Threats to Web Applications (OAT) — abuse-of-functionality threats.
