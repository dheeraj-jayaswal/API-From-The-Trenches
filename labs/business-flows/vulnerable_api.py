#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API6:2023 UNRESTRICTED ACCESS TO SENSITIVE BUSINESS FLOWS. The endpoint is technically "secure" (authed,
authorized, no injection) but exposes a business flow with NO anti-automation, so it can be abused at
scale: a one-per-customer launch purchase is bought out by a bot/scalper, and a single-use promo code is
redeemed thousands of times. The flaw is the lack of a business-logic limit, not a broken control.

Backs ../../API-OWASP-7-to-10.md.  Run:  python3 vulnerable_api.py
"""

INVENTORY = {"limited-sneaker": 100}
PROMO = {"LAUNCH50": {"uses": 0}}
CANARY = "CANARY-7F3A"


def purchase(user, item):
    # BUG: no per-customer limit, no bot/velocity check — one actor can drain stock
    if INVENTORY.get(item, 0) > 0:
        INVENTORY[item] -= 1
        return {"ok": True, "remaining": INVENTORY[item]}
    return {"ok": False, "reason": "sold out"}


def redeem(user, code):
    # BUG: no single-use / per-account enforcement
    if code in PROMO:
        PROMO[code]["uses"] += 1
        return {"ok": True, "total_redemptions": PROMO[code]["uses"]}
    return {"ok": False}


if __name__ == "__main__":
    bought = sum(purchase("scalper-bot", "limited-sneaker")["ok"] for _ in range(100))
    print(f"[1] one bot account bought {bought}/100 units (whole launch drained by a single actor)")
    reds = [redeem("scalper-bot", "LAUNCH50") for _ in range(5000)]
    print(f"[2] single-use promo redeemed {reds[-1]['total_redemptions']} times by one account")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — a sensitive business flow abused at scale with no anti-")
    print(f"    automation (CANARY-7F3A). Controls intact, business-logic limit missing = API6:2023.")
