#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

The business flow gets business-logic limits + anti-automation:
  - a per-customer purchase quota (one unit per account for a launch), and
  - single-use promo enforcement (per-account, marked used),
plus (in production) device/velocity checks, CAPTCHA/step-up on anomalies, and bot detection.
The scalper bot is now capped to one unit and one redemption.

Run:  python3 fixed_api.py
See ../../API-OWASP-7-to-10.md.
"""

INVENTORY = {"limited-sneaker": 100}
PER_CUSTOMER_LIMIT = 1
_bought = {}
PROMO = {"LAUNCH50": {"redeemed_by": set()}}


def purchase(user, item):
    if _bought.get((user, item), 0) >= PER_CUSTOMER_LIMIT:    # FIX: per-customer quota
        return {"ok": False, "reason": "per-customer limit reached"}
    if INVENTORY.get(item, 0) <= 0:
        return {"ok": False, "reason": "sold out"}
    INVENTORY[item] -= 1
    _bought[(user, item)] = _bought.get((user, item), 0) + 1
    return {"ok": True, "remaining": INVENTORY[item]}


def redeem(user, code):
    p = PROMO.get(code)
    if not p:
        return {"ok": False}
    if user in p["redeemed_by"]:                              # FIX: single-use per account
        return {"ok": False, "reason": "already redeemed"}
    p["redeemed_by"].add(user)
    return {"ok": True, "total_redemptions": len(p["redeemed_by"])}


if __name__ == "__main__":
    bought = sum(purchase("scalper-bot", "limited-sneaker")["ok"] for _ in range(100))
    print(f"[1] bot bought {bought} unit(s) — capped at the per-customer limit of {PER_CUSTOMER_LIMIT}")
    reds = [redeem("scalper-bot", "LAUNCH50") for _ in range(5000)]
    print(f"[2] single-use promo: redemptions by this account = {len([r for r in reds if r['ok']])}")
    print("\n[=] Per-customer quota + single-use promo + anti-automation → one actor can't drain stock or")
    print("    farm the promo. Model the business-logic limits, not just the technical controls. Closed.")
