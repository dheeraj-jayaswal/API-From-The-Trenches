#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API1:2023 BROKEN OBJECT LEVEL AUTHORIZATION (BOLA). The endpoint GET /api/orders/{id} authenticates the
bearer token (it knows WHO is calling) but never checks that the caller OWNS the requested object. Any
authenticated user reads any order by changing the id — the #1 API risk.

Backs ../../Broken-Object-Level-Authorization.md.  Run:  python3 vulnerable_api.py
"""

TOKENS = {"tok-alice": "alice", "tok-bob": "bob"}          # bearer token -> user
ORDERS = {
    "1001": {"owner": "alice", "total": "$20", "card_last4": "1111"},
    "1002": {"owner": "bob",   "total": "$9000", "card_last4": "CANARY-7F3A"},
}


def GET_order(bearer, order_id):
    user = TOKENS.get(bearer)
    if not user:
        return {"status": 401}
    order = ORDERS.get(order_id)
    if not order:
        return {"status": 404}
    # BUG: authenticated, but NO object-ownership check
    return {"status": 200, "order": order}


if __name__ == "__main__":
    print(f"[1] alice reads her order 1001: {GET_order('tok-alice', '1001')}")
    print(f"[2] alice increments to 1002 (bob's): {GET_order('tok-alice', '1002')}")
    print("\n[=] EVIDENCE: VERIFIED (lab) — alice's token read bob's order (CANARY-7F3A) by changing the")
    print("    path id. Authentication without per-object authorization = BOLA (API1:2023).")
