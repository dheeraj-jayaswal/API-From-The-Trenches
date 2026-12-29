#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

The endpoint enforces OBJECT-LEVEL AUTHORIZATION: after resolving the caller from the token, it checks
that the caller owns the requested object and returns 404/403 otherwise. Sequential ids are kept to
prove the authz check — not id unguessability — is the control.

Run:  python3 fixed_api.py
See ../../Broken-Object-Level-Authorization.md.
"""

TOKENS = {"tok-alice": "alice", "tok-bob": "bob"}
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
    if order["owner"] != user:                 # FIX: object-level authorization
        return {"status": 404}                 # 404 (not 403) to avoid confirming existence
    return {"status": 200, "order": order}


if __name__ == "__main__":
    print(f"[1] alice reads her order 1001: {GET_order('tok-alice', '1001')}")
    print(f"[2] alice tries bob's order 1002: {GET_order('tok-alice', '1002')}")
    print(f"[3] bob reads his order 1002: {GET_order('tok-bob', '1002')}")
    print("\n[=] Ownership enforced server-side → the cross-user read returns 404; CANARY-7F3A stays bob's.")
    print("    Check authorization on every object access; unguessable ids are not a control. Closed.")
