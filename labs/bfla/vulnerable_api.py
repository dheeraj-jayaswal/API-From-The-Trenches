#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API5:2023 BROKEN FUNCTION LEVEL AUTHORIZATION (BFLA). Administrative functions are reachable by regular
users because the endpoint checks authentication but not ROLE. The client UI hides the admin calls, but
the API doesn't enforce anything — a normal token can DELETE users and change roles (vertical priv-esc).

Backs ../../Broken-Function-Level-Authorization.md.  Run:  python3 vulnerable_api.py
"""

TOKENS = {"tok-alice": {"user": "alice", "role": "user"},
          "tok-root":  {"user": "root",  "role": "admin"}}
USERS = {"alice": "user", "bob": "user", "root": "admin"}
CANARY = "CANARY-7F3A"


def DELETE_user(bearer, target):
    # BUG: admin-only function, but no role check
    s = TOKENS.get(bearer)
    if not s:
        return {"status": 401}
    USERS.pop(target, None)
    return {"status": 200, "deleted": target, "by": s["user"], "role_checked": False}


def PUT_role(bearer, target, role):
    # BUG: privilege change reachable by anyone authenticated
    if bearer not in TOKENS:
        return {"status": 401}
    USERS[target] = role
    return {"status": 200, "set": f"{target}->{role}", "note": f"admin function, no authz · {CANARY}"}


if __name__ == "__main__":
    print(f"[1] low-priv alice DELETEs bob: {DELETE_user('tok-alice', 'bob')}")
    print(f"[2] low-priv alice promotes herself: {PUT_role('tok-alice', 'alice', 'admin')}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — a 'user' token performed admin-only functions (delete, role")
    print(f"    change, {CANARY}). Missing function-level authorization = BFLA (API5:2023).")
