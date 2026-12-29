#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API3:2023 BROKEN OBJECT PROPERTY LEVEL AUTHORIZATION (BOPLA). Two halves, both present here:
  - MASS ASSIGNMENT (input): PATCH /api/users/{id} binds the whole JSON body onto the object, so the
    client can set properties it shouldn't (role, is_verified, balance), and
  - EXCESSIVE DATA EXPOSURE (output): the response serializes the FULL object, leaking internal/sensitive
    properties (password_hash, is_admin, internal_notes).

Backs ../../Mass-Assignment.md.  Run:  python3 vulnerable_api.py
"""

USERS = {
    "7": {"username": "alice", "email": "a@x.com", "role": "user", "is_verified": False,
          "balance": 0, "password_hash": "$2b$...CANARY-7F3A", "internal_notes": "flagged"},
}


def PATCH_user(user_id, body):
    u = USERS.get(user_id)
    if not u:
        return {"status": 404}
    u.update(body)                 # BUG: mass assignment — binds every client-supplied property
    return {"status": 200, "user": u}   # BUG: excessive data exposure — returns the whole object


if __name__ == "__main__":
    print("[*] client intends to update their email, but also sends privileged properties:")
    body = {"email": "new@x.com", "role": "admin", "is_verified": True, "balance": 1000000}
    resp = PATCH_user("7", body)
    u = resp["user"]
    print(f"    role now: {u['role']}  is_verified: {u['is_verified']}  balance: {u['balance']}")
    print(f"    response also leaked: password_hash={u['password_hash']!r} internal_notes={u['internal_notes']!r}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — mass assignment set role=admin/balance, and the response")
    print(f"    exposed password_hash (CANARY-7F3A). Both halves of BOPLA (API3:2023).")
