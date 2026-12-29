#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Both halves fixed with explicit allow-lists:
  - INPUT: only client-writable properties are bound (a write allow-list); privileged fields (role,
    is_verified, balance) are ignored when sent by the client, and
  - OUTPUT: only a defined set of safe properties is serialized (a read allow-list / DTO); internal
    fields (password_hash, internal_notes) never leave the server.

Run:  python3 fixed_api.py
See ../../Mass-Assignment.md.
"""

USERS = {
    "7": {"username": "alice", "email": "a@x.com", "role": "user", "is_verified": False,
          "balance": 0, "password_hash": "$2b$...CANARY-7F3A", "internal_notes": "flagged"},
}

WRITABLE = {"email", "username"}                 # client may change only these
PUBLIC = {"username", "email", "role", "is_verified"}   # serialize only these back


def PATCH_user(user_id, body):
    u = USERS.get(user_id)
    if not u:
        return {"status": 404}
    applied = {k: v for k, v in body.items() if k in WRITABLE}   # FIX: write allow-list
    u.update(applied)
    dto = {k: u[k] for k in PUBLIC}                              # FIX: read allow-list (DTO)
    return {"status": 200, "user": dto, "ignored": [k for k in body if k not in WRITABLE]}


if __name__ == "__main__":
    body = {"email": "new@x.com", "role": "admin", "is_verified": True, "balance": 1000000}
    resp = PATCH_user("7", body)
    print(f"[*] response: {resp['user']}")
    print(f"[*] ignored privileged fields: {resp['ignored']}")
    print(f"[*] password_hash in response? {'password_hash' in resp['user']}")
    print("\n[=] Write allow-list drops role/is_verified/balance; read allow-list keeps password_hash")
    print("    (CANARY-7F3A) and internal_notes server-side. Both BOPLA halves closed.")
