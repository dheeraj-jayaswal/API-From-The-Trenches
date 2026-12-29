#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Administrative functions enforce ROLE server-side, deny-by-default, via a centralized policy. A regular
token is refused (403) on admin endpoints regardless of what the UI exposes or which route is hit.

Run:  python3 fixed_api.py
See ../../Broken-Function-Level-Authorization.md.
"""

TOKENS = {"tok-alice": {"user": "alice", "role": "user"},
          "tok-root":  {"user": "root",  "role": "admin"}}
USERS = {"alice": "user", "bob": "user", "root": "admin"}

ADMIN_FUNCS = {"DELETE_user", "PUT_role"}   # centralized policy: admin-only


def _require_admin(bearer, func):
    s = TOKENS.get(bearer)
    if not s:
        return None, {"status": 401}
    if func in ADMIN_FUNCS and s["role"] != "admin":    # FIX: role check, deny by default
        return None, {"status": 403, "reason": f"{s['role']} not permitted for {func}"}
    return s, None


def DELETE_user(bearer, target):
    s, err = _require_admin(bearer, "DELETE_user")
    if err:
        return err
    USERS.pop(target, None)
    return {"status": 200, "deleted": target, "by": s["user"]}


def PUT_role(bearer, target, role):
    s, err = _require_admin(bearer, "PUT_role")
    if err:
        return err
    USERS[target] = role
    return {"status": 200, "set": f"{target}->{role}"}


if __name__ == "__main__":
    print(f"[1] alice (user) DELETE bob: {DELETE_user('tok-alice', 'bob')}")
    print(f"[2] alice (user) promote self: {PUT_role('tok-alice', 'alice', 'admin')}")
    print(f"[3] root (admin) DELETE bob: {DELETE_user('tok-root', 'bob')}")
    print("\n[=] Per-function role checks, deny-by-default → the 'user' token is 403'd on admin functions.")
    print("    Enforce authorization server-side; hiding the UI call is not a control. Closed.")
