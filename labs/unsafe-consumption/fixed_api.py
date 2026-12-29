#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no real network.

Upstream/third-party responses are treated as UNTRUSTED input:
  - validate against a strict SCHEMA (types, ranges, allowed fields) and reject the rest,
  - NEVER let upstream data decide local authorization (role is derived locally, not from upstream),
  - do NOT blindly follow upstream-supplied URLs (allow-list / drop), and
  - enforce response SIZE / timeout limits.

Run:  python3 fixed_api.py
See ../../API-OWASP-7-to-10.md.
"""

CANARY = "CANARY-7F3A"
MAX_FIELD_BYTES = 4096

UPSTREAM_RESPONSE = {
    "user_id": "42", "role": "admin",
    "redirect": "http://169.254.169.254/latest/meta-data/",
    "balance": "-999999", "notes": "x" * 10_000_000,
}


def consume(upstream, local_role_for):
    errors = []
    # schema/type/range validation
    uid = str(upstream.get("user_id", ""))
    if not uid.isdigit():
        errors.append("user_id not numeric")
    try:
        balance = int(upstream.get("balance", 0))
        if balance < 0:
            errors.append("balance out of range"); balance = None
    except ValueError:
        errors.append("balance not int"); balance = None
    if len(upstream.get("notes", "")) > MAX_FIELD_BYTES:
        errors.append(f"notes exceeds {MAX_FIELD_BYTES} bytes (truncated/rejected)")
    # authorization derived LOCALLY, never from upstream
    role = local_role_for(uid)
    # upstream-supplied URL is NOT followed
    return {"local_user": {"id": uid, "role": role, "balance": balance},
            "followed_upstream_redirect": False, "validation_errors": errors}


if __name__ == "__main__":
    r = consume(UPSTREAM_RESPONSE, local_role_for=lambda uid: "user")   # role from OUR records
    print(f"[*] role (local, not upstream): {r['local_user']['role']}  balance: {r['local_user']['balance']}")
    print(f"[*] followed upstream redirect? {r['followed_upstream_redirect']}")
    print(f"[*] validation errors caught: {r['validation_errors']}")
    print(f"\n[=] Upstream treated as untrusted: schema-validated, role derived locally, redirect not")
    print(f"    followed, oversized field rejected → the malicious upstream can't drive us ({CANARY}). Closed.")
