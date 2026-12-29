#!/usr/bin/env python3
"""
✅ FIXED API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Controls applied:
  - RATE LIMITING + lockout on authentication (N attempts per window, then refuse), and
  - a server-enforced MAX PAGE SIZE (client limit is clamped), so one request can't do unbounded work.
(Plus: enforce request size/timeout/complexity limits and per-client quotas in production.)

Run:  python3 fixed_api.py
See ../../API-Rate-Limiting.md.
"""

RECORDS = list(range(1_000_000))
CANARY = "CANARY-7F3A"
MAX_PAGE = 100
LOCK_AFTER = 5
_attempts = {}


def login(user, password):
    if _attempts.get(user, 0) >= LOCK_AFTER:            # FIX: lockout / rate limit
        return {"ok": False, "error": "429 too many attempts"}
    if password == CANARY:
        _attempts[user] = 0
        return {"ok": True}
    _attempts[user] = _attempts.get(user, 0) + 1
    return {"ok": False}


def list_records(limit):
    served = RECORDS[:min(int(limit), MAX_PAGE)]        # FIX: clamp to server max
    return {"count": len(served), "work_units": len(served), "capped_at": MAX_PAGE}


if __name__ == "__main__":
    results = [login("admin", g) for g in ["a", "b", "c", "d", "e", "f", CANARY]]
    print(f"[1] login after {LOCK_AFTER} fails — last (correct) attempt: {results[-1]}")
    big = list_records(1_000_000)
    print(f"[2] request for 1,000,000 records served only {big['count']} (capped at {big['capped_at']})")
    print("\n[=] Lockout stops brute force (the correct password is refused once locked) and the page size")
    print("    is clamped server-side → one request can't exhaust resources. Add quotas/timeouts too. Closed.")
