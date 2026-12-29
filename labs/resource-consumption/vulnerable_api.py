#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API4:2023 UNRESTRICTED RESOURCE CONSUMPTION. The API applies no rate limit, no pagination cap, and no
cost control, so a single client can:
  - brute-force the login (no lockout / throttle), and
  - request an unbounded page size (?limit=1000000), making one call do huge work.

Backs ../../API-Rate-Limiting.md.  Run:  python3 vulnerable_api.py
"""

RECORDS = list(range(1_000_000))      # a large backing collection
CANARY = "CANARY-7F3A"


def login(user, password, attempt_log):
    # BUG: no rate limit / lockout — unlimited guesses
    attempt_log.append((user, password))
    return {"ok": password == CANARY}


def list_records(limit):
    # BUG: no max page size — client dictates the work
    served = RECORDS[:int(limit)]
    return {"count": len(served), "work_units": len(served)}


if __name__ == "__main__":
    log = []
    results = [login("admin", g, log)["ok"] for g in ["a", "b", "c", "d", "e", "f", CANARY]]
    print(f"[1] login: {len(log)} attempts processed with no throttle/lockout; cracked={any(results)}")
    big = list_records(1_000_000)
    print(f"[2] one request served {big['count']} records ({big['work_units']} work units) — no cap")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — unlimited auth attempts (brute force) and an unbounded page")
    print(f"    size (DoS / resource exhaustion). No rate/cost controls = API4:2023.")
