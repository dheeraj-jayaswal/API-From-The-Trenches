#!/usr/bin/env python3
"""
❌ VULNERABLE API inventory — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API9:2023 IMPROPER INVENTORY MANAGEMENT. The org ships v3 (patched), but older/undocumented hosts stay
reachable: a deprecated v1 that still lacks a security fix, a non-production "staging" host exposed to
the internet, and endpoints missing from the API docs (shadow APIs). An attacker enumerates versions and
simply uses the weakest one.

Backs ../../API-Versioning-Security.md.  Run:  python3 vulnerable_api.py
"""

# deployed hosts/versions the attacker discovers (router, DNS, JS, wayback, guessing)
DEPLOYMENTS = {
    "https://api.example.com/v3/users":      {"documented": True,  "deprecated": False, "has_fix": True},
    "https://api.example.com/v1/users":      {"documented": False, "deprecated": True,  "has_fix": False},  # BUG: live + unpatched
    "https://staging-api.example.com/v2/users": {"documented": False, "deprecated": False, "has_fix": False}, # BUG: staging exposed
    "https://api.example.com/internal/debug":   {"documented": False, "deprecated": False, "has_fix": False}, # BUG: shadow endpoint
}
CANARY = "CANARY-7F3A"


def attack_surface():
    weak = []
    for host, m in DEPLOYMENTS.items():
        if (not m["has_fix"]) or m["deprecated"] or (not m["documented"]):
            weak.append((host, m))
    return weak


if __name__ == "__main__":
    print("[*] attacker enumerates versions/hosts and finds reachable weak endpoints:")
    for host, m in attack_surface():
        why = []
        if not m["has_fix"]: why.append("unpatched")
        if m["deprecated"]: why.append("deprecated-but-live")
        if not m["documented"]: why.append("undocumented/shadow")
        print(f"    - {host}  [{', '.join(why)}]")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — a patched v3 doesn't help while an unpatched v1 and a staging")
    print(f"    host stay reachable ({CANARY}). Unmanaged inventory = API9:2023; attackers use the weakest version.")
