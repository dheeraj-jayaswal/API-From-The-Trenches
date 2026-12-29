#!/usr/bin/env python3
"""
✅ FIXED API inventory — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

The inventory is managed: deprecated versions are RETIRED (410 Gone / removed), non-production hosts are
NOT internet-exposed, and every reachable endpoint is documented and patched. A governance check fails
the deployment if any reachable host is unpatched, deprecated-but-live, undocumented, or a non-prod host
is public — so drift is caught before release.

Run:  python3 fixed_api.py
See ../../API-Versioning-Security.md.
"""

DEPLOYMENTS = {
    "https://api.example.com/v3/users": {"documented": True, "deprecated": False, "has_fix": True,
                                         "public": True, "non_prod": False},
    # v1 retired (410), staging not public, no shadow endpoints
    "https://api.example.com/v1/users": {"documented": True, "deprecated": True, "has_fix": True,
                                         "public": False, "non_prod": False, "status": "410 Gone"},
}


def governance_check(deployments):
    problems = []
    for host, m in deployments.items():
        reachable = m.get("public", True) and m.get("status") != "410 Gone"
        if not reachable:
            continue
        if not m["has_fix"]: problems.append((host, "unpatched"))
        if m["deprecated"]: problems.append((host, "deprecated-but-live"))
        if not m["documented"]: problems.append((host, "undocumented/shadow"))
        if m.get("non_prod"): problems.append((host, "non-prod exposed"))
    return problems


if __name__ == "__main__":
    probs = governance_check(DEPLOYMENTS)
    print(f"[*] reachable weak endpoints: {probs or 'none'}")
    print("\n[=] Deprecated versions retired (410), non-prod not public, all reachable endpoints documented")
    print("    + patched, drift caught by a governance check in CI → attack surface is managed. Closed.")
