#!/usr/bin/env python3
"""
❌ VULNERABLE GraphQL — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

GRAPHQL-SPECIFIC ABUSE (cross-cuts the OWASP API Top 10). A minimal GraphQL-style resolver that models
three classic GraphQL problems:
  - INTROSPECTION enabled in production → the full schema (incl. admin-only fields/mutations) is dumped,
  - NO query DEPTH/COST limit → a deeply nested query causes exponential resolver work (DoS), and
  - NO batching/alias limit → one HTTP request runs thousands of operations (e.g. brute force, scraping).

Backs ../../GraphQL.md.  Run:  python3 vulnerable_api.py
"""

SCHEMA = {
    "Query": ["me", "user(id)", "orders"],
    "Mutation": ["updateProfile", "adminDeleteUser", "adminSetRole"],   # admin ops exposed
    "User": ["id", "email", "role", "passwordHash"],                    # sensitive field in schema
    "_secret": "CANARY-7F3A",
}
INTROSPECTION_ENABLED = True
DEPTH_LIMIT = None       # BUG: no limit
BATCH_LIMIT = None       # BUG: no limit


def introspect():
    # BUG: full schema exposed, including admin mutations + sensitive fields
    return SCHEMA if INTROSPECTION_ENABLED else {"error": "introspection disabled"}


def run_query(depth):
    # model resolver cost as exponential in nesting (friends-of-friends-of-...)
    if DEPTH_LIMIT is not None and depth > DEPTH_LIMIT:
        return {"error": "query too deep"}
    return {"resolver_calls": 2 ** depth}


def run_batch(n_operations):
    if BATCH_LIMIT is not None and n_operations > BATCH_LIMIT:
        return {"error": "batch too large"}
    return {"operations_executed": n_operations}


if __name__ == "__main__":
    s = introspect()
    print(f"[1] introspection dumped schema incl. {s['Mutation']} and sensitive field 'passwordHash'")
    print(f"[2] nested query depth=20 → {run_query(20)['resolver_calls']:,} resolver calls (DoS)")
    print(f"[3] one request ran {run_batch(5000)['operations_executed']} aliased operations (brute/scrape)")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — introspection exposed admin ops + a sensitive field "
          f"({SCHEMA['_secret']}); unbounded depth and batching enable DoS and mass abuse.")
