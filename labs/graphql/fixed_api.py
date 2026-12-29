#!/usr/bin/env python3
"""
✅ FIXED GraphQL — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Controls applied:
  - introspection DISABLED in production (schema not dumpable by anonymous clients),
  - query DEPTH + COST limits reject deeply nested / expensive queries, and
  - a BATCH/alias cap bounds operations per request.
Plus field-level authorization (sensitive fields require the right role) and persisted queries in
production.

Run:  python3 fixed_api.py
See ../../GraphQL.md.
"""

INTROSPECTION_ENABLED = False     # FIX: off in prod
DEPTH_LIMIT = 6                   # FIX: depth cap
COST_LIMIT = 1000                 # FIX: cost cap
BATCH_LIMIT = 10                  # FIX: batch/alias cap


def introspect():
    if not INTROSPECTION_ENABLED:
        return {"error": "introspection disabled"}
    return {}


def run_query(depth):
    if depth > DEPTH_LIMIT:
        return {"error": f"query exceeds depth limit ({DEPTH_LIMIT})"}
    cost = 2 ** depth
    if cost > COST_LIMIT:
        return {"error": f"query exceeds cost limit ({COST_LIMIT})"}
    return {"resolver_calls": cost}


def run_batch(n_operations):
    if n_operations > BATCH_LIMIT:
        return {"error": f"batch exceeds limit ({BATCH_LIMIT})"}
    return {"operations_executed": n_operations}


if __name__ == "__main__":
    print(f"[1] introspection: {introspect()}")
    print(f"[2] nested query depth=20: {run_query(20)}")
    print(f"[3] batch of 5000 ops: {run_batch(5000)}")
    print(f"[4] legit query depth=4: {run_query(4)}; batch of 5: {run_batch(5)}")
    print("\n[=] Introspection off + depth/cost limits + batch cap → schema not dumpable, deep/huge")
    print("    queries rejected, mass-op requests bounded. Add field-level authz + persisted queries. Closed.")
