#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no real network.

API10:2023 UNSAFE CONSUMPTION OF APIS. The service calls a third-party/upstream API and TRUSTS its
response implicitly — no schema validation, no size/type checks, following redirects blindly, and
passing upstream data straight into a sink. A compromised or malicious upstream (or a MITM) feeds
hostile data that the service acts on: an injected field drives an internal action, and an oversized
response is ingested without limit.

The "third-party" is modeled in-process (no real network). Backs ../../API-OWASP-7-to-10.md.
Run:  python3 vulnerable_api.py
"""

CANARY = "CANARY-7F3A"

# a malicious/compromised upstream response (attacker-influenced)
UPSTREAM_RESPONSE = {
    "user_id": "42",
    "role": "admin",                       # upstream shouldn't decide our roles, but we trust it
    "redirect": "http://169.254.169.254/latest/meta-data/",  # we follow it blindly
    "balance": "-999999",                  # unvalidated value
    "notes": "x" * 10_000_000,             # oversized field, ingested without limit
}


def consume(upstream):
    # BUG: trust upstream implicitly — no schema/type/size validation
    local_user = {"id": upstream["user_id"]}
    local_user["role"] = upstream["role"]            # BUG: upstream dictates our authorization
    local_user["balance"] = int(upstream["balance"]) # BUG: no range validation
    fetched = f"<followed {upstream['redirect']}>"   # BUG: blindly follow upstream-supplied URL (SSRF)
    ingested = len(upstream["notes"])                # BUG: no size cap
    return {"local_user": local_user, "followed": fetched, "ingested_bytes": ingested}


if __name__ == "__main__":
    r = consume(UPSTREAM_RESPONSE)
    print(f"[*] role set from upstream: {r['local_user']['role']}  balance: {r['local_user']['balance']}")
    print(f"[*] blindly followed upstream redirect: {r['followed']}")
    print(f"[*] ingested {r['ingested_bytes']:,} bytes from one field (no cap)")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — trusting the upstream let it set our role=admin, drive an")
    print(f"    SSRF via its redirect, and feed an oversized payload ({CANARY}). Unsafe consumption = API10:2023.")
