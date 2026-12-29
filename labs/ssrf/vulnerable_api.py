#!/usr/bin/env python3
"""
❌ VULNERABLE API — LAB ONLY. Pure Python 3 stdlib, offline, no real network.

API7:2023 SERVER SIDE REQUEST FORGERY. A common API feature — register a webhook / fetch-by-URL / import
from URL — passes a client-supplied URL to a server-side request with no validation. The attacker points
it at internal-only targets (cloud metadata, internal services) the API server can reach but they can't.
The fetch is SIMULATED against a fake internal map (no real sockets).

Backs ../../API-SSRF.md.  Run:  python3 vulnerable_api.py
"""
from urllib.parse import urlparse

INTERNAL = {
    "169.254.169.254": {"/latest/meta-data/iam/security-credentials/role": "CANARY-7F3A-cloud-cred"},
    "10.0.0.5:8500": {"/v1/kv/db-password": "CANARY-7F3A-dbpw"},   # internal service (e.g. Consul)
}


def register_webhook(url):
    # BUG: server fetches the client URL with no validation (SSRF)
    p = urlparse(url); host = p.netloc or p.hostname
    if host in INTERNAL:
        return {"status": 200, "fetched": host, "body": INTERNAL[host].get(p.path, "<200>")}
    return {"status": 200, "fetched": "external", "url": url}


if __name__ == "__main__":
    print("[1] intended (external callback):", register_webhook("https://hooks.example.com/abc"))
    print("[2] SSRF → cloud metadata:",
          register_webhook("http://169.254.169.254/latest/meta-data/iam/security-credentials/role"))
    print("[3] SSRF → internal KV store:", register_webhook("http://10.0.0.5:8500/v1/kv/db-password"))
    print("\n[=] EVIDENCE: VERIFIED (lab) — the API server fetched internal-only targets and returned")
    print("    cloud creds + DB password (CANARY-7F3A). Unvalidated server-side fetch = API7:2023 SSRF.")
