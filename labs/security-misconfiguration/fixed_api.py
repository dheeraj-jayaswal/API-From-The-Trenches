#!/usr/bin/env python3
"""
✅ FIXED API config — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

Hardened API deployment: debug off, generic client errors (full detail server-side only), strict CORS
(explicit origin allow-list), the standard security headers set, only required HTTP methods, and
management/metrics endpoints authenticated + network-restricted. Same auditor → no findings.

Run:  python3 fixed_api.py
See ../../API-OWASP-7-to-10.md.
"""

CONFIG = {
    "debug": False,
    "stack_traces_to_client": False,
    "cors": {"allow_origin": "https://app.example.com", "allow_credentials": True},   # explicit origin
    "security_headers": ["Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy"],
    "methods_enabled": ["GET", "POST", "PUT", "DELETE", "OPTIONS"],   # no TRACE
    "management_endpoints": {"/actuator/env": "authenticated", "/metrics": "authenticated"},
}
REQUIRED_HEADERS = {"Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy"}


def audit(c):
    f = []
    if c["debug"]: f.append("debug on")
    if c["stack_traces_to_client"]: f.append("stack traces to client")
    if c["cors"]["allow_origin"] == "*" and c["cors"]["allow_credentials"]: f.append("CORS * + creds")
    if REQUIRED_HEADERS - set(c["security_headers"]): f.append("missing headers")
    if "TRACE" in c["methods_enabled"]: f.append("TRACE enabled")
    if [e for e, v in c["management_endpoints"].items() if v == "public"]: f.append("public mgmt endpoints")
    return f


if __name__ == "__main__":
    print(f"[*] audit findings: {audit(CONFIG) or 'none'}")
    print("\n[=] Debug off, generic errors, explicit CORS origin, headers set, TRACE off, mgmt endpoints")
    print("    authenticated → the API8 misconfigurations are closed. Harden the baseline + gate in CI. Closed.")
