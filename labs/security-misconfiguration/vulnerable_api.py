#!/usr/bin/env python3
"""
❌ VULNERABLE API config — LAB ONLY. Pure Python 3 stdlib, offline, no deps.

API8:2023 SECURITY MISCONFIGURATION. An evaluator over an API deployment config flagging the classic
API-specific gaps: verbose stack traces returned to clients, permissive CORS ('*' with credentials),
missing security headers, debug mode on, unneeded HTTP methods (TRACE) enabled, and default/unauth
access to management/metrics endpoints.

Backs ../../API-OWASP-7-to-10.md.  Run:  python3 vulnerable_api.py
"""

CONFIG = {
    "debug": True,                                  # BUG
    "stack_traces_to_client": True,                 # BUG: leaks internals (CANARY below)
    "cors": {"allow_origin": "*", "allow_credentials": True},   # BUG: invalid + dangerous
    "security_headers": [],                         # BUG: none set
    "methods_enabled": ["GET", "POST", "PUT", "DELETE", "TRACE", "OPTIONS"],  # BUG: TRACE
    "management_endpoints": {"/actuator/env": "public", "/metrics": "public"},  # BUG: unauth
    "canary_env_leak": "CANARY-7F3A-db-url",
}
REQUIRED_HEADERS = {"Strict-Transport-Security", "X-Content-Type-Options", "Content-Security-Policy"}


def audit(c):
    f = []
    if c["debug"]: f.append("debug mode on in production")
    if c["stack_traces_to_client"]: f.append("verbose stack traces returned to clients")
    if c["cors"]["allow_origin"] == "*" and c["cors"]["allow_credentials"]:
        f.append("CORS '*' WITH credentials (invalid + dangerous)")
    missing = REQUIRED_HEADERS - set(c["security_headers"])
    if missing: f.append(f"missing security headers: {sorted(missing)}")
    if "TRACE" in c["methods_enabled"]: f.append("TRACE method enabled")
    pub = [e for e, v in c["management_endpoints"].items() if v == "public"]
    if pub: f.append(f"unauthenticated management endpoints: {pub}")
    return f


if __name__ == "__main__":
    for i in audit(CONFIG):
        print(f"    - {i}")
    print(f"\n[=] EVIDENCE: VERIFIED (lab) — {len(audit(CONFIG))} API misconfigurations; e.g. /actuator/env")
    print(f"    would leak {CONFIG['canary_env_leak']}. Defaults + debug + bad CORS = API8:2023.")
