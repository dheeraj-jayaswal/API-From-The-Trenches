#!/usr/bin/env python3
"""
❌ VULNERABLE API auth — LAB ONLY. Pure Python 3 stdlib (base64/json), offline.

API2:2023 BROKEN AUTHENTICATION. Several API-specific auth failures in one service:
  - accepts a JWT with alg:"none" (no signature) as a bearer token → forge any identity,
  - accepts an API key from the URL query string (logged in proxies/history/analytics),
  - the key never expires and is a weak, guessable value, and
  - no verification that the token was issued by this server.

Backs ../../API-Broken-Authentication.md.  Run:  python3 vulnerable_api.py
"""
import base64, json


def _b64u_dec(s): return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))

API_KEYS = {"key-123": "service-account"}       # weak, static, non-expiring


def authenticate(headers, query):
    # BUG 1: API key accepted from the query string
    if "api_key" in query and query["api_key"] in API_KEYS:
        return {"user": API_KEYS[query["api_key"]], "via": "query api_key"}
    # BUG 2: JWT accepted with alg:none, signature never verified
    auth = headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        tok = auth[7:]
        try:
            h, p, _ = tok.split(".")
            hdr = json.loads(_b64u_dec(h)); claims = json.loads(_b64u_dec(p))
            if hdr.get("alg") == "none":
                return {"user": claims.get("sub"), "role": claims.get("role"), "via": "alg:none (unverified)"}
        except Exception:
            pass
    return None


if __name__ == "__main__":
    print(f"[1] API key in URL: {authenticate({}, {'api_key': 'key-123'})}")
    forged = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode() + "." + \
             base64.urlsafe_b64encode(b'{"sub":"attacker","role":"admin"}').rstrip(b"=").decode() + "."
    print(f"[2] forged alg:none bearer: {authenticate({'Authorization': 'Bearer ' + forged}, {})}")
    print("\n[=] EVIDENCE: VERIFIED (lab) — forged admin identity accepted via alg:none, and a static key")
    print("    accepted from the URL. Weak/unverified API authentication = API2:2023 (CANARY-7F3A).")
