#!/usr/bin/env python3
"""
✅ FIXED API auth — LAB ONLY. Pure Python 3 stdlib (hmac/hashlib/base64/json/time), offline.

Fixes:
  - JWTs are verified: the server PINS the algorithm (HS256 here) and checks the signature with its own
    secret and the `exp` claim — alg:none and forged tokens are rejected,
  - API keys are accepted ONLY from a header (never the query string), and
  - keys are high-entropy and checked in constant time.

Run:  python3 fixed_api.py
See ../../API-Broken-Authentication.md.
"""
import base64, hmac, hashlib, json, time


def _b64u(b): return base64.urlsafe_b64encode(b).rstrip(b"=")
def _b64u_dec(s): return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))

EXPECTED_ALG = "HS256"
SERVER_SECRET = b"server-only-signing-secret"
VALID_KEY = "k_" + hashlib.sha256(b"high-entropy").hexdigest()[:32]


def _issue(sub, role, ttl=300):
    hdr = _b64u(json.dumps({"alg": "HS256", "typ": "JWT"}).encode())
    pay = _b64u(json.dumps({"sub": sub, "role": role, "exp": int(time.time()) + ttl}).encode())
    sig = _b64u(hmac.new(SERVER_SECRET, hdr + b"." + pay, hashlib.sha256).digest())
    return (hdr + b"." + pay + b"." + sig).decode()


def _verify_jwt(tok):
    try:
        h, p, s = tok.encode().split(b".")
    except ValueError:
        return None
    if json.loads(_b64u_dec(h)).get("alg") != EXPECTED_ALG:        # FIX: pin alg (reject none)
        return None
    expected = _b64u(hmac.new(SERVER_SECRET, h + b"." + p, hashlib.sha256).digest())
    if not hmac.compare_digest(expected, s):                       # FIX: verify signature
        return None
    claims = json.loads(_b64u_dec(p))
    if claims.get("exp", 0) < time.time():                         # FIX: expiry
        return None
    return claims


def authenticate(headers, query):
    if "api_key" in query:
        return {"error": "API key in query string is rejected — use a header"}   # FIX: header only
    key = headers.get("X-API-Key")
    if key and hmac.compare_digest(key, VALID_KEY):
        return {"user": "service-account", "via": "header api key"}
    auth = headers.get("Authorization", "")
    if auth.startswith("Bearer "):
        claims = _verify_jwt(auth[7:])
        if claims:
            return {"user": claims["sub"], "role": claims.get("role"), "via": "verified JWT"}
    return None


if __name__ == "__main__":
    forged = base64.urlsafe_b64encode(b'{"alg":"none"}').rstrip(b"=").decode() + "." + \
             base64.urlsafe_b64encode(b'{"sub":"attacker","role":"admin"}').rstrip(b"=").decode() + "."
    print(f"[1] forged alg:none bearer: {authenticate({'Authorization': 'Bearer ' + forged}, {})}")
    print(f"[2] API key in query: {authenticate({}, {'api_key': 'key-123'})}")
    print(f"[3] legit issued JWT: {authenticate({'Authorization': 'Bearer ' + _issue('alice','user')}, {})}")
    print("\n[=] alg pinned + signature + exp verified, API keys header-only + high-entropy → forged and")
    print("    query-key auth rejected; only server-issued tokens pass. Closed.")
