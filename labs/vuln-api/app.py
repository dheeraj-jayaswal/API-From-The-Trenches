#!/usr/bin/env python3
"""
🚨 DELIBERATELY-VULNERABLE JSON API — LAB TARGET ONLY. 🚨

A small, intentionally-insecure REST/JSON API giving the tool & recon pages in this repo a REAL local
target — Burp, Postman, API-RECON, OpenAPI/Swagger review, ffuf, nuclei. Endpoints mirror the OWASP API
Security Top 10 (2023) labs.

────────────────────────────────────────────────────────────────────────────────────────────────────
⚠️  RUN ONLY ON A HOST YOU OWN, FOR YOUR OWN LEARNING. Binds to 127.0.0.1 only. Do NOT expose it, deploy
    it, or point it at anything but itself. Dummy data + canaries (CANARY-7F3A); no real secrets.
    Broken BY DESIGN. Host-safety: the SSRF endpoint hits an in-process fake internal map (no real
    sockets), so running the target cannot pivot off your machine.
────────────────────────────────────────────────────────────────────────────────────────────────────

Requires Flask:  pip install flask
Run:             python3 app.py       (then hit http://127.0.0.1:5000/)
See README.md for the per-tool / per-endpoint guide and OpenAPI at /openapi.json.
"""
import base64
import json
from urllib.parse import urlparse
from flask import Flask, request, jsonify

app = Flask(__name__)
CANARY = "CANARY-7F3A"

TOKENS = {"tok-alice": {"user": "alice", "role": "user"},
          "tok-root": {"user": "root", "role": "admin"}}
ORDERS = {"1001": {"owner": "alice", "total": "$20"},
          "1002": {"owner": "bob", "total": "$9000", "card_last4": f"{CANARY}"}}
USERS = {"7": {"username": "alice", "email": "a@x.com", "role": "user",
               "password_hash": f"$2b$...{CANARY}", "internal_notes": "flagged"}}
INTERNAL = {"169.254.169.254": {"/latest/meta-data/": f"{CANARY}-cloud-cred"}}


def _auth():
    a = request.headers.get("Authorization", "")
    tok = a[7:] if a.startswith("Bearer ") else a
    return TOKENS.get(tok)


@app.route("/")
def index():
    return jsonify({
        "name": "VulnAPI (lab)", "spec": "/openapi.json",
        "endpoints": {
            "GET /api/orders/<id>": "BOLA (API1) — no ownership check",
            "GET /api/me": "Broken auth (API2) — accepts alg:none JWT",
            "PATCH /api/users/<id>": "BOPLA (API3) — mass assignment + over-exposure",
            "GET /api/records?limit=": "Resource consumption (API4) — unbounded page",
            "POST /api/admin/delete?user=": "BFLA (API5) — no role check",
            "POST /api/redeem?code=": "Business flow (API6) — no single-use limit",
            "GET /api/fetch?url=": "SSRF (API7) — confined",
            "GET /actuator/env": "Misconfig (API8) — unauth, leaks env",
            "GET /api/v1/users": "Improper inventory (API9) — deprecated unpatched version",
            "POST /api/import?source=": "Unsafe consumption (API10) — trusts upstream response",
            "POST /graphql": "GraphQL — introspection on + no depth/batch limit",
        }})


@app.route("/openapi.json")
def openapi():
    # intentionally partial spec (also an API9/API8 discovery aid)
    return jsonify({"openapi": "3.0.0", "info": {"title": "VulnAPI", "version": "3.0"},
                    "paths": {"/api/orders/{id}": {}, "/api/users/{id}": {}, "/api/records": {}}})


@app.route("/api/orders/<oid>")
def get_order(oid):
    if not _auth():
        return jsonify({"error": "unauthorized"}), 401
    return jsonify(ORDERS.get(oid, {"error": "not found"}))   # BUG: BOLA, no ownership check


@app.route("/api/me")
def me():
    # BUG: accepts alg:none JWT, signature never verified (API2)
    a = request.headers.get("Authorization", "")
    tok = a[7:] if a.startswith("Bearer ") else a
    try:
        h, p, _ = tok.split(".")
        hdr = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
        claims = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
        if hdr.get("alg") == "none":
            return jsonify({"accepted": True, "claims": claims})
        return jsonify({"accepted": False, "note": "lab only verifies alg:none"})
    except Exception:
        return jsonify({"error": "send Bearer <jwt>"}), 400


@app.route("/api/users/<uid>", methods=["PATCH", "GET"])
def patch_user(uid):
    u = USERS.get(uid)
    if not u:
        return jsonify({"error": "not found"}), 404
    if request.method == "PATCH":
        u.update(request.get_json(silent=True) or {})   # BUG: mass assignment (API3)
    return jsonify(u)                                     # BUG: excessive data exposure (API3)


@app.route("/api/records")
def records():
    limit = int(request.args.get("limit", 10))           # BUG: no max page cap (API4)
    return jsonify({"count": min(limit, 1_000_000), "note": "no server-side cap"})


@app.route("/api/admin/delete", methods=["POST", "GET"])
def admin_delete():
    if not _auth():
        return jsonify({"error": "unauthorized"}), 401
    # BUG: no role check (API5) — any authenticated token reaches this admin function
    return jsonify({"deleted": request.args.get("user", ""), "role_checked": False, "canary": CANARY})


@app.route("/api/redeem", methods=["POST", "GET"])
def redeem():
    # BUG: no single-use / per-account limit (API6)
    return jsonify({"code": request.args.get("code", ""), "accepted": True, "note": "no anti-automation"})


@app.route("/api/fetch")
def fetch():
    url = request.args.get("url", "")
    host = urlparse(url).netloc or urlparse(url).hostname or ""
    if host in INTERNAL:                                  # BUG: SSRF (API7) — confined to fake map
        return jsonify({"fetched_internal": host, "body": list(INTERNAL[host].values())[0]})
    return jsonify({"note": "only the in-process fake internal map is reachable in this lab", "url": url})


@app.route("/actuator/env")
def actuator_env():
    # BUG: unauthenticated management endpoint leaking env (API8)
    return jsonify({"db_url": f"postgres://user:{CANARY}-dbpw@10.0.0.5/app", "debug": True})


@app.route("/api/v1/users")
def deprecated_v1():
    # BUG: deprecated, undocumented, unpatched version still live (API9)
    return jsonify({"version": "v1-deprecated", "note": "unpatched; should be 410 Gone", "canary": CANARY})


GQL_SCHEMA = {
    "Query": ["me", "user(id)", "orders"],
    "Mutation": ["updateProfile", "adminDeleteUser", "adminSetRole"],   # admin ops exposed
    "User": ["id", "email", "role", "passwordHash"],                    # sensitive field in schema
    "_secret": CANARY,
}


@app.route("/graphql", methods=["POST", "GET"])
def graphql():
    # BUG: introspection enabled in prod + no depth/cost/batch limit (GraphQL lab)
    q = (request.get_json(silent=True) or {}).get("query") if request.method == "POST" else request.args.get("query", "")
    q = q or ""
    if "__schema" in q or "introspection" in q.lower():
        return jsonify({"data": {"__schema": GQL_SCHEMA}})       # full schema dumped
    if "batch" in q.lower():
        return jsonify({"note": "no batch/alias limit — thousands of ops per request accepted"})
    # model unbounded nesting cost
    depth = q.count("{")
    return jsonify({"depth": depth, "resolver_calls": 2 ** min(depth, 30),
                    "note": "no depth/cost limit" if depth > 6 else "ok"})


# in-process fake upstream (API10) — no real network
_UPSTREAM = {"partner": {"user_id": "7", "role": "admin",
                         "redirect": "http://169.254.169.254/latest/meta-data/",
                         "balance": "-999999", "notes": "x" * 1000}}


@app.route("/api/import", methods=["POST", "GET"])
def import_from_upstream():
    # BUG: trusts the third-party/upstream response implicitly (API10 Unsafe Consumption)
    src = request.args.get("source", "partner")
    up = _UPSTREAM.get(src, {})
    if not up:
        return jsonify({"error": "unknown source"}), 404
    # trust upstream: role taken from upstream, redirect "followed", no validation
    return jsonify({"imported": True, "role_from_upstream": up.get("role"),
                    "followed_redirect": up.get("redirect"), "balance": up.get("balance"),
                    "note": f"upstream response trusted without validation · {CANARY}"})


if __name__ == "__main__":
    print("🚨 VulnAPI (lab) on http://127.0.0.1:5000 — deliberately vulnerable, localhost only.")
    app.run(host="127.0.0.1", port=5000, debug=True)   # debug=True is itself a deliberate API8 misconfig
