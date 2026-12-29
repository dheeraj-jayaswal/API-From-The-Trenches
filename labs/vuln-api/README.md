# 🚨 VulnAPI — Deliberately-Vulnerable Local JSON API (lab only)

A small, intentionally-insecure REST/JSON API that gives the **tool & recon** pages in this repo a
**real local target** to drive against — Burp, Postman, API-RECON, OpenAPI/Swagger review, ffuf, nuclei.
Endpoints mirror the **OWASP API Security Top 10 (2023)** labs.

> ⚠️ **Authorized / lab use only.** Runs on **127.0.0.1 only**, dummy data + canaries (`CANARY-7F3A`),
> broken **by design**. Never expose it, deploy it, or point tools at anything but this app on your own
> machine. **Host-safety:** the SSRF endpoint hits an in-process fake internal map (no real sockets).

Excluded from `run_all.sh` / CI (needs Flask + a server; marked `.skip_run_all`).

## Run

```bash
pip install flask
python3 app.py           # http://127.0.0.1:5000/  (spec at /openapi.json)
```

## Endpoints → OWASP API Top 10 (2023)

| Endpoint | OWASP API | Backs lab |
|---|---|---|
| `GET /api/orders/{id}` (Bearer) | API1 BOLA | [`../bola/`](../bola/) |
| `GET /api/me` (Bearer JWT) | API2 Broken Auth (`alg:none`) | [`../broken-authentication/`](../broken-authentication/) |
| `PATCH /api/users/{id}` | API3 BOPLA / mass assignment | [`../bopla-mass-assignment/`](../bopla-mass-assignment/) |
| `GET /api/records?limit=` | API4 Resource consumption | [`../resource-consumption/`](../resource-consumption/) |
| `POST /api/admin/delete?user=` (Bearer) | API5 BFLA | [`../bfla/`](../bfla/) |
| `POST /api/redeem?code=` | API6 Business flow | [`../business-flows/`](../business-flows/) |
| `GET /api/fetch?url=` | API7 SSRF (confined) | [`../ssrf/`](../ssrf/) |
| `GET /actuator/env` | API8 Misconfiguration | [`../security-misconfiguration/`](../security-misconfiguration/) |
| `GET /api/v1/users` | API9 Improper inventory | [`../improper-inventory/`](../improper-inventory/) |
| `POST /api/import?source=` | API10 Unsafe consumption | [`../unsafe-consumption/`](../unsafe-consumption/) |
| `POST /graphql` | GraphQL (introspection + depth/batch) | [`../graphql/`](../graphql/) |

## Per-tool practice

```bash
# Recon / discovery
nmap -sV -p 5000 127.0.0.1
ffuf -u http://127.0.0.1:5000/FUZZ -w wordlist.txt            # finds /actuator/env, /api/v1/..., /openapi.json
nuclei -u http://127.0.0.1:5000                               # misconfig/exposure templates
curl -s http://127.0.0.1:5000/openapi.json                    # (partial) spec — note the shadow endpoints it omits

# Exploitation practice (manual, then Burp/Postman)
curl -H "Authorization: Bearer tok-alice" http://127.0.0.1:5000/api/orders/1002     # BOLA
curl -X PATCH http://127.0.0.1:5000/api/users/7 -H 'Content-Type: application/json' -d '{"role":"admin"}'  # BOPLA
curl -H "Authorization: Bearer tok-alice" -X POST "http://127.0.0.1:5000/api/admin/delete?user=bob"        # BFLA
# API2: craft an alg:none JWT and send as Authorization: Bearer <h>.<p>.
```

Route everything through **Burp** or **Postman** to inspect/modify requests and chain findings.

> Each finding here is **VERIFIED by design** (you planted it). The point is API-testing fluency and
> seeing the fixes from the offline labs matter. Confirm any OWASP API/CWE mapping before a real report.
