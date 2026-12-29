# 🧪 Labs — API From The Trenches

Short, **runnable skill drills** that complement the write-ups: a *vulnerable* API handler, how to
*prove it*, and the *fixed* handler. They mirror the **OWASP API Security Top 10 (2023)** categories and
are the runnable companion to the field notes — the point is to sharpen the manual skill and see the fix
work.

> ⚠️ **Authorized / lab use only.** Deliberately-insecure samples. Run them only against targets you own
> (these offline stand-ins, or the local [`vuln-api/`](vuln-api/) *(Phase 2)*). Every sample uses
> **dummy data and canaries** (`CANARY-7F3A`) — no real secrets, nothing weaponized.

Each offline lab is **pure Python 3 stdlib** — no deps, no network, no services — so it runs anywhere
and in CI.

## Index

| Lab | Page it backs | OWASP API | Drill |
|---|---|---|---|
| [`bola/`](bola/) | [Broken-Object-Level-Authorization.md](../Broken-Object-Level-Authorization.md) | API1:2023 | Object by id, no ownership check → object-level authorization |
| [`broken-authentication/`](broken-authentication/) | [API-Broken-Authentication.md](../API-Broken-Authentication.md) | API2:2023 | `alg:none` JWT + key-in-URL → verified token + header key |
| [`bopla-mass-assignment/`](bopla-mass-assignment/) | [Mass-Assignment.md](../Mass-Assignment.md) | API3:2023 | Mass assignment + over-exposure → write/read allow-lists |
| [`bfla/`](bfla/) | [Broken-Function-Level-Authorization.md](../Broken-Function-Level-Authorization.md) | API5:2023 | Admin function, no role check → deny-by-default RBAC |
| [`resource-consumption/`](resource-consumption/) | [API-Rate-Limiting.md](../API-Rate-Limiting.md) | API4:2023 | No rate limit + unbounded page → lockout/rate-limit + clamped page |
| [`business-flows/`](business-flows/) | [API-OWASP-7-to-10.md](../API-OWASP-7-to-10.md) | API6:2023 | No anti-automation on a sensitive flow → quota + single-use + bot checks |
| [`ssrf/`](ssrf/) | [API-SSRF.md](../API-SSRF.md) | API7:2023 | Unvalidated webhook/fetch URL → scheme/host allow-list + range-block |
| [`graphql/`](graphql/) | [GraphQL.md](../GraphQL.md) | GraphQL | Introspection + depth/batch DoS → introspection off + depth/cost/batch limits |
| [`security-misconfiguration/`](security-misconfiguration/) | [API-OWASP-7-to-10.md](../API-OWASP-7-to-10.md) | API8:2023 | Verbose errors + CORS`*`+creds + public actuator → hardened baseline |
| [`improper-inventory/`](improper-inventory/) | [API-Versioning-Security.md](../API-Versioning-Security.md) | API9:2023 | Deprecated/unpatched v1 + exposed staging + shadow endpoints → managed inventory |
| [`unsafe-consumption/`](unsafe-consumption/) | [API-OWASP-7-to-10.md](../API-OWASP-7-to-10.md) | API10:2023 | Trusting a third-party response → validate upstream as untrusted input |

**✅ All 11 drills in — the OWASP API Top 10 (2023) + GraphQL (10/10 categories; API6 business-flows is under API-OWASP-7-to-10).**

*(Tool & recon pages — Burp, Postman, API-RECON, OpenAPI/Swagger — practise against the local
[`vuln-api/`](vuln-api/) target added in Phase 2.)*

## Run every offline lab at once

```bash
bash labs/run_all.sh      # runs all offline vulnerable_* + fixed_* (22 scripts), PASS/FAIL, non-zero exit on any error
```

A GitHub Actions workflow ([`.github/workflows/labs.yml`](../.github/workflows/labs.yml)) runs the same
harness on every push/PR touching `labs/`, so the drills never bit-rot. Pure Python 3 stdlib — no deps,
no network. A lab dir with a `.skip_run_all` marker is skipped.

## Live practice target — [`vuln-api/`](vuln-api/)

A deliberately-vulnerable **local JSON API** (localhost only, dummy data, broken by design) giving the
**tool & recon** pages a real target — Burp, Postman, API-RECON, OpenAPI/Swagger, ffuf, nuclei. Its
endpoints mirror the OWASP API Top 10 (2023) labs.

```bash
pip install flask && python3 labs/vuln-api/app.py      # http://127.0.0.1:5000/  (spec at /openapi.json)
```

**Host-safe:** the SSRF endpoint uses an in-process fake internal map (no real sockets). It needs Flask
+ a server, so it's **excluded from `run_all`/CI** (`.skip_run_all`). Per-endpoint guide in its
[README](vuln-api/README.md).

## Conventions

- `vulnerable_*` demonstrates the flaw; `fixed_*` is the remediation; both run standalone.
- Offline, deterministic, pure stdlib; dummy canaries; non-weaponized.
- Findings graded **EVIDENCE** (VERIFIED/…); factual claims graded **FACT** (Verified/Likely/Unverified).
  OWASP API / CWE IDs are named, not asserted — confirm the current number before a report.
