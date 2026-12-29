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

*(More drills land as the rollout continues — one per OWASP API Top 10 category + GraphQL. Tool & recon
pages — Burp, Postman, API-RECON, OpenAPI/Swagger — practise against the local [`vuln-api/`](vuln-api/)
target added in Phase 2.)*

## Conventions

- `vulnerable_*` demonstrates the flaw; `fixed_*` is the remediation; both run standalone.
- Offline, deterministic, pure stdlib; dummy canaries; non-weaponized.
- Findings graded **EVIDENCE** (VERIFIED/…); factual claims graded **FACT** (Verified/Likely/Unverified).
  OWASP API / CWE IDs are named, not asserted — confirm the current number before a report.
