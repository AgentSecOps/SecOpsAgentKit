---
name: review-whitebox
description: >
  White-box application security review with exploit verification: attack-surface and route
  inventory, source-to-sink taint tracing for injection, deserialization, SSRF, path traversal and
  template injection, authorization review for BOLA/IDOR, BFLA and mass assignment,
  authentication and business-logic flaws (race conditions, workflow bypass), project-specific
  Semgrep taint rules, and minimal proof-of-concept scripts run against a local instance before a
  finding is reported. Use when: (1) performing a source-code security review or OSWE-style
  code-to-exploit analysis, (2) hunting logic and authorization bugs scanners miss, (3) confirming
  whether a SAST finding is actually exploitable, (4) re-verifying a fix by re-running the PoC,
  (5) reviewing the security impact of a pull request.
version: 0.1.0
maintainer: asrour
category: appsec
tags: [code-review, white-box, taint-analysis, idor, bola, business-logic, authorization, exploit-verification, semgrep, oswe]
frameworks: [OWASP, CWE]
dependencies:
  tools: [python3, git]
  optional: [semgrep, rg, docker]
references:
  - https://owasp.org/API-Security/editions/2023/en/0x11-t10/
  - https://owasp.org/www-project-web-security-testing-guide/
  - https://semgrep.dev/docs/writing-rules/data-flow/taint-mode
---

# White-Box Review to Verified Exploit

## Overview

Scanners match patterns; they don't know that user A must not read user B's invoice, or that the
refund endpoint can be called twice in parallel. This skill is the manual method: map the attack
surface, trace untrusted input to dangerous sinks, review authorization per object and function,
and **prove each finding with a minimal PoC against a local instance** before reporting it.

A finding is reported in one of three states:

- **Confirmed**: PoC reproduced it (exit 0) against the local or authorized instance
- **Likely**: complete source-to-sink path with no effective control, but not reproducible locally
  (state why: needs a production-only integration, a race window, etc.)
- **Not exploitable**: record the control that stops it, so nobody re-reviews the same path

**Authorization**: run PoCs only against a local build (`docker compose up`) or a test instance
you are explicitly authorized to test, with test accounts and test data.

## Quick Start

```bash
# 1. Attack surface: every HTTP route with its auth markers, highest review priority first
scripts/route_inventory.py src/ --output routes.md

# 2. Broad SAST baseline (sast-semgrep skill), then sink-first manual review
semgrep scan --metrics=off --config p/security-audit --json --output semgrep.json src/

# 3. Run the target locally and verify a hypothesis with a PoC
docker compose up -d
cp assets/poc_template.py poc_wb001.py     # fill in FINDING and exploit()
python3 poc_wb001.py --target http://127.0.0.1:8000 --attacker-token "$USER_A_TOKEN"
```

## Core Workflows

### Workflow 1: Map the Attack Surface

1. Run `scripts/route_inventory.py` (Flask, FastAPI, Django, Express-style routers, Spring, Go
   routers). `high` = object ID in the path and no auth marker; `medium` = state-changing and no
   marker. "No marker" is a lead: confirm whether global middleware, a router prefix or the
   gateway applies auth
2. Add entry points the script can't see: GraphQL resolvers, gRPC services, WebSocket handlers,
   message consumers, webhooks, scheduled jobs, CLI commands, file importers
3. Read the auth setup once: middleware order, which routes are explicitly public, how the
   current user and tenant are resolved, and where roles are checked
4. Mark trust boundaries (internet, internal services, database, third parties, LLM); the `pytm`
   skill can model them for larger systems

### Workflow 2: Source-to-Sink Tracing

Work sink-first: there are fewer sinks than sources.

1. Grep the sinks for the languages present (`references/sinks.md` has per-language tables and
   ready `rg` commands)
2. For each call site, trace the argument backwards hop by hop (`file:line` for each) to a source:
   request data, headers, uploaded files, queue messages, stored data written by another user
   (second-order), LLM output
3. At each hop, note transformations: validation, type conversion, encoding, allowlists. Decide
   whether the control is effective for **this** sink (HTML escaping does not stop SQL injection;
   `os.path.join` does not stop absolute paths)
4. Confirmed path pattern used more than once? Encode it as a Semgrep taint rule from
   `assets/taint-rule-template.yaml` with `# ruleid:` / `# ok:` tests, and run it over the whole
   codebase to find siblings:

```bash
semgrep scan --metrics=off --test taint-rules/                  # rule tests pass
semgrep scan --metrics=off --config taint-rules/ src/           # find every instance
```

Start triage of existing SAST output here too: a Semgrep or Bandit finding becomes **Confirmed**
only after the path and the missing control are verified and the PoC works.

### Workflow 3: Authorization Review

1. Build the authorization matrix from the route inventory: routes x roles (anonymous, user,
   other user, other tenant, admin)
2. For every route with an object identifier, find the data access and check it is scoped to the
   caller on **every** verb (BOLA, CWE-639)
3. Check role enforcement server-side for admin and internal functions (BFLA, CWE-285), and model
   binding from request bodies (mass assignment, CWE-915)
4. Use the checklists in `references/authz_logic.md` (BOLA, BFLA, property-level, multi-tenant,
   GraphQL)

### Workflow 4: Authentication and Business Logic

Walk each sensitive flow (signup, login, MFA, password reset, payment, refund, invitation, role
change, export) as a state machine:

- Can a step be skipped or replayed by calling its endpoint directly?
- Which values does the server trust from the client (price, amount, role, user ID, state)?
- What happens with negative, zero, huge or duplicated values?
- Is there a check-then-act without a lock, unique constraint or idempotency key (race condition,
  CWE-362)? Prove it with parallel requests in the PoC

`references/authz_logic.md` lists the checks for JWT, reset tokens, OAuth, rate limits and logic flaws.

### Workflow 5: Verify with a PoC

1. Run the application locally with test data: two users (attacker, victim) in different tenants
   if multi-tenant, and a canary value in the victim's data
2. Copy `assets/poc_template.py`, fill in `FINDING` and `exploit()` with the minimum steps that show
   impact using the canary: read it, write a marker, or trigger a request to a local listener
3. Run it: exit 0 = reproduced, 1 = not reproduced, 2 = setup error. The template refuses
   non-local hosts unless listed in `--authorized-hosts`
4. Keep the PoC with the finding; it is the regression test for the fix

For injection classes, adapt payloads from the `payloads-allthethings` skill; for SQL injection
confirmation against the local instance, the `webapp-sqlmap` skill.

### Workflow 6: Fix and Re-Verify

1. Fix at the right layer: parameterized queries, allowlists after normalization, ownership scoping
   in the data-access layer, server-side role checks, explicit DTOs instead of entity binding,
   transactions with row locks or unique constraints
2. Re-run the PoC against the fixed build: it must exit **1**
3. Run the taint rule: the fixed site must no longer match, and the rule's `# ok:` test should
   cover the fixed pattern
4. Search for siblings of the same bug (same rule, same helper, same copy-pasted handler)
5. Add the PoC as an integration test and the rule to CI (`sast-semgrep`, `reviewdog`)

### Workflow 7: Pull Request Review

```bash
git diff --name-only origin/main...HEAD
scripts/route_inventory.py $(git diff --name-only --diff-filter=d origin/main...HEAD) --priority medium
semgrep scan --metrics=off --config taint-rules/ --baseline-commit "$(git merge-base origin/main HEAD)" .
```

Review new and changed routes for authorization, new sinks for sources, and changes to auth
middleware, serializers, permission helpers and ORM scoping. A one-line change to a shared
permission helper can open every route.

## Finding Record

```text
ID / title:       WB-001 IDOR on invoice retrieval
Status:           Confirmed (poc_wb001.py exit 0 on build 3f2c1a9)
Class:            CWE-639, OWASP API1:2023, A01:2021
Location:         app/views.py:42 get_invoice()
Path:             GET /invoices/<id> (urls.py:12) -> get_invoice(pk) (views.py:42)
                  -> Invoice.objects.get(id=pk) (views.py:45), no owner filter
Preconditions:    authenticated user of any tenant
Impact:           read any customer's invoices (names, addresses, amounts)
Fix:              Invoice.objects.get(id=pk, account=request.user.account)
Verification:     poc_wb001.py exit 1 after fix; taint/authz rule added to CI
```

## Security Considerations

- **Sensitive data handling**: source code, PoCs and evidence are confidential; redact real
  customer data from evidence and use canary data in local instances
- **Access control**: PoCs only against local or authorized instances; never run PoCs or
  `--authorized-hosts` against production without written approval naming the host
- **Audit logging**: keep the route inventory, finding records, PoCs and their outputs with the
  commit they were run against
- **Safe defaults**: benign canary payloads only; no destructive, persistent or denial-of-service
  PoCs; local-only target guard in the template
- **Compliance**: supports PCI DSS 4.0 Req 6.2.3/6.2.4 (code review and common attack
  prevention), SOC 2 CC8.1, ISO 27001:2022 A.8.28 (secure coding) and A.8.29 (security testing)

## Bundled Resources

### Scripts (`scripts/`)

- `route_inventory.py` - HTTP routes with auth markers and review priority (BOLA/IDOR candidates)
  for Flask, FastAPI, Django, Express-style routers, Spring and Go routers; Markdown, CSV or JSON

### References (`references/`)

- `references/sinks.md` - Sink catalog per class and language (Python, JS/TS, Java/Kotlin, Go,
  PHP/Ruby/C#) with CWE, sources to trace, and `rg` search commands
- `references/authz_logic.md` - Authorization matrix method and checklists for BOLA, BFLA,
  property-level authorization, authentication flows and business logic (OWASP API Top 10 2023)

### Assets (`assets/`)

- `taint-rule-template.yaml` - Semgrep taint-mode rule (sources, sanitizer guard, sinks; tested
  with `semgrep --test`) to encode confirmed source-to-sink patterns
- `poc_template.py` - PoC skeleton with a local-target guard, finding metadata and 0/1/2 exit
  codes for reproduce, fixed, setup error

## Integration Points

- **sast-semgrep / sast-bandit / sast-horusec**: broad findings to triage; run custom taint rules in CI
- **threatmodel/pytm**: trust boundaries and data flows that focus the review
- **payloads-allthethings**: payloads per vulnerability class for PoCs
- **dast-zap / dast-ffuf / webapp-sqlmap**: dynamic confirmation against the local instance
- **vuln-defectdojo**: track confirmed findings and their re-verification

## Troubleshooting

- **Route inventory finds nothing**: unsupported framework or routes built dynamically; grep the
  router setup and list routes from the running app (`flask routes`, Spring actuator mappings,
  `express-list-endpoints`)
- **Many `high` routes with auth applied globally**: check the global middleware once and note it;
  the per-object check (BOLA) still has to be reviewed per route
- **Taint rule misses a path**: add the intermediate function as a propagator or source, or check
  interprocedural limits (cross-file taint needs Semgrep Pro); fall back to manual tracing

## References

- [OWASP API Security Top 10 2023](https://owasp.org/API-Security/editions/2023/en/0x11-t10/)
- [OWASP Web Security Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [Semgrep taint mode](https://semgrep.dev/docs/writing-rules/data-flow/taint-mode)
- [CWE-840: Business Logic Errors](https://cwe.mitre.org/data/definitions/840.html)
