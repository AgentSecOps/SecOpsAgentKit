# Authorization, Authentication and Business Logic Review

Read this during Workflows 3 and 4. Scanners rarely find these classes: each needs the reviewer to
know who may do what to which object. Mapped to OWASP API Security Top 10 2023 (API1-API10),
OWASP Top 10 2021 (A01, A04, A07) and CWE.

## Authorization Matrix

Build it from `scripts/route_inventory.py` output: one row per route, one column per role (anonymous,
user, other user of the same tenant, user of another tenant, admin). Fill each cell with what the
code allows, then compare with what the product intends. Every mismatch is a finding.

## Object-Level Authorization (BOLA / IDOR) - API1, CWE-639

For each route or GraphQL resolver that takes an object identifier (path, query, body, header):

- [ ] The lookup is scoped to the caller: `Invoice.objects.get(id=pk, owner=request.user)`, not
      `get(id=pk)` followed by nothing
- [ ] The check happens on **every** verb: GET often checked, PUT/PATCH/DELETE forgotten
- [ ] Nested resources check the parent: `/orgs/{org}/projects/{id}` verifies `id` belongs to `org`
      **and** the caller belongs to `org`
- [ ] Identifiers in bodies, not only paths: `{"account_id": 42}` in a transfer request
- [ ] Bulk and export endpoints, search filters, and `?include=`/`expand` parameters apply the same scope
- [ ] GraphQL: authorization in resolvers or a field-level layer, including node/global-ID lookups
- [ ] Unpredictable IDs (UUIDs) are not authorization
- [ ] Multi-tenant: tenant comes from the authenticated session, never from a request field

## Function-Level Authorization (BFLA) - API5, CWE-285

- [ ] Admin and internal routes require the role server-side; hiding a button is not a control
- [ ] Method switching: `GET /users/1` allowed, `DELETE /users/1` must check the role too;
      `X-HTTP-Method-Override` handling
- [ ] Route prefixes and middleware ordering: a route registered before `router.use(auth)` is public
- [ ] Debug, metrics, actuator, GraphQL introspection and API docs routes in production

## Property-Level Authorization - API3, CWE-915 / CWE-213

- [ ] Mass assignment: models bound directly from the request (`Model(**request.json)`,
      `Object.assign(user, req.body)`, Spring `@ModelAttribute` on entities, Rails without strong
      params) can set `role`, `is_admin`, `tenant_id`, `balance`, `email_verified`
- [ ] Responses serialize whole entities: password hashes, tokens, other users' PII, internal flags

## Authentication - API2, A07, CWE-287

- [ ] Every route outside an explicit public list requires authentication (default deny)
- [ ] JWT: signature verified, algorithm pinned, `exp`/`nbf`/`aud`/`iss` checked, key not guessable
- [ ] Password reset: token random, single use, short expiry, bound to the account, not leaked in
      `Referer`; response identical for unknown accounts (enumeration, CWE-204)
- [ ] MFA cannot be skipped by calling the post-MFA endpoint directly (step skipping)
- [ ] OAuth/OIDC: `state` and PKCE checked, `redirect_uri` exact match, account linking by
      verified email only
- [ ] Rate limits on login, OTP and reset (API4, CWE-307)

## Business Logic - API6, A04, CWE-840

- [ ] Workflow order enforced server-side: pay before ship, approve before execute; each step
      verifies the previous state, not a client flag
- [ ] Numeric abuse: negative quantities or amounts, zero prices, integer overflow, currency rounding
- [ ] Race conditions (CWE-362): check-then-act on balances, coupons, invites, stock and votes
      without row locks, unique constraints or idempotency keys; test with parallel requests
- [ ] Limits per user/tenant: coupon reuse, free-tier quotas, invitation counts
- [ ] Trust in client-computed values: prices, totals, discounts, permissions in hidden fields
- [ ] Sensitive business flows (API6) protected from automation where the business requires it

## SSRF Paths - API7

- [ ] URL inputs (webhooks, avatars by URL, imports, PDF renderers, OIDC discovery) validated
      against an allowlist after DNS resolution; redirects re-validated; cloud metadata
      (`169.254.169.254`, `fd00:ec2::254`) and internal ranges blocked

## Evidence for a Logic Finding

1. Two identities (attacker, victim) and their roles
2. The exact request(s) the attacker sends and the response proving access or effect
3. The code location of the missing check and the check that would be correct
4. Impact in business terms (whose data, which action, how many objects)
