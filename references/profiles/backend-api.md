# Profile: Backend / API service

Use for a server-side API or service (REST, GraphQL, RPC, workers). This is where the real
authorization and data-access decisions happen, so broken access control and injection
dominate. The client is untrusted; every rule must be enforced here.

## Primary domains (weight these heavily)
- **2. Auth & access control** , authn on every protected route AND per-object ownership
  (IDOR/BOLA is the #1 API vulnerability).
- **3. Input validation & injection** , SQL/NoSQL/command/template injection, deserialization.
- **6. API hardening** , rate limits, CORS, headers, error handling, webhook signatures.
- **5. Database rules** , deny-by-default; the app enforces ownership when the DB key
  bypasses RLS.

## Surface-specific checks (beyond the universal domain list)
- **IDOR / BOLA sweep:** for every route with a resource id, confirm the query is scoped
  to the caller, not just the id. The classic bug: `verify_token()` is called but the uid
  is discarded and the query filters on the resource id alone.
- **Function-level authz:** admin/privileged endpoints check a role/claim, not just that
  the caller is logged in.
- **Mass assignment / over-posting:** request bodies cannot set fields the user shouldn't
  (role, isAdmin, ownerId, balance); bind to an explicit allowlist, not the whole object.
- **GraphQL specifics (if used):** depth/complexity limits, disable introspection in prod,
  authz on resolvers (not just the top query), no batching abuse.
- **Injection:** parameterized queries/ORM only; no untrusted input in shell, templates,
  or `eval`; safe deserialization.
- **Resource & cost abuse:** rate-limit auth and any endpoint that costs money (AI calls,
  email/OTP, heavy compute); cap payload and query sizes.
- **Errors & recon:** generic client errors (no stack traces, no "resource exists"
  leaks); production API docs (Swagger/OpenAPI) disabled or auth-gated; no debug/test/seed
  routes reachable.
- **Webhooks & callbacks:** signature-verified, fail-closed when the secret is unset,
  constant-time comparison.
- **SSRF:** server-side fetches of user-supplied URLs are allowlisted (critical in cloud,
  where SSRF can reach the metadata endpoint and steal credentials).

## Common findings
- IDOR/BOLA exposing another user's data (High to Critical by sensitivity).
- Missing function-level authz on an admin route (High).
- Injection via string-built query or unsafe deserialization (High).
- Mass assignment of a privileged field (High).
- No rate limit on auth/costly endpoints, verbose errors, exposed docs (Medium).
