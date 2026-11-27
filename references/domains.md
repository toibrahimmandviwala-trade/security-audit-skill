# Security Audit, the 13 domains

Detailed checks for each domain. During an audit, work top to bottom, gather evidence,
and record findings with `file:line` or config-key locations. Commands are examples
across common ecosystems; adapt to the detected stack. Everything here is read-only
unless the user approves a change.

## Contents
1. [Secrets & credential hygiene](#1-secrets--credential-hygiene)
2. [Authentication & access control](#2-authentication--access-control)
3. [Input validation & injection](#3-input-validation--injection)
4. [Data protection & privacy](#4-data-protection--privacy)
5. [Database / row-level security](#5-database--row-level-security)
6. [API hardening](#6-api-hardening)
7. [Dependencies & supply chain](#7-dependencies--supply-chain)
8. [CI/CD security](#8-cicd-security)
9. [Repository / VCS security](#9-repository--vcs-security)
10. [Cloud / infra IAM](#10-cloud--infra-iam)
11. [Mobile / client hardening](#11-mobile--client-hardening)
12. [Monitoring, logging & incident response](#12-monitoring-logging--incident-response)
13. [Testing coverage](#13-testing-coverage)

---

## Known attack chains (always trace these)

Individual findings are worse when they combine. For each audit, explicitly check whether
these chains are possible, because each has caused real, total compromises:

- **Leaked long-lived credential, then self-escalation.** A static CI/automation key leaks
  (logs, a compromised dependency, a public bundle), is used from an unexpected IP, and
  the identity it belongs to can edit IAM, so the attacker grants itself admin within
  minutes. Breaks if ANY link is removed: short-lived creds (D1/D8), least-privilege with
  no IAM-edit rights (D10), or alerting on new-IP credential use + IAM changes (D12).
- **One secret store, then lateral spread.** An attacker who can read one service's config
  (plaintext env vars) harvests every secret in it, then uses those to reach other
  services, databases, and clouds. Breaks with a managed vault + per-secret access (D10)
  and no privileged key reused across services.
- **Open management port, then host takeover.** SSH/RDP open to the internet plus a
  reachable key or weak credential gives shell on the host. Breaks by closing ingress
  (D10).
- **Over-broad DB/client rule, then self-service abuse.** A client that can write its own
  counter/entitlement fields grants itself unlimited usage or elevated role. Breaks with
  deny-by-default rules where counters/roles are server-only (D5).

When you find one link of a chain, call out the whole chain and raise severity
accordingly, a "Low" misconfig that completes a takeover chain is not Low.

---

## 1. Secrets & credential hygiene
**Goal:** no usable secret lives in the code, git history, build artifacts, or logs.

Check:
- Hardcoded secrets in source/config: scan for API keys, tokens, private keys,
  passwords, connection strings. Patterns: `AKIA[0-9A-Z]{16}`, `-----BEGIN .* PRIVATE KEY-----`,
  `secret|token|passwd|password|apikey|api_key` assigned to a literal.
- `.gitignore` covers env and key files (`.env`, `*.pem`, `*.jks`, `*.keystore`,
  `key.properties`, service-account JSON). Confirm a committed `.env.example` exists so
  config is documented without real values.
- Git history, not just the working tree: a secret removed from HEAD can still be in
  history. Run a history scanner: `gitleaks detect --no-banner` or
  `trufflehog git file://. --only-verified`.
- Client-shipped secrets: keys embedded in a mobile app or front-end bundle are public.
  Confirm any such key is low-privilege by design (e.g. a public/anon key gated by
  server-side rules), not a privileged one.
- Secret storage: secrets injected from a managed store (Secret Manager, Vault, CI
  secrets) rather than plaintext in images, container env, or config. A documented
  rotation policy.
- **Prefer short-lived over long-lived credentials.** A static key that never expires is
  a standing target: once copied it works forever, from anywhere. Favor short-lived,
  federated credentials (OIDC, workload identity, STS/role assumption) so there is no
  durable secret to steal. Flag any long-lived cloud/API key, especially one used by
  automation, and confirm it is rotated and scoped.

Common findings: live key committed (Critical if still valid), secret in history (High),
long-lived privileged automation key (High), privileged key shipped in client (High),
no `.env.example`/weak `.gitignore` (Low).

## 2. Authentication & access control
**Goal:** every protected action proves who the caller is and that they own the
resource. This is where the worst, most common bugs live (IDOR/BOLA).

Check:
- Every non-public route/handler verifies identity (a token/session check) **and
  actually uses the result**. A classic bug: the code calls `verify_token()` then
  discards the uid and queries by the resource id alone, so any logged-in user can read
  another user's object by changing an id.
- Object-level ownership on every fetch/update/delete: the query filters by the caller's
  id, not only the resource id. Check list endpoints, detail endpoints, and mutations.
- Function-level authorization: admin/privileged routes actually check a role/claim, not
  just authentication.
- When the backend uses a privileged DB key that bypasses row-level rules, the ownership
  check MUST exist at the app layer, there is no DB safety net.
- Session/token handling: short-lived tokens, correct verification (signature, audience,
  expiry), no custom crypto, logout/revocation works.
- IDOR probe method: for each `/{id}` route, trace whether the id is scoped to the caller.
  Grep for route params and confirm the service function receives and filters by the
  user id.

Common findings: IDOR/BOLA (High to Critical by data sensitivity), missing role check on
admin route (High), token verified but uid unused (High).

## 3. Input validation & injection
**Goal:** untrusted input cannot change the meaning of a query, command, template, or
downstream call.

Check:
- SQL/NoSQL injection: parameterized queries or an ORM, never string-concatenated SQL.
  Grep for string building near `execute(`, `query(`, `.raw(`, f-strings/`+` inside SQL.
- Command injection: no untrusted input in `os.system`, `exec`, `child_process`,
  backticks, or shell=True calls.
- Template/SSTI and XSS: output is encoded for its sink; no untrusted input rendered raw
  into HTML/templates; framework auto-escaping is on.
- Deserialization: no `pickle`/`yaml.load`/native deserialization of untrusted data.
- File uploads: validate type, size cap, and decode/verify content (do not trust
  filename or content-type); store outside the web root; randomize names.
- Length/range caps on all free-text and numeric inputs (schema validation), to bound
  abuse and cost.
- LLM/AI inputs: any user text concatenated into a model prompt is an injection surface.
  Cap length, constrain the output schema, and never let model output drive privileged
  actions unchecked.
- SSRF: user-supplied URLs are validated/allowlisted before the server fetches them.

Common findings: raw SQL with interpolation (High), unbounded free-text into a prompt or
query (Medium), upload without content validation (Medium to High).

## 4. Data protection & privacy
**Goal:** collect the minimum, protect it in transit and at rest, never log it, and let
users delete it.

Check:
- PII in logs: phone/email/tokens/passwords must not be logged. Grep logging calls near
  user fields; confirm masking (e.g. `****1234`) or omission.
- Transport security: TLS everywhere; no cleartext endpoints; HSTS on web.
- At rest: sensitive data encrypted; secrets in secure storage, not plaintext prefs.
- Data minimization: only collect what is needed; strip metadata from uploads (e.g. EXIF
  GPS from images).
- Deletion / right to erasure: a real account+data deletion path that removes data from
  every store (DB, object storage, auth provider, caches).
- Retention policy exists and is enforced; third-party processors are known and covered
  by the privacy policy; cross-border transfer handled per the applicable regime
  (GDPR/DPDP/CCPA as relevant).

Common findings: token/PII in logs (High), no deletion path (High for regulated data),
EXIF not stripped (Low to Medium), no retention policy (Low).

## 5. Database / row-level security
**Goal:** the datastore denies by default, and the anonymous/client role can touch only
what it should.

Check:
- Row-level security / security rules are **enabled and deny-by-default**; a final
  catch-all denies everything not explicitly allowed.
- Empirically probe the anonymous/client role (the key shipped to clients): it should
  not be able to read other users' rows. For a BaaS, hit the REST/SDK with the anon key
  and confirm 0 rows / permission denied on user tables.
- Client write scope: clients may write only fields they own. Counters, balances,
  entitlement/subscription flags, and role fields must be **server-only** (written by a
  privileged backend), never writable by the client, or users can grant themselves
  unlimited usage or elevate privileges.
- Policies named "allow all"/"service_role_all" that actually grant a public/anon role
  are a classic trap, read the role list, not the policy name.
- Intentional public surfaces (a waitlist insert, a public read table) are confirmed as
  intended and scoped (insert-only, no read-back of others' data).

Common findings: user table readable by anon key (High to Critical), client can write its
own entitlement/counter fields (High, monetization/privilege bypass), rule allows all
authenticated users to read all rows (High).

## 6. API hardening
**Goal:** the API resists abuse, recon, and misconfiguration even where auth holds.

Check:
- Rate limiting on auth endpoints and expensive/costly endpoints (anything calling a
  paid API, sending mail/OTP, or doing heavy work). Note whether the limiter is global
  or per-instance (per-instance limiters are weaker under autoscaling).
- CORS restricted to known origins; no `*` with credentials.
- Security headers on responses: HSTS, `X-Content-Type-Options: nosniff`,
  `X-Frame-Options: DENY`/frame-ancestors, a restrictive CSP, `Referrer-Policy`.
- Public API docs (Swagger/OpenAPI/redoc) disabled or auth-gated in production, they
  hand an attacker the full endpoint map.
- Error handling: generic messages to clients; no stack traces, no raw exception text
  that confirms a resource exists or leaks internals.
- Constant-time comparison for secret/token/HMAC checks (avoid `==`/`!=` timing leaks).
- Webhooks: signature-verified and fail-closed when the secret is unset.
- No debug/test/seed endpoints reachable in production.

Common findings: `/docs` exposed in prod (Medium), no auth-endpoint rate limit (Medium),
missing security headers (Low), non-constant-time secret compare (Low to Medium).

## 7. Dependencies & supply chain
**Goal:** no known-vulnerable or unpinned dependencies, and updates are controlled.

Check:
- Run an SCA scan for known CVEs: `pip-audit`, `npm audit --production`,
  `osv-scanner -r .`, `govulncheck`, `bundler-audit`, as the stack dictates.
- Dependencies are pinned (exact versions) and a lockfile is committed; avoid floating
  ranges (`>=`, `^`, `latest`) in production manifests, which let a drift or a malicious
  release in silently.
- Automated update PRs configured (Dependabot/Renovate) with a config file in the repo.
- Transitive risk: no obviously abandoned or typosquatted packages; scripts/postinstall
  from untrusted packages reviewed.

Common findings: known-CVE dependency (severity follows the CVE), unpinned prod deps
(Low to Medium), no SCA in CI (Low), no Dependabot/Renovate (Low).

## 8. CI/CD security
**Goal:** the pipeline cannot leak secrets or be hijacked to push code.

Check:
- Least-privilege CI token: default to read-only (`permissions: contents: read` in GitHub
  Actions) and widen only where needed.
- Third-party actions/steps pinned to a commit SHA, not a mutable tag, so a hijacked tag
  cannot inject code.
- No secrets echoed into logs; secrets passed via the CI secret store, not plaintext.
- No untrusted-PR code running with secrets: in GitHub, `pull_request_target` and
  workflows that check out and run fork code with access to secrets are dangerous.
- Build provenance/signing where relevant; deploy credentials scoped to the environment.
- **Cloud deploy from CI should use short-lived federation (OIDC), not a stored
  long-lived cloud key.** A static cloud key in CI is the single most common breach
  entry point: it leaks (logs, a compromised action, a dependency) and then works from
  anywhere. With OIDC the pipeline assumes a scoped role for minutes, so there is no
  durable secret.
- **The CI/deploy identity must be least-privilege and must NOT be able to grant itself
  more.** It should never hold admin, owner, or "manage IAM" rights. If a leaked CI
  identity can edit IAM, a small leak becomes full account takeover in minutes.

Common findings: long-lived cloud key stored in CI (High), CI identity with admin/IAM-edit
rights (High to Critical), write-scoped default token (Low to Medium), unpinned actions
(Low), `pull_request_target` running fork code with secrets (High).

## 9. Repository / VCS security
**Goal:** the repo configuration prevents leaks and unauthorized or unreviewed changes.

Check (e.g. via `gh api repos/{owner}/{repo}` and branch-protection endpoints):
- Secret scanning + push protection enabled (blocks committing a known secret format).
- Branch protection / ruleset on the main branch: no force-push, require the test
  workflow and (for teams) review before merge.
- Dependabot alerts enabled.
- `SECURITY.md` with a disclosure/contact policy; `CODEOWNERS` for sensitive paths.
- Visibility is intentional (private vs public) and matches the data sensitivity.

Common findings: no branch protection (Low to Medium), secret scanning/push protection
off (Low to Medium), missing `SECURITY.md` (Info to Low).

## 10. Cloud / infra IAM
**Goal:** blast radius is contained if one component is compromised.

Check (requires cloud read access; mark `Not assessed` if unavailable):
- **No admin/owner or "edit IAM" rights on any runtime, CI, or automation identity.**
  This is the escalation control: if the one identity an attacker reaches cannot expand
  its own permissions, a leak stays contained instead of becoming total account takeover.
- Service accounts/roles are least-privilege, scoped to exactly what each service needs.
- **Secrets in a managed store (Secret Manager/Vault/KMS/SSM SecureString), NOT plaintext
  environment variables.** Plaintext env/config means any read of the service config
  dumps every secret at once (this is how one leaked key cascades into dozens of other
  services' credentials). Mount secrets at runtime from the vault with per-secret access.
- Ingress controls: only intended ports/paths public; **no SSH/RDP/admin port open to
  `0.0.0.0/0`** (use a bastion, session manager, or IP allowlist); storage buckets not
  public unless intended; admin surfaces not internet-facing.
- Logging/audit enabled at the infra layer, including **data-plane/object-read logging**
  so a breach is traceable after the fact; the deploy identity is separate from the
  runtime identity.

Common findings: identity with admin/IAM-edit rights (High to Critical, enables
escalation), over-privileged runtime service account (High), secrets in plaintext env
(Medium), SSH/admin port open to the internet (High), public storage bucket with user
data (High), no data-plane logging so reads are untraceable (Medium).

## 11. Mobile / client hardening
**Goal:** the shipped app resists tampering and does not leak via the platform.
(Skip if there is no mobile/desktop client.)

Check:
- Release build is shrunk + obfuscated (R8/ProGuard for Android; equivalents elsewhere).
- No cleartext traffic: Android `usesCleartextTraffic=false` / a network-security-config;
  App Transport Security on iOS.
- Backup disabled for sensitive apps (`android:allowBackup=false`) so device backups do
  not leak local data.
- Exported components and deep links reviewed: exported activities/receivers/providers
  are intentional; deep-link/intent handling cannot be abused for intent redirection or
  to reach privileged screens unauthenticated.
- Tokens/secrets in platform secure storage (Keychain/Keystore), not plain preferences.
- Optional, as risk warrants: certificate pinning, root/jailbreak or integrity checks
  (e.g. Play Integrity / App Attest).

Common findings: cleartext allowed (Medium), backup enabled on sensitive app (Low to
Medium), exported component or deep link reachable without auth (Medium to High),
tokens in plain prefs (Medium).

## 12. Monitoring, logging & incident response
**Goal:** you would detect an attack and could respond.

Check:
- Security-relevant events logged (auth failures, authz denials, rate-limit hits, admin
  actions) with enough context to investigate, and without logging secrets/PII.
- **Detection on the signals a real intrusion produces:** a credential used from a new
  IP/geo or outside its normal source (e.g. an automation key suddenly used from a
  residential IP), IAM/role/policy changes, new admin grants, root/owner actions, and
  cost/usage spikes (a classic sign of resource abuse). These fire within minutes and are
  often the only early warning.
- A managed threat-detection service enabled where available (GuardDuty, Security Command
  Center, equivalents).
- An incident/breach runbook exists with roles and a notification SLA (e.g. the 72-hour
  regulator notification many regimes require).
- An audit trail for sensitive actions; logs retained long enough to investigate.

Common findings: no security logging/alerting at all (Medium, means an attacker operates
unseen), no alert on anomalous credential use or IAM changes (Medium), no breach runbook
(Low), secrets/PII in logs (cross-reference domain 4, High).

## 13. Testing coverage
**Goal:** security is verified, and fixes stay fixed.

Check:
- SAST/static analysis runs (linters with security rules, CodeQL/semgrep) in CI.
- DAST or a manual attacker-perspective pass against a running instance (not only static
  review): probe auth, IDOR, rate limits, and error handling live where possible.
- A regression test accompanies each security fix so the issue cannot silently return.
- Secret scanning and SCA run on every change (ties to domains 1 and 7).

Common findings: no SAST/DAST in the pipeline (Low), fixes without regression tests
(Low), audit was static-only with no live probing (Info, note the limitation).

---

## Quick tooling reference (all read-only)

| Need | Example command |
|------|-----------------|
| Secret scan (history) | `gitleaks detect --no-banner` · `trufflehog git file://. --only-verified` |
| Python SCA | `pip-audit` |
| Node SCA | `npm audit --production` |
| Multi-ecosystem SCA | `osv-scanner -r .` |
| Go vulns | `govulncheck ./...` |
| Static analysis | `semgrep --config auto` |
| GitHub repo settings | `gh api repos/{owner}/{repo}` · `gh api repos/{owner}/{repo}/branches/main/protection` |
| Grep secrets | `grep -rInE '(api[_-]?key|secret|token|password|BEGIN .*PRIVATE KEY)'` |

Only run scanners the user is okay installing/running. If a tool is unavailable, fall
back to careful manual review and mark the depth in the report.
