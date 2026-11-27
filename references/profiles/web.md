# Profile: Web app / front-end / marketing site

Use for anything served to a browser: a SPA, a server-rendered app, or a static/marketing
site. The browser is a shared, hostile execution environment, so the focus is the
injection, session, and header surface, plus not leaking anything in client-side code.

## Primary domains (weight these heavily)
- **3. Input validation & injection** , XSS is the dominant web risk.
- **6. API hardening** , headers (CSP especially), CORS, cookies, error handling.
- **2. Auth & access control** , session/cookie security, CSRF, authz on every API the
  page calls.
- **1. Secrets** , nothing privileged in the client bundle or inline script.

## Surface-specific checks (beyond the universal domain list)
- **XSS:** output is encoded for its sink; framework auto-escaping is on; no
  `dangerouslySetInnerHTML`/`v-html`/`innerHTML` with untrusted data; no untrusted input
  in inline event handlers or `<script>`.
- **Content-Security-Policy:** a real CSP that restricts `script-src` (no blanket
  `unsafe-inline`/`unsafe-eval` where avoidable) and sets `frame-ancestors` to prevent
  clickjacking. CSP is the strongest XSS backstop.
- **Cookies & sessions:** session cookies are `HttpOnly`, `Secure`, and `SameSite`
  (Lax/Strict); session fixation handled; logout invalidates server-side.
- **CSRF:** state-changing requests are protected (token or SameSite cookies); not relying
  on CORS as CSRF protection (they are different controls).
- **Other headers:** HSTS, `X-Content-Type-Options: nosniff`, `Referrer-Policy`,
  `X-Frame-Options`/`frame-ancestors`.
- **CORS:** locked to known origins; never `Access-Control-Allow-Origin: *` together with
  credentials.
- **Client-side secrets & data:** no API secret, private key, or internal URL in the JS
  bundle, inline script, source maps shipped to prod, or `__NEXT_DATA__`/hydration state.
- **Redirects & SSRF:** open-redirect params validated; any server-side fetch of a
  user-supplied URL is allowlisted.
- **Third-party scripts:** tags/pixels are trusted and ideally Subresource-Integrity
  pinned; a compromised third-party script runs with full page privileges.
- **Static/marketing sites too:** they still need HTTPS + HSTS, must not expose secrets in
  committed JS, and must not leak internal info in comments or exposed `.git`/`.env`.

## Common findings
- Reflected/stored XSS or missing/weak CSP (High).
- Session cookie missing HttpOnly/Secure/SameSite, or missing CSRF protection (Medium to
  High).
- Secret or source map leaked in the client bundle (High).
- Missing security headers, permissive CORS (Low to Medium).
