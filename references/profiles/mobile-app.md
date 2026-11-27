# Profile: Mobile app (Android / iOS / Flutter / React Native)

Use for a shipped mobile client. The binary is in users' hands, so **assume the client is
fully inspectable and tamperable**: anything embedded in it is public, and no client-side
check is a security control on its own.

## Primary domains (weight these heavily)
- **11. Mobile / client hardening** , the core of this profile.
- **1. Secrets** , any key in the app bundle is public; confirm it is low-privilege by
  design (a public/anon key gated by server rules), never a privileged one.
- **2. Auth & access control** , the server, not the app, enforces authz; the app only
  presents it.
- **4. Data & privacy** , local storage, secure storage for tokens, app-store privacy
  declarations match reality.

## Surface-specific checks (beyond the universal domain list)
- **Secrets in the bundle:** extract strings from the APK/IPA/JS bundle; any API key,
  backend secret, or admin token found is a finding. Public/anon keys are acceptable only
  if the server enforces access (see D5).
- **Transport:** no cleartext (`usesCleartextTraffic=false` / a network-security-config;
  iOS ATS on). Optional cert pinning for high-value apps.
- **Local data & backup:** tokens/secrets in Keychain/Keystore, not plain prefs;
  `android:allowBackup=false` for sensitive apps; no sensitive data in logs or world-
  readable files.
- **Exported components & deep links:** every exported activity/service/receiver/provider
  is intentional; deep-link and custom-scheme handling (`myapp://...`) cannot be abused
  for intent redirection or to reach a privileged/authed screen before auth resolves.
- **Build hardening:** release build is shrunk + obfuscated (R8/ProGuard or equivalent);
  debug flags off; no debug bridge/test backdoor in the release.
- **Platform integrity (as risk warrants):** Play Integrity / App Attest, root/jailbreak
  awareness, anti-tamper. These raise the bar; they are not a substitute for server-side
  checks.
- **WebViews:** JavaScript bridges exposed to loaded content are an RCE/data-leak surface;
  confirm `addJavascriptInterface`/message handlers are not reachable by untrusted pages.

## Common findings
- Privileged backend secret embedded in the app (High to Critical).
- Deep link reaches an authed screen or action without auth (Medium to High).
- Exported component unintentionally callable (Medium to High).
- Cleartext allowed / tokens in plain prefs / backup enabled (Low to Medium).
- Release build not obfuscated (Low).

Remember: the client's job is UX, the server's job is security. A finding here is usually
"the app trusts something it shouldn't"; the fix often lives on the backend (D2/D5/D6).
