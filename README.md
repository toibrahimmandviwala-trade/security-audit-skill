# Security Audit skill

A reusable, stack-agnostic **security audit** skill for Claude Code. Point Claude at any
repo or app and it produces an evidence-backed, severity-ranked report with concrete fixes,
across web, mobile, API, backend, and cloud. It is **read-only by default** and never
exploits or exfiltrates anything.

Built for [Claude Code](https://docs.claude.com/en/docs/claude-code). MIT licensed.

---

## Install

Pick one:

**A. Clone it as a skill (recommended, stays updatable)**
```bash
git clone https://github.com/toibrahimmandviwala-trade/security-audit-skill.git ~/.claude/skills/security-audit
```
Start a new Claude Code session and the `security-audit` skill is available.

**B. Copy the folder**
Download or copy `SKILL.md` + the `references/` folder into `~/.claude/skills/security-audit/`.

**C. Import the packaged skill**
Use the bundled `security-audit.skill` file with your Claude Code skill import flow.

> It installs per-user at `~/.claude/skills/`. For a project-scoped install, place it under
> the project's `.claude/skills/` instead.

---

## Use it

You don't call it directly, just ask Claude in plain language and it loads automatically:

- "Audit this repo for security issues before we launch."
- "Did I leave any API keys or secrets in the code?"
- "Review this FastAPI backend for vulnerabilities, especially auth."
- "Is my iOS build safe to ship?"
- "Could our GitHub Actions leak our cloud credentials?"

**Scope it:** "just audit the mobile app" / "only the cloud and CI setup" / "just the backend API".

**Give it more reach (optional):** tell Claude it may use a live endpoint, cloud read access
(for IAM/secrets/ingress), or read-only scanners (gitleaks, pip-audit, osv-scanner).
Anything it cannot reach is marked **Not assessed**, so you never get a false "all clear".

---

## What you get

A single report led by the summary and worst findings:
- Executive summary + counts by severity
- A coverage table (Strong / Partial / Weak / Not assessed per domain)
- Findings grouped **Critical > High > Medium > Low > Info**, each with a `file:line`
  location, the risk, the evidence, and a concrete fix
- "Already well covered" (so you know what passed)
- Prioritized fixes

Severity is ranked by **exploitability and blast radius**, not by how easy the fix is.

---

## What it checks

**13 universal domains:** secrets, auth & access control, input/injection, data & privacy,
database rules, API hardening, dependencies & supply chain, CI/CD, repo/VCS, cloud IAM,
mobile hardening, monitoring & incident response, and test coverage.

**4 surface profiles** layered on top (pick what matches):

| Profile | For | Focus |
|---|---|---|
| Mobile app | Android/iOS/Flutter/RN | secrets-in-bundle, deep links, cleartext, obfuscation |
| Web | SPAs, SSR, static sites | XSS + CSP, cookies/CSRF, client-side secret leaks |
| Backend / API | REST/GraphQL/RPC | IDOR, injection, mass-assignment, rate limits, SSRF |
| Cloud / infra | account, IaC, CI/CD | identity blast radius, short-lived creds, vaulted secrets, ingress, detection |

It also traces **known attack chains** (for example: a leaked long-lived key, then
self-escalation to admin, then lateral spread) and raises severity when separate findings
combine into a takeover path.

---

## Safety

- **Will:** read code and config, run read-only scanners you approve, query repo settings,
  and (with access) read cloud config.
- **Will not:** run exploits, write to databases or cloud, send data anywhere, change
  permissions, or print real secret values. It proves risk by reading code, not by attacking.
- **Fixing is a separate, approved step.** It reports first and changes code only when you
  say so, one finding at a time.

## Limitations
- Code-only runs cannot see cloud IAM, a live endpoint, or git history without the matching
  access; those return "Not assessed".
- It is a pre-breach hardening audit, not a live intrusion detector.
- For high-stakes launches, pair it with a human penetration test.

---

## Contents
```
SKILL.md                         instructions Claude follows
references/domains.md            the 13 domains + known attack chains
references/profiles/*.md         mobile-app / web / backend-api / cloud-infra
security-audit.skill             packaged skill (for import)
```

## Contributing
Issues and PRs welcome, new domain checks, additional surface profiles (desktop, IoT,
browser extensions), and language/framework-specific patterns are all useful. Keep findings
evidence-based and the skill read-only by default.

## License
MIT, see [LICENSE](LICENSE).
