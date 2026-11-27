# Profile: Cloud / infrastructure

Use for the cloud account, IaC (Terraform/CDK/Pulumi), CI/CD, and deployment config. This
is where a single mistake becomes total compromise, so the focus is identity blast radius,
secret storage, ingress, and detection. Most checks need cloud read access; mark anything
you cannot see as `Not assessed` rather than guessing.

## Primary domains (weight these heavily)
- **10. Cloud / infra IAM** , identity blast radius and ingress.
- **8. CI/CD security** , how code and credentials flow to the cloud.
- **1. Secrets** , long-lived keys, secret storage.
- **12. Monitoring & incident response** , can you detect and trace an intrusion.

## Surface-specific checks (beyond the universal domain list)
- **Identity blast radius (the escalation control):** no runtime, CI, or automation
  identity holds admin/owner or the ability to edit IAM. If the one identity an attacker
  reaches cannot expand its own rights, a leak stays small. This is the highest-value
  cloud check.
- **Credentials:** prefer short-lived federation (OIDC/workload identity/STS) over
  long-lived static keys everywhere, especially CI. Any long-lived cloud key is a finding;
  confirm scope + rotation.
- **Secret storage:** secrets in a managed vault (Secret Manager/KMS/Vault/SSM
  SecureString) mounted at runtime, NOT plaintext env vars or baked into images. Plaintext
  env means one config read dumps every secret.
- **Ingress / network:** no SSH/RDP/database/admin port open to `0.0.0.0/0`; use bastion /
  session manager / IP allowlist; storage buckets private unless deliberately public;
  admin consoles not internet-facing; security groups least-open.
- **IaC review (if present):** scan Terraform/CDK/CloudFormation for `0.0.0.0/0` ingress,
  wildcard IAM actions/resources (`"*"`), public buckets, unencrypted volumes, and
  hardcoded secrets. Tools: `checkov`, `tfsec`, `cfn-nag` (read-only).
- **Detection & forensics:** audit logging on (control plane AND data plane / object
  reads, so breaches are traceable); a managed threat detector (GuardDuty / Security
  Command Center); alerts on anomalous credential use (new IP/geo), IAM changes, new admin
  grants, root/owner actions, and cost spikes.
- **Separation:** deploy identity separate from runtime identity; environments (prod/
  staging) isolated; the account/project is not a shared blast radius for unrelated things.
- **Data durability:** backups exist, are access-controlled and logged (backup buckets are
  a prime exfiltration target), and are tested.

## Common findings
- Identity with admin/IAM-edit rights usable by automation or a leaked key (Critical,
  enables full takeover).
- Long-lived cloud key in CI or committed (High to Critical).
- Secrets in plaintext env / IaC with wildcard IAM or public bucket (High).
- SSH/admin port open to the internet (High).
- No audit logging or threat detection, so intrusions are invisible and untraceable
  (Medium to High).
