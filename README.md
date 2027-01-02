# Kosty — AWS Cost Optimization & Security Audit CLI

<div align="center">

[![Python](https://img.shields.io/badge/Python-3.10+-blue?style=flat-square&logo=python)](https://python.org)
[![AWS](https://img.shields.io/badge/AWS-Compatible-orange?style=flat-square&logo=amazon-aws)](https://aws.amazon.com)
[![License](https://img.shields.io/badge/License-MIT-green?style=flat-square)](https://github.com/kosty-cloud/kosty/blob/main/LICENSE)

> **v3.15.0 — Security & compliance.** 176 checks across 41 services, with a per-control CIS / FSBP compliance report (`--compliance-report`), SARIF / JUnit / HTML output, a `--fail-on` CI gate, and baselines. One plugin-based scan engine behind every command. [Architecture guide →](https://github.com/kosty-cloud/kosty/blob/main/docs/ARCHITECTURE_V3.md)

**Scan 41 AWS services. Find cost waste. Detect security gaps. Audit GenAI workloads. One command.**

[Quick Start](#quick-start) • [Key Features](#key-features) • [Service Coverage](#service-coverage) • [Documentation](https://github.com/kosty-cloud/kosty/blob/main/docs/DOCUMENTATION.md)

</div>

---

## Why Kosty

🌐 **External Attack Surface Mapping** — scan 17 resource types, classify exposure as unprotected / partially protected / protected

🔐 **IAM Privilege Escalation Detection** — 25 known escalation patterns with optional `--deep` confirmation via SimulatePrincipalPolicy

🤖 **GenAI Security & Cost Audit** — Bedrock guardrails, shadow AI detection, SageMaker idle endpoints, prompt caching

🏢 **Organization-Wide Scanning** — parallel audit across hundreds of AWS accounts with cross-account role assumption

🛡️ **176 Security & Cost Checks** — WAF hardening, API Gateway auth/throttling/TLS, CloudTrail, GuardDuty, VPC Flow Logs, KMS rotation

💰 **Dollar Savings Estimates** — not just recommendations, estimated monthly amounts for 10 services ($700/mo per oversized db.r5.4xlarge, $33/mo per unused NAT Gateway), at us-east-1 On-Demand list prices

---

## Quick Start

```bash
pip install kosty

# Full audit — cost + security across 41 services
kosty audit --output all

# External attack surface mapping
kosty public-exposure --output console

# AI/ML audit — Bedrock + SageMaker
kosty ai audit --output console

# IAM privilege escalation detection (25 patterns)
kosty iam check-privilege-escalation --deep

# Organization-wide scan
kosty audit --organization --max-workers 20 --output all
```

> 💡 Need expert help? [Professional consulting available →](https://kosty.cloud?utm_source=github&utm_medium=readme)

---

## Visual Dashboard

![Kosty Dashboard](https://raw.githubusercontent.com/kosty-cloud/kosty/main/dashboard/kosty-dashboard-header.png)

<table>
<tr>
<td><img src="https://raw.githubusercontent.com/kosty-cloud/kosty/main/dashboard/kosty_dashboard.png" alt="Kosty Security Dashboard" width="400"/></td>
<td><img src="https://raw.githubusercontent.com/kosty-cloud/kosty/main/dashboard/kosty-ai-audit-dashboard.png" alt="Kosty Cost Dashboard" width="400"/></td>
</tr>
<tr>
<td align="center"><em>Security View</em></td>
<td align="center"><em>Cost View</em></td>
</tr>
</table>

Load your JSON report into the single-file dashboard (`dashboard/index.html`, no
build step). It opens on an Overview page with two cards — Security and Cost —
that drill down into dedicated views with interactive charts, severity and
service filtering, and per-finding detail. Two generated demo reports
(`demo_full_audit.json`, `demo_ai_audit.json`) are included; see
[`dashboard/README.md`](https://github.com/kosty-cloud/kosty/blob/main/dashboard/README.md) for details.

---

## Key Features

### Attack Surface Mapping

Map publicly exposed resources and evaluate protections — ALB / NLB / Classic LB, EC2, S3, RDS, API Gateway, Lambda URLs, CloudFront, OpenSearch, Redshift, EKS, ECR Public repositories, SNS, SQS, and public RDS / Aurora / EBS snapshots (private ECR repository policies and public AMIs are not checked).

```bash
kosty public-exposure --output console
```

Each finding is classified:
- 🔴 **Exposed & Unprotected** — no protection in place (a protection that is ✗ or unknown counts as none), immediate action
- 🟡 **Exposed & Partially Protected** — gaps remain
- 🟢 **Exposed & Protected** — all protections verified

Only the protections that restrict who can reach or use the resource are rated (security groups,
load balancer security groups closing the listener ports, public access CIDRs, VPC attachment,
authentication, CloudFront signed URLs, resource policies, Block Public Access, WAF, IMDSv2; a
security-group rule admitting a public CIDR as wide as sg-005's "wide CIDR", such as 0.0.0.0/1,
counts as open to the internet); encryption, HTTPS / TLS, throttling, audit logging, CORS, EKS's
private endpoint, geo restriction, and a load balancer's security groups open on its listener
ports (its purpose), absent (NLB) or unreadable are shown but not rated.

### Security Audit

130 security checks (176 checks in all, 46 of them cost checks). Highlights:

- **IAM Privilege Escalation** — detects 25 known escalation patterns with optional `--deep` confirmation via SimulatePrincipalPolicy
- **WAF Hardening** — managed rules, rate limiting, bot control, logging, action mode
- **API Gateway** — WAF association, authorization, throttling, TLS 1.2, CloudFront bypass detection, request validation
- **Foundational** — CloudTrail, VPC Flow Logs, GuardDuty, AWS Config, KMS key rotation
- **Data Protection** — S3 encryption, RDS encryption, ElastiCache encryption, Secrets Manager rotation

```bash
kosty iam security-audit --deep
kosty waf audit
kosty apigateway security-audit
```

### Compliance Mapping

Findings map to CIS AWS Foundations v3.0.0 and AWS FSBP controls. Get a per-control compliance matrix — which controls pass, which fail, and which have no check yet — as a self-contained HTML report.

```bash
kosty audit --framework cis                  # CIS coverage summary in the console
kosty audit --compliance-report report.html  # per-control CIS + FSBP matrix (HTML)
```

### AI/ML Audit

Dedicated `kosty ai` command for Bedrock and SageMaker workloads.

```bash
kosty ai audit                              # full Bedrock + SageMaker
kosty ai bedrock check-no-guardrails        # prompt injection protection
kosty ai bedrock check-shadow-ai            # unapproved AI usage
kosty ai sagemaker check-idle-endpoints     # endpoints billed with zero invocations
```

**Bedrock** (12 checks) — guardrails, shadow AI detection, VPC endpoints, prompt caching, inference profiles, custom model encryption, logging, budget limits, TPM quota monitoring, cross-account model access, model sizing analysis, batch eligibility detection

**SageMaker** (8 checks) — idle endpoints, zombie notebooks, Spot training, checkpointing, Inference Components, VPC endpoints, internet access, root access

### Cost Optimization

Dollar savings for 10 services — not just recommendations, estimated monthly amounts:

| Finding | Typical Savings |
|---------|----------------|
| Stopped EC2 instances | $10/mo per 100 GB of attached EBS (compute is not billed while stopped) |
| Oversized RDS instances | $700/mo per db.r5.4xlarge |
| Unused NAT Gateways | $33/mo each |
| Orphaned EBS volumes | $10/mo per 100GB |
| Load Balancers with no targets | $16/mo each |
| Unused secrets | $0.40/mo each |

Savings are estimates at us-east-1 On-Demand list prices, in USD, whatever the region of
the resource: other regions are priced differently, and China regions bill in CNY. The
console prints this basis with the savings; JSON reports carry it as `pricing_basis`.

```bash
kosty audit --output json   # generates report with $ amounts
open dashboard/index.html   # visualize savings
```

---

## Service Coverage

**41 services**, organized by category:

| Category | Services | Key Checks |
|----------|----------|------------|
| **Compute** | EC2, Lambda | Oversized, idle, IMDSv1, outdated runtimes |
| **Storage** | S3, EBS, EFS, Snapshots | Public access, encryption, lifecycle, object lock |
| **Database** | RDS, DynamoDB, Redshift, OpenSearch | Public DBs, oversized, encryption, backups |
| **Network** | EIP, LB, NAT, SG, Route53, VPC | Unused resources, open ports, flow logs |
| **Security** | IAM, WAFv2, GuardDuty, Security Hub, Inspector, Access Analyzer, KMS | Privilege escalation, MFA, key rotation, threat detection, posture aggregation, vulnerability scanning, external access analysis |
| **Management** | CloudWatch, Backup, CloudTrail, Config | Logging, audit trail, drift detection |
| **Application / CDN** | API Gateway, CloudFront | WAF, auth, throttling, TLS, encryption in transit, logging, origin access control |
| **AI/ML** | Bedrock, SageMaker | Guardrails, shadow AI, idle endpoints, prompt caching, VPC endpoints |
| **Secrets** | Secrets Manager | Unused secrets, rotation |
| **Messaging** | SNS, SQS | Encryption at rest and in transit |
| **Cache** | ElastiCache | Encryption at rest and in transit |
| **Certificates** | ACM | Expiring certificates |
| **Containers** | ECS, EKS, ECR | Privileged task definitions, cluster config, repository policies |
| **Patch Mgmt** | SSM | Patch compliance |

Full check list per service → [docs/SERVICES.md](https://github.com/kosty-cloud/kosty/blob/main/docs/SERVICES.md)

---

## Installation

```bash
# PyPI (recommended) — requires Python 3.10+
pip install kosty
# With click 8.0.x (the oldest supported) and Python configured for ASCII
# (LC_ALL=C with PYTHONUTF8=0), click stops at start ("Python was configured to
# use ASCII"): use a UTF-8 locale (LC_ALL=C.UTF-8), PYTHONUTF8=1, or click >= 8.1.
# Plain LC_ALL=C / LC_ALL=POSIX / LANG=C work: Python turns UTF-8 mode on there.

# Docker — runs as your user so it reads ~/.aws (0600 files; writable so SSO
# tokens can be refreshed) and writes reports to the current directory
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -v ~/.aws:/tmp/.aws \
  -v "$PWD:/work" -w /work ghcr.io/kosty-cloud/kosty:latest audit
# or with environment credentials
docker run --rm -e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN \
  ghcr.io/kosty-cloud/kosty:latest audit
# An `aws login` profile (login_session) needs botocore[crt], which the image does
# not ship: export its credentials first, then use the command above
#   eval "$(aws configure export-credentials --profile <name> --format env)"
# (with pip: pip install "botocore[crt]" next to kosty)

# From source
git clone https://github.com/kosty-cloud/kosty.git && cd kosty && pip install -e .
```

---

## Configuration

```yaml
# kosty.yaml
default:
  regions: [us-east-1, eu-west-1]
  max_workers: 20

exclude:
  services: [route53]
  tags:                       # EC2, EBS, snapshots, RDS, NAT, SG, EIP (see docs/CONFIGURATION.md)
    - key: "kosty_ignore"
      value: "true"

profiles:
  production:
    role_arn: "arn:aws:iam::123456789012:role/AuditRole"
    regions: [us-east-1]
  staging:
    aws_profile: "staging-profile"
    regions: [eu-west-1]
```

```bash
kosty audit --profile production
kosty audit --profiles --output all    # all profiles in parallel
```

Every report written to disk (current directory, local or network `--save-to` path, `--profiles` output) includes a `.sha256` sidecar; S3 uploads do not:
```bash
sha256sum -c kosty_full_*.json.sha256
```
The sidecar detects corruption. It shows tampering only if you keep the digest somewhere the report's writer cannot change, e.g. a CI log.

Full configuration guide → [docs/CONFIGURATION.md](https://github.com/kosty-cloud/kosty/blob/main/docs/CONFIGURATION.md)

---

## Documentation

| Guide | Description |
|-------|-------------|
| [Full Documentation](https://github.com/kosty-cloud/kosty/blob/main/docs/DOCUMENTATION.md) | Complete user guide |
| [Service Coverage](https://github.com/kosty-cloud/kosty/blob/main/docs/SERVICES.md) | All 41 services and their checks |
| [CLI Reference](https://github.com/kosty-cloud/kosty/blob/main/docs/CLI_REFERENCE.md) | Every command and option |
| [Examples](https://github.com/kosty-cloud/kosty/blob/main/docs/EXAMPLES.md) | Detailed usage examples |
| [Configuration](https://github.com/kosty-cloud/kosty/blob/main/docs/CONFIGURATION.md) | YAML config, profiles, exclusions |
| [Multi-Profile Guide](https://github.com/kosty-cloud/kosty/blob/main/docs/MULTI_PROFILE_GUIDE.md) | Parallel multi-customer audits |
| [Release Notes](https://github.com/kosty-cloud/kosty/blob/main/docs/RELEASE_NOTES.md) | Version history |
| [Architecture (v3)](https://github.com/kosty-cloud/kosty/blob/main/docs/ARCHITECTURE_V3.md) | Plugin system, writing checks |

---

## Contributing

1. **Report Issues** — [Open an issue](https://github.com/kosty-cloud/kosty/issues)
2. **Add Checks** — Follow the plugin pattern in [`kosty/providers/aws/services/`](https://github.com/kosty-cloud/kosty/blob/main/docs/ARCHITECTURE_V3.md). After adding a plugin, run `python scripts/generate_manifest.py` to update the integrity manifest.
3. **Star the Repo** — Show your support

---

## Professional Services

Free 30-minute assessment to discuss your AWS setup.

📅 [Book a call](https://calendly.com/consulting-kosty/30min) · 📧 yassir@kosty.cloud · 🌐 [kosty.cloud](https://kosty.cloud?utm_source=github&utm_medium=readme)

---

## License

MIT License — see [LICENSE](https://github.com/kosty-cloud/kosty/blob/main/LICENSE)

<div align="center">

[kosty.cloud](https://kosty.cloud?utm_source=github&utm_medium=readme) · [Documentation](https://github.com/kosty-cloud/kosty/blob/main/docs/DOCUMENTATION.md) · [Report an issue](https://github.com/kosty-cloud/kosty/issues)

</div>
