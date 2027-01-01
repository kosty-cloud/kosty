# Kosty CLI Reference

## Command Reference

### Global Commands

#### `kosty` (group options)
```bash
kosty [--config-file PATH] [--profile NAME] [--region REGION] [--max-workers N]
      [--organization] [--cross-account-role NAME] [--org-admin-account-id ID] COMMAND
kosty --all [--output console|json|csv|all|junit|sarif|html]   # same as `kosty audit`
kosty --version                               # or: kosty version
```
`--config-file` and `--profile` are group options: put them **before** the
subcommand (`kosty --config-file ./kosty.yaml audit`).

#### `kosty audit`
Scans all 41 AWS services (cost + security).

**Usage:**
```bash
kosty audit [OPTIONS]
```

**Options:**
- `--profile TEXT` - Configuration profile from kosty.yaml
- `--organization / --no-organization` - Scan entire AWS organization (default: `organization` in kosty.yaml)
- `--region TEXT` - Single AWS region (overrides `regions` in kosty.yaml)
- `--regions TEXT` - Comma-separated regions (e.g., us-east-1,eu-west-1)
- `--max-workers INTEGER` - Parallel workers, 1–200 (default: 5)
- `--output [console|json|csv|all|junit|sarif|html]` - Output format (default: `output` in kosty.yaml, else console)
- `--save-to TEXT` - S3 bucket (`s3://bucket/path`: a mistyped `S3://` or `s3:/` is refused, exit 2), local path, or network share
- `--cross-account-role TEXT` - Role name for cross-account access
- `--org-admin-account-id TEXT` - Organization admin account ID
- `--profiles` - Run all profiles from kosty.yaml in parallel
- `--max-parallel-profiles INTEGER` - Max concurrent profiles (default: 3)
- `--max-accounts INTEGER` - Organization scans: accounts scanned at once, 1–50 (default: `max_accounts` in kosty.yaml, else min(max-workers, 4))
- `--verbose` - Show full finding details (ARN, risk, savings, check ID) after the summary
- `--debug` - Print check execution details, errors, and timing to stderr
- `--fail-on [critical|high|medium|low|info]` - Exit `6` when the scan finds a finding at or above this severity, for CI gates (e.g. `--fail-on high` fails on any critical or high finding). Off by default: findings never change the exit code. A real error (`1`/`3`/`4`/`5`) still wins. Works with `--profiles` (findings are counted across every profile)
- `--baseline PATH` - Suppress findings already recorded in this baseline file; only new findings are reported, counted and seen by `--fail-on` (fail on what changed, not the backlog). Create the file with `--write-baseline`. A finding's identity is (check, account, region, resource — the ARN when it has one). Works with `--profiles`
- `--write-baseline PATH` - Write this scan's findings to this file as a baseline, then run normally; use it later with `--baseline`. Cannot be combined with `--baseline`
- `--framework [cis|fsbp]` - Print a compliance coverage summary after the scan for this framework: `cis` (CIS AWS Foundations Benchmark v3.0.0) or `fsbp` (AWS Foundational Security Best Practices). Findings are grouped by the control they map to; the denominator is the controls kosty maps (stated in the heading), not the whole benchmark. Off by default. The summary prints whatever `--output` is set, and findings carry their control ids in the JSON report. Works with `--profiles`
- `--compliance-report PATH` - Write a per-control compliance matrix to this self-contained HTML file after the scan. Each control is shown as compliant (kosty maps it, no finding this scan), non-compliant (mapped and flagged), or — for CIS, whose denominator is the full AWS Security Hub v3.0.0 crosswalk catalogue — not covered (no kosty check maps it). FSBP uses the controls kosty maps, so it has no not-covered rows. Independent of `--framework`; works with `--profiles` (one report spans every profile's findings)
- `--allow-outside-cwd` - Allow a local `--save-to` path outside the current directory
- `--deep` - Confirm privilege escalation paths via `iam:SimulatePrincipalPolicy` and run the deep-only checks (`aws-bedrock-011`, `aws-bedrock-012`, which query the Bedrock invocation log group with CloudWatch Logs Insights over the last 7 days, or `--days` on `kosty ai bedrock check-model-sizing` / `check-batch-eligible`; Logs Insights bills per GB scanned). Without it, privilege escalation still runs with pattern matching. A path the simulation explicitly denies (a Deny of the policies, boundary or SCPs) is dropped; one it denies only implicitly is kept, because the simulation runs on resource `*`, which an Allow scoped to some resources does not match as written.

**Examples:**
```bash
kosty audit
kosty audit --deep
kosty audit --organization --max-workers 20
kosty audit --organization --max-workers 10 --max-accounts 6
kosty audit --output json --regions us-east-1,eu-west-1
kosty audit --output all --save-to ./reports
kosty audit --profiles --max-parallel-profiles 5
kosty audit --fail-on high        # exit 6 if any critical/high finding (CI gate)
kosty audit --write-baseline .kosty-baseline.json   # snapshot current findings
kosty audit --baseline .kosty-baseline.json --fail-on high   # fail only on new critical/high
kosty audit --framework cis       # print a CIS AWS Foundations Benchmark v3.0.0 coverage summary
kosty audit --compliance-report compliance.html   # write a per-control CIS+FSBP matrix (HTML)
kosty audit --verbose
kosty audit --organization --verbose --output all
```

---

#### `kosty public-exposure`
External attack surface audit. Maps publicly exposed resources across 17 resource types and rates the restrictions on who can reach or use them (security groups, CIDRs, VPC attachment, authentication, resource policies, Block Public Access, WAF, IMDSv2); encryption, HTTPS / TLS and the other hygiene entries are shown, not rated.

**Usage:**
```bash
kosty public-exposure [OPTIONS]
```

**Examples:**
```bash
kosty public-exposure --region eu-west-3 --output console
kosty public-exposure --organization --output json
kosty public-exposure --regions us-east-1,eu-west-1 --output json
```

**Resources scanned:** ALB/NLB, Classic LB, EC2, S3, RDS, RDS Snapshots, Aurora cluster snapshots, EBS Snapshots, API Gateway, Lambda URLs, CloudFront, OpenSearch, Redshift, EKS, ECR Public, SNS, SQS

**Classification:**
- 🔴 Exposed & Unprotected (critical)
- 🟡 Exposed & Partially Protected (high)
- 🟢 Exposed & Protected (info)

---

## Service Commands

All services follow the same command pattern:

### Standard Service Commands
```bash
kosty <service> audit           # Complete audit (cost + security)
kosty <service> cost-audit      # Cost optimization only
kosty <service> security-audit  # Security issues only
```

### Individual Check Commands
```bash
kosty <service> check-<issue>   # Specific issue check
```

---

## Service-Specific Commands

<!-- BEGIN GENERATED: service commands (scripts/generate_cli_reference.py) -->

Every service command also accepts the common parameters listed under
[Common Parameters](#common-parameters). Thresholds left unset fall back to
`kosty.yaml` `thresholds:` and then to the check default.

### ACM — `kosty acm` (4 commands)

**Audit commands**

```bash
kosty acm audit           # Run ACM complete audit
kosty acm cost-audit      # Run ACM cost optimization audit
kosty acm security-audit  # Run ACM security audit
```

**Individual checks**

```bash
kosty acm check-expiring  # Find certificates expiring within 30 days, or expired and still in use
```

### AI/ML (Bedrock + SageMaker) — `kosty ai` (3 commands)

**Audit commands**

```bash
kosty ai audit [--days INTEGER RANGE]       # Run full AI audit (Bedrock + SageMaker)
kosty ai cost-audit [--days INTEGER RANGE]  # Run AI cost audit (Bedrock + SageMaker)
kosty ai security-audit                     # Run AI security audit (Bedrock + SageMaker)
```

#### AI/ML (Bedrock + SageMaker) / bedrock — `kosty ai bedrock` (15 commands)

**Audit commands**

```bash
kosty ai bedrock audit           # Run full Bedrock audit
kosty ai bedrock cost-audit      # Run Bedrock cost audit
kosty ai bedrock security-audit  # Run Bedrock security audit
```

**Individual checks**

```bash
kosty ai bedrock check-batch-eligible [--deep] [--days INTEGER RANGE]  # Detect On-Demand workloads eligible for Batch Inference API (requires --deep)
kosty ai bedrock check-cross-account-model-access                      # Check S3 bucket policies on custom model training data for cross-account access
kosty ai bedrock check-custom-model-no-kms                             # Check if custom models are encrypted with customer-managed KMS
kosty ai bedrock check-model-sizing [--deep] [--days INTEGER RANGE]    # Detect premium Claude models used for simple tasks (requires --deep)
kosty ai bedrock check-no-budget-limits                                # Check if AWS Budget exists for Bedrock spend
kosty ai bedrock check-no-guardrails                                   # Check if Bedrock Guardrails are configured
kosty ai bedrock check-no-inference-profiles                           # Check if Application Inference Profiles are configured
kosty ai bedrock check-no-logging                                      # Check if Bedrock invocation logging is enabled
kosty ai bedrock check-no-prompt-caching                               # Check if prompt caching is being used
kosty ai bedrock check-no-vpc-endpoint                                 # Check if VPC endpoint exists for Bedrock
kosty ai bedrock check-shadow-ai                                       # Find IAM roles with AI permissions not tagged as approved
kosty ai bedrock check-tpm-quota                                       # Check if Bedrock TPM quota usage is above 80%
```

#### AI/ML (Bedrock + SageMaker) / sagemaker — `kosty ai sagemaker` (11 commands)

**Audit commands**

```bash
kosty ai sagemaker audit [--days INTEGER RANGE]       # Run full SageMaker audit
kosty ai sagemaker cost-audit [--days INTEGER RANGE]  # Run SageMaker cost audit
kosty ai sagemaker security-audit                     # Run SageMaker security audit
```

**Individual checks**

```bash
kosty ai sagemaker check-idle-endpoints [--days INTEGER RANGE]  # Find endpoints with zero invocations
kosty ai sagemaker check-no-checkpointing                       # Find Spot training jobs without checkpointing
kosty ai sagemaker check-no-inference-components                # Find GPU endpoints not using Inference Components (multi-model packing)
kosty ai sagemaker check-no-spot-training                       # Find training jobs not using Spot instances
kosty ai sagemaker check-no-vpc-endpoint                        # Check if VPC endpoint exists for SageMaker
kosty ai sagemaker check-notebook-direct-internet               # Find notebooks with direct internet access
kosty ai sagemaker check-notebook-root-access                   # Find notebooks with root access enabled
kosty ai sagemaker check-zombie-notebooks                       # Find running notebook instances
```

### API Gateway — `kosty apigateway` (13 commands)

**Audit commands**

```bash
kosty apigateway audit           # Run APIGateway complete audit
kosty apigateway cost-audit      # Run APIGateway cost optimization audit
kosty apigateway security-audit  # Run APIGateway security audit
```

**Individual checks**

```bash
kosty apigateway check-cloudfront-bypass      # Find APIs behind CloudFront without direct access restriction
kosty apigateway check-no-auth                # Find endpoints with no authorization
kosty apigateway check-no-jwt-auth            # Find HTTP APIs without JWT authorizer
kosty apigateway check-no-logging             # Find stages with logging disabled
kosty apigateway check-no-request-validation  # Find methods without request validation
kosty apigateway check-no-resource-policy     # Find private APIs without resource policy
kosty apigateway check-no-throttling          # Find stages without custom throttling
kosty apigateway check-no-tls12               # Find domains not enforcing TLS 1.2
kosty apigateway check-no-waf                 # Find stages not protected by WAF
kosty apigateway check-zero-requests          # Find REST APIs with zero requests
```

### AWS Config — `kosty awsconfig` (4 commands)

**Audit commands**

```bash
kosty awsconfig audit           # Run Config complete audit
kosty awsconfig cost-audit      # Run Config cost optimization audit
kosty awsconfig security-audit  # Run Config security audit
```

**Individual checks**

```bash
kosty awsconfig check-enabled  # Verify AWS Config is enabled
```

### AWS Backup — `kosty backup` (5 commands)

**Audit commands**

```bash
kosty backup audit           # Run Backup complete audit
kosty backup cost-audit      # Run Backup cost optimization audit
kosty backup security-audit  # Run Backup security audit
```

**Individual checks**

```bash
kosty backup check-cross-region-dev  # Find cross-region backup for dev/test
kosty backup check-empty-vaults      # Find empty AWS Backup vaults
```

### CloudTrail — `kosty cloudtrail` (6 commands)

**Audit commands**

```bash
kosty cloudtrail audit           # Run CloudTrail complete audit
kosty cloudtrail cost-audit      # Run CloudTrail cost optimization audit
kosty cloudtrail security-audit  # Run CloudTrail security audit
```

**Individual checks**

```bash
kosty cloudtrail check-enabled         # Verify CloudTrail is enabled
kosty cloudtrail check-encryption      # Verify CloudTrail logs are encrypted
kosty cloudtrail check-log-validation  # Verify log file validation
```

### CloudWatch — `kosty cloudwatch` (6 commands)

**Audit commands**

```bash
kosty cloudwatch audit           # Run CloudWatch complete audit
kosty cloudwatch cost-audit      # Run CloudWatch cost optimization audit
kosty cloudwatch security-audit  # Run CloudWatch security audit
```

**Individual checks**

```bash
kosty cloudwatch check-no-retention                                  # Find log groups without retention policy
kosty cloudwatch check-stale-alarms                                  # Find alarms with no state changes
kosty cloudwatch check-unused-metrics [--max-metrics INTEGER RANGE]  # Find unused custom metrics
```

### DynamoDB — `kosty dynamodb` (4 commands)

**Audit commands**

```bash
kosty dynamodb audit           # Run DynamoDB complete audit
kosty dynamodb cost-audit      # Run DynamoDB cost optimization audit
kosty dynamodb security-audit  # Run DynamoDB security audit
```

**Individual checks**

```bash
kosty dynamodb check-idle-tables  # Find tables with near-zero consumed capacity
```

### EBS — `kosty ebs` (10 commands)

**Audit commands**

```bash
kosty ebs audit           # Run EBS complete audit
kosty ebs cost-audit      # Run EBS cost optimization audit
kosty ebs security-audit  # Run EBS security audit
```

**Individual checks**

```bash
kosty ebs check-detached              # Find detached EBS volumes
kosty ebs check-gp2                   # Find gp2 volumes (should be gp3)
kosty ebs check-low-io                # Find volumes with very low I/O
kosty ebs check-no-snapshot           # Find volumes with no recent snapshot
kosty ebs check-public-snapshots      # Find public EBS snapshots
kosty ebs check-unencrypted           # Find unencrypted volumes in use
kosty ebs check-unencrypted-detached  # Find unencrypted detached volumes
```

### EC2 — `kosty ec2` (15 commands)

**Audit commands**

```bash
kosty ec2 audit [--days INTEGER RANGE] [--cpu-threshold INTEGER RANGE]       # Run complete EC2 audit (cost + security)
kosty ec2 cost-audit [--days INTEGER RANGE] [--cpu-threshold INTEGER RANGE]  # Run EC2 cost optimization audit only
kosty ec2 security-audit [--days INTEGER RANGE]                              # Run EC2 security audit only
```

**Individual checks**

```bash
kosty ec2 check-database-ports-open                                                         # Find instances with database ports open to internet
kosty ec2 check-idle-instances [--cpu-threshold INTEGER RANGE] [--days INTEGER RANGE]       # Find idle EC2 instances
kosty ec2 check-imdsv1                                                                      # Find instances using IMDSv1
kosty ec2 check-no-recent-backup [--days INTEGER RANGE]                                     # Find instances with no recent AMI backup
kosty ec2 check-old-ami [--days INTEGER RANGE]                                              # Find instances using old AMIs
kosty ec2 check-oversized-instances [--cpu-threshold INTEGER RANGE] [--days INTEGER RANGE]  # Find oversized EC2 instances
kosty ec2 check-previous-generation                                                         # Find previous generation instance types
kosty ec2 check-public-non-web                                                              # Find public IPs on non-web instances
kosty ec2 check-rdp-open                                                                    # Find instances with RDP open to internet
kosty ec2 check-ssh-open                                                                    # Find instances with SSH open to internet
kosty ec2 check-stopped-instances [--days INTEGER RANGE]                                    # Find stopped EC2 instances
kosty ec2 check-unencrypted-ebs                                                             # Find instances with unencrypted EBS volumes
```

### ECS — `kosty ecs` (4 commands)

**Audit commands**

```bash
kosty ecs audit           # Run ECS complete audit
kosty ecs cost-audit      # Run ECS cost optimization audit
kosty ecs security-audit  # Run ECS security audit
```

**Individual checks**

```bash
kosty ecs check-privileged  # Find privileged task definitions
```

### Elastic IP — `kosty eip` (6 commands)

**Audit commands**

```bash
kosty eip audit           # Run EIP complete audit
kosty eip cost-audit      # Run EIP cost optimization audit
kosty eip security-audit  # Run EIP security audit
```

**Individual checks**

```bash
kosty eip check-dangerous-sg      # Find EIPs on instances with dangerous SG rules
kosty eip check-stopped-instance  # Find EIPs on stopped instances
kosty eip check-unattached        # Find unattached Elastic IPs
```

### ElastiCache — `kosty elasticache` (5 commands)

**Audit commands**

```bash
kosty elasticache audit           # Run ElastiCache complete audit
kosty elasticache cost-audit      # Run ElastiCache cost optimization audit
kosty elasticache security-audit  # Run ElastiCache security audit
```

**Individual checks**

```bash
kosty elasticache check-no-encryption-at-rest     # Find clusters without encryption at rest
kosty elasticache check-no-encryption-in-transit  # Find clusters without encryption in transit
```

### GuardDuty — `kosty guardduty` (4 commands)

**Audit commands**

```bash
kosty guardduty audit           # Run GuardDuty complete audit
kosty guardduty cost-audit      # Run GuardDuty cost optimization audit
kosty guardduty security-audit  # Run GuardDuty security audit
```

**Individual checks**

```bash
kosty guardduty check-enabled  # Verify GuardDuty is enabled
```

### IAM — `kosty iam` (21 commands)

**Audit commands**

```bash
kosty iam audit [--deep]           # Run IAM complete audit
kosty iam cost-audit               # Run IAM cost optimization audit
kosty iam security-audit [--deep]  # Run IAM security audit
```

**Individual checks**

```bash
kosty iam check-admin-no-mfa                   # Find admin users without MFA
kosty iam check-assumerole-wildcard            # Find sts:AssumeRole with wildcard
kosty iam check-cross-account-no-external-id   # Find cross-account roles without ExternalId and web identity roles any token can assume
kosty iam check-inactive-users                 # Find inactive users with active keys
kosty iam check-inline-policies                # Find inline policies
kosty iam check-multiple-access-keys           # Find users with multiple active access keys
kosty iam check-no-mfa                         # Find console users without MFA
kosty iam check-no-password-rotation           # Find missing password rotation policy
kosty iam check-old-access-keys                # Find access keys older than 90 days
kosty iam check-passrole-wildcard              # Find iam:PassRole with wildcard resource
kosty iam check-privilege-escalation [--deep]  # Detect privilege escalation paths
kosty iam check-root-access-keys               # Check root account access keys
kosty iam check-root-mfa                       # Check root account MFA
kosty iam check-shared-lambda-roles            # Find Lambda functions sharing execution roles
kosty iam check-unused-access-keys             # Find active keys unused for 90+ days
kosty iam check-unused-roles                   # Find unused IAM roles
kosty iam check-weak-password-policy           # Find weak password policy
kosty iam check-wildcard-policies              # Find policies with Action:* or Resource:*
```

### KMS — `kosty kms` (4 commands)

**Audit commands**

```bash
kosty kms audit           # Run KMS complete audit
kosty kms cost-audit      # Run KMS cost optimization audit
kosty kms security-audit  # Run KMS security audit
```

**Individual checks**

```bash
kosty kms check-no-rotation  # Find keys without automatic rotation
```

### Lambda — `kosty lambda` (8 commands)

**Audit commands**

```bash
kosty lambda audit [--deep]           # Run Lambda complete audit
kosty lambda cost-audit               # Run Lambda cost optimization audit
kosty lambda security-audit [--deep]  # Run Lambda security audit
```

**Individual checks**

```bash
kosty lambda check-long-timeout      # Find functions with timeout >5 minutes
kosty lambda check-outdated-runtime  # Find functions using outdated runtimes
kosty lambda check-over-provisioned  # Find over-provisioned Lambda memory
kosty lambda check-public [--deep]   # Find publicly accessible functions
kosty lambda check-unused            # Find functions with 0 invocations
```

### Load Balancer — `kosty lb` (9 commands)

**Audit commands**

```bash
kosty lb audit           # Run LB complete audit
kosty lb cost-audit      # Run LB cost optimization audit
kosty lb security-audit  # Run LB security audit
```

**Individual checks**

```bash
kosty lb check-classic-lb      # Find Classic Load Balancers
kosty lb check-deprecated-tls  # Find load balancers (ALB, NLB, Classic) using deprecated TLS
kosty lb check-no-access-logs  # Find load balancers (ALB, NLB, Classic) without access logs
kosty lb check-no-https        # Find HTTP listeners that serve content without HTTPS (no redirect, or a rule forwarding in clear)
kosty lb check-no-targets      # Find load balancers with no healthy targets
kosty lb check-underutilized   # Find underutilized load balancers
```

### NAT Gateway — `kosty nat` (5 commands)

**Audit commands**

```bash
kosty nat audit           # Run NAT complete audit
kosty nat cost-audit      # Run NAT cost optimization audit
kosty nat security-audit  # Run NAT security audit
```

**Individual checks**

```bash
kosty nat check-redundant     # Find redundant NAT Gateways in same AZ
kosty nat check-zero-traffic  # Find NAT Gateways with zero traffic
```

### RDS — `kosty rds` (19 commands)

**Audit commands**

```bash
kosty rds audit           # Run RDS complete audit
kosty rds cost-audit      # Run RDS cost optimization audit
kosty rds security-audit  # Run RDS security audit
```

**Individual checks**

```bash
kosty rds check-default-username                            # Find default master usernames
kosty rds check-gp2-storage                                 # Find gp2 storage (gp3: same price per GB; compare the baseline IOPS)
kosty rds check-idle-instances [--days INTEGER RANGE]       # Find idle RDS instances
kosty rds check-long-backup-retention                       # Find long backup retention on dev/test
kosty rds check-multi-az-dev                                # Find Multi-AZ on dev/test
kosty rds check-no-auto-upgrade                             # Find instances without auto minor version upgrade
kosty rds check-no-backups                                  # Find databases with backups disabled
kosty rds check-no-event-subscriptions                      # Find missing RDS event subscriptions
kosty rds check-no-performance-insights                     # Find instances without Performance Insights
kosty rds check-no-ssl                                      # Find databases without SSL enforcement
kosty rds check-outdated-engine                             # Find outdated engine versions
kosty rds check-oversized-instances [--days INTEGER RANGE]  # Find oversized RDS instances
kosty rds check-public-databases                            # Find publicly accessible databases
kosty rds check-unencrypted                                 # Find unencrypted RDS storage
kosty rds check-unused-replicas                             # Find unused read replicas
kosty rds check-wide-cidr                                   # Find wide CIDR in RDS security groups
```

### Route 53 — `kosty route53` (4 commands)

**Audit commands**

```bash
kosty route53 audit           # Run Route53 complete audit
kosty route53 cost-audit      # Run Route53 cost optimization audit
kosty route53 security-audit  # Run Route53 security audit
```

**Individual checks**

```bash
kosty route53 check-empty-zones  # Find hosted zones with no records
```

### S3 — `kosty s3` (16 commands)

**Audit commands**

```bash
kosty s3 audit           # Run complete S3 audit (cost + security)
kosty s3 cost-audit      # Run S3 cost optimization audit only
kosty s3 security-audit  # Run S3 security audit only
```

**Individual checks**

```bash
kosty s3 check-account-public-access  # Check account-level S3 Block Public Access
kosty s3 check-empty-buckets          # Find empty S3 buckets
kosty s3 check-incomplete-uploads     # Find incomplete multipart uploads
kosty s3 check-no-encryption          # Find buckets without encryption
kosty s3 check-no-lifecycle           # Find buckets without lifecycle policy
kosty s3 check-no-logging             # Find buckets without access logging
kosty s3 check-no-mfa-delete          # Find buckets without MFA delete
kosty s3 check-no-object-lock         # Find buckets without Object Lock
kosty s3 check-no-replication         # Find buckets without cross-region replication
kosty s3 check-no-versioning          # Find buckets without versioning
kosty s3 check-public-read            # Find buckets with public read access
kosty s3 check-public-write           # Find buckets with public write access
kosty s3 check-wildcard-principal     # Find buckets with wildcard principal in policy
```

### Secrets Manager — `kosty secretsmanager` (5 commands)

**Audit commands**

```bash
kosty secretsmanager audit           # Run SecretsManager complete audit
kosty secretsmanager cost-audit      # Run SecretsManager cost optimization audit
kosty secretsmanager security-audit  # Run SecretsManager security audit
```

**Individual checks**

```bash
kosty secretsmanager check-no-rotation  # Find secrets without rotation
kosty secretsmanager check-unused       # Find secrets never accessed
```

### Security Groups — `kosty sg` (9 commands)

**Audit commands**

```bash
kosty sg audit           # Run SG complete audit
kosty sg cost-audit      # Run SG cost optimization audit
kosty sg security-audit  # Run SG security audit
```

**Individual checks**

```bash
kosty sg check-all-ports-open  # Find SGs with all ports open
kosty sg check-complex         # Find overly complex security groups
kosty sg check-database-ports  # Find SGs with database ports open
kosty sg check-ssh-rdp-open    # Find SGs with SSH/RDP open to internet
kosty sg check-unused          # Find unused security groups
kosty sg check-wide-cidr       # Find SGs with wide CIDR rules
```

### EBS Snapshots — `kosty snapshots` (4 commands)

**Audit commands**

```bash
kosty snapshots audit           # Run Snapshots complete audit
kosty snapshots cost-audit      # Run Snapshots cost optimization audit
kosty snapshots security-audit  # Run Snapshots security audit
```

**Individual checks**

```bash
kosty snapshots check-old-snapshots [--days INTEGER RANGE]  # Find old EBS snapshots (default: older than 30 days)
```

### SNS — `kosty sns` (4 commands)

**Audit commands**

```bash
kosty sns audit           # Run SNS complete audit
kosty sns cost-audit      # Run SNS cost optimization audit
kosty sns security-audit  # Run SNS security audit
```

**Individual checks**

```bash
kosty sns check-no-encryption  # Find topics without encryption
```

### SQS — `kosty sqs` (4 commands)

**Audit commands**

```bash
kosty sqs audit           # Run SQS complete audit
kosty sqs cost-audit      # Run SQS cost optimization audit
kosty sqs security-audit  # Run SQS security audit
```

**Individual checks**

```bash
kosty sqs check-no-encryption  # Find queues without encryption
```

### SSM — `kosty ssm` (4 commands)

**Audit commands**

```bash
kosty ssm audit           # Run SSM complete audit
kosty ssm cost-audit      # Run SSM cost optimization audit
kosty ssm security-audit  # Run SSM security audit
```

**Individual checks**

```bash
kosty ssm check-missing-patches  # Find instances with missing patches
```

### VPC — `kosty vpc` (5 commands)

**Audit commands**

```bash
kosty vpc audit           # Run VPC complete audit
kosty vpc cost-audit      # Run VPC cost optimization audit
kosty vpc security-audit  # Run VPC security audit
```

**Individual checks**

```bash
kosty vpc check-default-sg    # Find default SGs with inbound rules
kosty vpc check-no-flow-logs  # Find VPCs without Flow Logs
```

### WAFv2 — `kosty waf` (9 commands)

**Audit commands**

```bash
kosty waf audit           # Run WAF complete audit
kosty waf cost-audit      # Run WAF cost optimization audit
kosty waf security-audit  # Run WAF security audit
```

**Individual checks**

```bash
kosty waf check-bot-control    # Check for Bot Control rule group
kosty waf check-count-mode     # Ensure rules not in Count mode
kosty waf check-logging        # Verify WAF logging is enabled
kosty waf check-managed-rules  # Verify AWS Managed Rules
kosty waf check-rate-limiting  # Check for rate-based rules
kosty waf check-unassociated   # Find Web ACLs not associated with any resource
```

<!-- END GENERATED: service commands -->

---

## Common Parameters

### Threshold Parameters
- `--days INTEGER` - Age / observation window of the check (default depends on the check, shown in `--help`): 1 to 36500 (exit 2 above it); a window read from CloudWatch metrics (the idle / oversized EC2 and RDS checks, idle SageMaker endpoints, the idle part of `ec2 audit` / `cost-audit`) uses at most 455 days, their hourly data retention, with a warning
- `--cpu-threshold INTEGER` - CPU % threshold (EC2 idle / oversized checks)

Threshold precedence is **CLI flag > `kosty.yaml` `thresholds:` > built-in default**.
A flag passed on the command line always wins; a flag you do not pass is not
forwarded, so the value comes from `kosty.yaml` if set, else the check default.
On `kosty ec2 audit` / `cost-audit`, `--days` applies to the stopped and idle
instance checks and `--cpu-threshold` to the oversized check only;
`kosty ec2 security-audit --days N` sets the AMI age. See [Configuration](CONFIGURATION.md#thresholds).

### Global Parameters
These options are accepted by `kosty audit` and every service command. Options
given on the `kosty` group itself (`kosty --region eu-west-3 ec2 audit`) apply to
the subcommand unless it sets its own. Precedence: command option > group option >
`kosty.yaml` profile > `kosty.yaml` default > built-in default.

- `--organization / --no-organization` - Scan the entire AWS organization (default: `organization` in kosty.yaml)
- `--region TEXT` - AWS region to scan; overrides `regions` in kosty.yaml (default: us-east-1)
- `--regions TEXT` - Comma-separated regions
- `--max-workers INTEGER` - Parallel workers, 1–200 (default: 5)
- `--output [console|json|csv|all|junit|sarif|html]` - Output format (default: console); `all` = console + JSON + CSV, accepted by every command. `junit` writes a JUnit XML report (`.xml`, one failing testcase per finding) for CI pipelines; `sarif` writes a SARIF 2.1.0 report (`.sarif`, one result per finding) for code-scanning tools such as GitHub code scanning; `html` writes a self-contained HTML report (`.html`, inlined CSS, no external refs) to open or archive anywhere. These are explicit and never part of `all`
- `--save-to TEXT` - S3 URI (`s3://bucket/prefix/`), local path, or network share. The value is validated before the scan: a malformed `s3:` prefix (`S3://bkt/`, `s3:/bkt/`, `" s3://bkt/"`), an S3 URI without a valid bucket name (`s3://`, `s3://my bucket/x`), an empty or all-blank value, any path segment made of or padded with invisible characters, and a non-UTF-8 value are all refused (exit 2). `~` is expanded before a network share is detected. See [Save path validation](CONFIGURATION.md#save-location-confinement) for the exact character rules.
- `--profile TEXT` - Configuration profile from kosty.yaml
- `--cross-account-role TEXT` - Role assumed in each member account with `--organization` (default: OrganizationAccountAccessRole)
- `--org-admin-account-id TEXT` - Account that lists the organization (delegated administrator), assumed before ListAccounts
- `--allow-outside-cwd` - Allow a local `--save-to` path outside the working directory
- `--verbose` - Show full finding details: ARN, risk, monthly savings, check ID (console output)
- `--debug` - Print check execution details, errors, and timing to stderr (for troubleshooting)

---

## Output Formats

### Console Output
Human-readable table format with color coding:
- 🔴 CRITICAL issues
- 🟠 HIGH issues  
- 🟡 MEDIUM issues
- 🔵 LOW issues

### JSON Output
`kosty audit --output json` writes `kosty_full_<account>_<timestamp>.json` (in the current
directory, or `--save-to`; `kosty_full_org_<timestamp>.json` for `--organization`,
`kosty_full_org_<account>_<timestamp>.json` with `--org-admin-account-id <account>`): findings
grouped by account, each finding a flat object (the check's `details` are merged into it,
e.g. `instance_type` below). Severity and type are lower case.
```json
{
  "scan_timestamp": "2026-11-29T17:21:19.724396+00:00",
  "total_issues": 1,
  "results": {
    "123456789012": [
      {
        "AccountId": "123456789012",
        "Region": "us-east-1",
        "Service": "EC2",
        "ResourceId": "i-0abc",
        "ResourceName": "i-0abc",
        "ARN": "arn:aws:ec2:us-east-1:123456789012:instance/i-0abc",
        "Issue": "Stopped for 14 days (t3.medium)",
        "type": "cost",
        "severity": "high",
        "Risk": "EBS volumes still billed while instance is stopped",
        "check": "aws-ec2-001",
        "monthly_savings": 8.0,
        "instance_type": "t3.medium",
        "ebs_gb": 80
      }
    ]
  },
  "summary": {"total_accounts": 1, "accounts_with_findings": 1, "total_issues": 1},
  "errors": [],
  "pricing_basis": "estimates at us-east-1 On-Demand list prices, in USD; other regions are priced differently, and China regions bill in CNY"
}
```
`pricing_basis` says what every `monthly_savings` figure is: an estimate at us-east-1
On-Demand list prices, in USD, whatever the finding's region (other regions are priced
differently, China regions bill in CNY); the console summary prints it with the savings.
`summary.total_accounts` counts the accounts scanned (an organization account with no
finding included); `errors` lists the checks and accounts that could not complete
(an account that was not scanned has no findings, but is not clean).
Each finding also carries lower-case aliases (`region`, `service`, `resource_id`,
`resource_name`) for older consumers. Per-service commands (`kosty ec2 audit --output json`)
write `kosty_<service>_<account>_<timestamp>.json`, the service named as kosty names it
(`kosty_EC2_<account>_<timestamp>.json` for `kosty ec2`, `kosty_S3_...`, `kosty_PublicExposure_...`;
`kosty_ai_<account>_<timestamp>.json` for `kosty ai audit`; `org` as the account of an
organization scan), with `{scan_timestamp, service,
total_issues, results, summary, errors, pricing_basis, regions}`, where `results` is the list of findings,
`regions` the regions scanned (after kosty.yaml `exclude.regions`),
`summary` holds `total_issues`, `accounts_with_findings` and `total_accounts` (the accounts
scanned: 1, 0 when the account cannot be known, or the organization's accounts that were
scanned),
and `errors` the checks or accounts that could not complete. The dashboard reads both.

### CSV Output
- `kosty audit --output csv`: one row per account, service and command, with the columns
  `Account, Service, Command, Resource Count, Monthly Cost (USD), Annual Cost (USD), Details`.
- Per-service commands (`kosty ec2 audit --output csv`): one row per finding, with a column
  per finding field (`ARN, AccountId, Issue, Region, ResourceId, ResourceName, Risk, Service,
  check, monthly_savings, severity, type`, the lower-case aliases `region`, `resource_id`,
  `resource_name` and `service`, plus the check's details).

Every report written to a file (current directory, local `--save-to` path or network share)
gets a `.sha256` sidecar holding the file name only (S3 uploads get none: S3 keeps its own
checksums): run `sha256sum -c` from the
report's directory (`cd reports && sha256sum -c kosty_full_*.json.sha256`).

A default report name (`kosty_<...>_<timestamp>`, the time to the second, in the current
directory or a `--save-to` directory; the `audit --profiles` reports and summary too, in
`output/` or the `--save-to` directory: `kosty_audit_<profile>_<timestamp>.json`,
`kosty_summary_<timestamp>.json`) never
replaces another run's report: when a run of the same second already wrote that name, the
report is written under the next free one, `kosty_EC2_123456789012_20261212_023054_2.json`
(then `_3` ...), with its own `.sha256`, and the name printed is the one written. The other
files of the run (the CSV after the JSON; the `--profiles` reports and summary after the first
one) try that suffix first, so the files of one run share one name; only when another run
already holds that name for one of them does it get the next free one. An explicit
report name (`--save-to out/report.json`) is rewritten by the next run, and an S3 upload under
a default name replaces an object of that name.

---

## Exit Codes

- `0` - Success (findings never change the exit code)
- `1` - General error: invalid configuration, refused plugins (failed integrity check, or not in the manifest in strict mode), a check file listed in the manifest but missing, a plugin file or directory kosty cannot read, kosty run from a zip archive (zipapp, pex: no check loaded), a scan that loaded no check at all, a per-service command (or `kosty ai audit`) whose check is not registered, a proxy variable botocore cannot parse (`HTTP(S)_PROXY`), a report that could not be saved, a failed profile with `--profiles`, a check that failed outright (e.g. a plugin bug), an organization account that could not be scanned
- `2` - Invalid arguments (unknown command/option, `--max-workers` out of 1–200, `--days` / `--cpu-threshold` below 1, `--days` above 36500, `--all` with a subcommand, an invalid or empty `--region` / `--regions`, an empty `--save-to` (invisible characters only included), `--profile`, `--config-file` or `--cross-account-role` (an unset shell variable is not the default), a mistyped S3 URL in `--save-to` (`S3://bkt/`, `s3:/bkt/`, `" s3://bkt/"`) or a path segment with invisible characters around it (`$'reports\u200b/'`), a `--save-to` that is not UTF-8 text, an S3 URL without a bucket name, or with a character no bucket name can have, in `--save-to` (`s3://`), `--max-accounts` out of 1–50, `--profile` with `--profiles`)
- `3` - AWS credentials error: no, expired or rejected credentials (an expired SSO login or `aws login` session included, a line break or invalid character in the access key or session token), failed `role_arn` / `aws_profile` (an empty MFA code included); with `--profiles`, in any profile
- `4` - Permission denied: at least one check was refused by IAM (results are partial)
- `5` - Service unavailable: an AWS endpoint could not be reached (a TLS failure included: an inspecting proxy, a certificate mismatch; an error of the HTTP client before AWS answered, `HTTPClientError`, but a request header value it refuses: 3 for the access key or session token, 1 for the user agent), or a check / account / the organization listing failed on a timeout, a 5xx (whatever its error code: `InternalServerException`, `ServiceException` ...) or throttling after retries (STS too, also when assuming a role: kosty.yaml `role_arn` or a `~/.aws/config` role), or AWS answered no call of the scan (every check found nothing, hit an unreachable endpoint, a 5xx, a 429 or throttling, or a proxy's page instead of AWS — an HTML 403 / 404 / 407 without AWS request id, an HTML page answered with HTTP 200 without AWS request id (the block page of a TLS-inspecting proxy: Zscaler, Netskope), or a page botocore cannot parse (`ResponseParserError`: a Squid error page, an empty 407) —, and got no other answer from AWS; a check that called no AWS API, such as a global check outside the first region, is no answer; STS aside: no network, AWS down; judged per account with `--organization`, per profile with `--profiles`, Bedrock and SageMaker together for `kosty ai audit`)
- `6` - Findings threshold met: `kosty audit --fail-on <severity>` was given and the scan, which otherwise succeeded, found at least one finding at or above that severity (CI gate). Opt-in only — without `--fail-on`, findings never change the exit code. A real error (`1`/`3`/`4`/`5`) always wins, since the scan was then incomplete
- Interrupted: Ctrl-C exits `1` (click prints "Aborted!", except for some rapid repeated Ctrl-C), SIGTERM (`docker stop`, systemd, `kill`) exits `143` (GNU `timeout` reports its own 124 unless `--preserve-status`)

When several apply, `3` wins over `4`, `4` over `5`, and `5` over `1`. Code `6` applies only to an otherwise-successful scan (`0`), so any of `1`/`3`/`4`/`5` takes precedence over it. Errors a check
contained (it continued with the other resources) are listed as warnings; they never
make the code `1` or `5` while AWS answered a call of the scan (a partial outage such as one
region down, `public-exposure` included, one throttled bucket of a listing, Bedrock in a region
without a Bedrock endpoint), but a contained permission error
(AccessDenied on one bucket) still gives `4` and a contained credentials error `3`: the
results are partial.

---

## Performance Guidelines

### Worker Count Recommendations
- **Single account**: 10-15 workers
- **Organization (< 10 accounts)**: 15-20 workers  
- **Organization (> 10 accounts)**: 20-30 workers
- **Rate limited environments**: 5-10 workers

### Memory Usage
Peak resident memory (RSS, the kernel's maximum, in MiB: 1 MiB = 1,048,576 bytes) measured with
kosty 3.13.1 on macOS arm64, Python 3.13, botocore 1.44.19, `--max-workers 20`, one region,
against two fake AWS endpoints (one answering every call with an empty answer, one refusing
most calls), three runs each with idle CPU cores and one with every core busy (4, 20 and 50
accounts at once), and an independent run; the figures below hold on every run with a margin
of 8 % or more (the highest measured in brackets):
- **Per-service scan** (`kosty ec2 audit`): up to about 160 MiB (145 MiB).
- **Full audit of one account** (`kosty audit`): up to about 280 MiB (259 MiB).
- **Organization scan** (`kosty audit --organization`, an organization of 50 accounts): up to
  about 400 MiB with `--max-accounts 4` (347 MiB), up to about 420 MiB with 10 (363 MiB), up
  to about 560 MiB with 20 (487 MiB) and up to about 1 GiB with 50 (895 MiB), that is about
  10-15 MiB more per account scanned at once. Every account shares one botocore model cache,
  and each model is parsed once.
  In 3.13.0 each account scanned at once added about 150 MiB (1.2 GiB with 4 at once, 2 GiB
  with 10, 2.9 GiB with 20 of 50 accounts), and a single account's scan peaked at 450-570 MiB.

Real accounts hold their findings in memory until the reports are written, and botocore's
own buffers grow with the answers: allow a margin above these figures for large accounts.
`audit --profiles` runs `--max-parallel-profiles` scans at once, each with its own figures.

---

See [README.md](../README.md) and [DOCUMENTATION.md](DOCUMENTATION.md) for more examples.