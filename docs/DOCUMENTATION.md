# 📖 Kosty Documentation

## 🎯 Overview

Kosty is a comprehensive AWS cost optimization and security audit CLI tool that helps you identify cost waste, security vulnerabilities, and compliance issues across 32 AWS services. With 151 checks and dedicated commands for attack surface mapping and AI/ML workload auditing, Kosty provides both high-level audits and granular individual checks for cost optimization and security hardening.

### 🎯 What Kosty Audits
- **💰 Cost Optimization**: Unused resources, oversized instances, idle services
- **🔐 Security Vulnerabilities**: Public access, unencrypted storage, open ports
- **🛡️ Compliance Issues**: Old access keys, weak configurations, policy violations

## 🔧 Installation

### Prerequisites
- Python 3.10 or higher (with click 8.0.x, the oldest supported, and Python configured for
  ASCII, `LC_ALL=C` with `PYTHONUTF8=0`, click stops at start, "Python was configured to use
  ASCII": use a UTF-8 locale such as `LC_ALL=C.UTF-8`, `PYTHONUTF8=1`, or click 8.1 or later;
  plain `LC_ALL=C`, `LC_ALL=POSIX` or `LANG=C` work: Python turns UTF-8 mode on there)
- AWS CLI configured with appropriate credentials

### Quick Installation (Recommended)
```bash
pip install kosty
```

### Install from Source
```bash
git clone https://github.com/kosty-cloud/kosty.git
cd kosty
./install.sh
```

### Development Installation
```bash
git clone https://github.com/kosty-cloud/kosty.git
cd kosty
pip install -e .
```

## 🚀 AWS Credentials Setup

### Option 1: AWS CLI Configuration
```bash
aws configure
```

### Option 2: Environment Variables
```bash
export AWS_ACCESS_KEY_ID=your_access_key
export AWS_SECRET_ACCESS_KEY=your_secret_key
export AWS_DEFAULT_REGION=us-east-1
```

### Option 3: IAM Roles (Recommended for EC2)
Use IAM roles attached to your EC2 instances for secure, credential-free access.

### Required Permissions
Kosty requires read-only permissions across all audited services. The minimum policy below covers all 32 services. It is derived from the boto3 calls in `kosty/providers/aws/services/`; `python scripts/check_iam_policy.py` (and the test suite) fails when a check calls an API this policy does not grant. It grants no `s3:GetObject`, so the auditor cannot read bucket contents, and no `lambda:GetFunction`, so it cannot download function code.

```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Sid": "KostyReadOnlyAudit",
            "Effect": "Allow",
            "Action": [
                "ec2:DescribeAddresses",
                "ec2:DescribeFlowLogs",
                "ec2:DescribeImages",
                "ec2:DescribeInstances",
                "ec2:DescribeNatGateways",
                "ec2:DescribeNetworkInterfaces",
                "ec2:DescribeSecurityGroups",
                "ec2:DescribeSnapshots",
                "ec2:DescribeSubnets",
                "ec2:DescribeVerifiedAccessInstanceWebAclAssociations",
                "ec2:DescribeVolumes",
                "ec2:DescribeVpcEndpoints",
                "ec2:DescribeVpcs",
                "ec2:GetSnapshotBlockPublicAccessState",
                "rds:Describe*",
                "s3:ListAllMyBuckets",
                "s3:ListBucket",
                "s3:ListBucketMultipartUploads",
                "s3:ListBucketVersions",
                "s3:GetAccountPublicAccessBlock",
                "s3:GetAccessPoint",
                "s3:GetAccessPointPolicyStatus",
                "s3:ListAccessPoints",
                "s3:GetBucketAcl",
                "s3:GetBucketLocation",
                "s3:GetBucketLogging",
                "s3:GetBucketObjectLockConfiguration",
                "s3:GetBucketPolicy",
                "s3:GetBucketPublicAccessBlock",
                "s3:GetBucketVersioning",
                "s3:GetEncryptionConfiguration",
                "s3:GetLifecycleConfiguration",
                "s3:GetReplicationConfiguration",
                "iam:List*",
                "iam:Get*",
                "iam:SimulatePrincipalPolicy",
                "lambda:List*",
                "lambda:GetPolicy",
                "elasticloadbalancing:Describe*",
                "elasticloadbalancing:ListProxyWafAssociations",
                "route53:List*",
                "cloudwatch:Describe*",
                "cloudwatch:List*",
                "cloudwatch:GetMetricStatistics",
                "cloudwatch:GetMetricData",
                "cloudfront:ListDistributions",
                "cloudfront:ListDistributionTenantsByCustomization",
                "logs:DescribeLogGroups",
                "backup:List*",
                "backup:GetBackupPlan",
                "budgets:ViewBudget",
                "dynamodb:List*",
                "dynamodb:Describe*",
                "wafv2:ListWebACLs",
                "wafv2:ListResourcesForWebACL",
                "wafv2:GetWebACL",
                "wafv2:GetLoggingConfiguration",
                "appsync:ListResourcesForWebACL",
                "cognito-idp:ListResourcesForWebACL",
                "apprunner:ListAssociatedServicesForWebAcl",
                "amplify:ListResourcesForWebACL",
                "amplifygen3:ListResourcesForWebACL",
                "bedrock-agentcore:GatewayListResourcesForWebACL",
                "cloudtrail:DescribeTrails",
                "cloudtrail:GetEventSelectors",
                "cloudtrail:GetTrailStatus",
                "cloudtrail:GetEventDataStore",
                "cloudtrail:ListEventDataStores",
                "guardduty:List*",
                "guardduty:Get*",
                "config:Describe*",
                "secretsmanager:List*",
                "kms:List*",
                "kms:Describe*",
                "kms:GetKeyRotationStatus",
                "acm:List*",
                "elasticache:Describe*",
                "sns:ListTopics",
                "sns:GetTopicAttributes",
                "sqs:ListQueues",
                "sqs:GetQueueAttributes",
                "ecs:List*",
                "ecs:Describe*",
                "ssm:DescribeInstanceInformation",
                "ssm:DescribeInstancePatchStates",
                "bedrock:ListCustomModels",
                "bedrock:ListEnforcedGuardrailsConfiguration",
                "bedrock:ListFoundationModels",
                "bedrock:ListGuardrails",
                "bedrock:ListInferenceProfiles",
                "bedrock:ListProvisionedModelThroughputs",
                "bedrock:GetCustomModel",
                "bedrock:GetInferenceProfile",
                "bedrock:GetModelInvocationLoggingConfiguration",
                "sagemaker:List*",
                "sagemaker:Describe*",
                "eks:List*",
                "eks:Describe*",
                "ecr-public:Describe*",
                "es:List*",
                "es:Describe*",
                "redshift:Describe*",
                "organizations:ListAccounts",
                "organizations:DescribeEffectivePolicy",
                "sts:GetCallerIdentity",
                "servicequotas:ListServiceQuotas"
            ],
            "Resource": "*"
        },
        {
            "Sid": "KostyApiGatewayRead",
            "Effect": "Allow",
            "Action": [
                "apigateway:GET"
            ],
            "Resource": [
                "arn:*:apigateway:*::/restapis",
                "arn:*:apigateway:*::/restapis/*",
                "arn:*:apigateway:*::/apis",
                "arn:*:apigateway:*::/apis/*",
                "arn:*:apigateway:*::/domainnames",
                "arn:*:apigateway:*::/domainnames/*"
            ]
        },
        {
            "Sid": "KostyDeepLogsInsightsOptional",
            "Effect": "Allow",
            "Action": [
                "logs:StartQuery",
                "logs:GetQueryResults",
                "logs:StopQuery"
            ],
            "Resource": "*"
        }
    ]
}
```

The three statements:

- `KostyReadOnlyAudit`: metadata reads for the 32 services. Actions are listed one by one
  for the services whose wildcards would also read data (EC2 `DescribeInstanceAttribute`
  returns user data, Bedrock `Get*` agent sessions, SSM `List*` command output, WAF
  `GetSampledRequests` request samples, CloudTrail `GetQueryResults` events).
  `wafv2:ListResourcesForWebACL` also needs, for each resource type a Web ACL can protect,
  that service's own list action (`ListResourcesForWebACL` of `appsync`, `cognito-idp`,
  `amplify` and `amplifygen3`, `apprunner:ListAssociatedServicesForWebAcl`, `ec2:DescribeVerifiedAccessInstanceWebAclAssociations`,
  `elasticloadbalancing:ListProxyWafAssociations`, `bedrock-agentcore:GatewayListResourcesForWebACL`;
  ALB is covered by `elasticloadbalancing:Describe*`); a CloudFront-scope ACL is also looked up in
  the CloudFront distributions (`cloudfront:ListDistributions`) and distribution tenants
  (`cloudfront:ListDistributionTenantsByCustomization`): without one, `aws-waf-001` cannot tell
  whether an ACL is attached and records the access error instead of a finding.
- `KostyApiGatewayRead`: `apigateway:GET` only on REST / HTTP APIs and custom domains, not
  on API keys (`/apikeys`) or exports.
- `KostyDeepLogsInsightsOptional`: only for `--deep` (`aws-bedrock-011`, `aws-bedrock-012`,
  which scan the Bedrock invocation log group over the last 7 days, or `--days` on `kosty ai
  bedrock check-model-sizing` / `check-batch-eligible`; Logs Insights bills per GB scanned).
  Omit it otherwise; to keep it narrow, set `logs:StartQuery`'s resource to your Bedrock
  invocation log group (`arn:aws:logs:<region>:<account>:log-group:<group>:*`). Both checks
  need invocation logging to CloudWatch Logs: logging to Amazon S3 only is reported as a
  check that could not analyse (a warning, exit code unchanged). A model called through an
  application inference profile is judged as the model the profile names
  (`bedrock:GetInferenceProfile`, in `KostyReadOnlyAudit`). `aws-bedrock-011` judges the
  premium Claude families (Opus, Sonnet, Mythos, Fable), not other providers' large models;
  `aws-bedrock-012` counts only non-streaming calls (`Converse`, `InvokeModel`) of models the
  Bedrock user guide lists as supporting batch inference (never a provisioned model; custom,
  imported or unknown models are not judged), and its
  baseline, the mean per active hour, can still flag an interactive service busy by day with
  a trickle of calls the other hours: check that the calls can wait before moving them.

Upgrading: a role built from an older policy does not keep working as is. This policy is
narrower than the 3.9 one (wildcards removed), but it grants actions older policies did not:
add the new IAM permissions named in the [release notes](RELEASE_NOTES.md) of each version
since yours (3.13.1 adds 17 to the 3.13.0 policy, among them the `aws-waf-001` actions above),
or the checks that call them record an AccessDenied and the run exits 4. In [organization mode](#-organization-mode) the identity that runs Kosty
also needs `sts:AssumeRole` on the cross-account role of each member account
(`arn:aws:iam::*:role/OrganizationAccountAccessRole`, or the `--cross-account-role` you pass),
and that role needs the policy above.

## 🏢 Organization Mode

### Setup
To scan across your entire AWS Organization:

1. **Enable Organization Access**:
   - Use credentials from the management account
   - Or use a role with `organizations:ListAccounts` permission

2. **Cross-Account Role Setup**:
   ```bash
   # Create a role in each member account with the required permissions
   # Trust the management account or scanning account
   ```

### Usage
```bash
# Scan entire organization
kosty audit --organization

# Organization scan with custom workers
kosty audit --organization --max-workers 20

# Organization scan for specific service
kosty ec2 audit --organization
kosty ai audit --organization
```

Per-service commands (`kosty <service> ...`) and `kosty ai ...` use the same organization path
as `kosty audit --organization`: Kosty validates Organizations access, lists the active
accounts, skips the accounts excluded in `kosty.yaml`, assumes `--cross-account-role` in each
one, and runs the selected checks there. `--org-admin-account-id` works the same way.

## 💾 Custom Storage Locations

### Overview
Kosty supports saving reports to multiple storage types with the `--save-to` parameter:
- **S3 Buckets**: Enterprise cloud storage with encryption
- **Local Paths**: Local file system directories
- **Network Shares**: Windows UNC paths and Linux/macOS network mounts

Paths outside the current directory (absolute paths, network mounts, UNC shares) are refused
unless `--allow-outside-cwd` is given (or `save_to_allow_outside: true` in `kosty.yaml`),
so a typo cannot write a report anywhere on the machine.

### S3 Storage
```bash
# Save to S3 bucket root
kosty audit --save-to s3://my-audit-bucket/

# Save to S3 with custom path
kosty audit --save-to s3://company-reports/aws-audits/2025/

# Organization scan to S3
kosty audit --organization --save-to s3://org-audits/monthly/

# Individual service to S3
kosty ec2 check-oversized-instances --save-to s3://cost-reports/ec2/
```

#### S3 Features
- **Automatic Encryption**: AES256 server-side encryption applied automatically
- **Access Validation**: Upfront validation of S3 bucket permissions
- **Path Flexibility**: Support for bucket root or custom prefixes
- **Error Handling**: Clear error messages for permission or bucket issues

#### Required S3 Permissions
```json
{
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "s3:PutObject"
            ],
            "Resource": "arn:aws:s3:::your-bucket-name/*"
        },
        {
            "Effect": "Allow",
            "Action": [
                "s3:DeleteObject"
            ],
            "Resource": "arn:aws:s3:::your-bucket-name/*kosty_access_test.txt"
        }
    ]
}
```

Before the scan starts, Kosty checks write access by uploading a small `kosty_access_test.txt`
object under the target prefix and deleting it. `s3:DeleteObject` is only needed for that
probe object, so the second statement limits it to that key name.

### Local Storage
```bash
# Save to local directory
kosty audit --save-to /home/user/aws-reports/ --allow-outside-cwd

# Save to specific file
kosty ec2 audit --save-to /home/user/ec2-audit.json --allow-outside-cwd

# Windows local path (outside the working directory)
kosty audit --save-to C:\\Reports\\AWS\\ --allow-outside-cwd

# Relative path
kosty s3 audit --save-to ./reports/s3/
```

#### Local Storage Features
- **Automatic Directory Creation**: Creates directories if they don't exist
- **Permission Validation**: Tests write access before starting scans
- **Cross-Platform**: Works on Linux, macOS, and Windows
- **Flexible Paths**: Support for both directory and specific file paths
- **CWD Confinement**: Local `--save-to` paths are confined to the current working directory (and its subdirectories) by default; a destination resolving outside is rejected. Use `--allow-outside-cwd` (or set `save_to_allow_outside: true` in kosty.yaml) to opt out. Every file written is confined (the CSV next to an explicit report name, each `.sha256` sidecar, the `audit --profiles` reports), and none is written through a symbolic link planted at its name (refused even with `--allow-outside-cwd`, exit 1: a link at the report's name means the report is not saved; a link at its `.sha256` name means the report is written and kosty says "<report> saved without its .sha256: …"). With an explicit report name (`--save-to out/report.json`), a link, a hard link, a FIFO or a directory at a name derived from the report name (its CSV sibling, each `.sha256`), a report name that is a loop or leads outside, and a hard link or a FIFO at the report name are refused before the scan; a network-share `--save-to` has them checked when written only. The `--save-to` value itself is your own path: a link there that resolves inside the current directory is followed, and an existing directory there is the directory the reports go into.

### Network Share Storage
```bash
# Windows UNC paths
kosty audit --save-to \\\\fileserver\\shared\\aws-reports\\ --allow-outside-cwd
kosty ec2 audit --save-to \\\\nas\\audits\\ec2\\ --allow-outside-cwd

# Alternative Windows format
kosty audit --save-to //fileserver/shared/aws-reports/ --allow-outside-cwd

# Linux/macOS network mounts
kosty audit --save-to /mnt/nas/aws-reports/ --allow-outside-cwd
kosty rds audit --save-to /media/shared/rds-audit/ --allow-outside-cwd

# macOS network volumes
kosty audit --save-to /Volumes/SharedDrive/aws-audits/ --allow-outside-cwd
```

#### Network Share Features
- **Automatic Detection**: Detects network paths automatically, after expanding `~`
  (`--save-to "~/reports"` with HOME on a share is a network path)
- **Connectivity Validation**: Tests network connectivity with timeouts
- **Timeout Management**: 10s validation, 30s write timeouts, resolving the path and testing
  whether it is a directory included (a hung NFS / SMB mount blocks those too); the same for the
  per-profile reports and summary of `audit --profiles`; a write that times out says "a report
  being written may be incomplete or lack its .sha256"; a kosty.yaml on a share is read under
  a 10 s timeout (a configuration error, exit 1, when the share does not answer)
- **Cross-Platform**: Windows UNC, Linux/macOS mounts
- **Error Handling**: Clear messages for network connectivity issues

### Storage Validation
Kosty validates storage access before starting scans:

```bash
# Example validation output
$ kosty audit --save-to s3://non-existent-bucket/
❌ S3 access validation failed:
   • Bucket 'non-existent-bucket' does not exist
💡 S3 path format: s3://bucket-name/optional/path/

$ kosty audit --save-to \\\\offline-server\\share\\ --allow-outside-cwd
🌐 Detected network path: \\\\offline-server\\share\\
   • Testing network connectivity...
❌ Network path access timeout:
   • Network path '\\\\offline-server\\share\\' is not accessible
   • Check network connectivity and share availability
```

### Usage Examples
```bash
# Enterprise workflow: Organization scan to S3
kosty audit --organization --max-workers 20 --save-to s3://company-audits/monthly/

# Development: Local testing
kosty ec2 check-oversized-instances --save-to ./test-reports/

# Team sharing: Network share
kosty iam security-audit --save-to \\\\teamnas\\security\\iam\\ --allow-outside-cwd

# Multi-region to network mount
kosty audit --regions us-east-1,eu-west-1 --save-to /mnt/reports/multi-region/ --allow-outside-cwd

# All output formats to S3
kosty audit --output all --save-to s3://reports/comprehensive/
```

## 🔐 Cross-Account Roles

### Custom Role Names
By default, Kosty uses `OrganizationAccountAccessRole` for cross-account access. You can specify a custom role name:

```bash
# Use custom role name
kosty audit --organization --cross-account-role MyCustomRole

# Apply to specific service
kosty ec2 audit --organization --cross-account-role MyAuditRole
```

### Separate Organizational Admin Account
If your current account doesn't have Organizations API access, specify the admin account:

```bash
# Assume role in org admin account first
kosty audit --organization --org-admin-account-id 123456789012

# Combine with custom role
kosty audit --organization --cross-account-role MyRole --org-admin-account-id 123456789012
```

### Setup Examples

#### Scenario 1: Custom Role Name
```bash
# Your organization uses "AuditRole" instead of "OrganizationAccountAccessRole"
kosty audit --organization --cross-account-role AuditRole
```

#### Scenario 2: Separate Admin Account
```bash
# Current account: 111111111111 (limited permissions)
# Org admin account: 222222222222 (has Organizations access)
# Target accounts: 333333333333, 444444444444, etc.

kosty audit --organization --org-admin-account-id 222222222222
```

#### Scenario 3: Both Custom Role and Admin Account
```bash
# Custom role "SecurityAuditRole" in org admin account "999999999999"
kosty audit --organization \
  --cross-account-role SecurityAuditRole \
  --org-admin-account-id 999999999999
```

### IAM Setup for Cross-Account Roles

#### Trust Policy Example
```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "AWS": "arn:aws:iam::MANAGEMENT-ACCOUNT-ID:root"
      },
      "Action": "sts:AssumeRole",
      "Condition": {
        "StringEquals": {
          "sts:ExternalId": "kosty-audit-2026"
        }
      }
    }
  ]
}
```

The `Condition` is optional. When the trust policy requires an ExternalId, set the same value
in `kosty.yaml`; Kosty sends it with every AssumeRole (`role_arn` and each member account):

```yaml
default:
  external_id: kosty-audit-2026
```

Without `external_id` in `kosty.yaml`, a trust policy with this condition refuses Kosty
(AccessDenied on every account): remove the condition or set the key.

### Error Handling
Kosty now validates Organizations access upfront and provides clear error messages:

- **Not in Organization**: Suggests using single account mode
- **Permission Denied**: Suggests using `--org-admin-account-id`
- **Role cannot be assumed**: the account is reported as "account not scanned" with the AWS error (STS answers AccessDenied whether the role is missing or its trust policy refuses Kosty), and the run exits with code 4

## 📊 Command Structure

### Global Commands
```bash
kosty audit                    # Scan all 32 services
kosty audit --organization    # Organization-wide scan
```

### Service Commands
Each service follows the same pattern:
```bash
kosty <service> audit                    # Complete audit (cost + security)
kosty <service> cost-audit              # Cost optimization only
kosty <service> security-audit          # Security issues only
kosty <service> check-<specific-issue>  # Individual checks
```

### Common Options
All commands support:
- `--organization` - Scan entire AWS organization
- `--region TEXT` - Single AWS region to scan (default: us-east-1)
- `--regions TEXT` - Multiple AWS regions (comma-separated, e.g., us-east-1,eu-west-1)
- `--max-workers INTEGER` - Parallel workers, 1–200 (default: 5)
- `--output [console|json|csv|all]` - Output format (default: console)
- `--save-to TEXT` - Save reports to S3, local path, or network share
- `--allow-outside-cwd` - Allow `--save-to` to write outside the current working directory (local paths are confined to the CWD by default)
- `--profile TEXT` - Configuration profile from kosty.yaml
- `--cross-account-role TEXT` - Role name for cross-account access (default: OrganizationAccountAccessRole)
- `--org-admin-account-id TEXT` - Organization admin account ID
- `--verbose` - Show full finding details: ARN, risk, monthly savings, check ID
- `--debug` - Print check execution details, errors, and timing to stderr (for troubleshooting)

Every JSON and CSV report written to a filesystem path gets a `.sha256` sidecar in `sha256sum`
format: the default write in the current directory, a local or network-share `--save-to`
path, and the `kosty audit --profiles` reports and summary. Reports uploaded with
`--save-to s3://` get no sidecar; S3 keeps its own object checksums.
```bash
sha256sum -c kosty_full_*.json.sha256
```

A sidecar stored next to its report detects corruption and accidental edits. It does not
prove the report was not tampered with, because whoever can rewrite the report can rewrite
the sidecar. To detect tampering, send the digest through a separate channel (for example a
CI log or a signed message) and compare against that copy.

## 🔍 Service Coverage

### 32 Services, 151 Checks
1. **EC2** — stopped, idle, oversized, IMDSv1, open ports, old AMI
2. **RDS** — public, oversized, unencrypted, outdated engine, no SSL
3. **S3** — public read/write, no encryption, no versioning, no lifecycle
4. **IAM** — root keys, MFA, old keys, wildcard policies, privilege escalation (25 patterns)
5. **EBS** — orphan volumes, unencrypted, public snapshots, gp2
6. **Load Balancer** — no healthy targets, no HTTPS
7. **Security Groups** — SSH/RDP open, all ports open, database ports
8. **Lambda** — unused, public, outdated runtime, over-provisioned memory
9. **EIP** — unattached
10. **CloudWatch** — log groups without retention, unused alarms
11. **Backup** — empty vaults
12. **NAT Gateway** — unused, redundant
13. **Snapshots** — old snapshots (public ones: EBS)
14. **API Gateway** — no WAF, no auth, no throttling, CloudFront bypass
15. **DynamoDB** — idle tables
16. **Route53** — unused hosted zones
17. **WAFv2** — unassociated ACLs, missing managed rules, no rate limiting
18. **CloudTrail** — not enabled, no log validation, no encryption
19. **VPC** — no flow logs, default SG open
20. **GuardDuty** — not enabled
21. **AWS Config** — not enabled
22. **Secrets Manager** — unused secrets, no rotation
23. **KMS** — no key rotation
24. **ACM** — expiring certificates
25. **ElastiCache** — no encryption at rest/in transit
26. **SNS** — no encryption
27. **SQS** — no encryption
28. **ECS** — privileged task definitions
29. **SSM** — non-compliant patches
30. **Bedrock** — no guardrails, shadow AI, no VPC endpoint, no prompt caching (12 checks)
31. **SageMaker** — idle endpoints, zombie notebooks, no Spot training (8 checks)
32. **PublicExposure** — 17 resource types, 3-tier classification

## 💡 Usage Examples

### Basic Usage
```bash
# Quick scan of all services (cost + security)
kosty audit

# Scan specific service (cost + security)
kosty ec2 audit

# Cost-only analysis
kosty s3 cost-audit

# Security-only analysis
kosty iam security-audit
kosty rds security-audit
kosty s3 security-audit
```

### Advanced Usage
```bash
# Organization-wide scan with custom parameters
kosty audit --organization --max-workers 20 --output json

# Multi-region scan
kosty audit --regions us-east-1,eu-west-1,ap-southeast-1 --max-workers 15

# Organization with multi-region
kosty ec2 audit --organization --regions us-east-1,eu-west-1

# Custom cross-account role
kosty audit --organization --cross-account-role MyCustomRole

# Separate org admin account
kosty audit --organization --org-admin-account-id 123456789012

# Combined custom role and admin account
kosty audit --organization --cross-account-role MyRole --org-admin-account-id 123456789012

# Enterprise storage workflows
kosty audit --organization --save-to s3://company-audits/monthly/
kosty ec2 audit --regions us-east-1,eu-west-1 --save-to \\\\nas\\aws-reports\\ --allow-outside-cwd
kosty iam security-audit --organization --save-to /mnt/security/iam/ --allow-outside-cwd

# Cost optimization checks
kosty ec2 check-oversized-instances --cpu-threshold 15 --regions us-east-1,eu-west-1 --save-to s3://cost-reports/
kosty s3 check-empty-buckets --organization --save-to /Volumes/shared/s3-audit/ --allow-outside-cwd

# Security audit checks
kosty iam check-root-access-keys --organization --save-to \\\\security\\iam\\ --allow-outside-cwd
kosty s3 check-public-read --regions us-east-1,eu-west-1 --save-to /mnt/reports/ --allow-outside-cwd
kosty ec2 check-ssh-open --organization --regions us-east-1,eu-west-1 --save-to s3://security-audits/
```

### Output Formats

#### Console Output (Default)
```bash
kosty ec2 audit
# Displays formatted table with issues found
```

#### Verbose Console Output
```bash
kosty ec2 audit --verbose
# Adds ARN, risk description, monthly savings, and check ID to each finding

kosty audit --verbose
# Full audit: shows the summary report then a detailed per-finding block
```

#### JSON Output
```bash
kosty ec2 audit --output json
# Generates structured JSON for programmatic use
```

#### CSV Output
```bash
kosty ec2 audit --output csv
# Creates CSV file for spreadsheet analysis
```

## 📊 Dashboard Usage

### Generating Reports for Dashboard
```bash
# Generate the JSON report: written to kosty_full_<account>_<timestamp>.json
# (stdout carries the progress text, not the report: do not redirect it)
kosty audit --output json --save-to reports/

# Open dashboard
open dashboard/index.html
# Load reports/kosty_full_*.json in the dashboard (per-service reports work too)
```

### Dashboard Features
- Overview landing page with Security and Cost summary cards
- Dedicated Security and Cost views with their own stats, charts, and grid
- Filter findings by service and severity within a view
- Interactive charts and graphs
- Mobile-responsive design

See [`dashboard/README.md`](../dashboard/README.md) for the full walkthrough and
the generated demo reports.

## 🛠️ Troubleshooting

### Common Issues

#### Permission Denied
```bash
# Error: Access Denied
# Solution: Check IAM permissions
aws sts get-caller-identity  # Verify credentials
```

#### No Resources Found
```bash
# Issue: Commands return no results
# Solution: Check region and credentials
kosty ec2 audit --region us-west-2  # Try different region
kosty ec2 audit --regions us-east-1,us-west-2,eu-west-1  # Try multiple regions
```

#### Organization Access Issues
```bash
# Error: Unable to assume role in member account
# Solution: Verify cross-account role setup
aws sts assume-role --role-arn arn:aws:iam::ACCOUNT:role/KostyRole --role-session-name test

# Error: AWSOrganizationsNotInUseException
# Solution: Use single account mode
kosty audit  # Remove --organization flag

# Error: Access denied to Organizations API
# Solution: Use org admin account
kosty audit --organization --org-admin-account-id 123456789012

# Error: Role not found
# Solution: Specify correct role name
kosty audit --organization --cross-account-role YourActualRoleName
```

#### Performance Issues
```bash
# Issue: Slow execution
# Solution: Adjust worker count
kosty audit --max-workers 5  # Reduce workers
kosty audit --max-workers 20 # Increase workers (if you have permissions)
```

### Rate Limiting
If you encounter AWS API rate limits:
```bash
# Reduce concurrent workers
kosty audit --max-workers 5

# Focus on specific services
kosty ec2 audit
kosty rds audit
```

## 📈 Performance Tips

### Optimization Strategies
1. **Use appropriate worker count** - Start with 10, adjust based on your AWS limits
2. **Target specific regions** - Use `--region` for single region or `--regions` for multiple regions
3. **Multi-region efficiency** - Workers are distributed across regions automatically
4. **Use service-specific commands** - Instead of full audit, run individual service audits
5. **Leverage organization mode efficiently** - Use higher worker counts for organization scans

### Best Practices
- Run during off-peak hours to avoid API throttling
- Use IAM roles instead of access keys when possible
- Start with cost-audit before running full audits
- Use JSON output for large-scale analysis

## 🤝 Support

### Getting Help
- Check this documentation first
- Review the [README.md](../README.md) for quick examples
- Open an issue on GitHub for bugs
- Start a discussion for feature requests

### Contributing
See the main README.md for contribution guidelines.

---

**💰 Happy cost optimizing with Kosty!**
