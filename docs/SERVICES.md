# Kosty — Service Coverage

41 AWS services. 176 checks. The catalogue below is generated from the code.

---

## Check catalogue

<!-- BEGIN GENERATED: check catalogue (scripts/generate_cli_reference.py) -->

41 services, 176 checks. "Scope: global" checks run once per scan;
the others run in every scanned region. `--deep` marks checks that only run with `--deep`.

### AccessAnalyzer (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-accessanalyzer-001` | — | security | regional | Verify an IAM Access Analyzer for external access is enabled |
| `aws-accessanalyzer-002` | — | security | regional | Report active IAM Access Analyzer external-access findings |

### ACM (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-acm-001` | `kosty acm check-expiring` | security | regional | Find certificates expiring within 30 days, or expired and still in use |

### APIGateway (10 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-apigateway-001` | `kosty apigateway check-zero-requests` | cost | regional | Find REST APIs with zero requests |
| `aws-apigateway-002` | `kosty apigateway check-no-waf` | security | regional | Find stages not protected by WAF |
| `aws-apigateway-003` | `kosty apigateway check-no-auth` | security | regional | Find endpoints with no authorization |
| `aws-apigateway-004` | `kosty apigateway check-no-logging` | security | regional | Find stages with logging disabled |
| `aws-apigateway-005` | `kosty apigateway check-no-throttling` | security | regional | Find stages without custom throttling |
| `aws-apigateway-006` | `kosty apigateway check-no-resource-policy` | security | regional | Find private APIs whose resource policy does not restrict VPC endpoints |
| `aws-apigateway-007` | `kosty apigateway check-no-jwt-auth` | security | regional | Find HTTP APIs without JWT authorizer |
| `aws-apigateway-008` | `kosty apigateway check-no-tls12` | security | regional | Find custom domains not enforcing TLS 1.2 |
| `aws-apigateway-009` | `kosty apigateway check-no-request-validation` | security | regional | Find methods without request validation |
| `aws-apigateway-010` | `kosty apigateway check-cloudfront-bypass` | security | regional | Find APIs behind CloudFront without resource policy restricting direct access |

### Backup (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-backup-001` | `kosty backup check-empty-vaults` | cost | regional | Find empty AWS Backup vaults |
| `aws-backup-002` | `kosty backup check-cross-region-dev` | cost | regional | Find cross-region backup for dev/test environments |

### Bedrock (12 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-bedrock-001` | `kosty ai bedrock check-no-logging` | security | regional | Check if Bedrock model invocation logging is enabled |
| `aws-bedrock-002` | `kosty ai bedrock check-no-budget-limits` | cost | global | Check if AWS Budget exists for Bedrock spend |
| `aws-bedrock-003` | `kosty ai bedrock check-no-guardrails` | security | regional | Check if Bedrock Guardrails are configured |
| `aws-bedrock-004` | `kosty ai bedrock check-shadow-ai` | security | global | Find IAM roles with AI permissions not tagged as approved |
| `aws-bedrock-005` | `kosty ai bedrock check-no-vpc-endpoint` | security | regional | Check if VPC endpoint exists for Bedrock runtime |
| `aws-bedrock-006` | `kosty ai bedrock check-custom-model-no-kms` | security | regional | Check if custom models are encrypted with customer-managed KMS |
| `aws-bedrock-007` | `kosty ai bedrock check-no-prompt-caching` | cost | regional | Check if prompt caching is being used |
| `aws-bedrock-008` | `kosty ai bedrock check-no-inference-profiles` | cost | regional | Check if Application Inference Profiles are configured |
| `aws-bedrock-009` | `kosty ai bedrock check-tpm-quota` | cost | regional | Check if TPM quota usage is above 80% |
| `aws-bedrock-010` | `kosty ai bedrock check-cross-account-model-access` | security | regional | Check training data S3 buckets for cross-account access |
| `aws-bedrock-011` | `kosty ai bedrock check-model-sizing` | cost | regional · --deep | Detect premium Claude models used for simple tasks |
| `aws-bedrock-012` | `kosty ai bedrock check-batch-eligible` | cost | regional · --deep | Detect On-Demand workloads eligible for Batch Inference |

### CloudFront (5 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-cloudfront-001` | — | security | global | Find CloudFront distributions without a WAF web ACL |
| `aws-cloudfront-002` | — | security | global | Find CloudFront distributions that allow plaintext HTTP |
| `aws-cloudfront-003` | — | security | global | Find CloudFront distributions with a minimum TLS version below 1.2 |
| `aws-cloudfront-004` | — | security | global | Find CloudFront distributions with access logging disabled |
| `aws-cloudfront-005` | — | security | global | Find CloudFront S3 origins without origin access control (OAC/OAI) |

### CloudTrail (3 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-cloudtrail-001` | `kosty cloudtrail check-enabled` | security | regional | Verify CloudTrail is enabled with multi-region coverage |
| `aws-cloudtrail-002` | `kosty cloudtrail check-log-validation` | security | regional | Verify log file validation is enabled |
| `aws-cloudtrail-003` | `kosty cloudtrail check-encryption` | security | regional | Verify CloudTrail logs are encrypted with KMS |

### CloudWatch (3 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-cloudwatch-001` | `kosty cloudwatch check-no-retention` | security | regional | Find log groups without retention policy |
| `aws-cloudwatch-002` | `kosty cloudwatch check-stale-alarms` | security | regional | Find alarms with no state changes in 30+ days |
| `aws-cloudwatch-003` | `kosty cloudwatch check-unused-metrics` | cost | regional | Find custom metrics that no alarm uses |

### Config (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-config-001` | `kosty awsconfig check-enabled` | security | regional | Verify AWS Config is enabled and recording |
| `aws-config-002` | — | security | regional | Find AWS Config recorders not recording all resource types |

### DynamoDB (3 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-dynamodb-001` | `kosty dynamodb check-idle-tables` | cost | regional | Find DynamoDB tables with near-zero consumed capacity |
| `aws-dynamodb-002` | — | security | regional | Find DynamoDB tables without deletion protection |
| `aws-dynamodb-003` | — | security | regional | Find DynamoDB tables encrypted with the AWS owned key instead of KMS |

### EBS (8 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-ebs-001` | `kosty ebs check-detached` | cost | regional | Find detached EBS volumes |
| `aws-ebs-002` | `kosty ebs check-gp2` | cost | regional | Find gp2 volumes (should be gp3) |
| `aws-ebs-003` | `kosty ebs check-unencrypted-detached` | security | regional | Find unencrypted detached volumes |
| `aws-ebs-004` | `kosty ebs check-unencrypted` | security | regional | Find unencrypted volumes in use |
| `aws-ebs-005` | `kosty ebs check-public-snapshots` | security | regional | Find public EBS snapshots |
| `aws-ebs-006` | `kosty ebs check-no-snapshot` | security | regional | Find in-use volumes with no recent snapshot |
| `aws-ebs-007` | `kosty ebs check-low-io` | cost | regional | Find volumes with very low I/O |
| `aws-ebs-008` | — | security | regional | Find regions where EBS encryption by default is disabled |

### EC2 (13 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-ec2-001` | `kosty ec2 check-stopped-instances` | cost | regional | Find instances stopped for 7+ days |
| `aws-ec2-002` | `kosty ec2 check-idle-instances` | cost | regional | Find idle instances (<5% CPU, <=5 MB network a day) |
| `aws-ec2-003` | `kosty ec2 check-oversized-instances` | cost | regional | Find oversized instances (<20% CPU) |
| `aws-ec2-004` | `kosty ec2 check-previous-generation` | cost | regional | Find previous generation instance types |
| `aws-ec2-005` | `kosty ec2 check-ssh-open` | security | regional | Find instances with SSH open to 0.0.0.0/0 |
| `aws-ec2-006` | `kosty ec2 check-rdp-open` | security | regional | Find instances with RDP open to 0.0.0.0/0 |
| `aws-ec2-007` | `kosty ec2 check-database-ports-open` | security | regional | Find instances with database ports open to internet |
| `aws-ec2-008` | `kosty ec2 check-public-non-web` | security | regional | Find public IPs on non-web instances |
| `aws-ec2-009` | `kosty ec2 check-old-ami` | security | regional | Find instances using AMIs older than 180 days |
| `aws-ec2-010` | `kosty ec2 check-imdsv1` | security | regional | Find instances using IMDSv1 |
| `aws-ec2-011` | `kosty ec2 check-unencrypted-ebs` | security | regional | Find instances with unencrypted EBS volumes |
| `aws-ec2-012` | `kosty ec2 check-no-recent-backup` | security | regional | Find instances with no recent AMI backup |
| `aws-ec2-013` | — | security | regional | Find instances that are both IMDSv1 and oversized |

### ECR (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-ecr-001` | — | security | regional | Find ECR repositories without scan-on-push |
| `aws-ecr-002` | — | security | regional | Find ECR repositories with mutable image tags |

### ECS (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-ecs-001` | `kosty ecs check-privileged` | security | regional | Find task definitions with privileged containers |
| `aws-ecs-002` | — | security | regional | Find ECS containers with a writable root filesystem |

### EFS (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-efs-001` | — | security | regional | Find EFS file systems without encryption at rest |

### EIP (3 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-eip-001` | `kosty eip check-unattached` | cost | regional | Find Elastic IPs not attached to any instance |
| `aws-eip-002` | `kosty eip check-stopped-instance` | cost | regional | Find EIPs attached to stopped instances |
| `aws-eip-003` | `kosty eip check-dangerous-sg` | security | regional | Find EIPs on instances with dangerous SG rules |

### EKS (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-eks-001` | — | security | regional | Find EKS clusters without control-plane audit logging |

### ElastiCache (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-elasticache-001` | `kosty elasticache check-no-encryption-at-rest` | security | regional | Find Redis and Valkey clusters without encryption at rest (Memcached has none) |
| `aws-elasticache-002` | `kosty elasticache check-no-encryption-in-transit` | security | regional | Find Redis, Valkey and Memcached clusters without encryption in transit |

### GuardDuty (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-guardduty-001` | `kosty guardduty check-enabled` | security | regional | Verify GuardDuty threat detection is enabled |
| `aws-guardduty-002` | — | security | regional | Find GuardDuty detectors with recommended protection plans disabled |

### IAM (18 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-iam-001` | `kosty iam check-unused-roles` | security | global | Find unused IAM roles (admin roles flagged critical) |
| `aws-iam-002` | `kosty iam check-root-access-keys` | security | global | Check if root account has access keys |
| `aws-iam-003` | `kosty iam check-root-mfa` | security | global | Check if root account has MFA enabled |
| `aws-iam-004` | `kosty iam check-no-mfa` | security | global | Find console users without MFA |
| `aws-iam-005` | `kosty iam check-old-access-keys` | security | global | Find access keys older than 90 days |
| `aws-iam-006` | `kosty iam check-unused-access-keys` | security | global | Find active access keys unused for 90+ days |
| `aws-iam-007` | `kosty iam check-inactive-users` | security | global | Find inactive users with active keys |
| `aws-iam-008` | `kosty iam check-admin-no-mfa` | security | global | Find admin users without MFA |
| `aws-iam-009` | `kosty iam check-wildcard-policies` | security | global | Find policies with Action:* or Resource:* |
| `aws-iam-010` | `kosty iam check-weak-password-policy` | security | global | Find weak password policy |
| `aws-iam-011` | `kosty iam check-no-password-rotation` | security | global | Find missing password rotation policy |
| `aws-iam-012` | `kosty iam check-cross-account-no-external-id` | security | global | Find cross-account roles without ExternalId and web identity roles any token can assume |
| `aws-iam-013` | `kosty iam check-inline-policies` | security | global | Find inline policies on users, roles, and groups |
| `aws-iam-014` | `kosty iam check-passrole-wildcard` | security | global | Find policies granting iam:PassRole with wildcard resource |
| `aws-iam-015` | `kosty iam check-assumerole-wildcard` | security | global | Find policies granting sts:AssumeRole with wildcard |
| `aws-iam-016` | `kosty iam check-shared-lambda-roles` | security | regional | Find Lambda functions sharing execution roles |
| `aws-iam-017` | `kosty iam check-multiple-access-keys` | security | global | Find users with multiple active access keys |
| `aws-iam-018` | `kosty iam check-privilege-escalation` | security | global | Detect privilege escalation paths (25 patterns) |

### Inspector (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-inspector-001` | — | security | regional | Verify Amazon Inspector (v2) is enabled |

### KMS (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-kms-001` | `kosty kms check-no-rotation` | security | regional | Find customer-managed keys without automatic rotation |
| `aws-kms-002` | — | security | regional | Find KMS keys whose key policy allows public access |

### Lambda (6 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-lambda-001` | `kosty lambda check-unused` | cost | regional | Find Lambda functions with 0 invocations |
| `aws-lambda-002` | `kosty lambda check-public` | security | regional | Find publicly accessible Lambda functions |
| `aws-lambda-003` | `kosty lambda check-outdated-runtime` | security | regional | Find functions using outdated runtimes |
| `aws-lambda-004` | `kosty lambda check-over-provisioned` | cost | regional | Find over-provisioned Lambda memory |
| `aws-lambda-005` | `kosty lambda check-long-timeout` | security | regional | Find functions with timeout >5 minutes |
| `aws-lambda-006` | — | security | regional | Find hardcoded secrets in Lambda environment variables |

### LB (6 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-lb-001` | `kosty lb check-no-targets` | cost | regional | Find load balancers with no healthy targets |
| `aws-lb-002` | `kosty lb check-no-https` | security | regional | Find HTTP listeners that serve content without HTTPS: no redirect, or a rule forwarding in clear (ALB, Classic) |
| `aws-lb-003` | `kosty lb check-underutilized` | cost | regional | Find underutilized load balancers |
| `aws-lb-004` | `kosty lb check-deprecated-tls` | security | regional | Find load balancers using deprecated TLS versions (ALB, NLB, Classic) |
| `aws-lb-005` | `kosty lb check-no-access-logs` | security | regional | Find load balancers without access logs enabled (ALB, NLB, Classic) |
| `aws-lb-006` | `kosty lb check-classic-lb` | cost | regional | Find Classic Load Balancers (should migrate to ALB/NLB) |

### NAT (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-nat-001` | `kosty nat check-zero-traffic` | cost | regional | Find NAT Gateways with zero traffic |
| `aws-nat-002` | `kosty nat check-redundant` | cost | regional | Find redundant NAT Gateways in same AZ |

### OpenSearch (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-opensearch-001` | — | security | regional | Find OpenSearch domains without encryption at rest |

### PublicExposure (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-exposure-001` | `kosty public-exposure` | security | regional | Map external attack surface across 17 resource types |

### RDS (16 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-rds-001` | `kosty rds check-idle-instances` | cost | regional | Find idle RDS instances (<5% CPU and no connection) |
| `aws-rds-002` | `kosty rds check-oversized-instances` | cost | regional | Find oversized RDS instances (<20% CPU) |
| `aws-rds-003` | `kosty rds check-unused-replicas` | cost | regional | Find unused read replicas |
| `aws-rds-004` | `kosty rds check-multi-az-dev` | cost | regional | Find Multi-AZ on dev/test |
| `aws-rds-005` | `kosty rds check-gp2-storage` | cost | regional | Find gp2 storage |
| `aws-rds-006` | `kosty rds check-long-backup-retention` | cost | regional | Find long backup retention on dev/test |
| `aws-rds-007` | `kosty rds check-no-performance-insights` | cost | regional | Find instances without Performance Insights |
| `aws-rds-008` | `kosty rds check-public-databases` | security | regional | Find publicly accessible databases |
| `aws-rds-009` | `kosty rds check-unencrypted` | security | regional | Find unencrypted RDS storage |
| `aws-rds-010` | `kosty rds check-default-username` | security | regional | Find default master usernames |
| `aws-rds-011` | `kosty rds check-wide-cidr` | security | regional | Find wide CIDR in RDS security groups |
| `aws-rds-012` | `kosty rds check-no-backups` | security | regional | Find databases with backups disabled |
| `aws-rds-013` | `kosty rds check-outdated-engine` | security | regional | Find outdated engine versions |
| `aws-rds-014` | `kosty rds check-no-auto-upgrade` | security | regional | Find instances without auto minor version upgrade |
| `aws-rds-015` | `kosty rds check-no-event-subscriptions` | security | regional | Find missing RDS event subscriptions |
| `aws-rds-016` | `kosty rds check-no-ssl` | security | regional | Find databases without SSL enforcement |

### Redshift (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-redshift-001` | — | security | regional | Find Redshift clusters without encryption at rest |

### Route53 (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-route53-001` | `kosty route53 check-empty-zones` | cost | global | Find hosted zones with no record sets beyond NS/SOA |
| `aws-route53-002` | — | security | global | Find public hosted zones without DNSSEC signing |

### S3 (13 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-s3-001` | `kosty s3 check-empty-buckets` | cost | global | Find empty S3 buckets |
| `aws-s3-002` | `kosty s3 check-incomplete-uploads` | cost | global | Find incomplete multipart uploads |
| `aws-s3-003` | `kosty s3 check-no-lifecycle` | cost | global | Find buckets without lifecycle policy |
| `aws-s3-004` | `kosty s3 check-public-read` | security | global | Find buckets with public read access via ACL |
| `aws-s3-005` | `kosty s3 check-public-write` | security | global | Find buckets with public write access |
| `aws-s3-006` | `kosty s3 check-no-encryption` | security | global | Find buckets without encryption at rest |
| `aws-s3-007` | `kosty s3 check-no-versioning` | security | global | Find buckets without versioning |
| `aws-s3-008` | `kosty s3 check-no-logging` | security | global | Find buckets without access logging |
| `aws-s3-009` | `kosty s3 check-wildcard-principal` | security | global | Find buckets with wildcard principal in policy |
| `aws-s3-010` | `kosty s3 check-no-mfa-delete` | security | global | Find buckets without MFA delete |
| `aws-s3-011` | `kosty s3 check-no-object-lock` | security | global | Find buckets without Object Lock |
| `aws-s3-012` | `kosty s3 check-no-replication` | security | global | Find buckets without cross-region replication |
| `aws-s3-013` | `kosty s3 check-account-public-access` | security | global | Check account-level S3 Block Public Access |

### SageMaker (8 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-sagemaker-001` | `kosty ai sagemaker check-idle-endpoints` | cost | regional | Find idle SageMaker endpoints (0 invocations) |
| `aws-sagemaker-002` | `kosty ai sagemaker check-zombie-notebooks` | cost | regional | Find running notebook instances |
| `aws-sagemaker-003` | `kosty ai sagemaker check-no-spot-training` | cost | regional | Find training jobs not using Spot instances |
| `aws-sagemaker-004` | `kosty ai sagemaker check-no-checkpointing` | cost | regional | Find Spot training jobs without checkpointing |
| `aws-sagemaker-005` | `kosty ai sagemaker check-no-vpc-endpoint` | security | regional | Check if VPC endpoint exists for SageMaker API |
| `aws-sagemaker-006` | `kosty ai sagemaker check-notebook-direct-internet` | security | regional | Find notebooks with direct internet access |
| `aws-sagemaker-007` | `kosty ai sagemaker check-notebook-root-access` | security | regional | Find notebooks with root access enabled |
| `aws-sagemaker-008` | `kosty ai sagemaker check-no-inference-components` | cost | regional | Find GPU endpoints not using Inference Components |

### SecretsManager (3 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-secretsmanager-001` | `kosty secretsmanager check-unused` | cost | regional | Find secrets never accessed but billed $0.40/mo |
| `aws-secretsmanager-002` | `kosty secretsmanager check-no-rotation` | security | regional | Find secrets without automatic rotation enabled |
| `aws-secretsmanager-003` | — | security | regional | Find secrets with a resource policy allowing public access |

### SecurityHub (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-securityhub-001` | — | security | regional | Verify AWS Security Hub is enabled |

### SG (6 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-sg-001` | `kosty sg check-ssh-rdp-open` | security | regional | Find security groups with SSH/RDP open to 0.0.0.0/0 |
| `aws-sg-002` | `kosty sg check-all-ports-open` | security | regional | Find security groups with all ports open to 0.0.0.0/0 |
| `aws-sg-003` | `kosty sg check-unused` | cost | regional | Find security groups not attached to any resource |
| `aws-sg-004` | `kosty sg check-database-ports` | security | regional | Find SGs with database ports open to 0.0.0.0/0 |
| `aws-sg-005` | `kosty sg check-wide-cidr` | security | regional | Find SGs with wide CIDR rules (>=/16) |
| `aws-sg-006` | `kosty sg check-complex` | security | regional | Find overly complex security groups (50+ rules) |

### Snapshots (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-snapshots-001` | `kosty snapshots check-old-snapshots` | cost | regional | Find EBS snapshots older than old_snapshot_days (default 30) |

### SNS (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-sns-001` | `kosty sns check-no-encryption` | security | regional | Find SNS topics without server-side encryption |

### SQS (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-sqs-001` | `kosty sqs check-no-encryption` | security | regional | Find SQS queues without server-side encryption |

### SSM (1 check)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-ssm-001` | `kosty ssm check-missing-patches` | security | regional | Find instances with missing security patches |

### VPC (2 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-vpc-001` | `kosty vpc check-no-flow-logs` | security | regional | Find VPCs without Flow Logs enabled |
| `aws-vpc-002` | `kosty vpc check-default-sg` | security | regional | Find default security groups with inbound rules |

### WAF (6 checks)

| Check ID | CLI command | Type | Scope | Description |
|----------|-------------|------|-------|-------------|
| `aws-waf-001` | `kosty waf check-unassociated` | security | regional | Find Web ACLs not associated with any resource |
| `aws-waf-002` | `kosty waf check-managed-rules` | security | regional | Verify presence of AWS Managed Rules (CRS, IP Rep, SQLi, Known Bad Inputs) |
| `aws-waf-003` | `kosty waf check-rate-limiting` | security | regional | Check for rate-based rules (DDoS/brute-force protection) |
| `aws-waf-004` | `kosty waf check-logging` | security | regional | Verify WAF logging is enabled |
| `aws-waf-005` | `kosty waf check-count-mode` | security | regional | Ensure critical managed rules are not set to Count (or Allow) mode |
| `aws-waf-006` | `kosty waf check-bot-control` | security | regional | Check for Bot Control managed rule group |

<!-- END GENERATED: check catalogue -->

### Savings figures

The `monthly_savings` of a cost finding (and the dollar amounts in its risk text) is an
estimate at us-east-1 On-Demand list prices, in USD, whatever the region of the resource:
other regions are priced differently (an Application Load Balancer is $0.0225/h in us-east-1,
$0.034/h in sa-east-1), and China regions bill in CNY. The figures are not converted;
the console prints this basis with the savings, and every JSON report carries it as
`pricing_basis`.

EC2 instances are priced from a table of every instance type of the public AWS price list of
the EC2 On-Demand pricing page (us-east-1, Linux, shared tenancy, no pre-installed software: the
current generations; its publication date is in `kosty/providers/aws/services/_ec2_prices.py`),
which `scripts/generate_ec2_prices.py` rebuilds. The page does not list the previous generations
(`a1`, `c1`, `c3`, `cr1`, `d2`, `g2`, `i2`, `m1`, `m2`, `m3`, `r3`, `t1`, `u-9tb1` / `u-12tb1` /
`u-18tb1` / `u-24tb1`): they are "price unknown". Another type missing from the table (launched
since, or offered only in other regions) is scaled from another size of its family when the
family's listed prices are linear in size (within 1%), and is "price unknown" otherwise: an
unknown family, an accelerated one (GPU, Inferentia, Trainium), `hpc7g`, `u-*`, `x8i`.

`aws-cloudwatch-003` lists the custom metrics published in the past three hours
(ListMetrics `RecentlyActive=PT3H`, an approximation: metrics last published up to about
50 minutes earlier may be listed too). A metric sent less often than every three hours is
billed only for the hours it is sent, and is listed only within about three hours of one of
its datapoints: it comes and goes between scans.

`aws-lambda-001` reads each function's `Invocations` in its own region. A Lambda@Edge function
publishes its metrics in the region where CloudFront ran it, so in us-east-1 the check skips the
functions a CloudFront distribution of the account associates (`ListDistributions`, every page,
read when a function there had no invocation); if the distributions cannot be read, the error is
recorded and no us-east-1 function that may be Lambda@Edge is reported. A container image function
(`PackageType` `Image`, which cannot change) is never Lambda@Edge: it is judged as in other regions.

`aws-apigateway-001` covers REST (v1) APIs. It names an unused REST API by its id (`resource_id`;
the name is the `resource_name` and in the issue) and carries its ARN. REST API metrics have no
API id dimension: CloudWatch sums the REST APIs of one `ApiName`, the API name without its
non-ASCII characters, or the API id when none is left (`commandes-été` publishes under
`commandes-t`, and `café` and `caf` share `caf`). No request under an `ApiName` means none for
each of its APIs (all are reported); traffic under it does not say which API served it, so an
unused REST API whose `ApiName` is also a busy one's is not reported. Requests are the `Count`
metric's `SampleCount` ("The SampleCount statistic represents this metric").

`aws-rds-003` skips a replica that has replicas of its own (deleting it would promote them), and
so does `aws-rds-001`; an idle primary with read replicas is reported with a note that deleting it
promotes them to standalone instances (a cross-Region PostgreSQL replica stops replicating
instead). `aws-rds-007` skips the instances where Performance Insights cannot be enabled (RDS for
Db2; RDS Custom; MySQL / MariaDB on db.t2 / db.t3 / db.t4g micro and small; Aurora MySQL on
db.t2, db.t3, db.t4g micro and small). `aws-rds-014` skips RDS Custom (`custom-oracle-*`,
`custom-sqlserver-*`), which AWS requires to have automatic minor version upgrades off (it is
patched through custom engine versions).

DescribeDBInstances also returns Neptune and DocumentDB instances. An RDS check judges them only
where the setting it reads applies to them as to RDS: `aws-rds-008` judges Neptune (public
endpoints are a Neptune instance setting; DocumentDB has none), `aws-rds-011` both (security
groups), `aws-rds-009` both (a Neptune instance's encryption is its cluster's: read on the DB
cluster, DescribeDBClusters, and reported once per cluster under the cluster ARN),
`aws-rds-007` DocumentDB outside the GovCloud Regions (Neptune has no Performance Insights),
`aws-rds-006` both, once per cluster (it reads a cluster member's retention on its DB cluster,
DescribeDBClusters), and `aws-rds-014` the writer of a Neptune cluster on engine
release 1.3.0.0 or later outside a global database (the only instance whose setting Neptune
reads; DocumentDB applies no minor version upgrade). The other RDS checks skip both (RDS prices
and `AWS/RDS` metrics, or a setting they do not have).

In an Aurora cluster, the reader a failover would promote (the lowest promotion tier, then the
largest class, per DescribeDBClusters `DBClusterMembers`) is the writer's standby: with it,
failover "typically" restores service "in less than 60 seconds", without it the writer is
recovered in place in up to 10 minutes (Aurora User Guide, "High availability for Amazon
Aurora"). AWS promotes "the replica that is largest in size": of the readers of the best tier,
the largest of each instance family may be the target, then a reader with fewer vCPUs and less
memory than another one is not (a `db.t4g.medium` next to a `db.r6g.4xlarge`); readers that
cannot be ordered so (more vCPUs but no more memory: `db.m6g.8xlarge` and `db.r6g.4xlarge`, 128
GiB each) all may be, and so may a reader of unknown size (bare metal, a family kosty has no
vCPU / memory figures for, a Serverless v2 reader in tiers 2-15); a Serverless v2 reader in tier
0 or 1 is sized as the writer ("at least as large as the writer"), up to the cluster's
`MaxCapacity` (DescribeDBClusters `ServerlessV2ScalingConfiguration`, 2 GiB per ACU): below the
writer's memory it is the writer scaled down to that memory, and when `MaxCapacity` cannot be
read it outsizes only readers of the writer's family. "Each Aurora serverless writer or reader
can scale between the minimum and maximum capacity values" (Aurora User Guide, "How Aurora
serverless works"): with a `MinCapacity` above the writer's memory, a tier 0 / 1 Serverless v2
reader is the writer scaled up to `MinCapacity` x 2 GiB, larger than the readers smaller than
that; in tiers 2-15 `MinCapacity` is a floor only (the readers smaller than it are no target,
the Serverless v2 reader always may be). No `MinCapacity` floor without a provisioned writer to
take the vCPUs from. While the writer
is in use, `aws-rds-001` does not call those readers idle, and `aws-rds-002` downsizes them only
to a class of the writer's family at least the size of the writer's (or of the class it suggests
for the writer); never when the sizes cannot be compared (`db.serverless`, another family). The
other idle readers are reported, their risk text naming the kept target(s); a cluster whose writer
is idle too is reported whole, and an idle writer whose failover target is not idle says that
deleting it fails the cluster over to that reader.

RDS Blue/Green deployments (RDS for MySQL, MariaDB and PostgreSQL, Aurora MySQL and PostgreSQL;
not Oracle, SQL Server, Db2, RDS Custom nor Multi-AZ DB clusters) are read with
`DescribeBlueGreenDeployments`, once per region, only when a database of those engines may be
idle, unused or downsized. Until switchover, `aws-rds-001` and `aws-rds-003` skip the blue and
green databases (the green copy serves no client until switchover, and deleting a green DB
instance breaks the deployment; delete the deployment with `--delete-target` instead), and
`aws-rds-002` skips the green ones (their CPU is replication, not the production load they take
after switchover) but judges the blue ones. A deployment in `INVALID_CONFIGURATION` cannot switch
over: its idle green copy is reported, with the action "delete the deployment with
DeleteBlueGreenDeployment --delete-target". After switchover, the old blue (`-old1`) is judged as
any database. If the deployments cannot be read, the error is recorded and no database of those
engines is reported idle, unused or oversized; the others are judged as usual.

`aws-rds-002` suggests the largest smaller class of the instance's family that its engine
version offers with its licence model (`DescribeOrderableDBInstanceOptions` with `Engine`,
`EngineVersion` and `LicenseModel`; for a Multi-AZ instance, a class offered Multi-AZ; for the
instances of a Multi-AZ DB cluster, a class offered for Multi-AZ DB clusters). If
that call fails or does not list the family, the classes of the AmazonRDS price list are used
(Oracle Standard Edition 2 skips sizes: bring-your-own-license offers up to 4xlarge then
32xlarge or metal, licence-included only `db.x2iedn.4xlarge` in that family). The smallest
class offered is not reported, and a class several sizes down (not the family's next size) only
while the instance's average CPU, scaled to it, stays below twice the threshold.

`aws-sg-003` reports a security group that is not in use: attached to no network interface and
referenced by no inbound or outbound rule of a group in use, in turn (a group an attached group
references is in use, and so is a group that one references, across VPCs too). A rule of an
unused group does not count: two unattached groups whose rules reference each other are both
reported, the risk naming the unused groups that reference each one (deleting a group fails
while another group's rule references it: remove those rules first; a stale rule of a peered
VPC in another account does not block it). Default groups are never reported. A group named in
the configuration of a resource that may hold no network interface while it keeps the group is
in use too, and so are the groups it references: a Lambda function, every version (an Inactive
function, idle for 14 days, has no Hyperplane ENI left), an ECS service (its `awsvpc` network
configuration, its deployments' and task sets': a service at zero tasks), an RDS, Aurora,
DocumentDB, Neptune or Redshift database (a stopped or paused one), an EKS cluster or node
group (its remote access groups), a SageMaker notebook instance (a stopped one) or Studio
domain (its default user and space settings, its domain settings, its domain boundary group).
These are read, with the actions of the documented policy, only in a region where a
group looks unused; when one of them cannot be read (AccessDenied ...), the error is recorded
("sg-003: no group of this region reported: ... could not be read") and no group of the region
is reported (unknown, not unused; a denial, by the policy or an SCP, exits 4). It does not read launch templates or launch configurations (an
Auto Scaling group at zero capacity keeps its groups there): their versions carry user data,
which the documented policy does not grant; nor AWS Batch compute environments, EMR, Glue
connections, CodeBuild projects, Redshift Serverless workgroups, DocumentDB elastic clusters or
other services, whose actions the policy does not grant, nor SageMaker user profiles (one call
each).
Check them before deleting a reported group.

`aws-secretsmanager-002` skips, as `aws-secretsmanager-001` does, the secrets another AWS service
manages (`OwningService`: EventBridge, AppFlow, DataSync ...): only that service updates them.
The secrets of the services with managed rotation (`rds` for RDS, Aurora and DocumentDB master
users, `redshift`, `cognito-idp`, `ecs-sc`) are still reported when their rotation is off: the
service rotates them on a schedule the user sets (`RotateSecret`).

`aws-iam-018` counts what a principal may do on itself: a user's own ARN
(`user/${aws:username}` or written out), a role's own ARN as written (path included,
case-sensitive; `iam:PutRolePolicy` / `iam:AttachRolePolicy` on it), and the customer-managed
policies attached to the principal or its groups (`iam:CreatePolicyVersion` on them;
`iam:SetDefaultPolicyVersion` when the policy has another version). Another role's ARN or a
policy not attached to it stays one specific resource, not counted (the patterns read broad
grants). Removing or replacing one's own permissions boundary (`iam:Delete/Put*PermissionsBoundary`
on one's own ARN) or rewriting one's own customer-managed boundary policy is a path only when
the identity policies alone give an escalation path the boundary blocks. Under a permissions
boundary, the identity policies and the boundary must allow the action on the same resource
(one's own ARN, that attached policy; for other principals' resources, Resource patterns that
can match one same ARN, and no Deny of either side on an account's roles), and writing an admin policy onto oneself is a path only
when the boundary admits more than the principal has now (another escalation path,
administrator access, or lifting the boundary): the boundary still caps what it writes, as the
maximum permissions it sets. A gain inside the boundary that is no escalation path (data access
such as `s3:*` or `bedrock:*`) is not reported. A policy another principal holds too (attached
to another user, role or group, attached through a group, or another principal's boundary; or
holders kosty cannot tell) is no write onto oneself only: writing it is a path, and removing or
replacing the boundary that blocks that write is one too. Known limit:
paths are compared by pattern, so a write that only widens a path the principal already has
(`iam:CreateAccessKey` on `user/team/*` now, on every user after the write) is not reported for
itself; the principal is still reported CRITICAL for that path. `iam:Put*PermissionsBoundary`
allowed only with an `iam:PermissionsBoundary` condition (StringEquals / StringLike / ArnEquals /
ArnLike, literal ARNs) sets only the policies it names: a path when one of them admits what the
current boundary blocks, as it is or as the principal may make it (it may rewrite it with
`iam:CreatePolicyVersion`, make another of its versions the default, or create it with
`iam:CreatePolicy` when the account has no such policy); a named policy kosty cannot read and
the principal cannot change is not reported. A boundary kosty cannot read (a customer-managed
policy missing from GetAccountAuthorizationDetails, an AWS-managed one whose `iam:GetPolicy`
fails: the error is recorded, exit 4) is ignored: the paths are reported as without it.
Without GetAccountAuthorizationDetails (the per-principal path), `aws-iam-018`, `aws-iam-008` and
`aws-iam-001` read the boundary with `iam:GetUser` / `iam:GetRole` (ListUsers / ListRoles do not
return it) and apply it the same way: iam-008 asks only for an administrator, iam-018 only for a
principal with a path, or an Allow of an action only a boundary makes a path
(`iam:Delete/Put*PermissionsBoundary`, `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`,
or a NotAction). A GetUser / GetRole that fails is recorded and the boundary ignored. That path
reads no policy versions and not who else holds a policy (each of its own counts as held by
another principal too), and does not model rewriting or creating a named boundary before setting it.
Policy variables in a Resource or NotResource: `${aws:username}` is the user's name (a role's
requests have none: such a pattern matches nothing), `${aws:userid}` is read as matching no
resource (an `AIDA...` id is a valid name: not modelled), and another variable (a principal tag
...) any value where that keeps a path (an Allow, a Deny's NotResource exception) and none where it
would remove one (a Deny); `${*}`, `${?}` and `${$}` are the literal characters. Only a document
with `"Version": "2012-10-17"` has variables: without it (or with 2008-10-17) `${aws:username}` is
the text itself. A named boundary that does not exist cannot be created when another policy of the
account has its friendly name (under any path, in any case); deleting that policy first, then
creating it, is not modelled.

`aws-cloudtrail-001`, when no trail logs in the region, lists the region's CloudTrail Lake event
data stores and reads each one (`GetEventDataStore`: ListEventDataStores no longer returns a store's
status nor its selectors). Ingesting (`ENABLED`) stores whose selectors take every read and every
write management event (a selector holding only `eventCategory` = `Management` and `readOnly`,
compared with `Equals`; in one store or across several) make the finding MEDIUM: the events are
kept and queryable, but no trail delivers them to S3 or CloudWatch Logs (CloudTrail.1). Part of
them (read or write only, or a selector narrowed by `eventName`, `eventSource`, `eventType`,
`userIdentity.arn`, `sessionCredentialFromConsole` or another operator) is HIGH; none (a store
without selectors included) CRITICAL. A store or list that cannot be read is CRITICAL, "could not
be read", unless the stores read take every management event; one deleted between the list and
its read is skipped. A store counts for the scanned region when it is multi-region
(`MultiRegionEnabled`) or its ARN names that region. A multi-region store homed in another region
is not listed in this one, nor, in a member account, an organization event data store of the
management account (member accounts cannot see it: CloudTrail User Guide, "Understanding
organization event data stores"): the CRITICAL text names both. An organization trail is listed
in member accounts and counts as a trail. AWS closes CloudTrail Lake to
new customers from May 31, 2026 (CloudTrail API Reference, ListEventDataStores).

`aws-iam-009` rates `Action: "*"`, a service-wide action (`s3:*`) and an Allow `NotAction` (every
action but those listed) alike: HIGH on every resource (`*`, `NotResource`, an ARN covering every
resource of its service or of one type), HIGH on IAM roles, users, groups or customer-managed
policies whose escalating writes they allow (a role's trust policy or policies and passing it, a
user's access keys, password or policies, a group's members or policies, a policy's versions: "...
on IAM roles (privilege escalation)"; a name pattern counts for every type it may name, `*admin*`
included), else MEDIUM "... on specific resources". Service-linked roles (`role/aws-service-role/`)
and AWS managed policies (`arn:aws:iam::aws:policy/...`) are not counted: no customer can change
them. A `NotAction` that excludes every action (`"*"`, `"*:*"`) allows nothing and is not reported.
iam-014, iam-015 and iam-018 judge the escalation paths on their own, whatever iam-009 rates.

`aws-iam-009` rates an Allow of reads only (Describe, List, Get, BatchGet, Head, View, Lookup,
Search) on every resource LOW "read-only", except sensitive reads, rated HIGH ("allows sensitive
reads"): reads whose answer is a secret or stored data, not metadata. A Get / BatchGet action is
one when its answer holds a password, token, key or temporary credentials of a cluster, a session,
a connection, a third party or another identity (`redshift:GetClusterCredentials`,
`elasticmapreduce:GetClusterSessionCredentials`, `codepipeline:GetJobDetails`,
`amplifybackend:GetBackendAuth`'s OAuth client secrets, `wickr:GetOidcInfo`, the stream key of
`ivs:GetIngestConfiguration`, API key values read with `apigateway:GET` ...), a secret kept in a
configuration (the basic-auth `user:password` of `amplify:GetApp`, the source-control token of
`glue:GetJob`, the Salesforce token of `iot:GetTopicRule`), environment variables returned in
clear (`lambda:GetFunctionConfiguration`, `codebuild:BatchGetProjects`, `codepipeline:GetPipeline`),
deployed code (`lambda:GetFunction`, `cloudfront:GetFunction`, `appsync:GetResolver`,
`ssm:GetDocument`), or stored content (`s3:GetObject`, `ebs:GetSnapshotBlock`, `glacier:GetJobOutput`,
`kinesisvideo:GetMedia`, `iot:GetRetainedMessage`, `codeartifact:GetPackageVersionAsset`,
`logs:GetQueryResults`, `states:GetExecutionHistory`, `wafv2:GetSampledRequests`, the values of an
IoT SiteWise series and their aggregates, `secretsmanager:GetSecretValue` ...). API Gateway reads are
`apigateway:GET` on resource paths: on `*`, or on a pattern covering every key of one of the
resource types holding key values (Service Authorization Reference: ApiKeys, ApiKey, UsagePlanKeys,
UsagePlanKey) such as `arn:aws:apigateway:*::/apikeys`, `/apikeys/*`, `/apikeys*`, `/apikeys/?*`,
`/usageplans/*`, `/usageplans/*/keys`, `/usageplans/??????/keys` (usage plan ids have 6
characters, API key ids 10) or `/usageplans/*/keys/*`, it reads every API key's value (one key,
`/apikeys/k1`, or the keys of one usage plan, `/usageplans/p1/keys`, are named resources).
The list comes from a sweep of botocore 1.44.19 and 1.43.1
on 2026-12-11 (lot 182): every Get / BatchGet operation whose answer has a member named after a
password, secret, credential, private key, session / access / refresh / ID token, API key,
connection string, presigned or signed URL, passphrase, key material, key, value, user data,
environment, body, content, payload, data, blob, certificate, code, download URL or URL, or holds
a blob / stream (1,008 operations), then the members botocore marks "sensitive" whose name holds
token, key, secret, password, credential, passphrase or private, then (a third pass) the string
members named after a link, presigned or signed URL, or download (`ses:GetArchiveMessage`'s
pre-signed link to the raw message); each was classified from its API reference and mapped to its
action with the Service Authorization Reference. Then (lot 184) every member botocore marks
"sensitive" in a Get / BatchGet answer, whatever its name (581 operations, 2,275 members), was
classified member by member with the same rules, each with its reason: the embed URLs of
`quicksight:GetSessionEmbedUrl` / `GetDashboardEmbedUrl` (they open a session), an attendee's join token (`chime:GetAttendee`), licence keys
(`evs:GetEnvironment`), an activation code (`thinclient:GetEnvironment`), the pre-shared keys of
`ec2:GetVpnConnectionDeviceSampleConfiguration`, CloudFront origin custom header values
(`cloudfront:GetDistribution`: "Treat header names and values as secure credentials", CloudFront
Developer Guide, "Restrict access to Application Load Balancers"), environment variables
(`lambda:GetWebFunctionRevision`, `airflow:GetEnvironment`, `emr-serverless:GetJobRun`, the PLAINTEXT
values of `amplifygen3:GetDeployment`, as CodeBuild's), task
parameters (`ssm:GetMaintenanceWindowExecutionTaskInvocation`), code (`deadline:GetQueueEnvironment`,
`codebuild:BatchGetCommandExecutions`), payloads and records (`lambda:GetDurableExecution`,
`glue:GetEntityRecords`, `profile:BatchGetProfile`'s customer profiles, as
`profile:GetProfileHistoryRecord`, `frauddetector:GetEvent`, Partner Central's end-customer contacts,
the pre-signed link to an export file of `ses:GetExportJob`, as `ses:GetArchiveMessage`) and device
positions (`geo:GetDevicePosition`, as `iotwireless:GetResourcePosition`) are sensitive: HIGH only
for a secret, a credential or stored content the answer is documented to hold.
Describe, List and other read prefixes were not swept, nor members botocore does not mark
"sensitive" and named otherwise (`states:DescribeExecution` returns an execution's input and stays
read-only).
Not sensitive: credentials of the caller itself with its own permissions (`sts:GetSessionToken`,
`sts:GetFederationToken`, `ecr:GetAuthorizationToken`, `codeartifact:GetAuthorizationToken`,
`connect:GetFederationToken`) or data limited by its own grants (`lakeformation:GetDataAccess`,
allowed on `*` by AWS's suggested Lake Formation data analyst policy,
`lakeformation:GetTemporaryGlueTableCredentials` / `GetTemporaryGluePartitionCredentials` /
`GetTemporaryGlueFunctionCredentials` / `GetWorkUnitResults`, `s3:GetDataAccess`,
`cloudwatch:GetSpaceDataAccess`, `redshift-data:GetStatementResult`, whose results only the role
that ran the statement reads, `qbusiness:GetDocumentContent`, checked against the document ACLs),
a newly generated value (`secretsmanager:GetRandomPassword`), names, ARNs and Secrets Manager
references of secrets (a masked secret too: `cloudextensions:GetProfile`), public certificates and
keys, AWS-provided content, monitoring UI links, figures AWS computes about the account (costs,
usage, its metrics and counts) and findings (the resource details of Security Hub findings, which
may copy a function's environment, are not rated; the code snippets of Amazon Inspector code
vulnerability findings are: `inspector2:BatchGetCodeSnippet` is HIGH, its snippets "can show
hardcoded credentials and other sensitive materials", Amazon Inspector User Guide, "Amazon Inspector
Lambda code scanning"), and `secretsmanager:BatchGetSecretValue`, which
also needs `secretsmanager:GetSecretValue` on each secret, contacts of the account itself
(`account:GetContactInformation`), job settings (the parameter values of a Deadline Cloud job or task,
substituted into the job template, whose scripts make `deadline:GetQueueEnvironment` and
`deadline:BatchGetJobEntity` sensitive), administrator-written transformation configuration
(`elemental-inference:GetFunction`, `healthlake:GetDataTransformationProfile`, as rule expressions),
`lambda:GetDurableExecutionState`, which needs a checkpoint token of the running execution as well,
`workdocs:GetDocument` / `GetResources` (a document's source link comes from
`workdocs:GetDocumentVersion` only), `gamelift:GetPlayerConnectionDetails` (its player gateway token
only admits a player session's UDP relay traffic, for minutes), nor `macie2:GetSensitiveDataOccurrences`,
whose samples also need the sensitive data discovery result, its KMS key and, with user credentials,
the S3 object, each rated on its own (Macie User Guide, "Configuration options for retrieving
sensitive data samples"). Known limits, not rated: in an
organization's management or delegated-admin account, `cloudwatch:GetSpaceCredentialsForOrganization`
issues member-account credentials (`cloudwatch:Get*` is in most monitoring roles); the beta
`invoicing:GetProcurementPortalPreference` names a procurement portal shared secret, but botocore
does not mark it sensitive and whether the answer holds it is unconfirmed (reviewed, uncertain);
`cloudwatch:GetLookupData` (CloudWatch lookup tables) returns a table's rows but has no action in the
Service Authorization Reference yet, and listing it under that name would rate `cloudwatch:Get*`
HIGH; `cloudformation:GetResourceRequestStatus` returns the resource model of a Cloud Control request
of the last 7 days, whose properties (write-only ones are not returned) are unconfirmed
(`cloudformation:Get*` is in most read-only roles); `lex:GetBotChannelAssociation` /
`GetBotChannelAssociations` (Lex V1, retired) return a channel configuration whose secrets may be
masked (unconfirmed), and so may `launchwizard:GetDeployment`'s specifications (database and SAP
passwords) and `workspaces-web:GetIdentityProvider`'s provider details (client secret, private key);
`iot:GetPackageVersion` returns a package version's recipe and attributes, which botocore marks
sensitive, but no AWS page documents a secret or code in them; `codeguru-security:GetFindings` /
`BatchGetFindings` return the code snippets of CodeGuru Security findings (a service discontinued on
2025-11-20) and `continuum:GetCodeFinding` a finding's vulnerable code fragment, with no AWS page
documenting secrets in them. `agent-registry:GetDiscoverableRegistryRecord` has no botocore
operation: it is the IAM action of `BatchGetDiscoverableRegistryRecord`, which has none of its own
(Amazon Bedrock AgentCore Developer Guide, registry IAM permissions), rated HIGH as
`agent-registry:GetRegistryRecord`.

`aws-apigateway-009` reports, per REST API, the methods (OPTIONS aside) whose request validator
checks neither the body nor the parameters, or that have none, among the methods a validator has
something to check on: declared request parameters or a request model (API Gateway validates the
required parameters and the body against the method's model). A method without either, such as a
plain GET, is not reported.

`aws-bedrock-005` / `aws-sagemaker-005` count an interface endpoint of the runtime / API service
or of its FIPS service (`bedrock-runtime-fips`, `sagemaker.api-fips`), in either partition's
naming, unless it is deleting, deleted, rejected, failed or expired (it carries no traffic).

---

## Public Exposure Audit (1 check)

`kosty public-exposure` scans 17 resource types and evaluates protection layers for each:

| Resource | Exposed if... | Protections Checked |
|----------|--------------|---------------------|
| ALB/NLB | internet-facing | WAF (ALB), "SG restricted ✓" when no listener port is open to the internet; open on a listener port (public by design), no security group on an NLB (its targets' groups decide) or unreadable groups: shown, not rated; HTTPS shown |
| Classic LB | internet-facing | "SG restricted ✓" when no listener port is open to the internet (IPv4); open on a listener port: shown, not rated; HTTPS shown (an HTTP listener cannot redirect) |
| EC2 | public IP assigned | SG (restricted: nothing open to the internet; web-only: 80 / 443 / 8080 / 8443 only), IMDSv2 (or IMDS disabled) |
| S3 | public ACL or bucket policy, or a public Internet-origin access point of a bucket delegating to its access points (as s3-009) | PublicAccessBlock (a CloudFront origin is noted in the details) |
| RDS | PubliclyAccessible=true | SG restrictions; encryption shown |
| RDS Snapshots | restore=all | — (always critical) |
| Aurora cluster snapshots | restore=all | — (always critical) |
| EBS Snapshots | createVolumePermission=all | — (always critical) |
| API Gateway | public endpoint with a deployed stage (a REST API is invoked through a stage) | WAF, auth, resource policy restricting callers; throttling shown |
| Lambda URLs | function URL with AuthType `AWS_IAM`, or `NONE` and a resource-based policy granting `lambda:InvokeFunctionUrl` to everyone (else every call answers 403) or that cannot be read | auth type (`AWS_IAM` ✗ when the policy grants the URL to `*` unpinned: any AWS account; policy unreadable: "Resource policy unknown"), resource policy; CORS shown |
| CloudFront | enabled distribution | WAF, signed URLs / cookies (✓ only when every cache behavior requires them; on some only: shown, not rated; no entry when none does); HTTPS, TLS 1.2, geo restriction shown |
| OpenSearch | no VPC attachment | VPC, access policy (none: IAM principals of the account only, ✓), fine-grained access control (without anonymous access); encryption, HTTPS shown |
| Redshift | PubliclyAccessible=true | SG restrictions; encryption shown |
| EKS | public API server endpoint | public access CIDRs; private endpoint, audit logging shown |
| ECR Public | public repository | — (always flagged) |
| SNS | wildcard Allow without Condition | — |
| SQS | wildcard Allow without Condition | — |

Only the entries that restrict who can reach or use the resource are rated: security groups
(EC2, RDS, Redshift: an open port is a missing restriction; load balancers: "SG restricted ✓" when
no listener port is open to the internet over its transport (TCP; UDP for UDP / QUIC / GENEVE;
both for TCP_UDP / TCP_QUIC), an open listener port being
their purpose; a rule admitting a public CIDR as wide as `aws-sg-005`'s "wide CIDR", IPv4 /16 or
wider and IPv6 /48 or wider outside the private, shared, loopback, link-local and unique-local
blocks, such as 0.0.0.0/1, half of the IPv4 internet, counts as open to the internet), public access CIDRs, VPC attachment, authentication (API Gateway methods, Lambda URL
auth type, OpenSearch fine-grained access control, CloudFront signed URLs / cookies), resource policies (S3 Block Public Access, Lambda URL and
API Gateway policies, OpenSearch access policy), WAF, and IMDSv2 on EC2 (it keeps an SSRF from
reading the instance's credentials). Encryption at rest, HTTPS / TLS, throttling, audit logging,
CORS (it only governs browsers), EKS's private endpoint (the public one stays as open as its
CIDR list), CloudFront geo restriction (countries, not callers) and a load balancer's group open
on its listener ports, absent (NLB) or unreadable are shown under "Not rated" and never change the
rating.

Only the rated entries that hold (✓) count; a ✗ or unknown one counts as none: a resource with none
(every rated entry ✗ or unknown, or no rated entry: a CloudFront distribution without WAF nor
signed URLs) is 🔴 Exposed & Unprotected (critical), one with some 🟡 Exposed &
Partially Protected (high), one whose every rated entry holds 🟢 Exposed & Protected (info). A
public S3 bucket's "Account PublicAccessBlock ✗ / unknown" entry is no protection: such a bucket
is critical (with its four settings on, the account block leaves no bucket public).

Known limits: security-group sources given as prefix lists are not expanded (a customer-managed
list may hold 0.0.0.0/0; the CloudFront origin-facing list admits any distribution); a Lambda alias
URL is judged on the alias's policy only, and a Deny in a function policy is not read; API Gateway
AWS_IAM methods behind a resource policy open to `*` (any AWS account) are rated "Auth ✓"; private ECR
repositories (their repository policy) and public AMIs are not checked (only ECR Public repositories
and public RDS / Aurora / EBS snapshots are listed).

A Condition pins the caller of a wildcard-principal statement only with values naming one account,
organization or endpoint. With `StringLike`, a `*` or `?` before an ARN's account field crosses
`:`: `arn:aws:cloudwatch:*:111122223333:*` matches an alarm of any account whose name holds
`:111122223333:`; only `ArnLike` / `ArnEquals` compare the six fields separately. Such a value pins
the account only for S3 access points, SNS topics and SQS queues (names without `:`) behind a
literal partition and service (the bucket-name form `arn:aws:s3:::my-bucket` too).
