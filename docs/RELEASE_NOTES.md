# Kosty Release Notes

## Version 3.15.0 — Account-posture security checks and deeper compliance (in development)

Security and compliance first: new account-level posture checks, each mapped to a control,
building toward per-control compliance reporting. Additive and backward-compatible. One new
option on `kosty audit`: `--compliance-report` on `kosty audit` writes a per-control CIS and
FSBP compliance matrix to a self-contained HTML file after the scan.

### Upgrade notes (behaviour changes)
- **New service — Security Hub:** `aws-securityhub-001` reports each region where AWS Security
  Hub is not enabled (one HIGH finding per region). Read-only; runs in `kosty audit`. Maps FSBP
  SecurityHub.1.
- **New service — Inspector:** `aws-inspector-001` reports each region where Amazon Inspector (v2)
  is not enabled for the account (one HIGH finding per region, for any state other than ENABLED).
  Read-only; runs in `kosty audit`. Not mapped to a compliance control: the FSBP Inspector controls
  are per-scan-type (EC2/ECR/Lambda), none is a single "Inspector enabled" control.
- **New service — IAM Access Analyzer:** two checks, read-only, run in `kosty audit`.
  - `aws-accessanalyzer-001` reports each region with no ACTIVE external-access analyzer (type
    ACCOUNT or ORGANIZATION), one HIGH finding per region. Maps CIS 1.20 / FSBP IAM.28.
  - `aws-accessanalyzer-002` reports each ACTIVE external-access finding (a resource policy
    granting access outside the account): `isPublic` findings are HIGH, cross-account findings
    MEDIUM. Silent when no external-access analyzer exists (001 reports that gap). Not mapped to a
    control (the findings themselves are the signal, not a single "zero findings" control).
- **New service — CloudFront:** five checks, read-only, run in `kosty audit` (CloudFront is a
  global service: each runs once per scan and reports findings with region `global`).
  - `aws-cloudfront-001` distribution with no WAF web ACL (MEDIUM). Maps FSBP CloudFront.6.
  - `aws-cloudfront-002` viewer protocol policy allows plaintext HTTP (allow-all) (MEDIUM). Maps
    FSBP CloudFront.3.
  - `aws-cloudfront-003` viewer minimum TLS below 1.2 on a custom certificate (MEDIUM). Default
    `*.cloudfront.net` certificates are skipped (their minimum is fixed by AWS). Not mapped.
  - `aws-cloudfront-004` access logging disabled (MEDIUM). Maps FSBP CloudFront.5.
  - `aws-cloudfront-005` S3 REST origin with no origin access control (OAC) or identity (OAI)
    (HIGH). Maps FSBP CloudFront.13.
- **Per-control compliance report (`--compliance-report PATH`):** `kosty audit` can now write a
  self-contained HTML matrix, one row per control, classifying each as compliant (kosty maps it,
  no finding this scan), non-compliant (mapped and flagged), or not covered. The CIS denominator
  is the full AWS Security Hub v3.0.0 crosswalk catalogue, so not-covered rows are genuine gaps
  kosty does not yet check (nine today: CIS 1.2, 1.6, 1.17, 1.19, 1.22, 2.1.1, 3.4, 5.1, 5.3);
  FSBP uses the controls kosty maps, so it has no not-covered rows. Independent of `--framework`
  and works with `--profiles`. No new IAM permissions: the report renders from control ids the
  findings already carry.
- **New IAM permissions (3.15):** actions the 3.14.0 policy did not grant, added to the
  documented policy; a role built from the old policy needs them or the check records an
  AccessDenied (exit 4).
  - `securityhub:DescribeHub`, read once per region, for securityhub-001.
  - `inspector2:BatchGetAccountStatus`, read once per region, for inspector-001.
  - `access-analyzer:ListAnalyzers` and `access-analyzer:ListFindings`, for accessanalyzer-001/002.
  - `cloudfront:GetDistributionConfig`, read per distribution, for cloudfront-004
    (`cloudfront:ListDistributions` was already granted).

## Version 3.14.0 — CI/CD-native output, compliance mapping and new security checks

New CI output formats, a compliance metadata layer and new security checks. No check ID change;
all additions, backward-compatible.

Four new options on `kosty audit`, and three report formats. `--fail-on` on `kosty audit` exits 6
when the scan found a finding at or above the given severity (a CI gate; new exit code).
`--baseline` on `kosty audit` suppresses findings recorded in a baseline file and `--write-baseline`
on `kosty audit` snapshots the current ones, so a run reports and fails on what changed, not the
backlog. `--framework` on `kosty audit` prints a CIS/FSBP compliance coverage summary after the
scan. The `--output` option gains `junit` (JUnit XML, one failing testcase per finding), `sarif`
(SARIF 2.1.0, for GitHub code scanning) and `html` (a self-contained report); these are explicit
and never part of `--output all`, which still means console+json+csv (the `console`/`json`/`csv`/`all`
defaults are unchanged).

Findings of a check that maps to a control now carry the CIS AWS Foundations Benchmark v3.0.0 or
AWS Foundational Security Best Practices (FSBP) control ids in a `compliance_ids` field (in JSON
output). The mapping is metadata: no check logic changed, and the `--framework` summary is reported
against the controls kosty maps, not the whole benchmark.

14 new security checks, five of them in new services (EFS, OpenSearch, Redshift, EKS, ECR):
encryption at rest, public resource policies on KMS and Secrets Manager, account-level and
detection settings, and AWS access keys or private keys hardcoded in Lambda environment variables.
All read-only.

The per-option and per-check details, and the IAM permissions a read-only role needs, are in the
upgrade notes below.

### Upgrade notes (behaviour changes)
- **Exit codes:** a new code `6`. `kosty audit --fail-on <severity>` exits 6 when the scan,
  which otherwise succeeded, found at least one finding at or above that severity (a CI gate).
  Opt-in: without `--fail-on`, findings never change the exit code, as before. A real error
  (`1`/`3`/`4`/`5`) always wins, since the scan was then incomplete. Works with `--profiles`
  (findings are counted across every profile).
- **Baseline / suppression:** `kosty audit --baseline <file>` suppresses findings already recorded
  in a baseline file, so only new findings are reported (and counted, and seen by `--fail-on`) —
  the CI pattern of failing on what changed, not the backlog. `--write-baseline <file>` snapshots
  the current findings to such a file. A finding's identity is (check, account, region, resource)
  — the ARN when it has one, like `exclude.arns` — hashed to a fingerprint. Works with `--profiles`.
- **Output formats:** `--output junit` writes a JUnit XML report (one failing testcase per
  finding) for CI pipelines; `--output sarif` writes a SARIF 2.1.0 report (one result per
  finding, with GitHub `security-severity` and stable `partialFingerprints`) for code-scanning
  tools such as GitHub code scanning; `--output html` writes a self-contained HTML report (one
  row per finding, inlined CSS, no external fonts/scripts/network) to open or archive anywhere.
  These are explicit and never part of `--output all`. `console`, `json`, `csv` and `all` are
  unchanged (same content, extensions and S3 content types).
- **Compliance mapping (metadata):** findings produced by a check that maps to the CIS AWS
  Foundations Benchmark v3.0.0 or the AWS Foundational Security Best Practices (FSBP) now carry a
  `compliance_ids` field — `{"CIS": [...], "FSBP": [...]}` of control ids — which appears in JSON
  reports. This is additive: it is extra data on findings that were already reported, no existing
  field, finding, severity or exit behaviour changes, and a check that maps to nothing is
  untouched. The mapping is curated (a check is mapped only where it clearly tests a control),
  generated and validated by `scripts/generate_compliance_map.py` like the EC2 price table.
- **Compliance coverage summary:** `kosty audit --framework cis|fsbp` prints, after the scan, a
  coverage summary for the chosen framework — CIS AWS Foundations Benchmark v3.0.0 or AWS FSBP —
  grouping the scan's findings by the control they map to. The denominator is the controls kosty
  maps (stated in the heading), never the whole benchmark, so the figure is honest. Opt-in: with
  no `--framework`, output is unchanged. The summary prints whatever `--output` is set (JSON still
  goes to its file). Works with `--profiles` (findings aggregated across accounts).
- **New security checks:** additional security checks are being added to existing services.
  - `aws-kms-002` (KMS) — a customer-managed KMS key whose key policy allows `Principal: "*"`
    without a condition pinning the caller (kms:CallerAccount / aws:SourceAccount / …) is publicly
    usable; flagged HIGH. The default key policy (account root) and a wildcard pinned by such a
    condition are not flagged. Maps to FSBP KMS.5.
  - `aws-secretsmanager-003` (Secrets Manager) — a secret whose resource policy allows
    `Principal: "*"` without a caller condition is readable by any AWS principal; flagged CRITICAL
    (the secret's plaintext is the exposure). A secret with no resource policy, or one pinned by a
    condition, is not flagged.
  - `aws-dynamodb-002` (DynamoDB) — table without deletion protection; flagged LOW. Maps to FSBP
    DynamoDB.6. (DynamoDB had no security check before; dynamodb-001 is a cost check.)
  - `aws-dynamodb-003` (DynamoDB) — table encrypted with the AWS owned key rather than AWS KMS (no
    `SSEType` KMS): its key use is not in your CloudTrail and the key cannot be scoped or disabled;
    flagged LOW.
  - `aws-efs-001` (EFS, new service) — an Elastic File System not encrypted at rest; flagged HIGH
    (encryption cannot be enabled after creation). Maps to CIS 2.4.1 and FSBP EFS.1.
  - `aws-ebs-008` (EBS) — a region where EBS encryption by default is disabled; a new volume made
    without an explicit encryption flag is then unencrypted. Flagged MEDIUM, once per affected
    region. Maps to CIS 2.2.1 and FSBP EC2.7.
  - `aws-guardduty-002` (GuardDuty) — an active detector with a broadly-recommended protection plan
    disabled (S3 Protection, Malware Protection for EC2); flagged LOW, listing the gaps. Advisory;
    workload-specific plans (EKS/RDS/Lambda/runtime) are not flagged to avoid false positives.
  - `aws-route53-002` (Route 53) — a public hosted zone without DNSSEC signing, open to DNS spoofing
    / cache poisoning; flagged LOW (advisory). Private zones are not checked.
  - `aws-config-002` (Config) — a recording AWS Config recorder that covers only a subset of
    resource types (`recordingGroup.allSupported` false), leaving blind spots; flagged LOW.
    config-001 already reports a region with no recorder or one not recording.
  - `aws-opensearch-001` (OpenSearch, new service) — a domain without encryption at rest; flagged
    HIGH (cannot be enabled in place). Maps to FSBP Opensearch.1. Complements aws-exposure-001,
    which flags only publicly-reachable domains.
  - `aws-redshift-001` (Redshift, new service) — a cluster without encryption at rest; flagged HIGH.
    Maps to FSBP Redshift.10. Complements aws-exposure-001 (which flags only public clusters).
  - `aws-eks-001` (EKS, new service) — a cluster whose control-plane audit logging is not enabled;
    Kubernetes API activity is then untraceable. Flagged MEDIUM. Maps to FSBP EKS.8. Complements
    aws-exposure-001 (which annotates logging only for public-endpoint clusters).
  - `aws-ecs-002` (ECS) — a container whose root filesystem is writable (no `readonlyRootFilesystem`);
    code execution in it can drop tools and persist. Flagged MEDIUM, per container. Maps to FSBP
    ECS.5. (ecs-001's task-definition target collection is now shared via a helper; behaviour
    unchanged.)
  - `aws-ecr-001` (ECR, new service) — a private repository without scan-on-push; images are not
    checked for known CVEs when pushed. Flagged MEDIUM. Maps to FSBP ECR.1.
  - `aws-ecr-002` (ECR) — a private repository with mutable image tags; a tag can be repointed to a
    different image, so a pulled tag may not be the reviewed one. Flagged LOW. Maps to FSBP ECR.2.
  - `aws-lambda-006` (Lambda) — an AWS access key (AKIA/ASIA) or a PEM private key hardcoded in a
    plaintext environment variable; flagged CRITICAL. Only unambiguous secret *material in the
    value* is matched (variable names are never used to guess), and the offending variable names are
    reported, never their values.
- **New IAM permissions (3.14):** actions the 3.13.1 policy did not grant, added to the documented
  policy; a role built from the old policy needs them or the check records an AccessDenied (exit 4).
  - `kms:GetKeyPolicy`, read once per customer-managed key, for kms-002.
  - `secretsmanager:GetResourcePolicy`, read once per secret, for secretsmanager-003.
  - `elasticfilesystem:DescribeFileSystems`, for the new EFS checks (efs-001).
  - `ec2:GetEbsEncryptionByDefault`, read once per region, for ebs-008.
  - `route53:GetDNSSEC`, read once per public hosted zone, for route53-002.
  - `ecr:DescribeRepositories`, for the new ECR checks (ecr-001, ecr-002).

## Version 3.13.1 — Stabilisation: seventh audit and follow-up passes (2026)

One version for every fix of the stabilisation loop (audit, fix, audit again). No check ID
change; one new option: `--deep` on `kosty lambda audit`, `security-audit` and `check-public`
(lambda-002 reads every published version, as `kosty audit --deep` does).

### Upgrade notes (behaviour changes)
- **Dependencies:** boto3 / botocore 1.43.1 at least (was 1.41.2): the first botocore whose
  SageMaker model has `ProductionVariant.InstancePools`; older ones drop the field, and
  sagemaker-001 / -008 never saw a variant's instance pools there. The Docker image ships
  boto3 / botocore 1.44.19 (3.13.0's: 1.44.15): botocore reads Multi-AZ EBS volumes from
  1.44.16 on; with an older one (the 1.43.1 minimum included) a Multi-AZ volume is priced as a
  single-AZ one, a lower bound.
- **New IAM permissions:** 17 actions the 3.13.0 policy did not grant (added to the
  documented policy). A role built from the 3.13.0 policy needs them: without them, the
  checks record an AccessDenied and the run exits 4.
  - `ec2:GetSnapshotBlockPublicAccessState`, called only in regions with a public EBS
    snapshot (ebs-005, public exposure), and `cloudtrail:GetEventSelectors`, for each logging trail
    (cloudtrail-001);
  - for waf-001, which lists the resources of each Web ACL, each resource type's own action:
    `appsync:ListResourcesForWebACL`, `cognito-idp:ListResourcesForWebACL`,
    `amplify:ListResourcesForWebACL`, `amplifygen3:ListResourcesForWebACL`,
    `apprunner:ListAssociatedServicesForWebAcl`,
    `ec2:DescribeVerifiedAccessInstanceWebAclAssociations`,
    `elasticloadbalancing:ListProxyWafAssociations` and
    `bedrock-agentcore:GatewayListResourcesForWebACL`; and, for a CloudFront-scope Web ACL, the
    distribution tenants that use it: `cloudfront:ListDistributionTenantsByCustomization`;
  - for s3-009, public exposure and bedrock-010, on a bucket whose policy delegates to its
    access points: `s3:ListAccessPoints`, `s3:GetAccessPointPolicyStatus` and
    `s3:GetAccessPoint`.
  - `bedrock:GetInferenceProfile`, only with `--deep`, for an application inference profile
    whose logged calls pass bedrock-011's or bedrock-012's thresholds (once per profile and
    region): it names the model the profile invokes.
  - `cloudtrail:ListEventDataStores` and `cloudtrail:GetEventDataStore`, in a region where no
    trail logs (cloudtrail-001): the CloudTrail Lake event data stores that may record the
    account's events, each read for its status and event selectors.
- **Findings that change:** lb-001 says "No registered targets" ($16.43, $9.13 for a Gateway
  Load Balancer) for a
  load balancer whose targets are absent, stopped or draining, and a LOW "All targets unhealthy
  (… fails open …)" with no saving when they are only unhealthy (it was always HIGH; a Gateway
  Load Balancer stays HIGH, with no saving: it drops the traffic); a load balancer whose
  listeners only answer with fixed responses or redirects is no longer reported when target
  groups are attached to it or an `authenticate-*` action comes before the answer (3.13.0
  skipped it only without any target group and without such an action); rds-003 /
  rds-004 now carry a saving; cloudtrail-001 reports trails that record no read and write
  management events; `exclude.tags` values are compared as written (`value: 1.50` no longer
  matches `1.5`); rds-015 is reported only in regions with RDS databases; sqs-001 and
  apigateway-002 / 003 / 004 / 008 carry an ARN, so `exclude.arns` can now drop them; ec2-002 /
  ec2-003 / ec2-001 say which service manages an instance ("managed by …"); route53-001 explains
  Cloud Map zones; lb-001 skips load balancers whose target health is unknown
  (`unavailable`); rds-002 no longer downsizes DR replicas; rds-003 also checks replicas of
  Multi-AZ DB clusters; iam-008 / iam-018 treat an administrator split over statements
  (PowerUserAccess + IAMFullAccess, `NotAction iam:*` plus `iam:*`) as administrator; rds-015
  requires, for every DB instance, subscriptions covering maintenance, configuration change and
  failure events (RDS.20) that can deliver, and ignores DocumentDB / Neptune; cloudtrail-001
  accepts read and write from different selectors; the RDS checks skip the Neptune and
  DocumentDB instances the RDS API returns where the setting they read does not apply to them
  or its price / metric is RDS's (rds-001 to 005, 010, 012, 013, 015, 016 skip both; rds-007
  judges DocumentDB, rds-008 / rds-014 Neptune, rds-006 / rds-009 / rds-011 both; rds-014 only a
  Neptune cluster's writer, from engine 1.3.0.0, outside a global database; rds-006 reads a
  cluster member's retention on its DB cluster; rds-009 reads a Neptune instance's encryption on
  its DB cluster and reports an unencrypted Neptune cluster once, under the cluster ARN, where
  3.13.0 reported each of its instances, read on the instance); eip-001 skips service-managed
  addresses (an ALB's, an NLB's, a regional NAT gateway's or RDS's: not the user's to release).
  - rds-004 skips a DB instance of a Multi-AZ DB cluster (not Aurora) reported with `MultiAZ`:
    the cluster is judged as a whole by rds-001 / rds-002. rds-006 reports an Aurora cluster once,
    under its cluster ARN (it was once per DB instance). rds-003 skips Oracle mounted replicas
    (not idle). snapshots-001 prices an archived snapshot as a full snapshot (savings change).
    bedrock-011 knows the premium Claude families whatever the version (Claude 5 was missed:
    more findings).
  - bedrock-005 skips regions without Bedrock; bedrock-002 ignores budgets that exclude
    Bedrock (more findings); bedrock-007 counts only the models that support prompt caching,
    where Bedrock is used (fewer findings); a regional check reporting a global resource keeps
    one finding per check, resource and issue (bedrock-010 reports a bucket once, with its ARN,
    not once per region); sagemaker-001 counts shadow variants; sagemaker-003 does not suggest
    Spot for warm-pool jobs; cloudwatch-003 keeps metrics read by Metrics Insights alarms.
  - ebs-007's risk text says how to shrink the volume (an EBS volume only grows: copy the data
    to a new, smaller volume; sc1 / st1 only from 125 GiB and not for a boot volume), not
    "Oversized — consider smaller volume or downgrade type"; sagemaker-002's names the price
    basis of its "≈ $36.50/mo".
  - secretsmanager-002 skips the secrets another service manages (`OwningService`: EventBridge,
    AppFlow, DataSync ...), which only that service updates (fewer findings); those of the
    services with managed rotation (`rds`, `redshift`, `cognito-idp`, `ecs-sc`) are still
    reported when their rotation is off.
- **Config:** a tag exclusion with a field other than `key` / `value` (e.g. `Value:`) is a
  configuration error (exit 1): it excluded every value of the key. An empty `save_to` is
  refused: `--save-to ""` exits 2 and `save_to: ""` in kosty.yaml exits 1 (3.13.0 wrote the
  report to the current directory); the save_to value rules below (empty, null, mistyped S3
  URL, invisible characters, not UTF-8, bucket name) are checked before the credentials in
  every command (a profile's save_to where it is used), while the save location check
  (outside the current directory, network timeouts, S3 access) still runs after them. A tag
  rule's `key`
  and `value` must each be one text (a list or an empty key, which never matched, is an
  error).
  - A region whose name matches the region pattern of one of botocore's partitions is accepted
    (`eusc-de-east-1`, the AWS European Sovereign Cloud): 3.13.0 refused it ("Invalid region":
    exit 2 for `--regions`, 1 in kosty.yaml). A region name ending with a line break is refused
    (3.13.0 accepted `us-east-1\n`).
  - An `AWS_RETRY_MODE` other than `legacy`, `standard` or `adaptive` (in lower case), or an
    `AWS_MAX_ATTEMPTS` / AWS profile `max_attempts` botocore reads that is not a whole number of
    1 or more, is a configuration error (exit 1) before the scan and before any MFA code is
    asked. An AWS profile `retry_mode` that is no such mode is replaced by `standard`, with a
    warning on stderr, and the run goes on; invalid attempts botocore does not read (kosty.yaml
    sets `max_retries`) are ignored. What 3.13.0 did depended on the credentials (a
    `--profiles` profile as a single run):
    - default chain or an `aws_profile` with keys: an invalid `AWS_RETRY_MODE` or attempts
      scanned with every check failing (exit 1); an invalid profile `retry_mode`, and invalid
      attempts under `max_retries`, were ignored silently (exit code unchanged), except a
      `retry_mode` containing an error code name (below);
    - an `aws_profile` naming an SSO profile (`sso_start_url` or `sso_session`): every check
      failing (exit 1) for an invalid `AWS_RETRY_MODE` or attempts, and also for an invalid
      profile `retry_mode` and for invalid attempts under `max_retries`: those two now scan;
    - kosty.yaml `role_arn` (its AssumeRole STS client read the settings): "Failed to assume
      role", exit 3 (after the MFA code with `mfa_serial`), for an invalid `AWS_RETRY_MODE` or
      attempts, and also for an invalid profile `retry_mode` (`[default]`'s or the
      `aws_profile`'s) and for invalid attempts (`AWS_MAX_ATTEMPTS`, `[default]`'s
      `max_attempts`) under `max_retries`: those two now scan;
    - an `aws_profile` naming a ~/.aws/config role profile (`role_arn` + `source_profile`,
      botocore's own STS client): every check failing, exit 1 (after botocore's MFA code with
      `mfa_serial`), for an invalid `AWS_RETRY_MODE` or attempts, and also for an invalid
      `retry_mode` of the profile and for invalid attempts under `max_retries`: those two now
      scan;
    - `--organization` without `role_arn`: stopped at "organization: access validation
      failed", exit 1, for each of these, an invalid profile `retry_mode` and invalid attempts
      under `max_retries` included: those two now scan;
    - an `AWS_RETRY_MODE`, attempts value or AWS profile `retry_mode` containing an error code
      name, such as `AWS_RETRY_MODE=ExpiredToken` or `retry_mode = ExpiredToken`: exit 3 on every
      path, before the scan ("The AWS credentials are expired or unusable
      (InvalidRetryModeError)"; with `role_arn`, "Failed to assume role ... Reason:
      InvalidRetryModeError"); such a profile `retry_mode` now scans, with the warning (default
      chain, `aws_profile` with keys, SSO and ~/.aws/config role profiles, `--organization`,
      `--profiles`: exit 0 where nothing else fails).
  - `role_arn: ""`, `aws_profile: ""`, `cross_account_role: ""`, `external_id: ""` and
    `mfa_serial: ""` are a configuration error, exit 1 (a profile's empty `role_arn` scanned
    the ambient account); `null` still unsets a key.
  - `regions: "us-east-1,eu-west-1"` is read as `--regions` reads it (it was refused as an
    invalid region); `regions: ""` is the "regions is empty" error of `regions: []`.
  - NaN / infinite thresholds and timeouts are refused (exit 1).
  - A configuration file kosty cannot look for in `~/.kosty` or in the directory of
    `--config-file` (no `x` permission) is a configuration error, exit 1 ("cannot tell whether
    it exists (... cannot be searched: permission denied)"), before the credentials: for
    `~/.kosty`, 3.13.0 stopped with a PermissionError traceback (exit 1) on Python 3.10 to 3.13
    and ran without the file (default credentials) on 3.14; for `--config-file` it said "Config
    file not found". A current directory kosty cannot search still holds no `./kosty.yaml`, as
    in 3.13.0, now with a warning on stderr ("cannot search the current directory (permission
    denied): no config file read from it").
  - A `kosty.yaml` that is there but cannot be followed (a symbolic link to a directory kosty
    cannot search, a link loop) is a configuration error, exit 1, before the credentials ("a
    symbolic link kosty cannot follow"): 3.13.0 took `./kosty.yaml` for absent and ran without
    its `role_arn` / regions (the default credentials), and said "Config file not found" for
    `--config-file`. A dangling link is still no configuration file.
  - The kosty.yaml day thresholds `idle_days`, `stopped_days`, `ami_days` and
    `old_snapshot_days` (or its old name `snapshot_days`, named as written) are at most 36500
    (exit 1 above it); 3.13.0 accepted any positive value (a huge one made the checks fail,
    "could not run"). An `idle_days` above 455 is accepted, its CloudWatch window clamped (see
    Costs).
  - `save_to: "~/reports"` is the `reports` directory of your home (3.13.0 wrote to a
    `./~/reports/` directory and the scan went on): outside the current directory, the save
    location is refused before the scan, exit 1, unless `--allow-outside-cwd` or
    `save_to_allow_outside: true`. A quoted `--save-to "~/reports"` too. With HOME on a network
    share, the network path timeouts apply (10 s for the save location check: "Network path
    access timeout", exit 1; 30 s for each write).
  - `save_to: "S3://bkt/"` or `"s3:/bkt/"` (starting with `s3:`, in any case, but not exactly
    `s3://`) is a configuration error, exit 1: the report was written to a local `./S3:/bkt/`
    directory and said "saved". So is an S3 URL with spaces around it (`" s3://bkt/"`): it
    was written to a local `./ s3:/bkt/` directory.
  - `kosty audit --profiles` no longer validates a profile block's `output:` or `save_to:`,
    which it ignores: `output: xml` or `save_to: 123` in a profile failed that profile, which
    was not scanned (exit 1). `kosty audit --profile b` still refuses them (exit 1).
  - `save_to: ~` (an unquoted `~`, `null` or nothing after the colon: YAML null) is a
    configuration error, exit 1, before the credentials: the report was written to the current
    directory, not the home directory the docs promise; quote it (`save_to: "~"`). A profile's
    null save_to is refused where it is used: `save_to: null` in a profile no longer unsets the
    `save_to` of `default:` (the report went to the current directory); write
    `save_to: "."` for that.
  - A profile's `save_to`, whatever its type, is validated only where it is used: `save_to: 123`
    with `kosty audit --profile b --save-to ok/` runs (it exited 1); without `--save-to`, still
    exit 1. `kosty audit --profiles` no longer validates a profile's `save_to_allow_outside:`,
    which it ignores (`"yes"` failed that profile) and now says so.
  - kosty.yaml `connect_timeout` / `read_timeout` / `max_retries` also apply to the
    `--save-to s3://` upload, the startup STS calls and the AssumeRole STS client of
    `role_arn` (they kept botocore's own defaults: an S3 that never answered took 180 s, 3
    attempts of 60 s, with `read_timeout: 2, max_retries: 0`). Without those keys, these
    clients, and botocore's own STS / SSO clients resolving a `~/.aws/config` role or an SSO
    profile, now follow kosty's client defaults, as the check clients do: `standard` retries,
    4 attempts, 60 s timeouts (botocore alone: 3 attempts in 1.44, `legacy` mode and 5 in
    1.43, and a 1.1 s connect timeout with `defaults_mode = in-region`); `AWS_RETRY_MODE`,
    `AWS_MAX_ATTEMPTS` and the AWS profile's `retry_mode` / `max_attempts` still win.
  - kosty.yaml YAML aliases (`*name`) that add more than 1,000,000 values or 100,000,000
    characters once expanded (seven nested levels of nine aliases and more), or that sit inside
    the block they name (a recursive alias), are a configuration error (exit 1) when the file
    is read: 3.13.0 printed every expanded value (gigabytes of memory and errors for nine
    nested levels), and ran with a recursive alias under an unknown key. Validation errors name
    a list or a mapping where one text is expected by its type and size, cut values longer than
    200 characters (save_to, duplicate keys and profile names included), and list each kind of
    error 20 times at most ("… and N more invalid ARNs").
- **Exit codes:**
  - 3: an AWS profile whose role cannot be assumed, a profile whose AWS config is unusable
    (also with `--profiles`), an empty or wrong MFA code, an expired SSO login.
  - 5: AWS STS throttled or unreachable while assuming a role (it was 3), and a proxy that
    cannot be reached; with `--profiles`, 5 wins over 1.
  - A report that cannot be written with `--profiles` no longer hides 3 / 4 / 5.
  - 2: `--profile` together with `--profiles` (it was silently ignored), and an empty
    `--regions` / `--region` (it scanned the configured regions), with `--profiles` too.
  - 1: `regions: []` in kosty.yaml when no profile or `--regions` gives the regions (it
    scanned us-east-1).
  - 5: `kosty public-exposure` when AWS cannot be reached, times out or throttles (it
    reported "no issues", exit 0); with one region down and the others answering, 0 and
    warnings.
  - 5: a scan every endpoint answered with a 5xx, whatever its error code
    (`InternalServerException`, `ServiceException` ...), a 429, a proxy's 403 / 404 / 407 page (one
    botocore cannot parse too) or a TLS failure (an inspecting proxy, a certificate mismatch) (it exited 0); STS failing the
    TLS handshake exits 5 (it was 1).
  - 5 before the scan: a CA bundle kosty cannot read (`AWS_CA_BUNDLE` / `ca_bundle`, or
    `REQUESTS_CA_BUNDLE` when neither is set, naming a missing or unreadable file, a directory, a
    file without PEM certificate), with the advice
    to check `AWS_CA_BUNDLE` / `ca_bundle` / `REQUESTS_CA_BUNDLE` instead of "retry later";
    3.13.0 exited 1 (every check failing, "(e.g. missing permissions)"; with `--organization`,
    "Organization access validation failed").
  - Interrupted: Ctrl-C exits 1 ("Aborted!"), SIGTERM (`docker stop`, systemd) exits 143;
    both stop at once, even while checks or organization calls wait on AWS (organization
    scans waited for the call in flight, and SIGTERM did not stop them).
  - 5: a per-service command (`kosty ec2 audit`, `kosty iam check-...`), `kosty ai audit` or
    `kosty audit` when AWS answered no call of the scan (every endpoint failing with a
    5xx, throttling or refusing the connection while STS answers): it exited 0, "no issue
    found" (only a run that could not reach STS either, no network at all, exited 5). Judged per account with
    `--organization`, per profile with `--profiles`; a partial outage keeps 0 and the warnings.
  - 2: an empty `--profile`, `--config-file` or `--cross-account-role` (an unset shell
    variable): it audited the default profile, or read `./kosty.yaml`.
  - 1: a check file listed in `plugins.sha256` but deleted (the scan said "No issues found").
  - 5: every AWS call answered with an HTML page and HTTP 200 without AWS request id (the
    block page of a TLS-inspecting proxy: Zscaler, Netskope ...): it exited 0, often "No issues
    found", with nothing scanned; with STS behind the proxy too it exited 1 (`KeyError:
    'GetCallerIdentityResult'`, an organization's "Failed to list accounts: 'Accounts'") or 3
    (assuming a role of kosty.yaml or `~/.aws/config`, a web identity role, an SSO profile).
  - 1: `--save-to s3://...` when a proxy answers the S3 upload with an HTML page and HTTP 200
    (a DLP proxy blocking uploads): it said "saved", exit 0, and nothing reached S3; the save
    location check now fails before the scan, and a report upload the proxy blocks after the
    check got through is "not saved" (exit 1, or 3 / 4 / 5 when the scan says so; the CSV is
    still tried).
  - 2: a mistyped S3 URL in `--save-to` (`S3://bkt/`, `s3:/bkt/`, `" s3://bkt/"` with spaces or
    invisible characters around it):
    the report was written to a local `./S3:/bkt/` directory (with a trailing space, uploaded
    under a `" /"` key prefix).
  - 2: a `--save-to` of invisible characters only (a zero-width space, U+2800 braille blank:
    the report was written to a `./<U+200B>/` directory), and a `--save-to` with a path segment,
    local or S3, made of invisible characters or with one around it, spaces included
    (`$'\u200b/'`, `out/\u200b/`, `$'reports\u200b/'`, `" reports/"`, `s3://bkt/\u200b/`: a folder or
    key that looks like another, exit 0); U+1D159 MUSICAL SYMBOL NULL NOTEHEAD (drawn blank) and
    the Egyptian hieroglyph format controls (U+13439–1343F) around a segment count as invisible.
    A variation selector or tag characters ending a segment are part of it only after the
    character they belong to: U+FE0E / U+FE0F after an emoji, U+FE00–FE02 or an ideographic
    variation selector after a CJK unified ideograph, a Mongolian free variation selector after a
    Mongolian letter, tag digits and lowercase tag letters closed by a cancel tag after the black
    flag. A ZWJ / ZWNJ ending a segment is part of it after a virama (a half form or a chillu:
    `क्‌`, the viramas of Unicode 14 to 16 too), a ZWJ also after an Arabic letter that joins,
    with or without combining marks between them (`ه‍`, `هَ‍`); a prepended concatenation mark (an
    Arabic number or year sign, an end of ayah) is part of a segment it starts (`out/؁٢٠٢٦/`).
    These stay accepted, as in 3.13.0. Anything else is refused:
    `s3://bkt/reports` followed by U+FE0F (uploaded under an invisible key) and also the other
    standardized variation sequences ending a segment (U+FE00 after a math symbol, a curly quote,
    a Myanmar letter or a hieroglyph, `0` + U+FE00 ...). The same `save_to:` in kosty.yaml exits
    1.
  - 2: `--save-to s3://` or `s3:///x/` (no bucket name): it failed the save location check after
    the credentials, exit 1 (3 when they were refused); 1 for the same `save_to:` in kosty.yaml.
  - 2 (1 in kosty.yaml): an S3 `save_to` whose bucket name has a character no bucket name can
    have (`s3://my bucket/x`, `s3://bkt:1/x`, a non-ASCII or invisible character inside it):
    it failed the save location check after the credentials, exit 1 (3 when they were
    refused).
  - 1: a network `--save-to` path on a hung mount times out after 10 s ("Network path access
    timeout"); it hung forever, Ctrl-C included, when resolving the path.
  - 1: `audit --profiles` writing its reports to a network share that stops answering after
    the validation: "Report not saved to <dir>: operation timed out after 30s", as a single
    run (it hung forever after the scan, Ctrl-C included); 3 / 4 / 5 still win when a
    profile's errors say more.
  - 2 (1 in kosty.yaml): a save_to that is not UTF-8 text (bytes that are not UTF-8 in
    `--save-to`, a `"\udcff"` escape in kosty.yaml), before the credentials: it failed after
    them, exit 1 (the save location check, or a UnicodeEncodeError traceback from `kosty audit`
    on a UTF-8 console).
  - 1: kosty.yaml (`--config-file`, `./kosty.yaml`, `~/.kosty/config.yaml`) on a network share
    that does not answer: a configuration error after 10 s ("not read, the network share does
    not answer"); it hung forever. Once read, the file is not touched again: a share that stops
    answering after the read no longer stops the run (3.13.0 looked the file up again, untimed,
    to print the "Config:" line of the credentials, and hung there).
  - 1: a profile name that is not UTF-8 text (a `"\udcff"` escape in kosty.yaml, `--profile`
    with bytes that are not UTF-8), before the credentials: `audit --profiles --output
    json|csv|all` crashed after the whole scan (UnicodeEncodeError traceback, no report).
  - 2: `--days` above 36500 (100 years); 3.13.0 accepted any value (`--days 99999999`: every
    check "could not run", exit 0). 456 to 36500 are accepted as in 3.13.0.
  - 1: a report, CSV or `.sha256` whose name is a symbolic link, a hard link of another file or
    not a regular file (a FIFO) is not written ("Refusing to write through a symbolic link",
    "it has other hard links", "not a regular file"), even with `--allow-outside-cwd`, and every
    file written is confined to the current directory unless `--allow-outside-cwd` (or
    `save_to_allow_outside: true`), the `audit --profiles` directory (`./output`) included,
    checked before the scan: 3.13.0 wrote through the link (a file outside the current directory
    overwritten, exit 0), wrote into the hard-linked file, blocked forever on a FIFO, and wrote
    `--profiles` reports wherever `./output` resolved. A report written whose `.sha256` is
    refused says "<report> saved without its .sha256: ...".
  - 1, before the scan: with an explicit report name (`--save-to out/report.json`, a local
    path), a symbolic link, a hard link of another file, a FIFO or a directory at a name
    derived from the report name (its CSV sibling, each `.sha256`) for the run's `--output`, or
    a report name that is a loop, is refused ("Path access validation failed", nothing
    scanned), and so is a hard link or a FIFO at the report name; 3.13.0 validated the
    location, scanned, then wrote through it. As in 3.13.0, a report name leading outside the
    current directory is refused before the scan, a symbolic link at the report name that
    resolves inside the current directory is followed (the CSV sibling and the `.sha256` are
    named after its target), and an existing directory at the report name is the directory the
    reports go into; a network-share `--save-to` has them checked when written only.
  - 1: a `.sha256` that cannot be written once its report is (read-only, a directory at its
    name, a full disk) says "<report> saved without its .sha256: ...", adding what is left at
    that name: "the <name>.sha256 left there still matches it" (the report rewritten byte for
    byte), "... left there does not match it", or "the <name>.sha256 there was not rewritten"
    (a directory, a file kosty cannot read); kosty deletes nothing. 3.13.0 said "JSON report
    not saved: [Errno 13] ..." about a report it had overwritten.
  - 1: `audit --profiles`: a report, CSV, summary or `.sha256` that cannot be written no longer
    stops the other writes: every file is tried and each failure listed under "Reports in
    <dir> not all saved:"; 3.13.0 said "Could not write the reports to <dir>: <first error>" and
    left the remaining files unwritten.
  - 1, before the scan: `audit --profiles` without save_to validates `./output` as a save_to
    is (created if absent, a test file written and removed): a read-only current directory or
    `./output` says "Permission denied to write to 'output'" and nothing is scanned, as with
    `--save-to output`; 3.13.0 scanned every profile, then failed to write. A symbolic link
    loop there exits 1 too (3.13.1 before this fix: a traceback on Python 3.10 to 3.12).
  - 1: a check calling `sys.exit()` or raising `GeneratorExit`, `asyncio.CancelledError`, its
    own `KeyboardInterrupt` or another `BaseException` fails alone ("the check called
    sys.exit(<code>)", "the check raised <exception>"; the report is written): it ended the scan, with no report. A real Ctrl-C / SIGTERM still stops
    the scan (1 / 143).
  - 1: `audit --profiles`, a profile that fails on its configuration (every region excluded, a
    refused retry setting) even when its message contains an error code name (a profile named
    `ExpiredToken`, `AWS_RETRY_MODE=ExpiredToken`): 3.13.0 counted it as a credentials failure,
    exit 3.
  - 4 / 0: an AWS error whose message quotes a name containing a credentials error code (a
    service control policy `ExpiredTokenGuard` in an UnauthorizedOperation: 4; a tag value
    `ExpiredTokenCleanup` in an InvalidParameterValue the check goes on past: 0; with
    `--profiles`, an organization scan denied that way: 4): 3.13.0 exited 3, and stopped the
    check on the latter.
  - 3: an `aws login` session that ends or cannot be refreshed during the scan (botocore's
    LoginRefreshRequired, LoginInsufficientPermissions, LoginTokenLoadError, LoginError) or a
    missing bearer token (NoAuthTokenError): the checks stop as for expired credentials; 3.13.0
    exited 1 (0 for a check that went on past it) and every check went on failing.
  - 3: credentials that a refresh hands back already expired during the scan (a
    credential_process, container or instance-profile source; botocore's RuntimeError
    "Credentials were refreshed, but the refreshed credentials are still expired.") or a
    container authorization token with a line break (its ValueError "Auth token value is not a
    legal header value"): the checks stop as for expired credentials; 3.13.0 exited 1, every
    check failing on it (at startup, see the next line: a credential_process that returns
    credentials already expired exited 1 in 3.13.0 too).
  - 3: any other error botocore's credentials code raises while it refreshes credentials during
    the scan, such as a credential_process, container or instance-profile answer whose
    Expiration it cannot parse ("garbage", month 13: dateutil's ParserError, raised outside
    botocore's own error handling): the checks stop as for expired credentials; 3.13.0 exited 1
    (organization: "account not scanned: ParserError"), or 0 / 4 depending on the command and
    timing (measured with audit 50's harness on 3.13.0). The same error types raised by kosty, a
    plugin or another botocore module are not credentials errors.
  - 3 at startup: a credential_process that returns credentials already expired, and an
    `aws login` session whose cached token is expired and cannot be refreshed (botocore's
    LoginRefreshRequired, LoginInsufficientPermissions); with `--profiles`, also a
    credential_process answering something that is not JSON and an `aws login` profile with a
    missing or partial token cache, or that botocore cannot use without `botocore[crt]`: 3.13.0
    exited 1 (measured with audit 49's harness on 3.13.0 and 3.13.1). 5 at startup: the AWS
    Sign-In service failing (a 5xx on CreateOAuth2Token) while an `aws login` session is
    refreshed (3.13.0: 1).
  - 4 / 0: an AWS error whose message quotes another AWS answer of a credentials code (an
    AccessDenied quoting "An error occurred (ExpiredToken) ..."): 4, and 0 for an
    InvalidParameterValue quoting one that the check goes on past (3.13.0: 3).
  - 5 / 0: a botocore error without an AWS answer (ConnectionClosedError, ReadTimeoutError,
    EndpointConnectionError ...) whose request URL names a credentials or permission code (a
    Lambda function `ExpiredTokenRotator`, `SSOErrorNotifier`, `AccessDeniedAlerts`): 5 for a
    check that failed, 0 for one that went on (3.13.0: 3, or 4 for `AccessDeniedAlerts`); a
    programming error naming one (`KeyError: 'ExpiredTokenRotator'`): 1 / 0 (3.13.0: 3).
  - 1: kosty run from a zip archive (zipapp, pex, a zip on `PYTHONPATH`): "kosty cannot load
    its checks from ...: install kosty as a directory"; 3.13.0 loaded no check and said "No
    issues found", exit 0. So does a scan that loaded no check at all, and a per-service command
    (or `kosty ai audit`) whose service has no check loaded ("No SNS check is available").
  - 1 without a traceback: a plugin file kosty cannot read (chmod 000, an I/O error) is
    "Unreadable plugin: <file>", its checks are not loaded and the others run; 3.13.0 stopped
    every command with a PermissionError traceback (exit 1).
  - 5 before the scan: AWS STS throttled, failing or unreachable at startup with default-chain,
    access-key, SSO or `aws_profile` credentials, after the startup call's own retries and
    timeouts (seconds when STS refuses the connection, fails or throttles; up to `read_timeout`
    × attempts when it accepts the connection and never answers: 4 minutes with kosty's
    defaults, 60 s × 4 attempts), as with `role_arn`: 3.13.0 left it to the scan, where every
    check asked STS again (exit 5 after about 10 minutes for `kosty audit`, 53 s for `kosty ec2
    audit`); with no network at all no check runs.
  - 5: a short STS throttling burst at startup that outlasts the configured retries (kosty.yaml
    `max_retries: 1`, `AWS_MAX_ATTEMPTS=2`, and two throttled GetCallerIdentity calls) ends the
    run before the scan; 3.13.0 scanned on (kosty's default 4 attempts still absorb such a
    burst).
  - 1 before the scan: an `HTTPS_PROXY` / `HTTP_PROXY` botocore cannot parse (`http://[bad`),
    named, before any AWS call: 3.13.0 failed every check with "HTTPClientError: ... Invalid
    IPv6 URL" (exit 1), and `role_arn` with "Failed to assume role" (exit 3).
  - 1: a plugin directory kosty cannot list is "Unreadable plugin directory: <dir>": 3.13.0
    silently did not run its checks (`chmod 000 services/sns; kosty sns audit`: "SNS: No issues
    found", exit 0).
  - 1 before the scan: every proxy variable botocore reads (`HTTPS_PROXY` and `HTTP_PROXY`, the
    lower-case one first) is checked when botocore would use it for an endpoint kosty calls (STS,
    EC2 and S3 of the first region, IAM and, in the aws partition, the global STS
    (`sts.amazonaws.com`, unless an endpoint URL replaces it), EC2 of every other scanned region, an
    endpoint URL set) or, `HTTP_PROXY`, for the instance
    metadata endpoint (instance role credentials); a proxy `NO_PROXY` bypasses for all of them
    (`*`, `.amazonaws.com`) is never used and not checked, as 3.13.0 ran. So is a value urllib3
    parses but cannot use: no host (`http://:3128`,
    `HTTPS_PROXY=http://$PROXY_HOST:3128` with the variable unset: "No host specified" at each
    request in 3.13.0, every check failing, exit 1, and "Failed to assume role", exit 3, with
    `role_arn`), port 0, a scheme botocore does not read (`socks5://`, `HTTP://`); 3.13.0 scanned
    on with any such variable (lot 186 checked only the one STS used) and every check failed on it, exit 1, or 0 when the checks contained the error, the report's
    errors and `--debug` quoting part of the proxy's user name and password (now masked).
  - 5: a check that failed with HTTPClientError (botocore's "An HTTP Client raised an unhandled
    exception": the request never reached AWS), and a scan every check of which hit it (3.13.0:
    1 for a failed check, 0 when the checks contained it). Except a header value http.client
    refuses: a line break or invalid character in the access key or session token (a `.env` file
    with Windows line ends) is a credentials error, 3, at startup ("The AWS credentials hold a line
    break or an invalid character ...") and during the scan (3.13.0: 1 for a token that held it from
    the start, 0 for a refresh that brought it during the scan; the token printed in the errors, now
    never shown); one in the user agent is a configuration error, 1.
  - 4: sg-003 now reads Lambda functions, ECS services, RDS / DocumentDB / Neptune and Redshift
    databases, EKS clusters and node groups, SageMaker notebook instances and domains in a
    region where a security group looks unused (actions of the documented policy):
    a policy or SCP denying them makes sg-003 report no group in that region and the run exit 4
    (3.13.0: 0, with the findings), the error saying "no group of this region reported".
  - 3 at startup and during the scan: a character outside printable ASCII in the access key, secret
    key or session token, whatever provides them (a `.env` file not saved as UTF-8, an accented
    letter, a control character), refused before any request is signed, the value never shown:
    3.13.0 failed every check on a byte that is not UTF-8 (AttributeError, UnicodeEncodeError: exit
    1, or 0 when a refresh brought it during the scan and the checks contained the error) and sent
    the other characters to AWS.
- **Reports:** S3 and EC2 findings and public exposure findings carry the resource's ARN
  (it was empty), in the partition of their region as botocore resolves it (`arn:aws-iso-e:`,
  `arn:aws-eusc:` ...), so `exclude.arns` matches them as documented; `summary.total_accounts` is
  always present in per-service and `ai` JSON (0 when the account cannot be known).
  - A CSV cell starting with a full-width `＝`, `＋`, `－` or `＠` gets the leading quote of `=`,
    `+`, `-`, `@` (OWASP: they "may be interpreted as formulas in some locales"); 3.13.0 wrote
    it as is.
- **Severity:** sagemaker-001 (idle endpoint) is HIGH (was CRITICAL, the only CRITICAL cost check).
- **Messages:** "N check(s) could not complete" counts checks, not messages; the closing
  banner of `kosty audit` no longer says "✅ completed" when checks failed;
  organization failures are printed on stderr; `--save-to` with console output
  says nothing is written; with `--profiles` a failed role is one "✗ Failed" line per profile.
  - "N check(s) could not complete ..." names the cause of the exit code: "(the AWS
    credentials failed)" for an exit 3 ("; missing permissions too" when checks were also
    refused), "(e.g. missing permissions)" for an exit 4, "(AWS could not be reached or did not
    answer in time)" for an exit 5; 3.13.0 always said "(e.g. missing permissions)".
  - bedrock-011 / bedrock-012 (`--deep`) warn when their CloudWatch Logs Insights query does
    not complete (the exit code is unchanged).
  - bedrock-011 / bedrock-012 (`--deep`) warn when Bedrock invocation logging goes to Amazon S3
    only: they read it with CloudWatch Logs Insights, so nothing was analysed (3.13.0 said
    nothing; the exit code is unchanged, 0).
  - The "Pricing basis:" line is printed under a dollar figure the console shows (a new line,
    with the reports' `pricing_basis`: **Reports** below): per-service and `kosty ai` findings
    print it when a finding with a saving shows an amount (its "Savings:" line, with
    `--verbose`, or an issue or risk text naming it), the `kosty audit` and `--profiles`
    summaries with their dollar totals.
  - `audit --profiles --output json|csv` prints the "Pricing basis:" line once on stderr after
    the "✓ Completed: ..., $X/month" lines when one shows a saving.
  - A single run's "❌ JSON report not saved: operation timed out after 30s" (a network share
    that stops answering during the write) adds "; a report being written may be incomplete
    or lack its .sha256", as `audit --profiles`; a path whose bytes are not UTF-8 prints as
    `\udcff` on a UTF-8 console (it raised a traceback).
- **`audit --profiles` with MFA:** each profile asks its code (kosty.yaml `mfa_serial` or a
  `~/.aws/config` role) in the main thread when it starts, one prompt at a time.
- **Severity and scope:**
  - iam-009: read-only or telemetry-only (logs, X-Ray, metrics) writes on every resource
    are LOW (the Lambda execution policy was HIGH).
  - iam-009 rates an Allow `NotAction` as `Action: "*"` on the same resources: on named resources
    (one bucket, one queue) MEDIUM "uses NotAction ... on specific resources" (3.13.0: HIGH
    whatever the Resource); `Action: "*"`, `iam:*` or a `NotAction` on IAM roles (not service-linked
    ones), users, groups or customer-managed policies whose escalating writes it allows (a role's
    trust policy or policies, passing it, a user's keys ...) is HIGH "... on IAM roles (privilege
    escalation)" (3.13.0: MEDIUM for `*` / `iam:*` on them); a `NotAction "*"`, which allows nothing,
    is not reported (3.13.0: HIGH).
  - iam-018: an admin policy written on one's own user (`user/${aws:username}`) is an
    escalation (not under a Deny that reaches that user, `NotResource` form included); a Deny
    on one region only no longer counts everywhere. Under a permissions boundary it is one only
    when the boundary allows that write on that user too and admits more than the user has
    (another escalation path, administrator access, or removing the boundary): a gain inside the
    boundary that is no escalation path (data access such as `s3:*`, `bedrock:*`) is not
    reported.
  - iam-003 skips a root without password and access keys (centralized root access).
  - sagemaker-001 skips asynchronous endpoints; ebs-005 honours snapshot Block Public
    Access; lambda-003 flags `provided.al2`.
  - nat-001 prices a regional NAT gateway per active AZ and reads its traffic per AZ; nat-002
    skips regional NAT gateways (never "in the same AZ"); sagemaker-001 / -008 read the
    instance types of variants with `InstancePools` (more findings).
  - ec2-004 no longer flags T2 (current generation) and flags A1, M2, I2, G3, P3dn.
  - sg-006 counts one rule per CIDR / prefix list / group reference, so more groups reach
    its threshold; public exposure S3 no longer rates a public bucket behind CloudFront
    "protected".
  - rds-003 skips a replica that has replicas of its own (`ReadReplicaDBInstanceIdentifiers`
    / `ReadReplicaDBClusterIdentifiers`: a relay of a cascade, the source of a cross-Region
    DR copy): fewer findings, its leaves are judged instead.
  - lambda-001 skips a us-east-1 function a CloudFront distribution of the account runs as
    Lambda@Edge (`cloudfront:ListDistributions`, already in the policy, read once in
    us-east-1 when a function there had no invocation); when the distributions cannot be read,
    the error is recorded and no us-east-1 function is reported.
  - rds-007 skips instances where Performance Insights cannot be enabled: RDS for Db2, RDS for
    MySQL / MariaDB on db.t2 / db.t3 / db.t4g micro and small, Aurora MySQL on db.t2, db.t3,
    db.t4g micro and small, and RDS Custom (`custom-*` engines).
  - rds-001 also skips a replica that has replicas of its own; an idle primary with read
    replicas is still reported, its risk text says "source of N read replica(s): deleting it
    promotes them to standalone instances".
  - lambda-001 reports a container image function in us-east-1 even when the CloudFront
    distributions cannot be read (it is never Lambda@Edge).
  - apigateway-001 reads each REST API's traffic under its CloudWatch `ApiName` (the name
    without non-ASCII characters, or the API id when none is left): an API named with
    non-ASCII characters is no longer reported unused while it serves requests.
  - Public exposure counts only the protections that hold (✓): a protection that is ✗ or
    unknown counts as none, so a resource whose every rated entry is ✗ or unknown is CRITICAL "Exposed
    & Unprotected": a world-readable S3 bucket (its only entry, "Account PublicAccessBlock ✗ /
    unknown"; 3.13.0: HIGH "Partially Protected"), an NLB listening on TCP 443 only without
    security groups (3.13.0: HIGH with "HTTPS ✗"; now "HTTPS unknown" and "SG unknown"). An API Gateway whose stages cannot be read is
    reported (3.13.0 dropped it: no finding), CRITICAL when its methods cannot be read either;
    one whose methods only cannot be read says "Auth unknown" (3.13.0: "Auth ✓").
  - rds-014 skips RDS Custom (`custom-oracle-*`, `custom-sqlserver-*`), which must have
    automatic minor version upgrades off. bedrock-005 / sagemaker-005 count a FIPS endpoint
    (`bedrock-runtime-fips`, `sagemaker.api-fips`: fewer findings) and no longer count an
    endpoint that is deleting, deleted, rejected, failed or expired (more findings).
  - Public exposure rates only the entries that restrict who can reach or use a resource
    (security groups, public access CIDRs, VPC, authentication, resource policies, Block Public
    Access, WAF, IMDSv2): encryption, HTTPS / TLS, throttling, audit logging, CORS and EKS's
    private endpoint are listed under "Not rated" and no longer change the rating. Measured
    against 3.13.0: CRITICAL "Exposed & Unprotected" (was HIGH) an RDS / Redshift open to the
    internet but encrypted, an OpenSearch domain with an open access policy (unless fine-grained
    access control without anonymous access: HIGH), a REST API with unauthenticated methods and
    no WAF, an EKS endpoint open to 0.0.0.0/0, a CloudFront distribution without WAF nor signed
    URLs; INFO (was HIGH) a resource whose access restrictions all hold, unencrypted or without
    HTTPS. Load balancers are rated on their security groups against their listener ports: "SG
    restricted ✓" (rated) when no listener port is open to the internet; open on a listener port
    (the load balancer's purpose), no security group on an NLB, or groups that cannot be read
    are shown, not rated. An ALB without WAF is CRITICAL with its listener ports open to the
    internet (was HIGH), HIGH when its groups restrict them (as before); with WAF it is INFO
    either way (as before). An NLB with a TLS listener is CRITICAL (was INFO) when its listener
    ports are open to the internet or it has no security group, INFO when its groups restrict
    them (as before); an NLB on TCP 443 with restricted groups is INFO (was HIGH). Classic LBs
    (not in 3.13.0's public exposure) follow the same rule. A CloudFront distribution whose every cache behavior requires signed URLs /
    cookies counts them (without WAF: HIGH, as before). An EC2
    instance whose security groups admit nothing from the internet carries "SG restricted ✓"
    (HIGH with IMDSv1, as in 3.13.0; INFO with IMDSv2). New rated entries: an API Gateway
    resource policy that opens nothing to everyone ("Resource policy restricted ✓"), OpenSearch
    fine-grained access control. A REST API never deployed (no stage) is no longer reported
    (3.13.0: HIGH).
  - Public exposure reports a Lambda function URL with AuthType NONE only when the function's
    (or alias's) resource-based policy grants `lambda:InvokeFunctionUrl` to everyone, or cannot
    be read ("Auth NONE ✗", "Resource policy unknown (unreadable)"), CRITICAL then (3.13.0:
    every NONE URL, HIGH "Partially Protected"). An AWS_IAM URL whose policy grants
    `lambda:InvokeFunctionUrl` to Principal `*` without a caller pinned (any principal of any AWS
    account may invoke it) is CRITICAL "Auth AWS_IAM (any AWS account allowed by the policy) ✗"
    (3.13.0: INFO "Auth AWS_IAM ✓"); one whose policy cannot be read is HIGH "Partially
    Protected" ("Auth AWS_IAM ✓" and "Resource policy unknown (unreadable)"; 3.13.0: INFO, the
    policy was never read). It reads `lambda:GetPolicy` (already in the documented policy) for
    each URL.
  - Public exposure: an OpenSearch domain without an access policy carries "Access Policy ✓
    (none: IAM principals of the account only)" (HIGH, as in 3.13.0, which showed no entry); a
    load balancer's listener is compared with the security-group rules of its own transport
    (TCP for HTTP / HTTPS / TCP / TLS / SSL, UDP for UDP / QUIC / GENEVE, both for TCP_UDP /
    TCP_QUIC and for a protocol kosty does not know).
  - cloudtrail-001's risk text without a logging trail names the CloudTrail Event history (90
    days of management events, always on) instead of "blind to all API activity".
  - cloudtrail-001 without a logging trail reads the region's CloudTrail Lake event data
    stores: ingesting stores selecting every read and write management event make the finding
    MEDIUM (no trail delivers them to S3 / CloudWatch Logs), part of them (read or write only,
    or narrowed by event name, source, user ...) HIGH, none CRITICAL as before; its risk text
    no longer says "only the Event history" when it cannot know; it names an organization
    event data store, which member accounts cannot see (lot 182).
  - Public exposure: a security-group rule admitting a public CIDR as wide as sg-005's "wide
    CIDR" (IPv4 /16 or wider, IPv6 /48 or wider, such as 0.0.0.0/1) counts as open to the
    internet: an RDS or Redshift group admitting one is "SG … open to wide public CIDR … ✗"
    (3.13.0: "restricted ✓"), an EC2 instance carries "SG open ports: … ✗" (3.13.0: no
    security-group entry), and a load balancer listener port it opens is public by design.
- **Costs:**
  - rds-001 / rds-002: 26 `db.m6g` / `db.r6g` / `db.r6i` / `db.t4g` classes (MySQL / MariaDB
    prices, also used when the engine is unknown) cost what the us-east-1 price list says:
    3.13.0 had them 0.6% to 6.9% too high (`db.m6g.16xlarge` $3,796.00 a month, now $3,550.72;
    `db.r6g.16xlarge` $5,326.08, now $5,018.02) (nineteenth audit; measured on 3.13.0 and lot
    182).
  - bedrock-011 / bedrock-012 (`--deep`) query the right period: they passed milliseconds to
    CloudWatch Logs StartQuery, which wants seconds, so the window started in the year 58,893
    and these checks never reported anything since they were added; they now find what the
    invocation logs show (more findings). A `--days` reaching before 1970 starts at 1970.
    `--deep` now really scans the Bedrock invocation log group (the last 7 days, or `--days`):
    Logs Insights bills per GB scanned, and invocation logs can hold full prompts and answers.
    bedrock-011 counts prompt-cache tokens as input; bedrock-012 says "per active hour".
  - What these two checks report (nothing in 3.13.0, above): bedrock-012 reports only the
    models the Bedrock user guide lists as supporting batch inference (not a provisioned model
    or one without batch inference: Claude Opus 4.1, Cohere, Stability, Titan Text ...; an
    unknown, custom or imported model is not judged) and counts only non-streaming calls
    (`Converse`, `InvokeModel`); bedrock-011
    judges the model behind an application inference profile (`bedrock:GetInferenceProfile`),
    skips a model whose calls logged no output token count and reads every model (not the 20
    with the most calls); "N calls" is the calls judged, those that logged a token count.
  - `.metal` / `metal-NNxl` instances are priced as their real size (an m6a.metal was $63/mo
    instead of $6,055); an unknown size is "price unknown".
  - ec2-003 / rds-002 save the difference with the next real size and name it
    ("downsize to m5.12xlarge"): 50% overstated every size from 12xlarge up.
  - rds-001 needs no connection over the window, not only low CPU, and counts both
    instances of a Multi-AZ database (rds-002 too).
  - ec2-013 skips GPU instances; Capacity Reservations get a note (ec2-002 keeps the
    amount, ec2-003 saves $0); sagemaker-001 ignores variants running 0 instances.
  - lb-003: an ALB also needs low `ProcessedBytes` and `ActiveConnectionCount` to be
    underutilized: fewer ALBs (a WebSocket or gRPC-streaming ALB is no longer reported).
  - rds-001 / rds-002 skip the readers of an Aurora global database's secondary cluster and
    of an Aurora replica cluster (disaster recovery); a Multi-AZ DB cluster (not Aurora) is
    one finding with the cluster's ARN (it was one per instance), priced as one "Multi-AZ
    (readable standbys)" deployment, and an `exclude.arns` pattern matching one of its DB
    instances (`arn:aws:rds:us-east-1:*:db:*`) drops it, as a tag rule on one of them does;
    storage-optimized families (`db.m5d`, `db.r6gd` ...) are priced (they said "price
    unknown"); rds-002 starts `db.c6gd` at medium.
  - ec2-001 leaves out of the saving a Multi-Attach volume also attached to another
    instance.
  - ec2-002 also needs network I/O of 5 MB a day or less (a low-CPU NAT, proxy or VPN
    instance is no longer idle); lb-003 skips an NLB with a flow open (`ActiveFlowCount` daily
    Maximum) on at least half of the days; cloudwatch-003 skips every `/aws/...` namespace
    (SageMaker's `/aws/sagemaker/...` metrics, published by AWS services); sagemaker-003 skips
    training jobs on a training plan. No new IAM action.
  - ec2-003 / ec2-013 / rds-002 no longer downsize a burstable instance (T2, T3, T3a, T4g,
    `db.t3` ...) whose CPU would run above the smaller size's baseline: fewer findings.
  - route53-001 prices an empty hosted zone $0.10/mo when the account has more than 25
    hosted zones (it was always $0.50): "at least" $0.10 (deleting several can take some below
    the tier), "at most" $0.50 up to 25 zones (with consolidated billing the tier counts the
    zones of every account of the organization). rds-006 no longer reports a cluster whose
    DB instances all match `exclude.arns` (`...:db:*`). sagemaker-008 skips multi-model endpoints (models already sharing the GPU
    instances); its risk text no longer says "Up to 80% savings".
  - cloudwatch-003 prices an unused custom metric from the region's custom metric count
    (it was always $0.30): $0.10 beyond 10,000 metrics, $0.05 beyond 250,000, $0.02 beyond
    1,000,000 ("at most"; "at least" at $0.02); the Free Tier's 10 metrics are not taken off
    a region's metrics: they are shared by every region of the account and every account of an
    AWS Organization, the risk text says deleting the metrics they cover saves nothing.
  - cloudwatch-003 lists only the custom metrics published in the past three hours
    (`RecentlyActive=PT3H`): a metric no longer published is no longer reported nor counted in
    the region's price tiers (fewer findings; the others may move to a higher tier price).
  - rds-001 no longer calls idle, and rds-002 no longer downsizes below its writer's class, the
    reader an Aurora failover would promote while the writer is in use (fewer findings; the
    other idle readers are reported): the lowest promotion tier, then "the replica that is
    largest in size", so a reader with fewer vCPUs and less memory than another of its tier (a
    `db.t4g.medium` next to a `db.r6g.4xlarge`) is not one and is still judged; a Serverless v2
    reader of tier 0 or 1 counts as its writer up to the cluster's `MaxCapacity` (2 GiB per
    ACU), and with a provisioned writer a Serverless v2 reader of any tier is at least its
    `MinCapacity`: a reader smaller than that is no target either. A CloudWatch window above 455
    days (`--days` of the idle / oversized EC2 and RDS checks, idle SageMaker endpoints, `ec2
    audit` / `cost-audit`; `idle_days`) reads 455 days, the retention of the hourly data points,
    with one warning on stderr: in 3.13.0 such a window left out the instances launched within it
    (more of them are judged now). rds-001 /
    rds-003 skip the databases of an RDS Blue/Green deployment not switched over (`rds:DescribeBlueGreenDeployments`, under the documented
    `rds:Describe*`), rds-002 its green copies; an idle green copy of a deployment in
    `INVALID_CONFIGURATION` is reported, with the action. When the deployments cannot be read,
    the error is recorded and no RDS for MySQL, MariaDB or PostgreSQL DB instance or Aurora
    database is reported idle, unused or oversized (Oracle, SQL Server, Db2, RDS Custom and the
    instances of a Multi-AZ DB cluster, which have no Blue/Green deployment, still are).
  - ebs-001 / ec2-001 price EBS Adaptive volumes (`gp3a`, `io2a`) by their provisioned IOPS
    and throughput only (the data they hold is billed too, but DescribeVolumes does not give
    it: the risk says so; they were $0.10 per provisioned GB), and Multi-AZ gp3 / io2 volumes
    at their Multi-AZ prices (twice the single-AZ prices: storage, IOPS and throughput); io2
    IOPS above 64,000 cost $0.03185 (was $0.032). RDS for PostgreSQL and Db2 are priced at
    their own rates (up to 9% above MySQL on the older families), Oracle bring-your-own-license
    too (up to 7% below), and every Single-AZ class of the MySQL / PostgreSQL price list is
    priced (122 said "price unknown" beside the storage-optimized families above); RDS Custom
    for Oracle, and RDS Custom for SQL Server bring-your-own-media, say their price differs from
    the MySQL baseline shown. Without the
    orderable classes, rds-002 no longer downsizes a class to one its engine does not offer
    (each engine's smallest sizes come from the price list: a SQL Server Enterprise
    `db.m5.xlarge`, Oracle's or Db2's `db.t3.small`, a `db.x2idn.16xlarge` ...; fewer findings). s3-001 no longer reports a
    bucket holding incomplete multipart uploads (fewer findings).
  - rds-001 to rds-004 price SQL Server Developer Edition (`sqlserver-dev-ee`,
    `sqlserver-dev-se`), SQL Server bring-your-own-media and Oracle Standard Edition 2
    licence-included at their own prices, from the price list (3.13.0 used the MySQL rates: an
    idle Developer Edition `db.m6i.xlarge` $249.66/mo instead of $438.00; Oracle SE2
    licence-included 2x to 2.6x them). On `db.m7i`, `db.r7i`, `db.m8a`, `db.r8a`, `db.m8i`,
    `db.m8id`, `db.r8i`, `db.r8id` and `db.x2m` ("price unknown" in 3.13.0), where AWS bills the
    licences per vCPU apart from the instance, SQL Server is priced with those fees: Windows
    ($0.046 per vCPU-hour, every edition, Developer and bring-your-own-media included) and, for
    licence-included SQL Server, its edition's licence (Enterprise $0.375, Standard $0.12, Web
    $0.017 per vCPU-hour, for 4 vCPUs at least), on the instance's vCPUs (its
    `ProcessorFeatures` when Optimize CPU set them): an idle Developer Edition `db.r7i.xlarge`
    is $499.32/mo, a licence-included Standard `db.m7i.large` $547.50. Multi-AZ counts the
    instance and its Windows fee twice (the price list's `WindowsLicenseMultiplier` is 2 on
    every Multi-AZ row of these families), the SQL Server licence once, for the active
    instance: rds-004 saves the standby's instance price and Windows fee (a licence-included
    Enterprise `db.m7i.xlarge`: $259.88 + $134.32 = $394.20). rds-002
    prices the smaller class with the instance's vCPUs when Optimize CPU lowered them, and
    never reports a negative saving ("costs more ...: no saving"). When the vCPUs are unknown
    (a class or `ProcessorFeatures` kosty cannot read), the risk says the fees are not
    included. Licence-included SQL Server on the older families
    (licence in the price, 1.2x to 8x the MySQL rate), Aurora and RDS Custom stay at the MySQL
    baseline and say so, as does every other engine priced there (SQL Server's `db.x1`,
    `db.x1e` and `db.z1d` licence-included classes, outside the MySQL price list, stay "price
    unknown"). Without the orderable classes,
    rds-002 no longer downsizes a SQL Server Standard Developer `db.x2m.xlarge` (fewer findings);
    an Oracle bring-your-own-license `.metal` whose next smaller class (its 24xlarge) costs the
    same is reported with no saving, the risk saying so.
  - rds-002 moves an instance to the largest smaller class of its family that its engine
    version offers with its licence model (and Multi-AZ, for a Multi-AZ instance; for
    Multi-AZ DB clusters, for a cluster's instances), read from
    `DescribeOrderableDBInstanceOptions` with the instance's `LicenseModel` (no new IAM
    action), or from the price list when that call fails, and saves the difference of the two
    prices (an Oracle Standard Edition 2 bring-your-own-license `db.r6i.32xlarge` moves to its
    `db.r6i.4xlarge`). 3.13.0 read the orderable classes of every licence model: a
    licence-included SE2 `db.x2iedn.4xlarge`, the only size of its family offered there, was
    reported, and no longer is (fewer findings). A class several sizes down (not the family's
    next size) is suggested only while the instance's CPU, scaled to it, stays below twice the
    threshold (fewer findings).
  - sg-003 no longer reports a security group that a group in use references: one attached to
    a network interface, or referenced in turn by such a group (deleting it fails while the rule
    exists; fewer findings). A group referenced only by unused groups (two unattached groups
    whose rules reference each other) is still reported, as in 3.13.0, its risk naming them;
    the risk says launch templates and launch configurations are not read.
  - ec2-002 / ec2-003 price every current-generation instance type of the us-east-1 EC2
    On-Demand pricing page (Linux, shared tenancy): 827 of its 1,290 non-accelerated types were
    "price unknown" with no saving in 3.13.0 (`m8i`, `c8i`, `r8i` and their `-flex`, `m8a`,
    `m7gd`, `c7gn`, `c6in`, `r5b`, `r7iz`, `m5zn`, `x2gd`, `x2iedn`, `i4g`, `i7i`, `d3`, `h1`,
    `t8i`, `u7i`, 101 metal sizes ...): they now carry a saving (more money reported). The
    previous generations the page does not list (`a1`, `c1`, `c3`, `cr1`, `d2`, `g2`, `i2`,
    `m1`, `m2`, `m3`, `r3`, `t1`, `u-9tb1` / `u-12tb1` / `u-18tb1` / `u-24tb1`) stay "price
    unknown", as in 3.13.0. The `c4`, `i4i`, `c7i-flex`, `c7g.medium`, `r7g.medium` and
    `r7a.medium` types, scaled from another size, move to their list price (0.6% at most;
    `r7a.medium` $55.53 to $55.54).
  - sg-003 no longer reports a security group named in the configuration of a Lambda function
    (any version), an ECS service, an RDS, Aurora, DocumentDB, Neptune or Redshift database, an
    EKS cluster or node group, a SageMaker notebook instance or Studio domain, nor the groups
    it references (fewer findings: an Inactive Lambda function's group has no network
    interface). They are read only in a region where a group looks unused, with actions of the
    documented policy (no new IAM action); when one cannot be read, the error is recorded and
    no group of the region is reported (see "Exit codes"). The risk names them and what is not
    read.
- **Security:**
  - iam-018: a PassRole limited by `iam:PassedToService` only escalates through the
    services it may pass roles to.
  - A "Deny unless" written with `StringNotEqualsIfExists` restricts the policy (it also
    denies callers without the key).
  - iam-009 sees `log-group:*:*` and `function:*:*`; a Deny on every resource of a type is
    subtracted; `Allow * NotResource arn:aws:iam::*:*` is not administrator.
  - bedrock-004 applies Deny statements of the boundary; bedrock-010 honours Block Public
    Access; the iam-014/015 fallback reads inline policies; public exposure shows
    "IMDS disabled" instead of "IMDSv2 ✗".
  - s3-009 reports a bucket that delegates to an Internet-origin access point whose policy S3
    calls public; `StringLike aws:PrincipalArn` with a wildcard before the account field counts
    as public; bedrock-004 counts flows, batch inference, async / streaming SageMaker endpoints
    and AgentCore runtimes; iam-018 matches a China-partition `iam:PassedToService`.
  - lb-002 also reports an HTTP listener that redirects to HTTPS but whose rule forwards in
    clear (Security Hub ELB.1); lb-002 / lb-004 / lb-005 also read Classic Load Balancers
    (HTTP listener, SSLv3 / TLS 1.0 / 1.1 policy, access logs off).
  - public exposure lists internet-facing Classic Load Balancers, keeps an API Gateway or a
    bucket whose settings cannot be read, and says "Auth unknown" when the methods cannot be
    listed.
  - iam-018 `--deep` keeps a path the simulation denies only implicitly or only for want of a
    request value (MFA, source IP), and passes `iam:PassedToService`: more paths; an explicit
    Deny still drops one.
  - IAM policies read as IAM does: iam-008 now also reports a user with `Allow *
    NotResource arn:aws:iam::*:*` plus `iam:*` and no MFA (iam-018 already called it an
    administrator); an IAM half written per resource type (`role/*`, `user/*` ...) makes an
    administrator, while a statement allowing nothing (`NotAction "*"`, `NotResource "*"`,
    `"??*:*"`) is no half of one; a Deny with `NotResource` on roles, or on `*role*`, is
    honoured (fewer administrators and paths); `[` is a literal character, `NotResource
    "**"` allows nothing; a Deny on a service pattern (`arn:aws:s3*`) or a wildcard region /
    account only covers those resources (more paths); a role is service-linked by its
    `/aws-service-role/` path.
  - Denies are case-sensitive on resources and `?` needs one character (s3-009, lambda-002,
    bedrock-010, apigateway-006 / 010, public exposure): a "Deny unless" on `b/public/*` no
    longer hides an Allow on `b/Public/*`.
  - bedrock-004 counts `bedrock:InvokeAgent`, `InvokeInlineAgent` and `RetrieveAndGenerate`
    as AI use.
  - lambda-002 also reads the published versions' policies (the 10 most recent and those
    aliases route to; every version with `--deep`) and reports a function S3 may invoke
    without `aws:SourceAccount`; acm-001 reports an expired certificate still in use;
    rds-013 knows SQL Server (Developer Edition too) and RDS Custom engines; bedrock-010
    reports a training bucket open to `Principal "*"` pinned to another account, and ANDs
    condition keys.
  - s3-010 no longer reports every bucket (it read the wrong MFA delete key).
  - bedrock-003 reports a guardrail enforced for some models only as MEDIUM (3.13.0 said INFO,
    "enforced at account level");
    iam-012 reports a role trusting `Principal "*"` pinned to another account
    (`aws:PrincipalAccount`, `aws:PrincipalArn`) without ExternalId (HIGH, as a role trusting
    that account directly).
  - iam-012 reports a role trusting a web identity (OIDC) provider when no condition pins whose
    token it is (`sub` `repo:*`, `aud` only, Cognito without the pool's `aud`): CRITICAL for a
    shared issuer (GitHub, GitLab.com, Google ...), HIGH for an EKS, CircleCI or Cognito one
    (3.13.0 read no `Federated` principal); not when it is pinned by a "Deny unless" on the
    subject (`Deny` ... `StringNotLike sub repo:octo-org/*`), nor when a condition on
    `aws:PrincipalArn`, `aws:PrincipalOrgID` or `aws:PrincipalOrgPaths` closes the provider
    (required by the Allow, no token gets in; a Deny naming `"*"` or the provider "unless" them
    refuses every token: those keys are absent from a web identity request). Public
    exposure calls EKS `publicAccessCidrs` covering the internet together open; public
    exposure, ec2-005 to 008 and eip-003 read a public IP on a secondary interface or private
    IP, with that interface's security groups.
  - public exposure and bedrock-010 report a bucket that delegates to an Internet-origin
    access point whose policy S3 calls public, as s3-009 does (access points that cannot be read
    are a recorded error, not a finding).
  - The internet opened by several rules or groups together (`0.0.0.0/1` + `128.0.0.0/1` on
    one port) is open: sg-001 / 002 / 004 per group, ec2-005 / 006 / 007, eip-003 and public
    exposure over every group of the public interface.
  - sg-001 names every admin port a group opens to the internet: port 22 and port 3389 opened
    by two rules are "Port 22/3389 open to 0.0.0.0/0" (3.13.0 named the first open rule's
    ports, "Port 22 open to 0.0.0.0/0"); ports with different sources are listed one by one
    ("Port 22 open to 0.0.0.0/0, port 3389 open to ::/0"), and "(several rules together)"
    follows only the sources that open a port through several rules ("Port 22 open to 0.0.0.0/0
    and to ::/0 (several rules together)": one rule opens it to 0.0.0.0/0, two halves to ::/0).
    sg-002 calls all-traffic rules
    that together cover the internet "All traffic open to 0.0.0.0/0 (several rules
    together)", and names each address family fully open with its own wording ("All traffic
    open to 0.0.0.0/0, all tcp ports open to ::/0 (several rules together)").
  - iam-012 no longer reports a role trusting `{"AWS": "*"}` or another account when a
    "Deny unless" pins the organization or requires a literal ExternalId (`Deny` ...
    `StringNotEquals aws:PrincipalOrgID o-...` / `sts:ExternalId ...`); for a role trusting
    `Principal "*"`, a Deny on `{"AWS": "*"}` is judged both ways (read and not read), the
    worst reported (with such a Deny unless the organization it stays CRITICAL, as in 3.13.0).
  - iam-012 reports (HIGH) `Principal "*"` (or `{"AWS": "*"}`) pinned by `aws:SourceIp` (no
    finding on its own) when a Deny on `{"AWS": "*"}` lets in only another account's principals without
    ExternalId (`StringNotEquals aws:PrincipalAccount` / `ArnNotEquals aws:PrincipalArn` of
    it), as a role trusting that account: for `sts:AssumeRole` only (a web identity / SAML
    request is unsigned: it carries no `aws:PrincipalArn`, so no other account's role comes in
    that way).
  - iam-012 and an Allow to `{"AWS": "*"}` with other keys (`"Service"`, `"Federated"`): a Deny
    on `{"AWS": "*"}` covers its AWS part, as for an Allow to `{"AWS": "*"}` alone (with such a
    Deny unless the organization, no finding; it was CRITICAL); its `Federated` part is judged
    as a `Federated` trust is (an open GitHub provider: CRITICAL "Web identity role open ..."),
    its `Service` part is not rated.
  - iam-012 reports (HIGH) a role whose ExternalId is a policy variable
    (`${aws:PrincipalAccount}`), on the Allow as in a Deny.
  - iam-012 and `Principal "*"` pinned by `aws:userid`, which 3.13.0 reported CRITICAL
    whatever the value: no finding when it names a unique id of the account's own role or
    user (`AROA...:*`, `AIDA...`); HIGH (was CRITICAL) when it names another account's unique
    role or user id without ExternalId (it may call `iam:ListUsers`, already in the documented
    policy); and no finding when every value begins with a digit, an account id (the root
    user), `<account>:<name>` / `<account>:*` (federated users) or `<account>*`, written with
    `StringEquals`, `StringLike`, `StringEqualsIgnoreCase` or `ForAnyValue:`: neither a root
    user nor a federated user can call AssumeRole. A role trusting another account
    (`arn:aws:iam::<other>:root`) only for that account's root user (`aws:userid` = its id) is
    no longer HIGH either.
  - iam-012 no longer reports a trust statement that allows only `sts:TagSession` /
    `sts:SetSourceIdentity` (permissions-only actions): an AWS principal assumes a role with
    `sts:AssumeRole`.
  - iam-012 judges each assume action an Allow to `Principal "*"` covers (`sts:AssumeRole`,
    `sts:AssumeRoleWithWebIdentity`, `sts:AssumeRoleWithSAML`) with the Denies covering that
    action: a Deny of `sts:AssumeRoleWithWebIdentity` / `sts:AssumeRoleWithSAML` naming `"*"`
    now closes those requests (fewer findings), while a Deny of `sts:AssumeRole` only leaves
    them open (`Allow "*" sts:AssumeRoleWithWebIdentity` + `Deny "*" sts:AssumeRole` unless the
    organization stays CRITICAL, as in 3.13.0, which read no Deny). For those two actions a
    Deny on `{"AWS": "*"}` counts for an Allow on `{"AWS": "*"}` and is judged both ways for an
    Allow to `"*"`, and `aws:userid` / `aws:PrincipalAccount` pin no caller: `Allow "*"` on
    `sts:AssumeRoleWithWebIdentity`, `sts:AssumeRole*` or `sts:*` pinned by
    `aws:PrincipalAccount` alone is CRITICAL (no finding in 3.13.0: more findings).
  - iam-012 judges every Allow statement of a trust policy and reports the worst: a role
    trusting another account without ExternalId (HIGH) and, in another statement, `"*"` or an
    open GitHub / GitLab.com provider (CRITICAL) is CRITICAL (it was HIGH); still one finding
    per role. Every provider of a `Federated` list is judged too: an open EKS provider listed
    before an open GitHub one is CRITICAL with the GitHub text. An error judging one statement
    is recorded and the role's next statements are still judged (3.13.0 left the rest of the
    role unread).
  - iam-012 reads a Deny on `{"AWS": "*"}` for a web identity / SAML Allow on `{"AWS": "*"}`
    (`Allow {"AWS": "*"} sts:*` + `Deny {"AWS": "*"} sts:*` unless the organization: no
    finding; CRITICAL in 3.13.0, which read no Deny), and a Deny without condition: it closes
    the actions it covers to the principals it names (`"*"`, the trusted account, the web
    identity provider), so `Allow "*" sts:AssumeRole` + `Deny "*" sts:AssumeRole` (no
    condition) is no longer CRITICAL (`Allow "*" sts:*` stays CRITICAL: the web identity /
    SAML ways in stay open). Fewer findings.
  - ec2-008 reports an instance whose web ports are open to no public IPv4 source (443 from
    private or other non-global ranges, another security group or `::/0` only): more findings.
  - iam-018 reports a role allowed `iam:PutRolePolicy` / `iam:AttachRolePolicy` on its own
    ARN, and a user or role allowed `iam:CreatePolicyVersion` on a customer-managed policy
    attached to it (or to its groups), or `iam:SetDefaultPolicyVersion` on one with another
    version: both grant themselves administrator access (no finding in 3.13.0: more findings).
    Under a permissions boundary, only when the boundary allows the write on that same ARN or
    policy and admits more than the principal has (another escalation path, administrator
    access, or removing the boundary; not data access such as `s3:*`): the boundary still caps
    the admin policy it writes. A policy another principal holds too (another user, role or
    group, through a group, or another principal's boundary) is reported whatever the boundary
    admits: writing it reaches that principal.
  - iam-018 has four more patterns (25; its description said 21): a user or role allowed to
    delete or replace its own permissions boundary (`iam:DeleteUserPermissionsBoundary`,
    `iam:PutUserPermissionsBoundary`, `iam:DeleteRolePermissionsBoundary`,
    `iam:PutRolePermissionsBoundary` on its own ARN) when its identity policies give it an
    escalation path the boundary blocks; `iam:CreatePolicyVersion` /
    `iam:SetDefaultPolicyVersion` on its own customer-managed boundary policy count on the same
    condition. No finding in 3.13.0: more findings. `iam:Put*PermissionsBoundary` allowed only
    with an `iam:PermissionsBoundary` condition naming some policies (the delegated-admin
    guardrail) counts only when one of them admits a path the current boundary blocks, as it
    is or as the principal may make it: rewrite it (`iam:CreatePolicyVersion` on it), make
    another of its versions the default, or create it (`iam:CreatePolicy` on its ARN) when the
    account has no such policy (no policy of that friendly name, under any path, in any case);
    one kosty cannot read and the principal cannot change is not reported. Removing or
    replacing the boundary also counts when it unlocks a write on a boundary policy another
    principal holds too.
  - iam-018 under a permissions boundary: an identity grant and a boundary grant on other
    principals' resources whose Resource patterns cannot match one same ARN (identity on
    `user/dev/*`, boundary on `user/team/*`), or an AssumeRole into an account whose roles the
    other side denies, are no path (3.13.0 met them by resource type: fewer findings). An
    AWS-managed boundary whose read fails (AccessDenied on `iam:GetPolicy`) is ignored, as
    documented, the error recorded (exit 4): its paths are reported as without a boundary
    (3.13.0 read it as a boundary allowing nothing: more findings). The same boundary no longer
    hides an administrator from iam-008 (admin without MFA) nor an AI grant from bedrock-004
    (shadow AI): more findings there too.
  - `StringLike` on `aws:SourceArn` / `s3:DataAccessPointArn` with a `*` or `?` before the
    account field (`arn:aws:cloudwatch:*:<own>:*`) no longer pins the caller (only S3 access
    point, SNS topic and SQS queue ARNs keep it): public exposure (SNS, SQS, S3), s3-009,
    lambda-002 and bedrock-010 report such policies as public, and a "Deny unless"
    `StringNotLike` of that form no longer protects (more findings; `ArnLike` unchanged).
  - iam-018 reads policy variables in resources: `${aws:username}` as the user's name
    (nothing for a role), another variable (a principal tag) as any value on an Allow or a
    Deny's exception, none on a Deny: an own-user / own-role write through
    `user/${aws:PrincipalTag/name}` counts, so does a rewrite of a named boundary through
    `policy/${aws:username}-boundary` (more findings); `${*}`, `${?}`, `${$}` are the literal
    characters (`role/${*}` is no wildcard: fewer findings).
  - iam-001 calls a role "admin" (CRITICAL "Unused admin role") by iam-008's test: every
    action on every resource, the IAM writes not denied, no narrower permissions boundary, from
    any policy. An unused role with an inline or customer-managed Allow `*` on `*` is CRITICAL
    (3.13.0: HIGH "Unused role"); one with AdministratorAccess under a Deny on `iam:*` or a
    narrower boundary is HIGH (3.13.0: CRITICAL). It reads the IAM snapshot
    (GetAccountAuthorizationDetails) the other IAM checks share, else each role's policies and
    the permissions boundary GetRole returns.
  - iam-009 rates these 250 Get / BatchGet actions on every resource HIGH "sensitive reads" (3.13.0:
    LOW "read-only"; listed by a script comparing 3.13.0 and 3.13.1 over every action of the
    sensitive list, the Get* / BatchGet* wildcards of their services and the AWS-managed policy
    documents moto ships): credentials, passwords and tokens issued for a cluster, a session, a
    connection or another identity (`redshift:GetClusterCredentials`,
    `elasticmapreduce:GetClusterSessionCredentials`, `ivs:GetStreamKey`, an attendee's join token
    read with `chime:GetAttendee`, QuickSight embed URLs ...), secrets kept in a configuration
    (`amplifybackend:GetBackendAuth`, `wickr:GetOidcInfo`, API key values read with `apigateway:GET`
    ...), environment variables returned in clear (`lambda:GetFunctionConfiguration`,
    `codebuild:BatchGetProjects` ...), deployed code (`cloudfront:GetFunction`, `ssm:GetDocument`
    ...) and stored data (`kinesis:GetRecords`, `athena:GetQueryResults`, `codecommit:GetFile`,
    `ebs:GetSnapshotBlock`, `iot:GetRetainedMessage`, the customer profiles of
    `profile:BatchGetProfile`, the device positions of `geo:GetDevicePosition` ...): `acm:`
    GetAcmeExternalAccountBindingCredentials; `agent-registry:` GetDiscoverableRegistryRecord,
    GetRegistryRecord; `aidevops:` GetAssetContent, GetAssetFile; `airflow-serverless:` GetWorkflow,
    GetWorkflowRun; `airflow:` GetEnvironment; `amplify:` GetApp, GetBranch; `amplifybackend:`
    GetBackendAuth; `amplifygen3:` GetApiKey, GetDeployment, GetFile, GetIntegrationConfiguration;
    `apigateway:` GET; `appconfig:` GetConfiguration, GetHostedConfigurationVersion,
    GetLatestConfiguration; `appsync:` GetFunction, GetGraphqlApiEnvironmentVariables, GetResolver;
    `arc-region-switch:` GetPlan, GetPlanExecution, GetPlanInRegion; `athena:` GetQueryResults,
    GetQueryResultsStream, GetQueryResultStream, GetSessionEndpoint; `backup-external:`
    GetActivationCredentials; `bedrock-agentcore:` GetAgentRuntime, GetDataset, GetEvent,
    GetHarness, GetMemoryRecord, GetPaymentInstrument, GetRecommendation, GetResourceApiKey,
    GetResourceOauth2Token, GetResourcePaymentToken, GetWorkloadAccessToken,
    GetWorkloadAccessTokenForJWT, GetWorkloadAccessTokenForUserId; `bedrock:` GetDocumentContent,
    GetEvaluationJob, GetFlow, GetFlowVersion, GetInvocationStep; `cases:` GetCase; `cassandra:`
    GetRecords; `chime:` GetAttendee, GetBot, GetChannelMessage, GetMediaPipeline, GetProxySession;
    `cleanrooms-ml:` GetTrainedModelInferenceJob; `clouddirectory:` GetLinkAttributes,
    GetObjectAttributes; `cloudextensions:` GetProfileEntry; `cloudfront-keyvaluestore:` GetKey;
    `cloudfront:` GetConnectionFunction, GetDistribution, GetDistributionConfig, GetFunction;
    `codeartifact:` GetPackageVersionAsset; `codebuild:` BatchGetBuildBatches, BatchGetBuilds,
    BatchGetCommandExecutions, BatchGetProjects, BatchGetSandboxes; `codecommit:` GetBlob,
    GetBlobDifferences, GetFile; `codepipeline:` GetJobDetails, GetPipeline,
    GetThirdPartyJobDetails; `cognito-identity:` GetOpenIdTokenForDeveloperIdentity; `connect:`
    GetAttachedFile; `credentialbroker:` GetApiKey, GetOAuthToken; `dataexchange:` GetAsset, GetJob;
    `datazone:` GetConnection, GetEnvironmentCredentials, GetNotebook, GetNotebookRun; `deadline:`
    BatchGetJobEntity, GetFleet, GetQueueEnvironment; `devicefarm:` GetProject,
    GetRemoteAccessSession, GetRun; `dynamodb:` GetRecords; `ebs:` GetSnapshotBlock; `ec2:`
    GetLaunchTemplateData, GetVpnConnectionDeviceSampleConfiguration; `elasticloadbalancing:`
    GetProxyConfigurationContents; `elasticmapreduce:` GetClusterSessionCredentials,
    GetSessionEndpoint; `emr-containers:` GetManagedEndpointSessionCredentials; `emr-serverless:`
    GetApplication, GetJobRun, GetSession, GetSessionEndpoint; `evs:` GetEnvironment; `finspace:`
    GetKxConnectionString; `frauddetector:` GetEvent, GetEventPredictionMetadata; `gamelift:`
    GetComputeAccess, GetComputeAuthToken, GetGameSessionLogUrl, GetInstanceAccess;
    `gameliftstreams:` GetStreamSession, GetStreamUrl; `geo:` BatchGetDevicePosition,
    GetDevicePosition, GetDevicePositionHistory; `glacier:` GetJobOutput; `glue:` BatchGetJobs,
    GetConnection, GetConnections, GetEntityRecords, GetJob, GetJobs, GetSessionEndpoint;
    `greengrass:` GetComponent, GetComponentVersionArtifact, GetFunctionDefinitionVersion;
    `health-agent:` GetMedicalCodingJob, GetPatientInsightsJob; `imagebuilder:` GetComponent,
    GetImage, GetImageRecipe; `inspector2:` BatchGetCodeSnippet; `interconnect:` GetConnection;
    `iot:` GetCommandExecution, GetRetainedMessage, GetThingShadow, GetTopicRule,
    GetTopicRuleDestination; `iotmanagedintegrations:` GetManagedThing, GetManagedThingState;
    `iotsitewise:` BatchGetAssetPropertyAggregates, BatchGetAssetPropertyValue,
    BatchGetAssetPropertyValueHistory, GetAssetPropertyAggregates, GetAssetPropertyValue,
    GetAssetPropertyValueHistory, GetCaptureData, GetInterpolatedAssetPropertyValues;
    `iottwinmaker:` GetPropertyValueHistory; `iotwireless:` GetResourcePosition, GetWirelessDevice;
    `ivs:` BatchGetChannel, BatchGetStreamKey, GetChannel, GetIngestConfiguration, GetStreamKey,
    GetStreamSession; `kinesis:` GetRecords; `kinesisvideo:` GetClip, GetDASHStreamingSessionURL,
    GetHLSStreamingSessionURL, GetIceServerConfig, GetMedia, GetMediaForFragmentList; `lambda:`
    GetDurableExecution, GetDurableExecutionHistory, GetFunctionConfiguration, GetLayerVersion,
    GetMicrovmImageVersion, GetWebFunctionRevision; `lex:` GetSession; `lightsail:`
    GetContainerServiceDeployments, GetInstanceAccessDetails, GetRelationalDatabase,
    GetRelationalDatabaseMasterUserPassword, GetRelationalDatabases; `logs:` GetLogObject,
    GetLogRecord, GetQueryResults; `mediastore:` GetObject; `medical-imaging:` GetImageFrame,
    GetImageSetMetadata; `mobiletargeting:` GetBaiduChannel, GetGcmChannel; `neptune-db:`
    GetStreamRecords; `omics:` GetReadSet, GetReference; `osm:` BatchGetEvent, GetEvent, GetMemory;
    `partnercentral:` GetAwsOpportunitySummary, GetChannelContract,
    GetCustomerAccountBulkJobReportUrl, GetEngagement, GetOpportunity, GetResourceSnapshot;
    `pca-connector-scep:` GetChallengePassword; `personalize:` GetPersonalizedRanking,
    GetRecommendations; `profile:` BatchGetCalculatedAttributeForProfile, BatchGetIntentForProfile,
    BatchGetProfile, GetCalculatedAttributeForProfile, GetProfileHistoryRecord,
    GetProfileRecommendations, GetSegmentMembership; `quicksight:` GetDashboardEmbedUrl,
    GetSessionEmbedUrl; `redshift-serverless:` GetCredentials, GetIdentityCenterAuthToken;
    `redshift:` GetClusterCredentials, GetClusterCredentialsWithIAM, GetIdentityCenterAuthToken;
    `rekognition:` GetFaceLivenessSessionResults; `route53globalresolver:` GetAccessToken; `s3:`
    GetObjectAnnotation; `s3vectors:` GetVectors; `sagemaker:` GetSamplingOperationResult; `sdb:`
    GetAttributes; `security-ir:` GetCaseAttachmentDownloadUrl; `ses:` GetArchiveMessage,
    GetArchiveMessageContent, GetArchiveSearchResults, GetExportJob, GetMessageInsights; `ssm:`
    GetDocument, GetMaintenanceWindowExecutionTask, GetMaintenanceWindowExecutionTaskInvocation,
    GetMaintenanceWindowTask; `states:` GetActivityTask, GetExecutionHistory; `textract:`
    GetDocumentAnalysis, GetDocumentTextDetection, GetExpenseAnalysis, GetLendingAnalysis;
    `thinclient:` GetEnvironment; `tnb:` GetSolFunctionPackageContent; `waf-regional:`
    GetSampledRequests; `waf:` GetSampledRequests; `wafv2:` GetSampledRequests; `wickr:`
    GetOidcInfo, GetOpentdfConfig; `wisdom:` GetContent, GetImportJob, GetNextMessage,
    GetRecommendations; `workdocs:` GetDocumentVersion; `workmailmessageflow:` GetRawMessageContent.
    So do the 102 wildcards covering them on every resource (`acm:Get*`, `agent-registry:Get*`,
    `aidevops:Get*`, `airflow-serverless:Get*`, `airflow:Get*`, `amplify:Get*`,
    `amplifybackend:Get*`, `amplifygen3:Get*`, `apigateway:GET`, `apigateway:Get*`,
    `appconfig:Get*`, `appsync:Get*`, `arc-region-switch:Get*`, `athena:Get*`,
    `backup-external:Get*`, `bedrock-agentcore:Get*`, `bedrock:Get*`, `cases:Get*`,
    `cassandra:Get*`, `chime:Get*`, `cleanrooms-ml:Get*`, `clouddirectory:Get*`,
    `cloudextensions:Get*`, `cloudfront-keyvaluestore:Get*`, `cloudfront:Get*`, `codeartifact:Get*`,
    `codebuild:BatchGet*`, `codecommit:Get*`, `codepipeline:Get*`, `cognito-identity:Get*`,
    `connect:Get*`, `credentialbroker:Get*`, `dataexchange:Get*`, `datazone:Get*`,
    `deadline:BatchGet*`, `deadline:Get*`, `devicefarm:Get*`, `ebs:Get*`,
    `elasticloadbalancing:Get*`, `elasticmapreduce:Get*`, `emr-containers:Get*`,
    `emr-serverless:Get*`, `evs:Get*`, `finspace:Get*`, `frauddetector:Get*`, `gamelift:Get*`,
    `gameliftstreams:Get*`, `geo:BatchGet*`, `geo:Get*`, `glacier:Get*`, `glue:BatchGet*`,
    `glue:Get*`, `greengrass:Get*`, `health-agent:Get*`, `imagebuilder:Get*`,
    `inspector2:BatchGet*`, `interconnect:Get*`, `iot:Get*`, `iotmanagedintegrations:Get*`,
    `iotsitewise:BatchGet*`, `iotsitewise:Get*`, `iottwinmaker:Get*`, `iotwireless:Get*`,
    `ivs:BatchGet*`, `ivs:Get*`, `kinesis:Get*`, `kinesisvideo:Get*`, `lex:Get*`, `lightsail:Get*`,
    `mediastore:Get*`, `medical-imaging:Get*`, `mobiletargeting:Get*`, `neptune-db:Get*`,
    `omics:Get*`, `osm:BatchGet*`, `osm:Get*`, `partnercentral:Get*`, `pca-connector-scep:Get*`,
    `personalize:Get*`, `profile:BatchGet*`, `profile:Get*`, `quicksight:Get*`,
    `redshift-serverless:Get*`, `redshift:Get*`, `rekognition:Get*`, `route53globalresolver:Get*`,
    `s3vectors:Get*`, `sagemaker:Get*`, `sdb:Get*`, `security-ir:Get*`, `ses:Get*`, `states:Get*`,
    `textract:Get*`, `thinclient:Get*`, `tnb:Get*`, `waf-regional:Get*`, `waf:Get*`, `wafv2:Get*`,
    `wickr:Get*`, `wisdom:Get*`, `workdocs:Get*`, `workmailmessageflow:Get*`), and so does a
    customer-managed copy of any of these 30 AWS-managed policy documents (were LOW; iam-009 rates
    inline and customer-managed policies, never AWS-managed ones): AIDevOpsAgentReadOnlyAccess,
    AmazonBedrockReadOnly, AmazonChimeReadOnly, AmazonConnectReadOnlyAccess,
    AmazonGlacierReadOnlyAccess, AmazonInspector2ReadOnlyAccess, AmazonKinesisReadOnlyAccess,
    AmazonKinesisVideoStreamsReadOnlyAccess, AmazonOmicsReadOnlyAccess,
    AmazonRekognitionServiceRole, AmazonRoute53GlobalResolverReadOnlyAccess,
    AmazonSESReadOnlyAccess, AmazonWorkMailMessageFlowReadOnlyAccess, AmazonWorkMailReadOnlyAccess,
    AmazonWorkSpacesThinClientReadOnlyAccess, AWSCleanRoomsReadOnlyAccess,
    AWSCodePipeline_ReadOnlyAccess, AWSDataExchangeReadOnly, AWSElementalMediaStoreReadOnly,
    AWSFMMemberReadOnlyAccess, AWSGreengrassReadOnlyAccess, AWSHealthImagingReadOnlyAccess,
    AWSImageBuilderReadOnlyAccess, AWSIoTWirelessReadOnlyAccess, AWSProtonReadOnlyAccess,
    AWSSecurityIncidentResponseReadOnlyAccess, CloudFrontReadOnlyAccess,
    ElasticLoadBalancingReadOnly, GameLiftContainerFleetPolicy, IVSReadOnlyAccess. And so does
    `apigateway:GET` on a resource pattern covering every API key (`arn:aws:apigateway:*::/apikeys`,
    `/apikeys/*`, `/apikeys*`, `/usageplans/*`, `/usageplans/*/keys`, `/usageplans/*/keys/*` ...),
    which had no finding.
  - iam-008 and iam-018 without GetAccountAuthorizationDetails read the permissions boundary
    (`iam:GetUser` / `iam:GetRole`, already granted by `iam:Get*`): an administrator within a
    narrower boundary is no longer HIGH "Admin access without MFA" nor CRITICAL "full
    administrator access", and the paths are judged as with the snapshot.
  - waf-001 no longer reports a CloudFront-scope Web ACL an Amplify Gen 3 app or a CloudFront
    distribution tenant uses (it was HIGH "Web ACL not associated with any resource"); one whose
    tenants cannot be listed is not reported (the error is recorded); a tenant whose WebAcl
    customization is `disable` does not count. waf-004 no longer reports
    a Web ACL whose logging Amazon Security Lake or a CloudWatch telemetry rule manages (HIGH "WAF
    logging not enabled"). waf-005 also reports a critical managed rule group with rules
    overridden to Allow ("has 2 rule(s) overridden to Allow", HIGH; 3.13.0: no finding).
  - apigateway-009 reports a REST API whose methods with something to validate (request
    parameters or a request model) use no request validator that checks anything, naming them
    ("No request validation on 2 method(s): POST /orders, PUT /orders/{id}"), including an API with
    a validator no method uses (3.13.0: no finding); an API without such methods (only plain GETs)
    is not reported (3.13.0: "No request validators defined" for any API without a validator).
  - ebs-006 counts only a completed snapshot, ec2-012 only an available AMI, as a recent backup
    (more findings: a failed or still pending one counted). ebs-004 reports a volume attached to
    an AWS-managed resource (an ECS Fargate task: "Unencrypted volume attached to an AWS-managed
    resource (<task ARN>)"): 3.13.0 stopped the region's scan there (KeyError) and reported no
    later volume. acm-001 lists ACME-origin and Amazon N2 certificates too (with a botocore
    whose ACM model has the filters; not 1.43.1's). rds-016 reports, LOW, a static
    `rds.force_ssl=1` (SQL Server) waiting for a reboot ("SSL/TLS may not be enforced yet").
    sg-004 names every database port open to the internet, of every rule, with its source
    ("0.0.0.0/0 (ports 3306) and ::/0 (ports 5432)"; 3.13.0 named the first rule's), and the
    database ports open only through several rules together next to them, for the source they
    concern ("0.0.0.0/0 (ports 3306; several rules together: ports 5432)": 3.13.0 did not report
    such ports at all).
- **Reports:** per-service and `kosty ai` reports are named after the scanned account
  (`org` for an organization scan; `unknown` only when AWS STS cannot say which account it is,
  and the run then exits 5) and their JSON has `summary` and `errors` (dashboard banner).
  - `--profiles` summary: a resource seen by several profiles counts once in `total_issues`
    / `total_savings` (`totals_note` says the per-profile lines may add up to more), and
    `total_savings` is rounded to cents. Profiles that price no resource in common are added
    as in 3.13.0: `total_savings` is the sum of their lines, to the cent; profiles that share
    one never total more than their lines.
  - Organization scans: each "TOP COST SAVINGS" line of the console summary names its
    account when the report has several.
  - Each "TOP COST SAVINGS" line counts its cost findings, not the security findings of the
    same service.
  - The per-command savings (console rows, top savings, CSV rows, `--profiles` CSV and JSON,
    dashboard cards and chart) are whole cents adding up exactly to the total. Each was rounded
    alone, so the rows could add up to a few cents more or less than the total (up to 4 cents
    measured with 3.13.0; rows $7.59 + $3.80 + $3.80, account total $15.19, under a $15.18
    total): each row now changes by at most a cent, an account total by up to a few cents.
    Every savings total is added left to right, on every Python and on the dashboard: on Python
    3.12 and later (not the Docker image, Python 3.11), whose `sum()` compensates rounding
    errors, a total may differ by a cent from 3.13.0 there (0.001 + 0.092 + 0.302: $0.40, $0.39
    with 3.13.0 on Python 3.13). The dashboard total rounds as the CLI's (Python's `round`) and
    equals it (before, it could show a cent more), and every amount the dashboard writes (a
    finding's savings, a card, the annual figures, the chart) has the cents the CLI writes
    (Python's `f"{x:.2f}"`, without the console's thousands separators): a finding of $0.125
    reads $0.12 in both (the dashboard showed $0.13).
  - Every JSON report has a top-level `pricing_basis`: the savings are estimates at us-east-1
    On-Demand list prices, in USD, whatever the region; the console prints it as a
    "Pricing basis:" line with the savings. The dollar figures are unchanged.
  - apigateway-001 names an unused REST API by its id (`resource_id`; the name is in the
    issue, "API orders unused ...") and carries its ARN (`arn:aws:apigateway:<region>::/restapis/<id>`),
    so `exclude.arns` matches it; it was named by the API name, which REST APIs may share. The
    name is its `ResourceName`.
  - A default report name already written by a run of the same second is not replaced: the
    report gets the next free name (`kosty_EC2_<account>_<timestamp>_2.json`, `_3` ...), with
    its own `.sha256` (3.13.0 silently overwrote it and its `.sha256`). Per-service JSON
    reports have `regions`, the regions scanned.
- **CLI:** `AWS_PROFILE` naming a missing profile exits 3 (it crashed, exit 1); `audit
  --profiles --region <invalid>` exits 2; `--verbose` with a file-only output says it only
  changes the console.

### Fixes
- Authentication failures are printed before exit 3 (MFA without a terminal was silent).
- Configuration and plugin-loader warnings are printed once per file / per process.
- The Organizations clients use kosty.yaml timeouts and retries.

### Packaging, CI, docs
- **Docker:** the kosty wheel is built with a hash-locked setuptools / wheel
  (`requirements-build.txt`, no build isolation) and the image ships without pip,
  setuptools and wheel; one cache scope per smoke-tested platform, read by the push (3.13.0
  rebuilt amd64); `latest` only moves for the highest stable version.
- **`.gitattributes`** keeps LF line endings: a Windows source checkout no longer refuses
  every plugin.
- **README:** the Docker command runs as the user and reads `~/.aws` (it failed on Linux).
- **CI:** the static gate also catches a local read before it shadows an outer name, and
  checks `scripts/` and `tests/`.
- **Tests:** guards for the mutations that survived (dashboard banner and `--profiles`
  errors, the Docker release job, minimum versions, bedrock-004 approval tags).
- **Docs:** CLI_REFERENCE lists the global options once (3.13.0 duplicated them),
  ARCHITECTURE (contained permission errors), MULTI_PROFILE_GUIDE (`summary`), release
  notes links.

### Second pass (eighth audit)
- **IAM Deny scope** (regressions of the first pass): a Deny on another account's roles or
  functions no longer hides this account's escalation paths; a Deny on one resource type
  (`ec2:*` on `vpc/*`, `bedrock:*` on `provisioned-model/*`) only removes the actions that
  need that type.
- **iam-003** skips accounts whose root has no password and no access key (centralized root
  access). AdministratorAccess passes any role; PassRole+LambdaUpdate is not limited by
  `iam:PassedToService`; iam-014 names the services a limited PassRole may pass roles to.
- **bedrock-010:** under RestrictPublicBuckets a public policy blocks named accounts too.
  **apigateway-010:** a deny-unless-Referer narrowed by another condition is not a restriction.
- **Costs:** the real size ladders of m7i / c7i / r7i / m8g… (48xlarge -> 24xlarge), i3, r4,
  m4, i3en, x1, x1e, x2iedn, x2idn, h1, d2, d3, d3en, r7iz and `.metal`; one-size families
  (mac, u-, hpc) are never "oversized"; rds-001 skips cross-region DR replicas; rds-002 falls
  back to the family rule when the orderable list lacks the family; RDS prices say when the
  MySQL baseline understates a licence-included engine.
- **Credentials:** an AWS profile whose role cannot be assumed exits 3 at startup;
  authentication errors are printed once; a failing `credential_process` prints its reason;
  an assumed session ignores a stale `AWS_PROFILE`; Organizations clients honour
  `AWS_MAX_ATTEMPTS` / `retry_mode`.
- **Plugin loader:** refused plugins are named without `--debug`; the loader runs the verified
  bytes, so a matching `__pycache__/*.pyc` can no longer replace a plugin.
- **Reports:** one name for the JSON and CSV of a run; per-service JSON has
  `summary.total_accounts` for a single account; `mfa_serial` without `role_arn` is reported.
- **Docker:** the README command also sets `HOME` (SSO caches) and mounts the current
  directory (reports); the image smoke test now runs the checks with fake credentials and no
  network (a refused or broken plugin fails it) and checks pip is absent; `latest` only for
  strict `vX.Y.Z` tags.
- **Tests:** requirement files are checked against pyproject and their locks.

### Third pass (ninth audit)
- **IAM Deny scope:** a Deny limited to one region no longer counts as a Deny everywhere;
  a Deny on key pairs or launch templates does not block RunInstances (they are optional).
- **iam:PassedToService:** read from the PassRole statements on every role only (a PassRole
  on one named role does not lift the limit), and a permissions boundary's limit applies.
- **sagemaker-001** skips asynchronous endpoints: AWS publishes no `Invocations` metric for
  them, so a busy async GPU endpoint was reported idle (CRITICAL).
- **Costs:** size ladders of i4g, im4gn, i7ie and i8ge; c8a / r8a start at medium.
- **Credentials:** an MFA role session ignores a stale `AWS_PROFILE` too; `audit --profiles`
  exits 3 when a profile's AWS config is unusable; a throttled STS at startup is no longer
  reported as a refused role; `mfa_serial` in `default:` is not reported when profiles set
  `role_arn`.
- **Plugin loader:** a helper imported directly by another plugin (bedrock -> `iam._authz`)
  also runs its verified source.
- **Docker:** the README command mounts `~/.aws` writable (botocore saves refreshed SSO /
  `aws login` tokens); `scripts/update_docker_requirements.sh --upgrade` takes updates (the
  script kept every pin).
- **Tests and docs:** the dashboard type filter, cost/security cards and shared-volume
  savings, and the release workflows' tag check are tested by execution; exit code 1 covers
  plugins refused by the integrity check in the default mode too.

### Fourth pass (tenth audit)
- **Permissions boundaries:** a boundary's Deny on this account's ARNs applies (a role whose
  boundary denies `iam:*` on `arn:aws:iam::<account>:*` was called full administrator).
- **Costs:** an idle regional NAT gateway is priced per AZ it is configured in, and regional
  gateways are never "in the same AZ"; SageMaker variants with `InstancePools` have their
  instance types read (sagemaker-001 / -008); c8a, m8a, r8a, x8g, r8gd, i8g and i7i have no
  32xlarge.
- **role_arn:** a throttled or unreachable STS exits 5 (retry later), not 3; an empty MFA code
  is refused instead of assuming the role without MFA; `audit --profiles` asks MFA codes in
  the main thread (Ctrl-C at the prompt no longer hangs; final behaviour: seventh pass).
- **Plugin loader:** a stray extension module next to a helper never replaces its verified
  source; a package `__init__.py` fixed since a refused load is accepted again.

### Fifth pass (eleventh audit)
- **nat-001:** a regional NAT gateway's traffic is read per AZ (its CloudWatch metrics carry
  `NatGatewayId` and `AvailabilityZone`): busy regional gateways were reported unused.
- **iam-018:** `iam:PutUserPolicy` / `AttachUserPolicy` / boundary changes on one's own user
  (`user/${aws:username}`) are an escalation; the self-service credentials policy stays clean.
- **ebs-005 / public exposure:** snapshots are not public when the region's snapshot Block
  Public Access is `block-all-sharing` (new permission: `ec2:GetSnapshotBlockPublicAccessState`).
- **lambda-003:** `provided.al2` (deprecated on 2026-07-31). **iam-009:** telemetry-only writes
  (logs, X-Ray, metrics) on every resource are LOW (the Lambda console's execution policy).
- **`audit --profiles` with MFA** (final behaviour: seventh pass): each code is used as soon as
  it is typed (a code asked up front expired before a queued profile started); profiles whose `~/.aws/config` role asks an
  MFA code are resolved in the main thread too (Ctrl-C at that prompt no longer hangs).
- **Exit codes:** STS unavailable in one profile (5) wins over a general error (1); a proxy
  that cannot be reached is "service unavailable" (5).
- **Misc:** `python -m kosty.cli --help` (Docker) says `Usage: kosty`; CI jobs have a timeout.

### Sixth pass (twelfth audit)
- **`audit --profiles`:** each MFA profile's session (seventh pass: MFA profiles only) is
  prepared in the main thread when a worker slot frees, credentials resolved: every MFA
  prompt (kosty.yaml, or a `~/.aws/config` role reached through `aws_profile`,
  `AWS_PROFILE` or a `source_profile` chain) is asked there,
  and codes and credentials are fresh when the scan starts (the fifth pass made every
  session up front).
- **`~/.aws/config` MFA roles:** a wrong or empty code exits 3, STS down 5, before the scan
  (was: 149 checks failed, exit 1); an MFA session that cannot refresh is a credentials error.
- **iam-018:** the "own user" rule applies to IAM users only, for `${aws:username}`, with the
  user's path and account; a Deny on everything but one's own user keeps that escalation.
- **iam-009:** agent policies mixing telemetry writes and reads are LOW.
- **"Meaning of public":** `aws:userid` restricts the caller; a policy variable value pins
  nothing.
- **nat-001:** a regional NAT gateway's series are listed (ListMetrics), not guessed; its
  saving counts the AZs where it is active. **Ladders:** Graviton4 d / n / b variants.
- `--profiles` keeps 3 / 4 / 5 when its reports cannot be written; `python -m kosty` says
  `Usage: kosty`.

### Seventh pass (thirteenth audit)
- **"Meaning of public":** `${aws:ResourceOrgID}` / `${aws:ResourceAccount}` values pin the
  caller to the resource's own org or account (the
  sixth pass treated every policy variable as unrestricted: "my organization only" bucket
  policies were reported public); `aws:userid` also accepts the account id (root) and
  `<account>:<name>` (federated users).
- **iam-018:** a Deny on one's own user removes the own-user escalation; a permissions
  boundary knows the user's path.
- **nat-001:** a ListMetrics failure makes that regional gateway unknown, the others are still
  judged (it dropped the whole region); regional gateways are judged on at most 14 days.
- **`audit --profiles`:** only the profiles that may ask an MFA code are prepared in the main
  thread; the others resolve their credentials in parallel, as before 3.13.1 (the sixth pass
  resolved every profile one after the other). No credentials are looked up twice.
- **MFA prompt:** written to stderr (with `kosty audit > out.txt` it went into the file).
- **ec2-002:** its text says the whole cost is saved, as computed.
- **Follow-up checks of this pass:** the MFA profile is the one botocore uses
  (`AWS_DEFAULT_PROFILE` before `AWS_PROFILE`); a profile whose STS is unreachable fails
  before its scan; a Deny on one's own user only counts in the principal's partition and
  account; `${aws:ResourceOrgPaths}` (multivalued) is not a pinning variable; under
  `--profiles`, an expired SSO login or a refused role keeps its hint; the iam-018 fallback
  path (no authorization snapshot) knows the principal's partition, account and user path.

### Minor fixes (after the fifteenth audit)
- The MFA prompt with stdin closed (`<&-`) exits 3 instead of a traceback.
- iam-018: a permissions boundary's Deny on one's own user removes the own-user escalation.
- rds-001 / rds-002: the licence note follows the instance's `LicenseModel` (none for
  bring-your-own-license and RDS Custom for Oracle; RDS Custom for SQL Server has it).
- MULTI_PROFILE_GUIDE explains when `--profiles` asks MFA codes.

### Sixteenth audit
- **Ctrl-C** stops at once, also while checks wait on AWS (it took up to two minutes).
- **`audit --profiles`:** profiles without MFA start first and never wait for an MFA code;
  credentials failures say the same thing as a single run (SSO / trust-policy hints, "no
  terminal" for an MFA prompt without one); `--profile` with `--profiles` is refused (exit 2).
- **Public exposure S3:** CloudFront in front of a public bucket is not a protection, and only
  the bucket's own S3 origin counts.
- **iam-018 / iam-008:** a Deny in another partition matches nothing; a Deny on one's own user
  applies in every form; the iam-008 fallback applies Deny statements to AdministratorAccess.
- **sg-006** counts one rule per CIDR / group / prefix-list reference (a prefix list counts
  as one, AWS counts its maximum entries).
- **Costs:** ec2-002's text with a billing note, Db2 Marketplace licence note, x8aedz sizes,
  archived snapshots priced as full snapshots.
- **Tests:** the offline suite clears the shell's AWS credentials and endpoints.

### Seventeenth audit
- **ec2-004** follows AWS's previous-generation list: T2 is current generation (no longer
  flagged); A1, M2, I2, G3 and P3dn are flagged.
- **ec2-002 / ec2-003** say when the Linux price understates the platform (Windows, SQL
  Server, RHEL, SUSE ...).
- **IAM:** GovCloud / China Deny statements apply in boundaries and in iam-014/015; a
  NotAction Deny on one's own user applies; the iam-008 fallback keeps reading after one
  denied policy.
- **Public exposure S3:** only the bucket's own S3 endpoints count as its CloudFront origin.
  `aws:Vpce*` / `aws:SourceVpcArn` are not counted as caller restrictions (S3 does not either).
- **CLI:** an ignored SIGINT (a background job of a script) stays ignored; Ctrl-C during an S3
  save-location check or upload no longer waits for S3; credentials errors keep their real
  reason (an expired credential_process is not "no terminal"); organization failures are
  printed on stderr; `--save-to` with `--output console` says that nothing is written.
- **Docker:** `docker stop` (SIGTERM) stops the scan at once, as Ctrl-C (Python ran as PID 1
  without a SIGTERM handler and was killed after the grace period).
- **Tests:** the AWS isolation also covers session / module fixtures, `HOME` (`~/.aws/models`,
  SSO cache, `~/.kosty`) and `AWS_DATA_PATH`; the wheel test runs pip without its version
  check (no network).

### Eighteenth audit
- **Public exposure S3:** the rating no longer depends on what the scan could read (an
  unreadable account Block Public Access is "unknown"); CloudFront in front is a detail;
  `s3-fips` / `s3-external-1` origins recognised. **Load balancers:** one failing listener
  lookup no longer drops the others.
- **iam-009:** DynamoDB Query / Scan, FilterLogEvents, ESHttpGet, Kinesis GetRecords, Athena
  results, CodeCommit files and launch-template data on every resource are sensitive reads.
  **Deny scope:** `role*`, `role/?*` and partition patterns.
- **Costs:** no licence note for BYOL platforms; c1, t1, m1, m3 sizes.
- **CLI:** SIGTERM exits 143; per-service organization scans name the accounts not scanned
  and do not count an organization abort as a failed check; `--profiles` prints no
  interleaved "Aborting." block; an empty `--regions` is refused; credentials reasons are
  printed on one line.
- **Tests:** botocore's models path and SSO caches (resolved at import) are isolated too; the
  Ctrl-C timing tests leave room for a loaded machine.

### Nineteenth audit
- **Public exposure:** a security group that could not be read is "unknown" (an open RDS
  instance was "Exposed & Protected"); every CloudFront cache behavior must be HTTPS;
  entries such as "VPC ✗ (public endpoint)" and unknown ones are shown in the text.
- **IAM:** `role*` / `policy*` stay within their type; another account's IAM resources grant
  no IAM action (AssumeRole into its roles still counts); iam-009 reads `type*` resources and
  more data reads (DynamoDB GetRecords, Lambda configuration, log records) as sensitive;
  iam-012 flags `Principal "*"` pinned to another account without ExternalId; ecs-001 keeps
  the other clusters when one fails.
- **Costs:** db.m6g / db.r6g / db.r6i / db.t4g prices; bedrock-011 knows the premium Claude
  families whatever the version (Claude 5 was missed) and no longer recommends Titan Lite;
  m8azn, 9th-generation Graviton and x8i sizes; more `.metal` sizes priced.
- **CLI:** `--profiles` refuses an empty `--regions` (exit 2); `ai audit --organization`
  names the accounts not scanned once; refused accounts are not counted as failed checks;
  credentials reasons are one line; a failed `aws_profile` under `--profiles` is one line;
  `regions: []` is refused; organization causes are printed once.

### Twentieth audit
- **IAM:** AssumeRole into every role of another account (`arn:aws:iam::<other>:*`, or a Deny
  `NotResource` on its roles) is reported again (missed since the 19th audit fixes); iam-009
  reads `orders-*` on an SQS queue or SNS topic as a name prefix, not every resource.
- **ARNs:** s3-013's account finding gets no bucket ARN (`arn:aws:s3:::*` hid it); snapshot
  and image ARNs have no account field, as AWS writes them; VPC and public exposure
  findings carry their ARN.
- **Public exposure:** an ALB with a plain HTTP listener that serves is "HTTPS ✗"; API
  Gateway WAF associations are read in GovCloud and China; unreadable Redshift groups are
  named; with AWS unreachable the check fails (exit 5) and prints no "Error checking" lines.
- **Costs:** Aurora instances carry a note (priced at the RDS MySQL rate, which is lower).
- **CLI:** `ai … --organization` says "no account to scan" again; the `ai` JSON report names
  each refused account once; `regions: []` is refused only when it is the list the run would
  use, and the message names the block; a refused role into `--org-admin-account-id` is
  named; profiles differing only by case get distinct report files; a profile with several
  configuration errors is one line under `--profiles`.
- **Tests:** a test no longer leaves a plugin in the loader's refused list; the demo
  dashboard data carries the ARNs 3.13.1 fills.

### Twenty-first audit
- **IAM:** every IAM resource type stays within its type (`iam:*` on `oidc-provider/*` was
  read as all of IAM since the 19th audit fixes); another account's `u*` grants no
  AssumeRole; a Deny `NotResource` naming one's own user and another account's roles keeps
  AssumeRole; iam-009 never reads an SQS / SNS / CodeCommit name prefix as a type, and
  reads `table/*/stream/*`, `table/*/index/*`, `launch-template*` as every resource.
- **Public exposure:** an HTTP listener with a fixed response does not serve in clear;
  listener rules are read; NLB TCP / UDP listeners are not clear text; timeouts,
  throttling and an unreachable non-primary region fail the check (exit 5).
- **Bedrock:** bedrock-003 reports a guardrail enforced for some models only (MEDIUM);
  bedrock-005 skips regions without Bedrock; bedrock-002 ignores budgets that exclude
  Bedrock; bedrock-007 counts the models that support prompt caching, where Bedrock is
  used; bedrock-010 reports a bucket once with its ARN.
- **SageMaker / CloudWatch / API Gateway:** sagemaker-001 counts shadow variants;
  sagemaker-003 does not suggest Spot for warm-pool jobs; cloudwatch-003 keeps metrics read
  by Metrics Insights alarms; apigateway-001 mentions the stage cache.
- **CLI:** failed checks counted once per check and region (a refused plugin is not a
  check); the hint names the real cause; "every region excluded" before any credentials
  lookup; the `--profiles` summary is one line per profile.
- **Docs / tests:** public exposure findings of every type carry an ARN (SNS, SQS, Lambda
  URLs, EKS, OpenSearch, API Gateway, CloudFront, ECR Public too); the demo dashboard
  generator runs again without kosty installed; tests pin the remaining mutants.

### Twenty-second audit
- **IAM permission model**, checked against a 48,028-case differential harness (3.13.1 vs
  3.13.0 vs an oracle evaluating the policies on sample ARNs): `Allow` with `NotResource` on
  another account's, another partition's or another service's resources is an administrator
  again (it reported nothing since the 16th audit fixes); a `Deny` must cover every resource
  of a type as written (`role/*/*`, `function:*:*`, `devendpoint/*` do not); a `Deny
  NotResource` keeps AssumeRole only for role patterns; sts session ARNs and other
  partitions grant nothing; `u*` covers users only; a `Deny` on every role of another account
  cancels the AssumeRole grants into it.
- **iam-009:** an API Gateway id is not a resource type.
- **Public exposure:** a load balancer whose listeners or rules cannot be read is listed
  with "HTTPS unknown" (it was dropped, or "✗"); CloudFront / ECR Public ARNs come from AWS.
- **Bedrock:** bedrock-007 follows the AWS prompt-caching model table and reports Bedrock
  used in any scanned region; bedrock-003 accepts excluded embedding models (AWS's own example
  policy); a Bedrock endpoint that does not answer is an error again, only a region without
  Bedrock is "not used"; bedrock-006 / 010 / 011 / 012 skip regions without Bedrock.
- **SageMaker / CloudWatch:** sagemaker-008 reads shadow variants; cloudwatch-003 parses
  quoted metric names.
- **CLI:** a refused plugin is never counted as a failed check (`kosty audit` did), and the
  per-service message names it; the hint reads the counted errors only; the closing banner
  names accounts not scanned; `--profiles` lines carry the profile; duplicates of a global
  resource keep the first requested region and never merge two findings of one region.

### Twenty-third audit
- **IAM permission model**, checked against 104,116 generated policy cases (multi-statement,
  `NotAction` × `NotResource`, boundaries, paths, policy variables, other / wildcard accounts,
  partitions, typed `Deny` forms, managed / group / inline splits): versus an oracle that
  evaluates the policies on sample ARNs, no escalation path is missed any more. A typed `Deny`
  must use the service's own separator and the type's exact case (`role:*`, `ROLE/*`,
  `instance:*` match nothing); `*/*` or `?*` cover every IAM resource; Denies on wildcard
  accounts (`99*`) and in `NotAction` form cancel the matching AssumeRole grants; a `Deny` on
  this account's roles keeps AssumeRole into other accounts' roles; `NotResource` exceptions of
  whole services or IAM types are counted; `arn:aws:*:*:*:*` never covers actions without
  resource-level permissions (`datapipeline:CreatePipeline`, `ecs:RegisterTaskDefinition`);
  EC2 image / snapshot ARNs have no account.
  *Known limit (over-reporting only):* several `Deny` statements that block a path only
  together are evaluated one by one, so kosty may still report that path.
- **RDS:** Neptune and DocumentDB instances (returned by the RDS API) are skipped where a
  check's setting does not apply to them (narrowed by a later fix of this version); rds-005
  compares gp2 / gp3 baseline IOPS by engine and size; rds-006 reports an Aurora cluster once.
- **AI / cost:** SageMaker instance types listed once; Bedrock endpoints looked up in every
  partition; bedrock-003 only ignores excluded embedding model ids; bedrock-007 lists the
  models of the next region when one refuses; eip-001 skips service-managed addresses.
- **CLI:** a refused plugin never ends on a clean "✅" banner (strict mode with every plugin
  refused did), in `ai audit` and the `--profiles` summary either; a profile with failed
  checks is "Completed (incomplete …)"; organization and scan banner lines carry the
  `[profile]` label; a listener deleted mid-scan is not "unknown".
- **Docs / tests / demo:** MULTI_PROFILE_GUIDE console sample; the demo no longer shows savings
  on checks that compute none; `AWS_CREDENTIAL_EXPIRATION` is cleared in the tests;
  behaviour-level tests pin the remaining fixes.

### Twenty-fourth audit
- **IAM permission model**, on a third harness (42,068 more cases): "every resource of a type"
  is decided by the pattern's structure (`role/*-*` is not every role); empty region / account
  fields match no EC2 / Lambda / Glue / CloudFormation / ECS ARN; the user's own ARN named
  literally is the own user; incomplete ARNs (`arn:aws:iam`) are completed with `*`, in iam-009
  too. Versus the oracle, the only misses left are policies with an upper-case or wildcard
  service segment, which the IAM documentation does not support.
- **lambda-002:** published versions' resource policies are read (the 10 most recent versions
  of each function and the versions its aliases route to; every version with `--deep`, now an
  option of `kosty lambda audit`, `security-audit` and `check-public` too).
- **Costs:** rds-005 knows RDS Custom for SQL Server; downsize targets that exist for i9g,
  i9ge, x9g / x9gd and db.x2m, and single-size u-families (u8inh ...); a few RDS prices
  aligned with the price list.
- **CLI / config:** profile names YAML reads as numbers (account ids) no longer crash;
  duplicate keys in kosty.yaml are warned (the earlier block was dropped silently);
  `exclude.tags` matches an empty tag value and numeric keys; `save_to: ~/reports` expands
  `~`; `--save-to ""` is a usage error (exit 2); loader errors name the file as the manifest
  does (`ec2/__init__.py`) and are reported as "plugin loader error(s)" (a findings list
  says so too); organization banner lines carry the `[profile]` label; the `--profiles`
  summary JSON lists `incomplete_profiles`.
- **Docs / tests / demo:** the demo's savings, amounts and main texts are the checks' own
  (ec2-004 and sagemaker-001 compute no saving; ec2-003, ebs-001, rds-001 amounts); the rds-005
  help text; the suite passes with `PYTHONWARNINGS=error` and an ASCII locale (files closed,
  explicit UTF-8), and does not depend on test order; behaviour-level tests pin the remaining
  fixes.

### Twenty-fifth audit
- **IAM permission model**, on a fourth harness (50,620 more cases: the own user named in
  every position, incomplete ARNs, conditional next to unconditional Denies): an empty
  service field (`arn:aws:`) matches no ARN (a Deny on it hid an administrator); a Deny
  pattern matching one's own user (`user/alice*`) removes the own-user grants
  (`${aws:userid}` is never the user name); `r*`, `u*` cover their IAM types. iam-009 ignores
  ARNs that match nothing and quotes the ARN as written.
- **cloudtrail-001:** a trail that records data events only does not count as coverage.
- **Costs:** lb-001 no longer calls a load balancer with unhealthy (still served: fail-open)
  targets idle; rds-003 / rds-004 price what they claim; u-6tb1 is not a single-size family.
- **CLI / config:** profile names and `exclude.tags` keys / values are kept as written in
  kosty.yaml (`012345670123:`, `no:`, `value: 1.50` were read as numbers / booleans);
  duplicate keys are warned once; `save_to: ~/…` works with `--profiles` (`~backup/` stays a
  folder), an empty `save_to` is refused; loader messages name the package path; the
  `--profiles` summary lists every incomplete profile (console, JSON and dashboard banner);
  per-service organization reports count the accounts scanned.
- **Ctrl-C:** the engine no longer waits on `concurrent.futures.wait()`, which an interrupt
  could leave holding the futures' locks (a rare hang after Ctrl-C or `docker stop`).

### Twenty-sixth audit
- **IAM permission model** (fifth harness, 60,020 more cases: 256,824 in all): a name with a
  leading wildcard (`*alice`, `*/alice`, `*-exec`) grants on every IAM type again (it granted
  nothing since the 23rd audit fixes).
- **cloudtrail-001:** CloudTrail.1 needs read AND write management events: ReadOnly /
  WriteOnly trails are not coverage; selector errors are recorded.
- **rds-015** only where RDS runs; **sqs-001 / apigateway** findings carry their ARN.
- **Costs:** lb-001 calls load balancers with stopped / draining targets idle again (only
  unhealthy targets are still served), a Gateway Load Balancer with unhealthy targets drops
  traffic, fixed responses are served; Oracle mounted replicas are not idle; instances of an
  Auto Scaling group, EKS node group or Beanstalk environment say to change the group; Cloud
  Map zones; every demo text follows its check.
- **Ctrl-C:** per-service scans run in a worker thread and the main thread only sleeps, so an
  interrupt can no longer land inside the engine's locks (the hang could still be produced at
  engine level); a Ctrl-C while the first one is handled, or during teardown, still exits 1.
- **CLI:** organization per-service and `ai` reports count the accounts actually scanned; a
  profile's empty `save_to` fails only where it is used; loader messages name the package path
  without a manifest too, and a plugin that fails half-way leaves no check behind; `=` / `<<`
  are valid tag values and names; tag rules with extra keys keep their text; the dashboard
  explains a `--profiles` summary file.

### Twenty-seventh audit
- **IAM permission model** (sixth harness, 47,170 more cases: 303,994 in all): no escalation
  missed; an administrator split over two statements (`NotAction iam:*` + `iam:*`) is ADMIN,
  and iam-008 flags such a user without MFA.
- **cloudtrail-001:** read and write may come from different selectors; a multi-region trail
  that misses read or write events is named. **rds-015:** DocumentDB / Neptune clusters are
  not RDS; the subscription must cover the RDS.20 categories.
- **Costs:** lb-001 leaves targets of unknown health alone and ignores authenticate actions
  before a fixed response; instances are named by their most specific manager (EKS node
  group, EKS Auto Mode, Karpenter, Beanstalk, EMR, Spot Fleet, EC2 Fleet before the Auto
  Scaling group), also for GPU instances and stopped instances (warm pools); rds-002 skips DR
  replicas; rds-003 says when a replica is Multi-AZ; sagemaker-001 names serverless endpoints
  with provisioned concurrency.
- **Ctrl-C / `docker stop`:** per-service and `ai` scans exit at once again (the scan's
  threads were joined for up to the AWS read timeout); `kosty.cli.main(restore_signals=True)`
  gives an embedding program its signal handlers back; a second SIGTERM during teardown prints
  no traceback.
- **CLI / config:** `kosty audit --profile p` refuses a profile's empty `save_to` (it wrote to
  the current directory); under `--profiles` a profile's empty `save_to` is ignored whatever the
  default block says; a plugin failing half-way puts back the check it overrode; merged
  (`<<:`) tag rules keep their text; `regions: [=]` is reported as a region error, not invalid
  YAML; the dashboard shows a `--profiles` summary file without empty findings cards.
- **Tests:** behaviour tests replace source searches for the ARNs, "managed by" notes and
  other lot 99–101 changes; no test leaks a signal handler into the next.

### Twenty-eighth audit
- **Ctrl-C / `docker stop` during `--organization` scans** stop at once (the loop's executor
  waited for the AWS call in flight; SIGTERM was not handled there); an interrupt cancels the
  scan's asyncio tasks instead of leaving "Task exception was never retrieved" tracebacks; a
  program embedding `kosty.cli.main(restore_signals=True)` gets SystemExit back, never an
  immediate exit.
- **IAM:** PowerUserAccess + IAMFullAccess, and the IAM half written on `arn:aws:iam::*:*`, are
  administrator (seventh harness: 21,504 split-administrator cases).
- **rds-015:** categories add up across subscriptions, per instance; subscriptions that cannot
  deliver do not count; the text says what is missing. **cloudtrail-001** reads each trail's
  selectors once and says when no single trail records both read and write events.
- **Costs:** the "managed by" advice fits each manager (NodePools for Karpenter / EKS Auto
  Mode, target capacity for fleets, instance groups for EMR; warm pools only for Auto Scaling
  groups); GPU instances keep the Capacity Reservation note; SageMaker provisioned concurrency
  is said to be billed while idle; rds-003 checks replicas of Multi-AZ DB clusters.
- **Config / loader:** a key overriding a merged one (`<<: *base`) is not a duplicate; tag rules
  that can never match are refused; a plugin failing half-way keeps the checks of modules it
  imported; a plugin calling `sys.exit()` at import is a load error, not the end of kosty.
- **Tests:** behaviour tests for rds-002 DR replicas, rds-015 categories, split administrators
  and the dashboard's `--profiles` view.

### Twenty-ninth audit
- **Ctrl-C / `docker stop` while the organization account list is read** stop at once (the
  listing is synchronous: cancelling the asyncio tasks did not stop it). Asyncio scans now run
  in a worker thread like the per-service scans, the main thread only waits; nothing is
  written after an interrupt; repeated signals while kosty is stopping no longer raise inside
  its shutdown (a third SIGTERM could leave the process waiting on AWS); an interrupt that a
  finalizer swallowed still stops the scan and never ends in exit 0. End-to-end tests run
  `kosty` against a hanging fake AWS.
- **IAM:** `iam:*` on some IAM resources (`*-admin`, `?ole/*`) no longer makes a split
  administrator; the split is read on the IAM writes (a union of partial grants, `NotAction`
  on IAM ARNs, exclusions such as `i*`); `?ole/*` names roles only; an IAM ARN with a region
  matches nothing.
- **rds-015:** subscriptions being deleted do not count; disabled or undeliverable ones are
  named; categories compared without case.
- **Costs:** no "cancel the reservation" advice for Capacity Blocks; EKS node groups have warm
  pools; fleet advice for `maintain` and one-time fleets; the controls that really change an
  EKS node group's or EMR instance group's type.
- **Loader / config:** a failing plugin's checks are removed whatever function they register
  (partials included), and a check it overrode is put back even when a module it imported
  registered it; keys brought by a YAML merge stay text; duplicates inside a merged mapping
  are warned.

### Thirtieth audit (full)
- **lambda-002** reads the policies of the 10 most recent published versions and of the
  versions aliases route to (every version with `--deep`, also on the `kosty lambda` commands):
  one GetPolicy per version made thousands of calls on accounts that publish a version on
  every deploy.
- **Reports:** an organization per-service scan with `--output all` and accounts not scanned
  wrote the number of failed accounts as `summary.total_accounts`; the `--profiles` summary's
  `total_savings` is rounded to cents.
- **RDS:** rds-001 / rds-002 report a Multi-AZ DB cluster (not Aurora) once, when every
  instance is idle / oversized, with the cluster's ARN and the sum of its instances' savings:
  its instances can only be rebooted, every change is made on the cluster (they were reported
  one by one, with actions AWS refuses); rds-006 judges an Aurora cluster the same whatever
  order its members are listed in.
- **IAM:** an administrator split as "every resource but IAM" (`Allow * NotResource
  arn:aws:iam::*:*`) plus `iam:*` is an administrator again (3.13.0 said so; iam-008 missed such
  a user without MFA), and so is one whose IAM half is written per resource type (`role/*`,
  `user/*`, ...); `iam-018 --deep` passes the path's `iam:PassedToService` to
  SimulatePrincipalPolicy and keeps a path denied only for want of a request value (MFA,
  source IP): it dropped real paths. A statement allowing nothing (`NotAction "*"`,
  `NotResource "*"`) is no longer read as half of an administrator. A new harness (54,000
  cases) misses no escalation path.
- **IAM Denies read more precisely:** a Deny with `NotResource` on roles (`role/*`, `r*`) denies
  the user / group / policy actions everywhere, and a name such as `*role*` covers every role:
  they were ignored, so administrators and escalation paths were over-reported (251 harness
  cases were wrongly ADMIN). No escalation path the AWS evaluation allows is lost.
- **Security checks:** lambda-002 reports a function S3 may invoke without
  `aws:SourceAccount` (a bucket ARN names no account: Security Hub Lambda.1); acm-001 reports
  an expired certificate still in use; rds-013 knows SQL Server (2016 left support on
  2026-07-14); bedrock-010 reports a training bucket shared through `Principal "*"` pinned by
  a condition to another account; public exposure keeps an API Gateway or a bucket whose
  settings cannot be read (they were dropped) and says "Auth unknown" instead of "Auth ✓" when
  the methods cannot be listed. Known limit: lb-002 / lb-004 / lb-005 read Application and
  Network Load Balancers, and since lot 121 Classic Load Balancers too: an HTTP listener (it
  cannot redirect, Security Hub ELB.3), an SSL policy accepting SSLv3 / TLS 1.0 / TLS 1.1, and
  access logs not enabled are reported for them (`elasticloadbalancing:Describe*` already
  covers the calls).
- **Core:** a check file listed in `plugins.sha256` but deleted is a loader error (exit 1; the
  scan said "No issues found"), and a command for a check that is not registered exits 1; a
  check calling `sys.exit()` fails alone instead of ending the scan; `profiles:` written as a
  list or a scalar is a configuration error, not a traceback; after Ctrl-C / SIGTERM the exit
  code is always 1 / 143 (under `python -m kosty` it could become 130); an organization whose
  listing fails no longer adds "No account to scan"; NaN / infinite thresholds and timeouts
  are refused.
- **`kosty ai`:** each service's issue count is printed after `exclude.arns` (the total was
  filtered, the per-service lines were not). **Docs:** the minimum IAM policy no longer grants
  `secretsmanager:Describe*`, `acm:Describe*` and `organizations:DescribeOrganization` (never
  called); S3 exposure protections, `.sha256` sidecars (none on S3) and the CSV columns are
  described as they are.
- **s3-010** reads boto3's `MFADelete` key: it read `MfaDelete` and reported every bucket, MFA
  delete enabled or not. **Tests:** 106 behaviour tests for code a mutation audit showed
  untested (report locations, group options, exclusions, 12 checks with no dedicated test, IAM
  trust Denies, throttling, WAF, shadow AI, SourceIp and port boundaries, assumed sessions).
- **RDS prices:** the storage-optimized families (`db.m5d`, `db.m6gd`, `db.m6id`, `db.r5d`,
  `db.r6gd`, `db.r6id`, `db.x2iedn` ...) are priced (they said "price unknown"), and a
  Multi-AZ DB cluster is priced as AWS bills it, one "Multi-AZ (readable standbys)"
  deployment (about 2.8x one instance), for rds-001 and rds-002.
- **IAM wildcards as IAM reads them:** `[` is a literal character (fnmatch read `[a-z]` as a
  class); `NotResource "**"`, `"?*"`, `"arn*"` cover every resource, so `Allow *` with them allows
  nothing (it was ADMIN); a `NotAction` made of wildcards only that excludes every real action
  (`"??*:*"`) is no half of an administrator, while `"*s*"` still is.
- **IAM service patterns:** an ARN whose service is a pattern with letters (`arn:aws:s3*`,
  completed `arn:aws:s3*:*:*:*`) names those services only: a Deny on it no longer hides every IAM
  path, and `Allow *` with it as `NotResource` stays an administrator. A Deny on accounts `99?`
  (no 12-digit account) no longer covers an AssumeRole grant on `99*`, nor `90*` one on `9?*`;
  `?am` on the own account is its IAM; a Deny on account-less ARNs (`arn:aws:*:*::*`) blocks
  PassRole+EC2 (every image) but not the IAM paths; role paths may hold `[`.
- **IAM wildcard services by region and account:** `arn:aws:*::*:*` (no region) names IAM and other
  region-less ARNs only, so a Deny or NotResource on it no longer hides PassRole+Lambda / EC2 /
  CloudFormation; `arn:aws:*:*:<your account>:*` names your account's resources only, so
  AssumeRole into other accounts stays reported. Your own user written with a wildcard account
  (`arn:aws:iam::1111*:user/${aws:username}`) is your user (PutUserPolicy); IAM types written
  with `?` (`r?le/b*`) are read; a Deny on an IAM ARN with a region matches nothing; a role is
  service-linked by its `/aws-service-role/` path, not by an `AWSServiceRole` name.
- **Denies are case-sensitive on resources:** a "Deny unless from my VPC endpoint" on
  `arn:aws:s3:::b/public/*` no longer hides a public Allow on `b/Public/*` (S3 object keys and
  SNS / SQS names are case-sensitive; actions are not), for s3-009, lambda-002, bedrock-010,
  apigateway-006 / 010 and `public-exposure`.
- **public-exposure:** internet-facing Classic Load Balancers are listed (HTTPS ✓ only with an
  HTTPS / SSL listener and no HTTP one); they were missing from the attack-surface map.
- **waf-001:** an unexpected error listing a CloudFront-scope ACL's Amplify apps makes the
  association unknown (not reported on a guess), as for the regional resource types.
- **rds-013:** SQL Server Developer Edition (`sqlserver-dev-ee`) and RDS Custom engines
  (`custom-sqlserver-*`, `custom-oracle-*`) are checked against the same support calendar.
- **bedrock-010:** condition keys are ANDed: `aws:PrincipalAccount` 999999999999 with an
  `aws:PrincipalArn` in your own account pins no one (it reported 999999999999).
- **Empty values:** `--profile ""`, `--config-file ""` and `--cross-account-role ""` (an unset
  shell variable) exit 2 "is empty", on the group, `audit` (`--profiles` too), `kosty ai` and
  every service command, as `--save-to ""` already did: `kosty --profile "$P" audit` with `P`
  unset audited the default profile, and `--config-file ""` read `./kosty.yaml`. In kosty.yaml,
  `role_arn: ""`, `aws_profile: ""`, `cross_account_role: ""`, `external_id: ""` and
  `mfa_serial: ""` are a configuration error like `save_to: ""` (a profile's empty `role_arn`
  scanned the ambient account); `null` still unsets a key.
- **Core:** a check raising `GeneratorExit`, `asyncio.CancelledError`, its own
  `KeyboardInterrupt` or another `BaseException` fails alone ("the check raised ..."), as
  `sys.exit()` since lot 116: the scan ended with a traceback and no report. A real Ctrl-C /
  SIGTERM still stops the scan at once (exit 1 / 143, no report).
- **`--profiles` totals:** a resource seen by several profiles (two profiles of one account, an
  organization profile and a member account's) is counted once in the summary's
  `total_issues` / `total_savings` (it was counted once per profile); the per-profile lines are
  unchanged and the console and `kosty_summary_*.json` (`totals_note`) say they may add up to
  more. Profiles of different accounts are still added.
- **ec2-001:** a Multi-Attach volume also attached to another instance is no saving of the
  stopped instance (it stays billed while the other one uses it): it is left out of the
  figure and named in the risk text and `shared_volumes`.
- **rds-002:** `db.c6gd` (Multi-AZ DB clusters) starts at medium: without the orderable list, a
  `db.c6gd.medium` cluster is no longer told to move to `db.c6gd.small` (which does not exist,
  with "price unknown"), and a `db.c6gd.large` one is no longer skipped as the smallest. A test
  checks every family of the RDS price tables against the smallest-size rule.
- **waf-001 under the minimum IAM policy:** `wafv2:ListResourcesForWebACL` also needs each
  resource type's own action, now in the documented policy (`appsync:`, `cognito-idp:` and
  `amplify:ListResourcesForWebACL`, `amplifygen3:ListResourcesForWebACL`, `apprunner:ListAssociatedServicesForWebAcl`,
  `ec2:DescribeVerifiedAccessInstanceWebAclAssociations`,
  `elasticloadbalancing:ListProxyWafAssociations`, `bedrock-agentcore:GatewayListResourcesForWebACL`):
  without them the check could never report. A permission (or unexpected) error on one resource
  type is recorded and leaves that ACL's association unknown; the other types are still checked.
- **`scripts/check_iam_policy.py`:** requires the actions an operation also needs in other
  services (`DEPENDENT_ACTIONS`), checks API Gateway request paths against the policy's
  `apigateway:GET` resources (`get_usage_plans` on `/usageplans` passed), and sees clients bound
  by `c: T = session.client(...)`, `session.client(service_name=...)` and `with ... as c`.
- **Tests:** every documented `kosty.yaml` block (README, docs, `kosty.yaml.example`) loads with
  no "unknown key" warning, which guards the config key allow-lists.
- **lb-002:** an HTTP listener whose default action redirects to HTTPS but whose rule forwards
  (`/api/*` → target group) serves content in clear and is reported (Security Hub ELB.1), as
  `public-exposure` already rated it.
- **Deny coverage with `?`:** a "Deny unless from my VPC endpoint" on `b/data?*` no longer hides a
  public Allow on `b/data*` (`?` needs one character: `b/data` itself stays public), for resources
  and actions.
- **iam-018 `--deep`:** a path the simulation denies only implicitly is kept (the simulation runs
  on resource `*`, which an Allow scoped to `role/*` does not match as written); an explicit Deny
  still drops it.
- **bedrock-004:** `bedrock:InvokeAgent`, `InvokeInlineAgent` and `RetrieveAndGenerate` count as
  AI use.
- **rds-001 / rds-002:** the readers of an Aurora global database's secondary cluster
  (`DescribeGlobalClusters` member with `IsWriter` false) and of an Aurora replica cluster
  (`ReplicationSourceIdentifier`) are skipped as disaster recovery, like a cross-region read
  replica: they serve no connection by design and were reported idle ("its whole cost is the
  saving") or oversized. The global database's primary cluster is still judged; an error
  reading the clusters is recorded and skips nothing. Covered by `rds:Describe*`.
- **lb-003:** an ALB also needs low `ProcessedBytes` (under 1 GB in the window, the NLB rule)
  and low `ActiveConnectionCount` (its Sum under the minutes of the window: the metric counts
  client and target sides, so about half a client connection open on average) to be underutilized: a WebSocket or gRPC-streaming ALB with a few
  long-lived connections is one request per connection and was reported. A metric CloudWatch
  could not answer leaves the ALB unknown, as for the NLB.
- **`--profiles` totals:** a finding with neither resource id nor ARN is its profile's own in
  `total_issues` and `total_savings` alike (it was keyed by the address of a temporary object:
  two such findings could share a key and their savings be counted once, while two profiles of
  one account counted one issue and both savings).
- **Docs:** the upgrade notes above name every IAM action the 3.13.0 policy did not grant
  (the 8 waf-001 actions were missing), and DOCUMENTATION.md no longer says a role built from
  an older policy keeps working; acm-001's description (`kosty acm check-expiring --help`,
  SERVICES.md) says it also reports expired certificates still in use; the `--profiles`
  output tree shows the `.sha256` file written next to each report. **Tests:** outside a git
  checkout (an sdist), the packaging test no longer copies its build folder into itself when
  `pytest --basetemp` is inside the tree (it filled the disk).
- **Exit code 5 when AWS answered nothing:** a per-service command (`kosty ec2 audit`,
  `kosty iam audit`, `kosty ai audit`, `kosty ec2 check-ssh-open` ...) with every endpoint failing
  (500 InternalFailure) or throttling exited 0 (a refused connection already gave 5): each check contained its listing error
  ("check continued"), so nothing was scanned and the scan passed as "no issue found". When no
  call of a scan got an answer from AWS (each check found nothing, recorded such an error and
  got no other HTTP answer, STS aside), those checks failed: exit 5, as documented. A partial
  outage (one check answered, one throttled bucket of a listing, Bedrock in a region without
  a Bedrock endpoint) keeps exit 0 and the warnings. A 502 / 503 / 504 with an HTML body (a
  proxy: botocore's error code is the HTTP status) counts as "AWS could not answer" too. Judged per account with
  `--organization`, per profile with `--profiles`, Bedrock and SageMaker together for
  `kosty ai audit`; `kosty audit` follows the same rule (it gave 5 only through the
  public-exposure check's own "nothing readable" rule: 0 with `exclude.services:
  [public_exposure]`).
- **`kosty --help` on a narrow stdout:** with a stdout that is not UTF-8 (Windows
  `kosty --help > help.txt`, `PYTHONIOENCODING=cp1252`), `kosty --help` died with a
  `UnicodeEncodeError` traceback (exit 1): the emoji-tolerant output was set up in the group
  callback, after click printed the help. It is set up first in `main()` (`kosty`,
  `python -m kosty`, `python -m kosty.cli`), for every group's `--help` too.
- **kosty.yaml `regions: "us-east-1,eu-west-1"`:** a comma-separated string is read as
  `--regions` reads it (the run already split it, the validation refused it as
  "Invalid region: us-east-1,eu-west-1"); `regions: ""` is the "regions is empty" error of
  `regions: []`.
- **s3-009 and access points:** a bucket whose policy delegates access control to its access
  points (`s3:DataAccessPointAccount`, the S3 guide's pattern) is not public by itself, but an
  Internet-origin access point whose own policy S3 calls public (`GetAccessPointPolicyStatus`)
  is now reported on the bucket (Block Public Access of the account, bucket or access point
  respected); it was never read.
- **StringLike on aws:PrincipalArn:** `StringLike aws:PrincipalArn "arn:*:iam::111122223333:role/*"`
  pins no account (with StringLike a `*` crosses `:`, and an IAM path may hold `:`); `ArnLike`
  still does. (Corrected by lot 175: other ARN keys pin with such a value only for S3 access
  points, SNS topics and SQS queues, whose names hold no `:`; a CloudWatch alarm name may.)
- **bedrock-004:** `bedrock:InvokeFlow`, `CreateModelInvocationJob`,
  `sagemaker:InvokeEndpointAsync`, `InvokeEndpointWithResponseStream` and
  `bedrock-agentcore:InvokeAgentRuntime` / `InvokeAgentRuntimeForUser` count as AI use; **iam-018:** `iam:PassedToService`
  with a China-partition principal (`ec2.amazonaws.com.cn`) matches its service.
- **ec2-002:** an instance was idle from its CPU alone: a NAT, proxy, VPN or bastion instance
  moving gigabytes a day at 1-2% CPU was HIGH "its whole cost is saved if stopped or
  terminated". A low-CPU instance also needs `NetworkIn` + `NetworkOut` of 5 MB a day or less
  over the window (Trusted Advisor's "Low utilization Amazon EC2 instances" limit), read in one
  batched `GetMetricData` call for the low-CPU instances only; a network metric CloudWatch
  could not answer leaves the instance unreported (error recorded). The finding's details
  carry `network_bytes_per_day`.
- **lb-003:** an NLB in front of a database pool or MQTT clients (few new flows, little data,
  flows open all week) was underutilized. A quiet NLB is in use when at least one flow was open
  (`ActiveFlowCount`, a gauge: its daily Maximum, whatever the number of nodes) on at least half
  of the days of the window, as the ALB's `ActiveConnectionCount` rule. Read only for the NLBs the counters call quiet; unknown, the NLB
  is not reported.
- **ebs-007:** "Oversized — consider smaller volume or downgrade type" could not be followed:
  an EBS volume only grows and a snapshot restores at its size or larger. The text says to
  check the data is still needed and to copy it to a new, smaller volume; sc1 / st1 (HDD) only
  for a volume of 125 GiB or more that is not a boot volume; a volume of a stopped instance is
  ec2-001's.
- **ec2-003:** `a1.metal` (= `a1.4xlarge`) was told to "downsize to a smaller type (price
  unknown)": it is told `a1.2xlarge` (A1 prices are still unknown).
- **cloudwatch-003:** SageMaker's endpoint and job instance metrics (`/aws/sagemaker/Endpoints`,
  `/aws/sagemaker/TrainingJobs` ...) are published by SageMaker, not by the account: they are
  no longer reported as custom metrics to stop publishing (nor any other `/aws/...` namespace,
  as `AWS/...` already was). `CWAgent`, `ContainerInsights`,
  `CloudWatchSynthetics` (billed per metric) still are.
- **sagemaker-003:** a training job on a SageMaker training plan (`ResourceConfig.TrainingPlanArn`:
  Reserved Capacity paid upfront, which cannot be cancelled) is no longer told to use Spot.
- **What "AWS answered" means:** a 5xx whose error code is the service's own
  (`InternalServerException` for Bedrock and SageMaker, `ServiceException` for Lambda,
  `InternalServerError` for DynamoDB, `ServiceFailure` for IAM ...) counted as an answer, so a
  scan every endpoint answered that way exited 0 with nothing scanned; failing a check outright,
  it gave 1. Any 5xx and any 429 are now "AWS could not answer" (the recorded message ends
  with `(HTTP 500)` when its code does not say it), and so is a TLS failure (`SSLError`: a
  TLS-inspecting proxy, a certificate mismatch; STS failing the handshake exited 1), every
  throttling code botocore retries (`EC2ThrottledException`,
  `ProvisionedThroughputExceededException`, `ThrottledException` ...) and a proxy's error page
  instead of AWS (an HTML 403 / 404 / 407 without AWS request id or error code, `(HTTP 403, not
  an AWS answer)`, or a page botocore cannot parse, `ResponseParserError`: a Squid error page, an
  empty 407, on EC2, IAM, STS and the other query-protocol services): a scan that got nothing else exits 5. A check that called no AWS API (bedrock-007
  outside the first region) no longer counts as answered either. **Public exposure:** one
  region down failed the whole `aws-exposure-001` check (its own "every section unreachable"
  rule), so `kosty audit` and `kosty public-exposure` exited 5 on a partial outage; its sections'
  errors are now contained like any other check's: one region down exits 0 with warnings,
  nothing answered still exits 5.
- **ec2-003 / rds-002 / ec2-013 on burstable instances:** a T2 / T3 / T3a / T4g / T8i / T9g (and
  `db.t2` / `db.t3` / `db.t4g`) instance under 20% CPU was told to move to the next smaller
  size whatever that size's CPU baseline: a `t3.small` at 15% to a `t3.micro` (baseline 10%),
  which then bills surplus credits in Unlimited mode (EC2 $0.05 per vCPU-hour for T2 / T3,
  $0.04 for T4g; RDS, always Unlimited, $0.075) or is throttled to its baseline in Standard
  mode. A burstable instance is oversized only when its average CPU x its vCPUs / the
  smaller size's vCPUs stays at or under the smaller size's baseline (the EC2 credit table:
  t3.medium 20%, t3.large 30%, t3.xlarge 40% ...): a `t3.large` at 15%
  still moves to `t3.medium`, a `t3.xlarge` (4 vCPU) only at or under 15% to `t3.large` (2 vCPU at
  30%). The next smaller size is still the only target (never two sizes down).
- **iam-012 reads web identity trust:** a role trusting an OIDC provider (`Principal.Federated`)
  was never read: a GitHub Actions role with `sub` `repo:*` (IAM accepts it: not solely a
  wildcard), a GitLab role pinned on `aud` only (the job chooses its token's `aud`), a Cognito
  identity-pool role conditioned on `amr` only could be assumed by any repository, any project,
  any identity pool of the account. iam-012 reports a web identity statement unless a positive
  string condition (`StringEquals`, `StringLike`, `ForAnyValue:`; not `...IfExists`, not
  `ForAllValues:`) pins a claim saying whose token it is (IAM User Guide, "Available keys for
  AWS OIDC federation" and "Identity-provider controls for shared OIDC providers"): `sub` for
  the shared CI issuers (GitHub also `job_workflow_ref`, `repository`, `repository_id`,
  `repository_owner_id`, `enterprise_id`; GitLab.com also `namespace_id`, `project_id`; IBM
  Turbonomic's issuers), `aud` for Cognito (the identity pool), Pulumi and Vercel (or a `sub`
  naming the organization / team), `sts:RoleSessionName` = `MicrosoftSentinel_<workspace id>`
  for Microsoft Sentinel, `app_id` for Facebook and Login with Amazon, `aud` / `oaud` for
  Google. With `StringLike` the text before the first wildcard must name the owner
  (`repo:my-org/*` pins, `repo:*` and `repo:my-org*` do not); an id takes no wildcard. A GitHub
  subject must name the owner or repository (`repo:`, `repository_owner:`, `repository_id:` ...;
  a whole value may name it after another claim, `environment:prod:repository_owner:octo-org`):
  `environment:production` or `ref:refs/heads/main` (a customized subject any organization can
  produce) pins nothing. CRITICAL for a shared issuer; HIGH for a GitHub Enterprise Cloud issuer
  of its own (every repository of the enterprise; `enterprise_id` pins nothing there), an EKS
  cluster's issuer (`sub` must name a namespace: `system:serviceaccount:*` is every pod), a
  CircleCI organization's (`sub` with the project, or `oidc.circleci.com/project-id`) and
  Cognito (without `aud`, STS refuses another account's identity pool, but takes every pool of
  the account, guests included). Only statements whose actions include
  `sts:AssumeRoleWithWebIdentity` (a `NotAction` that does not exclude it) are read. SAML
  providers and unknown (private) OIDC issuers are not rated: they are the account's own
  identity provider, which IAM's guide pins with `aud`, and the provider's client id list
  already enforces it. No new IAM action (ListRoles). **Public exposure, EKS:**
  `publicAccessCidrs` covering the internet together (`0.0.0.0/1` + `128.0.0.0/1`, `::/1` +
  `8000::/1`) was "Public CIDR restricted ✓"; it is open, as security groups already read it.
  **Public address on another interface:** `PublicIpAddress` is the address of eth0's primary
  private IP only: an Elastic IP on eth1 or on a secondary private IP was missed by public
  exposure and ec2-008 (and by ec2-005 / 006 / 007 on a secondary private IP). Every interface
  and private IP association is read, and each public interface is judged by its own security
  groups (`Groups`), not the instance's: public exposure, ec2-005 to 008, and eip-003 (the
  groups of the interface the Elastic IP is on).
- **A proxy's HTTP 200 page:** a TLS-inspecting proxy (Zscaler, Netskope ...) answering every
  AWS call with its block or "caution" page and HTTP 200 made botocore read an empty answer
  (JSON services, and XML ones when the page is well-formed): the scan exited 0, often
  "✅ No issues found", with nothing scanned. An HTML page (`text/html`,
  `application/xhtml+xml`) answered with a 2xx and without AWS request id (no
  `x-amzn-RequestId` / `x-amz-request-id` header, no `<RequestId>` element: every AWS answer
  has one, and no AWS API kosty calls answers HTML) is now refused as an unparsable body
  (`ResponseParserError`): AWS could not answer, exit 5 when AWS answered nothing else. The
  refusal is registered on every session kosty builds, so every client inherits it: STS (the
  account id, a role of kosty.yaml or `~/.aws/config`), the SSO client of an SSO profile,
  Organizations (listing the accounts) and the S3 client saving the report (and a web identity
  role's STS client). They failed with
  `KeyError: 'GetCallerIdentityResult'` / `'AssumeRoleResult'` / `'roleCredentials'` /
  `'Accounts'` (exit 1, or 3 for a role or SSO profile), and an upload a proxy answered was
  "saved" (it is now refused when the save location is checked, before the scan, exit 1); STS
  still does not count as "AWS answered".
- **Mistyped S3 URL in `save_to`:** `--save-to S3://bkt/` or `s3:/bkt/` (or `save_to:` in
  kosty.yaml) wrote the report to a local `./S3:/bkt/` directory and said "saved", nothing
  reached S3. A value starting with `s3:` (any case) but not exactly `s3://` is refused:
  `--save-to` exits 2, `save_to:` in kosty.yaml is a configuration error (exit 1).
- **Exit codes (docstring):** `exit_code_for_errors` gave "a disabled region" as an example of
  exit 1; a region not enabled answers `AuthFailure` / `InvalidClientTokenId`, a permission
  error (4).
- **Report upload answered by a proxy's page:** when the save location check got through (a
  4-byte test object) but a proxy answered the report upload itself with a well-formed HTML
  page (a DLP proxy blocking by size or content; an ill-formed page was already a 500 error,
  "not saved"), kosty stopped with a Python traceback, exit 1: the page's
  `ResponseParserError` was not among the errors a report write expects. The JSON / CSV
  is now "not saved" with the reason, the CSV is still tried, and the exit code is the scan's
  (3 / 4 / 5) or 1 for the failed save.
- **S3 URL with spaces around it:** `--save-to " s3://bkt/"` (a stray space, or a quoted YAML
  value) passed the mistyped-URL check and wrote the report to a local `./ s3:/bkt/`
  directory (`"s3://bkt/ "` uploaded it under a `" /"` key prefix; a zero-width space or a
  BOM before `s3:` acted as the leading space). A value that is an `s3:` URL once trimmed must have no spaces around it:
  `--save-to` exits 2, `save_to:` in kosty.yaml is a configuration error (exit 1).
- **`exclude.arns` on the DB instances of a Multi-AZ DB cluster:** since a Multi-AZ DB cluster
  (not Aurora) became one rds-001 / rds-002 finding with the cluster's ARN, the documented
  patterns of its DB instances (`arn:aws:rds:us-east-1:*:db:*`, "All RDS databases in
  us-east-1"; `arn:aws:rds:*:*:db:prod-*`) no longer matched it: the cluster and its saving
  were reported although each instance was excluded (3.13.0 reported, and excluded, each
  instance). A member whose ARN matches `exclude.arns` is now skipped as a member excluded by
  tags is, so its cluster, which is deleted or resized only as a whole, is not reported; a
  pattern of the cluster ARN (`...:cluster:orders`) still drops it. rds-006, which has long
  reported an Aurora or Multi-AZ DB cluster under its cluster ARN, skips a member matching
  `exclude.arns` as it skips one excluded by tags: a cluster whose members all match
  (`...:db:*`) is not reported.
- **route53-001 hosted zone price tiers:** every empty hosted zone was $0.50/mo. Route 53
  bills $0.50 per hosted zone a month for the first 25 hosted zones and $0.10 for the others:
  30 empty zones of an account with 100 were $15.00/mo for at most $3.00. Each empty zone is
  now priced at what deleting it alone saves: $0.10 when the account has more than 25 hosted
  zones ("at least": deleting several can take the account below 25, those zones save $0.50),
  else $0.50 ("at most": consolidated billing, AWS Organizations, counts the tier over every
  account's zones, so the saving may be $0.10), whatever the listing order. The risk text also
  gives the tiers and the account's zone count.
- **bedrock-011 / bedrock-012 queries that do not complete:** a CloudWatch Logs Insights query
  that ended Failed, Cancelled or Timeout, or was still running after 30 s, gave no finding
  and no message, like a clean result. It is now recorded as an error of the check
  ("results may be incomplete" warning, exit code unchanged); a completed query without rows
  (nothing logged) stays a clean result.
- **sagemaker-008 multi-model endpoints:** a GPU multi-model endpoint (a model whose container
  `Mode` is `MultiModel`), whose models already share the GPU instances, was told to use
  Inference Components. Each GPU variant's model is now read (`DescribeModel`, covered by
  `sagemaker:Describe*`; only for an endpoint without Inference Components, once per model)
  and an endpoint whose GPU variants are all multi-model is skipped; a model that cannot be
  read is recorded and the endpoint flagged as before. The risk text "Up to 80% savings" had
  no source: it now cites AWS (inference components reduce deployment costs by 50% on
  average, AWS News Blog, 2023-11-29).
- **Organization "TOP COST SAVINGS":** the lines did not name the account: two accounts both
  showed "EC2 audit: $X/mo". With several accounts in the report, each line starts with its
  account id.
- **Public exposure and bedrock-010 read access points:** a bucket whose policy delegates
  access control to its access points (`s3:DataAccessPointAccount` = the account, the S3 guide's
  pattern) is not public by itself, and public exposure and bedrock-010 stopped there: the bucket
  was dropped, while s3-009 reported its Internet-origin access point whose own policy S3 calls
  public. Both now read the access points with s3-009's helpers and rules (Block Public Access
  of the account, the bucket and the access point; `NetworkOrigin` VPC skipped): public exposure
  lists the bucket with "Access point(s) with a public policy: <names> ✗", bedrock-010 reports
  "Training data bucket: access point(s) with a public policy: <names>" (its one finding for the
  bucket). An access point list or policy status that cannot be read is no evidence of exposure:
  the error is recorded (the scan says it is incomplete) and the bucket is not reported for it,
  as for an unreadable bucket policy; a bucket reported for a public access point also lists the
  unreadable ones ("Access point(s) <name> unknown"). bedrock-010 still reports a delegating
  bucket's grant to another account when its access points cannot be read. The IAM actions are
  s3-009's (`s3:ListAccessPoints`, `s3:GetAccessPointPolicyStatus`, `s3:GetAccessPoint`).
- **The internet through several rules or groups:** `0.0.0.0/1` + `128.0.0.0/1` (`::/1` +
  `8000::/1`) was read as the internet only inside one rule: port 22 opened to `0.0.0.0/1` by
  one rule and to `128.0.0.0/1` by another rule, or by another security group of the same
  interface, was missed by sg-001 / 002 / 004, ec2-005 / 006 / 007, eip-003 and public
  exposure. A group allows the union of its rules and an interface the union of its groups'
  rules: coverage is now computed per port and protocol over every rule of a group (sg-001 /
  002 / 004, which then say "(several rules together)"; public exposure's per-group ratings) and
  over every group of the public interface (ec2-005 / 006 / 007, eip-003, public exposure EC2;
  public exposure still rates the groups of a database or cluster one by one), once per set of
  groups in a scan (instances sharing groups are not recomputed).
  Halves on different ports, on different interfaces, of different protocols (TCP / UDP) or of
  different address families open nothing; a rule's port range counts only where it overlaps.
- **iam-012 reads a "Deny unless" on the subject:** a GitHub Actions role allowed on `aud`
  only, with a Deny of the same provider (or `Principal "*"`) refusing
  `sts:AssumeRoleWithWebIdentity` unless `sub` matches (`StringNotLike sub repo:octo-org/*`)
  lets only that organization in, but was reported CRITICAL (since the fix reading web identity
  trust, above; 3.13.0 read no `Federated` principal): Deny statements were not read.
  A Deny whose whole condition is one `StringNotEquals` / `StringNotEqualsIgnoreCase` /
  `StringNotLike` (`...IfExists` too: it also refuses a token without the claim) on one claim,
  with values that would pin the role in an Allow, now pins it. A Deny with a second key or
  operator (ANDed: it no longer refuses every other token), a `ForAnyValue:` / `ForAllValues:`
  operator or an `{"AWS": "*"}` principal is not read (the role stays reported); on the Allow,
  `...IfExists` and `ForAllValues:` still pin nothing.
- **rds-004 on a Multi-AZ DB cluster:** a DB instance of a Multi-AZ DB cluster (not Aurora)
  reported with `MultiAZ` and a non-production name was reported "Multi-AZ on
  non-production", with the saving of one instance. It is skipped: rds-001 / rds-002 judge the
  cluster as a whole (lot 120; it was in no note).
- **iam-012 reads a "Deny unless" for AWS principals:** a role allowed to `{"AWS": "*"}`
  with a Deny of every principal refusing `sts:AssumeRole` unless `aws:PrincipalOrgID` is the
  organization lets only that organization in (an explicit Deny overrides the Allow), but was
  reported CRITICAL; a role trusting another account with a Deny of that account (or of every
  principal) unless `sts:ExternalId` is a literal requires the ExternalId, but was reported
  HIGH "Cross-account role without ExternalId". Only the Allow's own condition was read for AWS
  principals: the 3.11.0 notes said `public_statements()` honoured "Deny unless" statements
  for iam-012, iam-012 never called it. A Deny covering `sts:AssumeRole` (an `Action` pattern,
  in any case, or a `NotAction` leaving it out), whose principal covers the trusted one (`"*"`,
  `{"AWS": "*"}`, the same account as its id or root ARN, the same ARN; for `Principal "*"`
  a Deny on `{"AWS": "*"}` is judged both ways since a later 3.13.1 fix, the worst kept) and
  whose whole
  condition is negated operators (`StringNotEquals`, `StringNotEqualsIgnoreCase`,
  `StringNotLike`, `ArnNotEquals`, `ArnNotLike`, `NotIpAddress`, `...IfExists` too) now counts
  as the same pins on the Allow, with the Allow-side rules (an organization, an ExternalId, a
  wildcard pinning nothing; an `aws:SourceIp` range narrower than /8 pins, S3's "not public"
  rule, kept deliberately). The keys of a Deny are ANDed, so a caller gets past it by meeting
  any one of them: each is judged as an Allow condition and the worst way in is reported:
  another account without an ExternalId or organization pin is HIGH, an organization pin gives
  no finding, a way in that pins no caller (a principal tag) is CRITICAL. A Deny on an account
  (its id or root ARN) covers every principal of it, so a trusted role of that account needs
  the ExternalId; a Deny on one role does not cover its account. A Deny with a `Bool`, `Null`,
  positive or `ForAnyValue:` / `ForAllValues:` operator, without `Action` / `NotAction`, or
  Denies combining into more than 64 ways in, are not read (the role stays reported).
  Two Allow-side rules, now read through Denies too, missed a reachable account: a policy
  variable (`sts:ExternalId` = `${aws:PrincipalAccount}`, replaced by the caller's own value)
  counted as a literal ExternalId: it is now HIGH. `aws:userid` naming an account's root user
  (its account id) or federated users (`<account>:<name>`, `<account>:*`) lets nobody in:
  AssumeRole is called with "IAM user or IAM role" credentials (IAM User Guide, "Compare AWS
  STS credentials") and GetFederationToken credentials "cannot call any AWS STS operations
  except GetCallerIdentity ..." (STS API Reference), so such a way in gives no finding (a
  first version of this change reported it HIGH; 3.13.0 reported every `Principal "*"` pinned by
  `aws:userid` CRITICAL).
  A unique id (`AIDA...`, `AROA...:*`) of the account's own role or user pins one principal
  (no finding); another account's is HIGH (lot 149, below).
- **ec2-008 counts only web ports open to a public source:** an instance was "web", and not
  reported, when any rule of its public interface's groups covered 80 / 443 / 8080 / 8443,
  whatever the source: SSH open to the internet plus 443 from `10.0.0.0/8`, from another
  security group or from `::/0` on an IPv4-only interface was quiet, though its public IPv4
  serves no web traffic. A TCP web port now counts when a rule of a public interface's groups
  opens it to a public IPv4 source: the internet, a CDN's ranges (a Cloudflare origin,
  CloudFront written as CIDRs) or a partner's address; or to a prefix list (its entries are
  not read: the CloudFront origin-facing list on 443 is how an origin serves CloudFront). Not
  public: the IANA special-purpose ranges no internet client comes from (RFC 1918,
  carrier-grade NAT `100.64.0.0/10`, loopback, link-local, the TEST-NETs, benchmarking,
  multicast and reserved), listed explicitly. An all-ports rule is still no web evidence; a
  web port open on IPv6 only does not need the public IPv4 (reported). More findings.
- **Many overlapping rules are fast:** the coverage of the internet by several rules
  together (lot 144; sg-002, public exposure) re-collapsed every covering CIDR for each port interval: a
  thousand rules of overlapping port ranges (an interface's maximum) took about 6 s per
  interface. A sweep over the port bounds now updates the coverage as rules start and end
  (well under a second); the results are those of the previous computation (compared on
  random rules).
- **Minimum boto3 / botocore 1.43.1:** botocore drops a response member its model does not
  have, and botocore 1.41.2 (the minimum) had no SageMaker `ProductionVariant.InstancePools`:
  on the minimum versions sagemaker-008 missed a GPU endpoint whose variant uses instance
  pools and sagemaker-001 could not price it (their tests skipped there). The minimum is
  1.43.1 (pyproject, requirements.txt, the CI minimum-versions job), the first botocore with
  the field; the tests no longer skip.
- **Invisible characters around an S3 URL:** only spaces, a zero-width space and a BOM were
  trimmed: a word joiner (U+2060), a zero-width joiner / non-joiner, a soft hyphen, a
  variation selector or a Hangul filler before `s3:` (or after the URL) still wrote the report
  to a local directory, exit 0. Every Unicode format, space or control character and every
  default-ignorable code point around the value counts now (at the end, a variation selector
  or a flag's tag characters belong to the emoji before them: `s3://bkt/❤️` stays valid).
- **Per-service and `kosty ai` commands check the report settings first:** a profile's
  mistyped or empty `save_to` was checked after the credentials in `kosty sqs audit --profile p`
  (credentials resolved first, an MFA code asked first; exit 3 when they failed), before them in
  `kosty audit --profile p` (exit 1). The output / save_to config errors now exit 1 before the
  credentials in every command.
- **"TOP COST SAVINGS" counted security findings:** a service's findings are grouped on one
  line, and the line's count included its security findings: 1 EC2 cost finding of $60.74
  and 24 EC2 security findings printed "1. EC2 audit: $60.74/mo (25 issues)". The savings
  ranking now counts the line's cost findings ("(1 issues)"); the per-account lines, the
  totals and the JSON / CSV reports still count every finding.
- **cloudwatch-003 custom metric price tiers:** every unused custom metric was $0.30/mo.
  CloudWatch bills custom and detailed monitoring metrics $0.30 a month for the first 10,000
  metrics of a region, $0.10 for the next 240,000, $0.05 for the next 750,000 and $0.02 beyond
  (AWS price list: tiers per region, `CW:MetricMonitorUsage`). Each unused metric is now priced
  from the count of the region's custom metrics (those an alarm uses too) at what deleting it
  alone saves: "at most" (detailed monitoring metrics and, with consolidated billing, the other
  accounts of an AWS Organization count in the region's tiers too), "at least" at $0.02. The
  Free Tier's 10 metrics (`Global-CW:MetricMonitorUsage`) are not taken off: AWS applies them
  once to all the regions of an account and, in an AWS Organization, "to the total usage across
  all accounts" (AWS Billing guide, "AWS Free Tier for AWS Organizations"), so one region of one
  account cannot tell whether its metrics are the free ones; the risk text says deleting the
  metrics the Free Tier covers saves nothing. (Taking 10 free metrics off each region of each
  account, as a first version of this change did, priced 20 member accounts of 10 unused
  metrics at $0.00 for $57.00 billed, and a listing cut short got a share of free metrics it
  did not count.) The risk text gives the tiers and the count, "at least N" when the listing
  was not read to the end (`max_metrics` findings reached with more pages, or a listing error).
  After `max_metrics` findings the rest of the page is still counted; no further page is read.
- **Dashboard demo texts of computed risks:** the demo check that compares each demo text with
  its check's own text found no text for a risk built in a variable, a helper, a module dict or
  a parameter (cloudwatch-003, ebs-007, ec2-003 / 005 / 007, iam-009, rds-001, sagemaker-001)
  and compared nothing. It now follows those to their texts and fails when a check with demo
  findings yields none. Five demo risks were not their check's (cloudwatch-003's old $0.30
  text, ec2-005, ec2-007, ebs-007, iam-009): the demo now shows the checks' texts.
- **iam-012 tells another account's unique ids:** `{"AWS": "*"}` pinned, on the Allow or
  through a "Deny unless", to `aws:userid` = `AROA<id>:*` (a role's sessions) or `AIDA<id>`
  (a user) gave no finding (since an earlier fix of this version; 3.13.0 reported it CRITICAL):
  a unique id does not say its account. Yet when it is a role of
  another account, that role assumes without ExternalId, the deputy `Principal
  arn:aws:iam::<other>:role/R` is reported HIGH for. iam-012 now lists every role before
  judging any (their `RoleId`s, from the ListRoles pages it already reads) and, only when a
  trust policy names a user id, the account's users once (`iam:ListUsers`, already in the
  documented policy for iam-001 / iam-008 ...). An id that is none of them is another
  account's (or a deleted principal's): HIGH without ExternalId or organization pin, as for a
  named role of another account. An own id still gives no finding. When ListRoles or
  ListUsers cannot be read whole, the error is recorded and those ids stay unknown (no
  finding for them, as before); the roles read are still judged. Other unique ids (an
  instance profile's `AIPA...`) are not read.
- **Demo texts follow iam-009:** the test comparing the dashboard demo texts with the checks'
  accepted any iam-009 issue (the template of its `f"{label} {predicate}"` matched any text
  with a space): the demo said "Customer-managed policy grants Action:* on Resource:*" and
  "God-mode permissions — violates least privilege", which iam-009 never writes. The test now
  reads iam-009's real forms (its labels, predicates and risks) and the demo says
  "Managed policy 'demo-admin-policy' uses Action:*", "Privilege escalation risk"
  (`scripts/generate_demo_dashboard.py` too: a test now checks that the generator reproduces
  both committed demo files with the same content).
- **Variation selectors and tags at the end of an S3 URL:** a variation selector or tag
  characters ending the value were kept whenever the character before them was visible:
  `s3://bkt/reports` or `s3://bkt/` followed by U+FE0F, `s3://bkt/r` followed by tag characters
  were accepted as save_to and the report was uploaded under an invisible key
  (`PUT /bkt/reports%EF%B8%8F/...`). They are part of the key now only after the character they
  belong to: U+FE0E / U+FE0F after an emoji (Unicode Extended_Pictographic, a table, as Python
  3.10 knows Unicode 13 only: `s3://bkt/❤️`, a ZWJ sequence ending in U+FE0F; a keycap `1️⃣` ends
  with U+20E3), tag digits and lowercase tag letters closed by U+E007F after the black flag (the
  flag of Scotland; a flag names a CLDR subdivision, UTS #51: other tags display nothing),
  an ideographic variation selector or U+FE00–FE02 after a CJK unified ideograph, a Mongolian
  free variation selector (U+180B–180D, U+180F) after a Mongolian letter (`s3://bkt/ᠠ᠋` was
  refused, exit 2; it is valid now). Anything else at the end is an invisible character around
  the URL: `--save-to` exits 2, `save_to:` in kosty.yaml 1 (the other standardized variation
  sequences, U+FE00 after a math symbol, a curly quote, a Myanmar letter or a hieroglyph, or
  `0` + U+FE00, are refused too at the end of an S3 URL). The path-segment rule below, and
  later fixes of this version, also keep a ZWJ / ZWNJ after a virama and a ZWJ after an Arabic
  letter that joins at the end of an S3 URL.
- **A save_to of invisible characters only is empty:** the emptiness test used `str.strip()`,
  which keeps the zero-width characters: `--save-to $'\u200b'` wrote the report to a
  `./<U+200B>/` directory and said "saved". A value of invisible characters only (U+2800, the
  braille blank, counts as one: it is drawn as an empty cell) is now empty
  wherever an empty one is refused: `--save-to` exits 2, `save_to:` in kosty.yaml exits 1 (a
  profile's where it is used; `--profiles` ignores a profile's save_to, as an empty one).
- **`--profiles` and a profile's `output:`:** "profile 'b': output ignored by --profiles" was
  followed by "[b] 'output' must be one of console, json, csv, all (got 'xml')": the profile
  failed, was not scanned, and the run exited 1. As its save_to, a profile's ignored `output`
  is no longer validated by `--profiles` (the default block's, which it uses, still is);
  `kosty audit --profile b`, a per-service or `kosty ai` command with `--profile b` still
  refuse it (exit 1). Only `kosty audit` has `--profiles`. Likewise a profile's `save_to` that
  is not a text (`save_to: 123`, a list, `true`) failed the profile under `--profiles` ("'save_to'
  must be a path or s3:// URL"); it is ignored there too, and refused with `--profile b`.
- **Invisible characters around a path segment:** only the whole save_to was checked (empty,
  mistyped S3 URL): `--save-to $'\u200b/'`, `out/\u200b/`, `$'reports\u200b/'`, `$'\u2060reports/'`,
  `reports` followed by U+FE0F and `/`, or `s3://bkt/\u200b/` wrote the report to a folder (or
  key) that looks like another (`./reports/`), exit 0. Every segment of the value between `/`
  or `\` (local, Windows or S3) is now checked: one made of invisible characters, or beginning or
  ending with one (a space too: `" reports/"`, `out/ /x`), is refused, `--save-to` exits 2 and
  `save_to:` in kosty.yaml exits 1, before the credentials (a profile's where it is used). An
  emoji's selector, a flag's tags, a CJK ideograph's or a Mongolian letter's selector, or a
  ZWJ / ZWNJ after a virama (a word-final half form or chillu: `ന്‍`), ending a segment are
  part of it (`out/❤️/` stays valid); `./reports/`, `~/x`, `C:\x\`, `\\server\share\`
  and `..` are unchanged. Later fixes of this version (below) also accept a ZWJ after an
  Arabic letter that joins and a prepended concatenation mark starting a segment, and refuse
  U+1D159 and the Egyptian hieroglyph format controls around one.
- **iam-012 reads the Action of a trust statement:** an Allow on an AWS principal (or `"*"`)
  was judged whatever its actions, so a statement allowing only `sts:TagSession` (a
  "permissions-only" action, allowed next to `sts:AssumeRole` to pass session tags: IAM User
  Guide, "Passing session tags in AWS STS") was an open way in: the guide's own example trust
  policy for session tags, with the trusted user in another account, was HIGH "Cross-account
  role without ExternalId", and an organization-pinned AssumeRole for `"*"` next to an
  unconditional `sts:TagSession` statement was CRITICAL. A statement now counts for an AWS
  principal when it allows `sts:AssumeRole` (Action wildcards and `NotAction` read as before,
  no Action element still counts), for `"*"` when it allows `sts:AssumeRole`,
  `sts:AssumeRoleWithSAML` or `sts:AssumeRoleWithWebIdentity`.
- **iam-012: every form of a root / federated-user `aws:userid`:** the rule that a way in
  only a root user or federated users pass lets nobody in read `StringEquals` /
  `StringLike` only: the same way in written with `StringEqualsIgnoreCase` (an account id has
  no case), `ForAnyValue:StringEquals` / `StringLike` (`aws:userid` is single-valued and in
  every request) or `StringLike` `<account>*` was still HIGH or CRITICAL. A way in whose
  `aws:userid` values all begin with a digit now gives no finding: the callers that can call
  AssumeRole, IAM users and roles, have an `aws:userid` beginning with their unique id
  (`AIDA...`, `AROA...:session`). `ForAllValues:` is not read (the role stays reported), nor is
  a `"*"` statement that also allows `sts:AssumeRoleWithSAML` / `AssumeRoleWithWebIdentity`
  (what `aws:userid` holds while those requests are judged is not documented).
- **cloudwatch-003 and metrics no longer published:** ListMetrics returns every metric with data
  in the past two weeks, and CloudWatch bills a metric only in the hours it is sent: a metric whose
  publisher stopped up to 14 days earlier was reported "published but not used" at $0.30/mo, and
  such metrics counted in the region's price tiers (9,995 metrics published and 10 stale ones: the
  stale ones were reported "At most $0.10", and an unused metric still published was priced
  $0.10 instead of $0.30). The check now lists with `RecentlyActive=PT3H` (the metrics with data
  in the past three hours), reading on through sparse or empty pages, for the findings and the
  tier count; the risk text says "custom metrics published in the past 3 hours". A metric sent
  less often than every three hours (billed only for the hours it is sent) is reported only
  within about three hours of one of its datapoints, so it comes and goes between scans (the
  risk text and SERVICES.md say so). No new IAM action.
- **Savings name their price basis:** every dollar figure (`monthly_savings`, the amounts in the
  risk texts) is a us-east-1 On-Demand list price in USD, in every region, and only code comments
  said so; the README promised "actual monthly amounts". An ALB in sa-east-1 ($0.034/h, $24.82/mo)
  was reported at $16.43/mo with nothing naming the basis, and China regions bill in CNY. The
  figures are unchanged; the console prints "Pricing basis: estimates at us-east-1 On-Demand list
  prices, in USD; other regions are priced differently, and China regions bill in CNY" with the
  savings (`kosty audit` summary, per-service commands, `kosty ai`, the `--profiles` summary;
  when exactly: "The "Pricing basis" line goes with a dollar figure shown" and "`audit
  --profiles` names the pricing basis in every output", below), every JSON report (`kosty
  audit`, per-service, `kosty ai`, `--profiles` reports and summary) has a top-level `pricing_basis` with that text, the dashboard shows it under the
  savings (and in a `--profiles` summary's notice), and the README, SERVICES.md,
  CLI_REFERENCE.md, MULTI_PROFILE_GUIDE.md, ARCHITECTURE_V3.md and the dashboard README say so;
  the plugin authors' note in `_pricing.py` asks for these prices. CSV reports are unchanged.

- **`save_to: ~` is not "unset":** YAML reads an unquoted `~` (like `null` or nothing after the
  colon) as null, and a null save_to was taken as unset: `save_to: ~` wrote the report to the
  current directory and said "saved", exit 0, while docs/CONFIGURATION.md says `~` is the home
  directory (with `save_to_allow_outside: true` the user expected the home). A `save_to` key with
  a null value is now a configuration error (exit 1, before the credentials) telling to quote
  `"~"`, write `"."` for the current directory, or remove the key: in `default:` (also
  `profiles: default:`, and under `--profiles`) always, in a profile where it is used (not when
  `--save-to` replaces it; `--profiles` ignores it, saying so). A conscious break:
  `save_to: null` in a profile unset the `save_to` it inherits from `default:` (the report went
  to the current directory); it exits 1 now, and `save_to: "."` does that. The other keys
  keep their documented null: "unset" for `role_arn`, `aws_profile`, `cross_account_role`, `external_id`,
  `mfa_serial`, `output` (console) and `max_accounts`; the number, boolean and region keys
  already refused it.
- **A hung network mount inside the timeout:** the 10 s validation timeout (30 s for the write)
  of a network `--save-to` path (UNC, `/mnt/`, `/media/`, `/net/`, `/Volumes/`) covered the
  mkdir and the writes, not `Path.resolve()` (the confinement to the current directory) nor
  `is_dir()`, which ran before them: on a hung hard NFS / SMB mount their `lstat` blocks, and
  kosty hung forever, Ctrl-C included (the main thread was blocked in the call). They run in
  the same daemon thread and timeout now: the save location check fails after 10 s ("Network
  path access timeout", exit 1), a report write that hangs there fails after 30 s (not saved);
  the hung thread does not keep the process alive and Ctrl-C stops the wait. Local paths are
  unchanged (no timeout).
- **kosty.yaml timeouts on every client:** `read_timeout` / `connect_timeout` / `max_retries`
  reached the checks' clients (the engine passes the botocore `Config`) and the Organizations
  clients, not the `--save-to s3://` client, the startup STS client (account id, rejected
  credentials) nor the AssumeRole STS client of `role_arn`: with `read_timeout: 2,
  max_retries: 0`, an S3 that never answers took 180 s (3 PUTs of 60 s), an STS 183 s then
  exit 5. The `Config` is now the default client config of the session kosty builds (role,
  AWS profile or default chain; the role's session too), so those clients get it;
  `AWS_MAX_ATTEMPTS`, `AWS_RETRY_MODE` and the AWS profile's `retry_mode` / `max_attempts`
  apply as for the checks. Without timeouts in kosty.yaml, they get kosty's client defaults
  (`standard` retries, 4 attempts, 60 s), as the check clients, instead of botocore's own.
- **A profile's save_to replaced by `--save-to`:** `save_to: 123` in profile `b` was refused
  with `--profile b --save-to ok/` ("must be a path or s3:// URL", exit 1), while an empty or
  invisible one replaced by `--save-to` was accepted, and docs/MULTI_PROFILE_GUIDE.md says a
  profile's save_to is validated "when no `--save-to` replaces it". A profile's save_to,
  whatever its type (a number, a list, null, `""`, invisible characters, `S3://bkt/`), is now
  validated only where it is used (per-service, `kosty ai` and `kosty audit` with
  `--profile b` and no `--save-to`: exit 1, before the credentials); the default block's is
  validated as before, used or not.
- **`--profiles` and a profile's `save_to_allow_outside:`:** ignored by `--profiles` (the
  default block's and `--allow-outside-cwd` decide), it was not in the "ignored by --profiles"
  warning, and an invalid value (`"yes"`) failed the profile ("[b] ✗ Failed:
  'save_to_allow_outside' must be boolean", not scanned, exit 1). It is treated as the
  profile's output / save_to there: said ignored ("profile 'b': output, save_to and
  save_to_allow_outside ignored by --profiles"), not validated; `--profile b` alone still
  validates it (exit 1).
- **Drawn characters in a save_to path segment:** lot 151's segment rule refused visible
  values: a prepended concatenation mark starting a segment (Cf, but drawn over the digits
  after it, Unicode Prepended_Concatenation_Mark: U+0600–0605, U+06DD, U+070F, U+0890–0891,
  U+08E2, U+110BD, U+110CD: `out/؁٢٠٢٦/`, `out/۝١/`), a ZWJ ending a segment after a letter
  that joins to the next one (Joining_Type dual or left joining, ArabicShaping.txt: the initial
  form `ه‍`). They are accepted now; a ZWJ after a letter that does not join (alef, a digit, a
  Latin letter) stays refused, and so does everything lot 151 refuses, the Hangul fillers
  included even with the jamo of their syllable block (`ᄀᅠ` displays as `ᄀ`: a look-alike
  folder). Before `s3:` and around an S3 bucket name, any format character still counts as
  invisible, a prepended concatenation mark included: `$'\u0600s3://bkt/'` is a mistyped S3
  URL (exit 2, not a local `./<U+0600>s3:/bkt/` directory) and `s3://\u0600/x` has no bucket
  name (exit 2 before the credentials). U+1D159 MUSICAL SYMBOL NULL NOTEHEAD (So, drawn as an empty
  advance, as U+2800) was accepted around a segment: it is invisible now.
- **`s3://` without a bucket:** `--save-to s3://` or `s3:///x/` passed the argument check and
  failed the save location check after the credentials ("S3 access validation failed:
  Parameter validation failed", exit 1, or 3 with refused credentials instead of 2). An empty
  bucket name is refused with the other save_to problems: `--save-to` exits 2, `save_to:` in
  kosty.yaml 1, before the credentials. `s3://bkt//a//` (an empty-named key segment) stays a
  valid key.

- **S3 bucket names in save_to:** a bucket name with a character no bucket name can have (a
  format character inside it, `s3://b<U+0600>kt/x`, a space, a colon, non-ASCII) reached the S3
  call and failed the save location check after the credentials. It is now refused before them,
  like a missing bucket name: `--save-to` exits 2, `save_to:` in kosty.yaml 1. The checks
  are botocore's own for a Bucket (ASCII letters, digits, `.`, `-`, and `_` / upper case
  of legacy us-east-1 buckets, 255 characters at most: "Bucket naming rules", Amazon S3 User
  Guide; or an access point ARN), so access point aliases, directory buckets and access point
  ARNs (`s3://arn:aws:s3:<region>:<account>:accesspoint:<name>/reports/`) stay valid.
- **rds-003 and replicas that feed other replicas:** a replica with no connection was reported
  HIGH "A replica nobody reads from: its whole instance cost is the saving" without reading its
  own replicas: the relay of a cascade, or the source of a cross-Region disaster recovery copy
  (which kosty itself skips), was reported, and deleting it promotes its replicas to standalone
  instances (RDS User Guide, "Working with DB instance read replicas"). A replica whose
  `ReadReplicaDBInstanceIdentifiers` or `ReadReplicaDBClusterIdentifiers` is not empty is no
  longer reported; the last replica of the chain is judged as before.
- **lambda-001 and Lambda@Edge:** the check reads `AWS/Lambda Invocations` by function name in
  the function's own region; a Lambda@Edge function (in us-east-1, run by CloudFront) publishes
  its metrics in the region where it ran, so a live edge function was "0 invocations in 30 days —
  Dead code". In us-east-1, when a function had no invocation, the check lists the account's
  CloudFront distributions (ListDistributions, once; `cloudfront:ListDistributions` is already in
  the documented policy) and skips the functions a cache behavior associates (any version: a
  Lambda@Edge function and its distribution are in the same account). If the distributions cannot
  be read, the error is recorded and no us-east-1 function is called dead. Other regions are
  unchanged (Lambda@Edge functions are in us-east-1 only).
- **rds-007 where Performance Insights cannot be enabled:** "Performance Insights disabled" was
  reported on RDS for Db2 (not supported) and on RDS for MySQL / MariaDB db.t2 / db.t3 / db.t4g
  micro and small instances (not supported on those classes, RDS User Guide "Amazon RDS DB
  engine, Region, and instance class support for Database Insights"). They are skipped, and so
  are Aurora MySQL instances on db.t2, db.t3, db.t4g.micro and db.t4g.small (Aurora User Guide,
  same page).
- **apigateway-001 and REST APIs sharing a name:** the finding's `resource_id` was the API name,
  so two unused REST APIs named alike were two findings with one name and no ARN. It is now the
  API id, with the name in the issue ("API orders unused (0 requests in 30 days)") and the ARN
  `arn:aws:apigateway:<region>::/restapis/<id>` (`exclude.arns`). CloudWatch has no API id
  dimension for REST APIs and sums same-named APIs under `ApiName`: the check queries each name
  once; no request under the name means none for each of its APIs (the risk text says the
  metrics are shared), and traffic under it says nothing of which API served it, so none of them
  is reported (an unused API named like a busy one is still not found; SERVICES.md says so).
- **sagemaker-002's dollar figure names its basis:** its risk text "(ml.t3.medium ≈ $36.50/mo)"
  comes with no saving, so no console prints the "Pricing basis" line with it (the line goes
  only with a finding that has a saving: "The "Pricing basis" line goes with a dollar figure
  shown", below). The text now reads "(ml.t3.medium ≈ $36.50/mo at the us-east-1
  On-Demand list price)"; every other dollar amount in a risk text comes with a saving.
- **rds-001 and relay replicas:** rds-001 reported HIGH "Idle database: its
  whole cost is the saving" for a replica with no connection that is the source of a cross-Region
  DR copy or of a cascaded replica, which rds-003 now skips. It skips it too. An idle primary with
  read replicas stays reported with its cost, and its risk text adds "source of N read
  replica(s): deleting it promotes them to standalone instances" (with, for a PostgreSQL
  source, "a cross-Region PostgreSQL replica stops replicating instead") (RDS User Guide, "Considerations when deleting replicas",
  "Cross-Region replication considerations"). rds-002 is unchanged: downsizing a relay replica
  does not affect its replicas.
- **apigateway-001 and non-ASCII API names:** API Gateway removes non-ASCII characters from the
  `ApiName` dimension, and uses the API id when none is left (API Gateway Developer Guide,
  "Amazon API Gateway dimensions and metrics"); the check queried the raw name, so
  `commandes-été` (traffic under `commandes-t`) and `注文` (under its id) were reported unused
  while serving requests. It now queries that `ApiName` and groups the REST APIs sharing it
  (`café` and `caf`); the risk text names the shared `ApiName`. The finding's `resource_name` is
  the API name. The check description and CLI help say "REST APIs" (it never read HTTP or
  WebSocket APIs).
- **rds-007 and RDS Custom:** RDS Custom for Oracle and for SQL Server cannot turn Performance
  Insights on ("Unsupported settings for create and modify workflows", "Limitations for RDS
  Custom for SQL Server"); their instances (`custom-*` engines) are skipped.
- **lambda-001 when CloudFront cannot be read:** every idle us-east-1 function was skipped. A
  container image function (`PackageType` `Image`) can never be Lambda@Edge, and a function's
  package type cannot change: it is reported, and ListDistributions is not called when only such
  functions are idle. The other Lambda@Edge restrictions (arm64, VPC, layers, environment
  variables) are not used: ListFunctions shows them for `$LATEST`, not for the version CloudFront
  runs.

- **iam-012 judges each assume action with its own Denies:** for an Allow to `"*"`, a "Deny
  unless" covering `sts:AssumeRole` was read for every assume action the Allow covers, so `Allow
  "*" sts:AssumeRoleWithWebIdentity` (CRITICAL on its own) plus `Deny "*" sts:AssumeRole` unless
  `aws:PrincipalOrgID` gave no finding (since the fix reading a "Deny unless" for AWS
  principals; CRITICAL in 3.13.0, which read no Deny), though a Deny applies only to the actions it covers (IAM
  User Guide, "Policy evaluation logic") and the web identity / SAML request stays open. Each
  assume action the Allow covers (`sts:AssumeRole`, `AssumeRoleWithSAML`,
  `AssumeRoleWithWebIdentity`) is now its own way in, judged with the Denies covering that
  action, and the worst is reported; reversed, a Deny of `sts:AssumeRoleWithWebIdentity` / SAML
  now counts for those actions (it was not read: a conservative CRITICAL). For a web identity /
  SAML request (unsigned) and an Allow to `"*"`, only a Deny naming `"*"` counted (a later
  3.13.1 fix judges one on `{"AWS": "*"}` both ways), as for the `Federated` principals read
  since the fix reading web identity trust (3.13.0 read neither Deny statements nor `Federated`
  principals; whether `{"AWS": "*"}` matches such a caller is not
  documented: IAM User Guide, "*" and `{"AWS": "*"}` are equivalent "for anonymous users"),
  and `aws:userid` /
  `aws:PrincipalAccount`, whose value in such a request is not documented, pin nothing there,
  on the Allow as in a Deny: `Allow "*" sts:*` with a Deny on `{"AWS": "*"}` unless the
  organization is CRITICAL again (no finding since the fix reading a "Deny unless" for AWS
  principals; CRITICAL in 3.13.0, which read no Deny).
- **Test suite hang (tests only, kosty unchanged):** the suite could hang for good (once under
  Python 3.10: 45 minutes, 55 GB, the garbage collector walking the heap) in a test running the
  real engine over a `MagicMock` session. `MagicMock` creates a magic method (`__iter__`,
  `__len__` ...) on first use and makes it visible before giving it its return value: an engine
  thread iterating the shared mock at that moment got an iterator that never ends.
  `tests/conftest.py` now sets the return value first; the refused-plugins `audit --profiles`
  test runs no check whatever earlier tests registered; `faulthandler_timeout = 120`
  (pyproject.toml) prints every thread's stack when a test is still running after 120 s.

- **Public exposure and a repeated ELB rules marker:** the listener rules of an HTTP load
  balancer listener were read page by page with no guard against a `NextMarker` given twice
  (kosty's other listings and botocore's paginators stop then): such an answer looped forever.
  The rules are now "unknown" (`HTTPS unknown`) and the error is recorded.

- **iam-012 reports the worst trust statement:** the statements of a trust policy were read
  in order and the first finding ended the role: a statement trusting another account without
  ExternalId (HIGH) before one trusting `Principal "*"` (`sts:AssumeRole`) or a GitHub Actions
  provider pinned on `aud` only (CRITICAL on their own) reported the role HIGH. Every Allow
  statement is now judged and the worst is reported, with its own issue and risk texts (the
  first one between equals); still one finding per role. The statements after a CRITICAL one
  are not read (nothing is worse).
- **iam-012 and a Deny on `{"AWS": "*"}` for web identity / SAML:** since the fix judging
  each assume action with its own Denies, `Allow {"AWS": "*"} sts:*` + `Deny {"AWS": "*"}
  sts:*` unless `aws:PrincipalOrgID` was CRITICAL again (no finding after the fix reading a
  "Deny unless" for AWS principals; CRITICAL in 3.13.0, which read no Deny): for a web identity
  / SAML request only a Deny naming `"*"` counted. Whether `{"AWS": "*"}` matches such a
  caller is still not documented (the IAM User Guide makes `"*"` and `{"AWS": "*"}`
  equivalent "for anonymous users"; it calls the unsigned AssumeRoleWithWebIdentity /
  AssumeRoleWithSAML callers OIDC / SAML federated principals, not anonymous users), but an
  Allow and a Deny both naming `{"AWS": "*"}` read it the same way: if it matches the caller
  the Deny refuses it, if not the Allow does not let it in. Such a Deny now counts when the
  Allow names only `{"AWS": ...}` with `"*"` among the values; for `Allow "*"` (or an Allow
  naming a `Federated` provider next to `{"AWS": "*"}`) a Deny on `{"AWS": "*"}` is judged
  both ways, the worst kept (below): `Allow "*" sts:*` with it unless the organization stays
  CRITICAL.
- **iam-012 reads a Deny without condition:** a Deny with no `Condition` was not read (only
  "Deny unless" statements were): `Allow "*"` + `Deny "*" sts:AssumeRole` was CRITICAL, and
  `Allow "*" sts:AssumeRole*` with a `Deny "*"` of AssumeRoleWithSAML /
  AssumeRoleWithWebIdentity and a `Deny "*" sts:AssumeRole` unless the organization was
  CRITICAL again since the fix judging each assume action with its own Denies (no finding
  after the fix reading a "Deny unless" for AWS principals; CRITICAL in 3.13.0, which read no
  Deny). Such a Deny now closes the assume
  actions it covers (an `Action` / `NotAction` element is required) to the principals it
  names: for an Allow to `"*"` a Deny naming `"*"` (one on `{"AWS": "*"}` is judged both
  ways, the worst kept: below), for an Allow to `{"AWS": "*"}` one naming `"*"` or
  `{"AWS": "*"}`, for another account a Deny naming `"*"`, `{"AWS": "*"}`, that
  account or the trusted principal, for a web identity provider a Deny naming `"*"` or that
  provider (`Federated`). The other actions stay open, and a Deny whose `Condition` is empty,
  null or not read (`Bool` ...) is still not read, nor one with a `condition` key in another
  case or with `Resource` / `NotResource` (IAM refuses them in a trust policy).
- **iam-012 and `Principal "*"` with a Deny on `{"AWS": "*"}`:** since the fix reading a
  "Deny unless" for AWS principals, a Deny on `{"AWS": "*"}` pinned `sts:AssumeRole` for an
  Allow to `"*"` as for one to `{"AWS": "*"}` (`Allow "*"` + `Deny {"AWS": "*"}
  sts:AssumeRole` unless `aws:PrincipalOrgID`: no finding), and since the fix reading a Deny
  without condition the same Deny without condition closed it. The IAM User Guide makes `"*"`
  and `{"AWS": "*"}` equivalent "for anonymous users" only and does not say whether
  `{"AWS": "*"}` matches a service principal or a web identity / SAML caller. For an Allow to
  `"*"`, such a Deny is now judged both ways, for `sts:AssumeRole` as for web identity / SAML,
  and the worst reported: not read (it may leave the caller in: with it unless the
  organization, CRITICAL, as in 3.13.0, which read no Deny), and read (its pin to another
  account without ExternalId makes a HIGH of an Allow that `aws:SourceIp` alone pins: `Allow
  "*"` + `IpAddress aws:SourceIp` + `Deny {"AWS": "*"}` unless `aws:PrincipalAccount` of
  another account is HIGH, as it was before this lot (no finding in 3.13.0); the web identity
  analogue, unless
  `aws:PrincipalArn` of another account's role, is not: a later fix of this version,
  `aws:PrincipalArn` is absent from those unsigned requests). An Allow to `{"AWS": "*"}` is
  still pinned or closed by a Deny on `{"AWS": "*"}`.
- **iam-012 judges every provider of a `Federated` list:** the first open provider was
  reported: `{"Federated": [<EKS provider>, <GitHub provider>]}` with nothing pinned was HIGH
  with the EKS text (since the fix reading web identity trust; 3.13.0 read no `Federated`
  principal), though the GitHub way in alone is CRITICAL. The worst provider is now
  reported (the first shared one, else the first).
- **iam-012 and an error in one trust statement:** an error while judging one statement ended
  the role (the ways in found before it were still reported): a later CRITICAL statement was
  lost. The error is recorded and the next statements are judged.
- **`audit --profiles` reports on a hung network share:** a single run writes its reports to a
  network share (`//server/...`, `/mnt/`, `/media/`, `/net/`, `/Volumes/`) under the documented
  30 s timeout, resolving the path included; `--profiles` validated the share with the 10 s
  timeout, then wrote the per-profile reports, their `.sha256` sidecars and the summary with
  plain blocking calls: a share that stopped answering after the validation hung kosty forever
  after the scan (Ctrl-C included on a hard NFS / SMB mount). Those writes now go through the
  same timeouts (30 s for the path and each file, 10 s for the directory): "Report not saved to
  <dir>: operation timed out after 30s; a report being written may be incomplete or lack its
  .sha256", exit 1 (3 / 4 / 5 when a profile's errors say more), as a single run's "report not
  saved"; Ctrl-C stops the run while a write blocks. Local directories are written as before,
  and a write error that is no timeout keeps its message ("Could not write the reports to
  <dir>: ..."). The other report writers (`kosty audit`, `--organization`,
  per-service commands, `public-exposure`, `kosty ai`) already went through it.
- **A ZWJ after an Arabic letter carrying a combining mark:** a save_to path segment ending with
  a ZWJ after an Arabic letter that joins (its joining form) was accepted only with the ZWJ right
  after the letter; with a combining mark between them (a fatha or a shadda: U+0647 U+064E
  U+200D, U+0628 U+0651 U+200D), which is transparent to joining (Joining_Type T,
  ArabicShaping.txt), it was refused as "invisible characters around a path segment" (exit 2, 1
  in kosty.yaml) since lot 151's segment rule (3.13.0 accepted it, as any segment). The
  combining marks of the joining scripts (Arabic, Syriac, N'Ko, Mongolian, Adlam ...: Unicode 17.0 tables, the same on every Python) between the letter and the ZWJ are
  now skipped; a mark of another script (an acute, an enclosing circle, a mark that draws
  nothing such as U+16FE4 KHITAN SMALL SCRIPT FILLER), an invisible one (a combining grapheme
  joiner, a variation selector) and every other ZWJ are still refused.
- **The "Pricing basis" line goes with a dollar figure shown:** the per-service console printed
  it under any finding with a saving, while the saving itself is shown with `--verbose` only, so
  without `--verbose` it often named the basis of no dollar figure printed; `kosty ai` printed it
  with `--verbose` only, also under an issue text naming an amount (secretsmanager-001's
  "($0.40/mo)") shown without it. Both now print it when a finding with a saving shows a dollar
  figure (its "Savings:" line, or a risk or issue text naming the amount); the `kosty audit` and
  `--profiles` summaries are unchanged (they print it with their dollar totals).
- **The RDS checks judge Neptune and DocumentDB where the setting applies:** since the fix
  skipping them, every RDS check skipped the Neptune and DocumentDB instances DescribeDBInstances
  returns: a public Neptune instance (Neptune supports public endpoints from engine 1.4.6.x,
  set per instance; access "controlled by the security group it uses") was no longer reported
  by rds-008 (CRITICAL in 3.13.0) nor rds-011. Each check now skips them only where the
  setting it reads does not apply to them, or its price / metric is RDS's: rds-008 judges
  Neptune (DocumentDB's `PubliclyAccessible` is "always false"); rds-011 both (their security
  groups control access, as for a private RDS instance); rds-009 DocumentDB (a Neptune
  instance's `StorageEncrypted` is "Not supported", the cluster's; a later fix of this version
  reads it on the cluster); rds-007 DocumentDB, except
  in the GovCloud Regions (Neptune has no Performance Insights); rds-006 both, one finding per
  cluster (retention is a cluster setting, 1 to 35 days); rds-014 the writer of a Neptune
  cluster on engine release 1.3.0.0 or later outside a global database (the only instance
  whose `AutoMinorVersionUpgrade` Neptune reads; DescribeDBClusters once per such cluster, an
  error recorded and its instances skipped; DocumentDB: "Does not apply"). rds-001 to 005,
  010, 012 (backups cannot be disabled on either), 013, 015 and 016 still skip both.
- **iam-012 and an Allow to `{"AWS": "*"}` with other keys:** a Deny on `{"AWS": "*"}` counted
  only for an Allow whose principal had AWS as its only key: `Allow {"AWS": "*", "Service":
  "ec2.amazonaws.com"}` + `Deny {"AWS": "*"} sts:AssumeRole` unless `aws:PrincipalOrgID` was
  CRITICAL "allows any AWS principal", though the AWS part is what the same-form Deny covers
  and a Service-only trust is never reported. The Deny now covers the AWS part of the Allow
  whatever its other keys; the `Federated` part is judged as a `Federated` trust with the same
  condition and Denies is (it was never read next to `{"AWS": "*"}`: an open GitHub provider
  is CRITICAL "Web identity role open to every identity of token.actions.githubusercontent.com",
  one pinned to a repository lets nobody in), the `Service` part is not rated. Only an Allow to
  the string `"*"` keeps the both-ways reading.
- **iam-012: no "another account" from `aws:PrincipalArn` for web identity / SAML:** `Allow "*"`
  pinned by `aws:SourceIp` on `sts:AssumeRoleWithWebIdentity` (or SAML) + `Deny {"AWS": "*"}`
  unless `aws:PrincipalArn` is another account's role was HIGH (as was an Allow on those
  actions requiring such an `aws:PrincipalArn`), since a fix of this version (no finding in
  3.13.0). `aws:PrincipalArn` "is included in the request
  context for all signed requests" (IAM User Guide, global condition keys) and those calls are
  unsigned ("does not require the use of AWS security credentials", STS API Reference): the key
  is absent, a negated condition on it is true and a positive one false, so the Deny lets no
  such caller past (or does not match it, and the SourceIp pin remains). It still pins, and no
  longer names another account there; `sts:AssumeRole` keeps its HIGH.
- **iam-012: keys a web identity request does not carry close the provider:** the web identity
  rules read only the provider's claims: `Allow {"Federated": <GitHub>}` (or next to
  `{"AWS": "*"}`) requiring `aws:PrincipalOrgID`, or with `Deny "*"` unless
  `aws:PrincipalOrgID`, was CRITICAL "Web identity role open ..." (since the fix reading web
  identity trust; no finding in 3.13.0, which read no `Federated` principal), though such a
  request
  carries no `aws:PrincipalArn` ("included ... for all signed requests"), `aws:PrincipalOrgID`
  nor `aws:PrincipalOrgPaths` ("Anonymous requests do not include this key"): a positive test
  of them is false, so the Allow lets no token in, and a negated one true, so a Deny naming
  `"*"` or the provider whose whole condition is such tests (`...IfExists` too) refuses every
  token. `...IfExists`, `ForAllValues:`, `Null` and negated tests on the Allow, a Deny on
  `{"AWS": "*"}` only, or a Deny with another test, are not read that way (the provider stays
  open). An Allow to `{"AWS": "*", "Federated": <GitHub>}` requiring another account's
  `aws:PrincipalArn` is HIGH (its AWS part), no longer CRITICAL (no finding in 3.13.0).
- **rds-014 on Neptune, rds-006 on a DB cluster:** rds-014's risk for a Neptune writer said
  "Missing security patches", but Neptune installs patch releases whatever the setting: it
  now says "New minor engine versions are not applied automatically (patch releases still
  are)". rds-006 read a cluster member's own `BackupRetentionPeriod`; the retention of an
  Aurora, Neptune, DocumentDB or Multi-AZ DB cluster is its cluster's ("managed by the DB
  cluster"): it is read with DescribeDBClusters (one listing per region with a cluster
  member; an error is recorded and the members' own values are read).
- **The Aurora failover reader is no idle or oversized database:** rds-001 and rds-002 judged
  each Aurora instance alone (only the readers of a DR cluster were skipped): the reader of an
  ordinary cluster, which a failover promotes ("typically restored in less than 60 seconds";
  without a replica the writer is recovered in place, "typically ... less than 10 minutes",
  Aurora User Guide, "High availability for Amazon Aurora"), was "Idle database: its whole cost
  is the saving" when no client used it, and "downsize" below its busy writer. The possible
  failover targets of each Aurora cluster (DescribeDBClusters `DBClusterMembers`, already read:
  the lowest promotion tier, then the largest class of each instance family, sizes comparing
  within one family only, narrowed by a later fix of this version to the readers no other one
  outsizes in both vCPUs and memory; a reader of unknown size, such as a Serverless v2 reader in tiers
  2-15, may be one; a Serverless v2 reader in tier 0 or 1 is "at least as large as the writer"
  and sized as it; same family and size: the first identifier) are no longer reported idle while
  the writer is in use (a writer with connections or CPU, or one rds-001 does not judge, such as
  a Serverless v2 writer), and rds-002 downsizes them only to a class of the writer's family at
  least the size of the writer's, or of the class it suggests for the writer (never when the
  sizes cannot be compared). The other idle readers are still reported ("Aurora reader: <target>
  stays the cluster's failover target"), a cluster whose writer is idle too is reported whole,
  and an idle writer whose failover target is not idle says "deleting it fails the cluster over
  to <target>". Multi-AZ DB clusters (not Aurora) are judged as before.
- **RDS Blue/Green deployments:** the green copy of a deployment (no client until switchover)
  was reported by rds-001 ("Idle database") and, as a replica of its blue source, by rds-003
  ("Unused read replica"), whose texts say to delete it, while "you can't create a new DB
  instance to replace it in the blue/green deployment" (RDS User Guide, "Limitations and
  considerations for Amazon RDS blue/green deployments"); rds-002 said "downsize" it from its
  replication CPU, though it takes the production load at switchover. A deployment and its green
  copy go with DeleteBlueGreenDeployment `--delete-target`. rds-001, rds-002 and rds-003 now read
  DescribeBlueGreenDeployments (every page, once per region, only when a database of an engine
  Blue/Green supports — RDS for MySQL, MariaDB, PostgreSQL, Aurora — may be idle, unused or
  downsized; covered by the documented `rds:Describe*`, no new IAM action). Until switchover,
  rds-001 / rds-003 skip the blue and green members (`Source`, `Target`, `SwitchoverDetails`):
  the blue one is paired with its green copy; rds-002 skips the green ones and judges the blue
  ones (the production load). A deployment in `INVALID_CONFIGURATION` cannot switch over
  ("Resources in the green environment are invalid"): its idle green copy is reported with
  "delete the deployment with DeleteBlueGreenDeployment --delete-target"; a failed switchover is
  rolled back and may be retried (still skipped). After `SWITCHOVER_COMPLETED` the old blue
  (`-old1`, billed until deleted) is judged as any database. When the deployments cannot be read
  (AccessDenied), the error is recorded and no database of those engines is reported idle, unused
  or oversized, as lambda-001 does when CloudFront cannot be read; Oracle, SQL Server, Db2, RDS
  Custom and Multi-AZ DB clusters, which have no Blue/Green deployment, are judged as usual.
- **`audit --profiles` names the pricing basis in every output:** each profile's "[p] ✓
  Completed: N issues, $X/month" line (stderr) is printed in every output mode, while only the
  console summary printed the "Pricing basis:" line: with `--output json` or `csv` the dollar
  figures came without it. It is now printed once on stderr, after the completion lines, when
  one of them shows a saving and no console summary follows (stdout unchanged); the console
  summary still prints it once.
- **apigateway-001 reads `Count` with `SampleCount`:** it asked CloudWatch for the `Count`
  metric's `Sum`, while the API Gateway docs say "The SampleCount statistic represents this
  metric" ("Amazon API Gateway dimensions and metrics"). It now reads `SampleCount`; an API
  without datapoint is still unused, one with requests is not.
- **save_to rules the same on every Python:** the path-segment rule asked Python's
  `unicodedata` whether a character is a format control (General_Category Cf) and whether the
  character before a ZWJ / ZWNJ is a virama (canonical combining class 9): Unicode 13 on Python
  3.10, 15.1 on 3.13, while its other tables are Unicode 17.0. A Kawi conjoiner or a Tagalog
  pamudpod followed by a ZWJ was refused on 3.10 (exit 2, 1 in kosty.yaml) and accepted on 3.13;
  an Egyptian hieroglyph format control ending a segment (U+13439 INSERT AT MIDDLE, U+1343D END
  ENCLOSURE) was accepted on 3.10 and refused on 3.13; the Unicode 16.0 viramas (Tulu-Tigalari
  U+113CE–113D0, Gurung Khema U+1612F) followed by a ZWJ were refused on both. Both questions use
  Unicode 17.0 tables now (DerivedGeneralCategory.txt, DerivedCombiningClass.txt): the whole
  save_to rule answers the same on every Python.
- **A save_to that is not UTF-8:** bytes that are not UTF-8 in `--save-to` (`$'out\xff/'`,
  which Python reads as a lone surrogate) passed the argument checks, and `kosty audit` crashed
  after the credentials printing "Validating save location" (UnicodeEncodeError, a traceback,
  exit 1); on Linux, where such a name is legal, the "report saved" lines would have raised
  after the write. A `"\udcff"` escape in kosty.yaml's `save_to` did the same. Such a save_to is
  refused now, as the other save_to rules: "is not UTF-8 text", exit 2 for `--save-to`, 1 in
  kosty.yaml, before the credentials. A UTF-8 console also prints a path with such bytes (a
  Linux directory name, HOME, the current directory) as `\udcff` instead of raising.
- **`~` on a network share:** `save_to: "~/reports"` (or a quoted `--save-to "~/reports"`)
  with HOME on a network share (`/Volumes/...`, `/mnt/...`, `//server/...`) was taken for a
  local path: the save location check and the writes, of a single run and of `audit
  --profiles`, ran without the 10 s / 30 s network timeouts, and a share that stopped answering
  hung kosty. `~` is expanded before the network share is recognised.
- **kosty.yaml on a network share:** kosty.yaml (`--config-file`, `./kosty.yaml` in a directory
  on a share, `~/.kosty/config.yaml` with HOME on a share) was looked for and read with plain
  blocking calls: a share that stopped answering hung kosty before it printed anything (Ctrl-C
  included on a hard NFS / SMB mount), and `audit --profiles` read it again for each profile
  (MFA check, session, scan). On a network share it is looked for and read under a 10 s
  timeout now: "Config file <path>: not read, the network share does not answer (operation
  timed out after 10s)", a configuration error, exit 1. `audit --profiles` reads it once. A
  local config is read as before.
- **"Report not saved" after a timeout, single run:** `kosty audit`, the per-service commands
  and `kosty ai` said "❌ JSON report not saved: operation timed out after 30s" when a network
  share stopped answering during the write, without the hint of `audit --profiles` that the
  abandoned write may have left the report cut short or without its .sha256. They add "; a
  report being written may be incomplete or lack its .sha256" now; other write errors keep their
  message.
- **Release notes measured against 3.13.0:** several upgrade notes and bullets gave a state of
  this version's own earlier fixes as the old behaviour. 3.13.0's iam-012 read no Deny
  statement and no `Federated` principal: `Allow {"AWS": "*"} sts:*` + `Deny {"AWS": "*"}
  sts:*` unless the organization, and `Allow "*" sts:AssumeRole*` with those Denies, were
  CRITICAL in 3.13.0, not "no finding"; a `Federated` list with an open provider gave no
  finding (not HIGH); a `"*"` web identity Allow with a Deny of `sts:AssumeRole` unless the
  organization was already CRITICAL. 3.13.0 accepted every save_to path segment (a ZWJ after an
  Arabic letter and its combining marks or after a virama included), wrote `save_to:
  "~/reports"` to `./~/reports/` (no network share could hang it) and printed no "Pricing
  basis" line. Those notes now compare with 3.13.0, lines that net to no change are folded
  into the new behaviour they qualify, and the notes name the changes they missed: iam-012
  judging the statements after one it fails on, `Allow "*"` on web identity / SAML pinned by
  `aws:PrincipalAccount` alone now CRITICAL (no finding in 3.13.0), ebs-007's and
  sagemaker-002's new risk texts, and a check calling `sys.exit()` or raising `GeneratorExit` or
  another `BaseException` failing alone. Bullets
  superseded by later fixes say so. DOCUMENTATION.md no longer says the Snapshots service finds
  public snapshots (ebs-005 does; snapshots-001 reports old ones).
- **rds-009 reads a Neptune cluster's encryption:** since the fix judging Neptune and DocumentDB
  where the setting applies, rds-009 skipped every Neptune instance (its `StorageEncrypted` is
  "Not supported: The encryption for DB instances is managed by the DB cluster", Neptune API
  reference) without reading the cluster's: an unencrypted Neptune cluster had no finding
  (3.13.0 reported each of its instances, CRITICAL, from the instance's value). It is now judged
  on its DB cluster's `StorageEncrypted` (DescribeDBClusters, one listing per region with a
  Neptune instance): one CRITICAL "Storage not encrypted" per cluster, under the cluster ARN, as
  rds-006 reports a cluster; a member excluded by tags or by ARN is skipped as there, and a
  listing error is recorded (the other databases are still judged). RDS, Aurora and DocumentDB
  instances keep their own value ("Indicates whether the DB instance is encrypted", RDS API
  reference; "Specifies whether or not the instance is encrypted", DocumentDB).
- **iam-018: one's own role and attached policies:** a literal ARN counted as one specific
  resource and was ignored, so a role allowed `iam:PutRolePolicy` / `iam:AttachRolePolicy` on
  its own ARN (`arn:aws:iam::<account>:role/<path><name>`), whose permission policies apply to
  its sessions, was not reported, nor a principal allowed `iam:CreatePolicyVersion` on a
  customer-managed policy attached to it or to its groups (a new default version applies to
  it). Both are now reported: the role's own ARN as written (path included, case-sensitive as
  IAM names in an ARN; `*` account or partition accepted), and `iam:SetDefaultPolicyVersion` on
  an attached policy that has another version (GetAccountAuthorizationDetails lists them; the
  per-principal fallback reads no versions and does not report it). A Deny on that ARN or
  policy (literal or a pattern matching it, `Action` or `NotAction`), in the identity policies
  or the permissions boundary, removes the grant; another role's ARN, a policy not attached or
  an AWS-managed policy is no path. No finding in 3.13.0. A path open only on the principal
  itself says so in its risk text ("Can write an admin inline policy on itself", "Can attach an
  admin policy to itself", "Can write an admin version of a policy attached to itself", "Can
  make another version of a policy attached to itself the default"); the other findings keep
  theirs.
- **iam-018: one's own permissions boundary, and `NotResource` Denies on oneself:** a role or
  user allowed to remove or replace its own permissions boundary
  (`iam:Delete/PutRolePermissionsBoundary`, `iam:Delete/PutUserPermissionsBoundary`) or to
  rewrite its own customer-managed boundary policy (`iam:CreatePolicyVersion`, or
  `iam:SetDefaultPolicyVersion` when it has another version) matched no pattern. Its effective
  permissions are its identity policies within the boundary: lifting the boundary gives the
  identity policies' (IAM User Guide, "Permissions boundaries for IAM entities"). Four patterns
  (iam-018 has 25), "Role can escalate via DeleteRolePermissionsBoundary" ("Can delete its own
  permissions boundary"), `PutRolePermissionsBoundary` ("Can replace its own permissions
  boundary") and the User ones, and the boundary policy rewrite ("Can rewrite its own
  permissions boundary") are reported when the action is allowed on the principal's own ARN
  (or boundary policy), by its policies and its boundary, and the identity policies alone
  would give it an escalation path the boundary blocks; a boundary leaving every path open,
  or withholding only what no path uses, is no path. An Allow reaches one's own ARN when its
  `Resource` covers it (`*`, `role/*`) or its `NotResource` exceptions leave it in, and the
  AWS-managed AdministratorAccess (read without a call) reaches it as an inline `Allow *`
  does. A `Deny ... NotResource` naming one's own role or an attached or boundary policy denied it there too (a
  role allowed `iam:PutRolePolicy` on itself under `Deny iam:* NotResource <its ARN>` had no
  finding since the fix reading a role's own ARN; none in 3.13.0, which read neither): the
  grants on oneself now remain. A `Deny ... NotResource` whose exceptions leave out one's own
  user or role now removes the grants on oneself (`iam:PutUserPolicy` on
  `user/${aws:username}` under `Deny iam:* NotResource ["arn:aws:iam::*:role*",
  "arn:aws:ec2:*:*:*"]` was reported since this version's own-user rule, a path that statement
  denies; 3.13.0 did not count one's own user). When a permissions boundary limits a broad
  grant to oneself, the risk text says so (such a write is a path only when the boundary admits
  more than the principal has: see "iam-018: a permissions boundary caps a write onto oneself").
- **secretsmanager-002 and secrets managed by another service:** every secret without rotation
  was reported, including those another service manages (`OwningService`), which that service
  updates ("To update the secret, you must use EventBridge rather than Secrets
  Manager", Secrets Manager User Guide): an EventBridge API destination's connection secret was
  MEDIUM "Secret rotation not enabled". They are skipped now, as secretsmanager-001 skips them,
  except those of the services offering managed rotation (RDS, Aurora and DocumentDB master user
  secrets under `rds`, Redshift, Cognito, ECS Service Connect), whose schedule the user sets with
  `RotateSecret` ("Managed rotation for AWS Secrets Manager secrets"): reported when it is off.
- **The "Config:" line no longer looks kosty.yaml up again:** the credentials step looked the
  config file up a second time only to print "Config: <file> | Profile: <name>": on a network
  share that stopped answering after the timed read, that lookup timed out in its turn and
  stopped kosty with a ConfigValidationError traceback (default credential chain and
  `aws_profile`: exit 1; `role_arn`: after the AssumeRole, 10 s, then another 10 s, 21 s in all;
  `audit --profiles`: "[default] ✗ Failed: Config file ..."). The line now names the file
  already read (or "no config file"), with no further file system call.
- **Configuration warnings touch no file:** the "unknown key(s) ignored" and "mfa_serial ... is
  ignored without role_arn" warnings, printed once per file, keyed their de-duplication on
  `os.path.realpath` / `os.path.getmtime` of kosty.yaml: two untimed file system calls each time
  a configuration was built (per profile under `audit --profiles`, in the main thread), so a
  share that stopped answering after the timed read hung kosty (Ctrl-C included on a hard
  mount). The key is now the absolute path and the text read, already in memory: two kosty.yaml
  of two directories, or an edited file, are still warned about separately.
- **A profile name that is not UTF-8:** a profile named with a `"\udcff"` escape in kosty.yaml
  (a lone surrogate, as bytes that are not UTF-8 reach Python) crashed `kosty audit --profiles
  --output json|csv|all` after the whole scan, naming its report file (UnicodeEncodeError
  traceback, no report written). Such a name, in kosty.yaml or in `--profile`, is now a
  configuration error (exit 1, "profile name '\udcff' is not UTF-8 text"), before the
  credentials, as a save_to that is not UTF-8; a JSON-style escape pair (`"\ud83d\ude00"`, which
  YAML keeps as two lone surrogates) is refused with "write the character itself, or
  \U0001F600". The report file name is built from any name without raising.
- **A configuration file kosty cannot look for:** `~/.kosty/config.yaml` was looked for with
  `Path.exists()`, which raises PermissionError when `~/.kosty` has no `x` permission on Python
  3.10 to 3.13: a traceback, exit 1, on every command (3.13.0 too; Python 3.14 returns False:
  the run went on without the file, its `role_arn` / regions skipped, with the default
  credentials). `--config-file` in a directory kosty cannot search said "Config file not found".
  Both lookups now tell "absent" (no such file, a parent that is no directory, a dangling link:
  no config file, as before) from "cannot be looked for" (permission denied): "Config file
  <path>: cannot tell whether it exists (<directory> cannot be searched: permission denied)"
  (for `~/.kosty`: "; fix the permissions, or give --config-file"), a configuration error, exit
  1, before the credentials, on every Python. `./kosty.yaml` / `kosty.yml` / `.kosty.yaml` /
  `.kosty.yml` in a current directory kosty cannot search are still taken for absent, as in
  3.13.0 (a run from another user's directory, cron or `sudo -u`, never had one), now with one
  warning on stderr: "kosty.yaml: cannot search the current directory (permission denied): no
  config file read from it". A `config.yaml` found but unreadable is still the read's
  configuration error.
- **The largest Aurora reader of a tier is the failover target:** of the readers of the best
  promotion tier, rds-001 and rds-002 kept the largest of EACH instance family as a possible
  failover target: a `db.t4g.medium` reader next to a `db.r6g.4xlarge` one was never reported
  idle, nor downsized below its writer's class. AWS promotes "the replica that is largest in
  size" (Aurora User Guide, "High availability for Amazon Aurora"): a reader with fewer vCPUs
  and less memory than another reader of its tier is no longer one, from the vCPU / memory
  figures of the RDS classes (`db.t2` / `db.t3` / `db.t4g`, `db.m4`+, `db.r3`+, `db.x1` /
  `db.x1e` / `db.x2g` / `db.x2iedn` / `db.x2iezn`, `db.z1d`, `db.c6gd`). Readers that cannot be
  ordered so (more vCPUs but no more memory) all stay possible targets, and so does a reader
  kosty cannot size. A Serverless v2 reader of tier 0 or 1 counts as its writer, whose capacity
  sets its minimum, up to "the maximum ACU value specified for the cluster" (Aurora User Guide,
  "How Aurora Serverless v2 works"; DescribeDBClusters `ServerlessV2ScalingConfiguration`,
  already read): a `MaxCapacity` below the writer's memory (2 GiB per ACU) makes it the writer
  scaled down to that memory; a `MaxCapacity` kosty cannot read leaves it larger than smaller
  readers of its writer's family only (a `db.x2g.4xlarge` reader next to a `db.r6g.16xlarge`
  writer stays a possible target).
- **Release notes, against 3.13.0:** the Costs upgrade note said that when the Blue/Green
  deployments cannot be read no MySQL, MariaDB, PostgreSQL or Aurora database is reported,
  while the instances of a Multi-AZ DB cluster (MySQL / PostgreSQL engines) and RDS Custom still
  are; it names them now. The lb-001 note said that load balancers answering only with fixed
  responses or redirects are no longer reported, while 3.13.0 already skipped those without a
  target group: the change is the ones with target groups or an `authenticate-*` action; its
  "No registered targets" figure is $16.43, $9.13 for a Gateway Load Balancer.
- **CI runs the 3.13.0 comparison:** the release-notes test that reads the v3.13.0 tag's own
  code skipped in CI ("no v3.13.0 tag"): the checkout fetched one commit and no tag. The test
  jobs fetch the history and tags now (`fetch-depth: 0`).
- **iam-018: a permissions boundary meets a grant on oneself on the same resource:** the
  identity policies and the boundary were intersected action by action, so a grant on oneself
  only (`iam:PutRolePolicy` on the role's own ARN, `iam:CreatePolicyVersion` on a policy attached
  to it, `iam:PutUserPolicy` on `user/${aws:username}`) passed when the boundary allowed the same
  action on other resources only (`role/team-*`, `policy/team-*`, `user/x*`, the boundary policy
  itself): CRITICAL "Can write an admin inline policy on itself", "Can write an admin version of
  a policy attached to itself", "Can rewrite its own permissions boundary" for a request the
  boundary denies. "The effective permissions for an entity are the permissions granted by both
  the identity-based policies and its permissions boundary" (IAM User Guide, "Permissions
  boundaries for IAM entities"): both must now allow the action on the same own resource, or
  both on other principals' resources. A boundary statement whose pattern covers one's own user
  through the variable (`user/${aws:username}*`, `user/*${aws:username}`) reaches it: removing
  or replacing the boundary allowed there is reported. A `Resource` pattern covering an attached
  policy (`*`, `policy/*`) or a `NotResource` leaving it in reaches it as its ARN written out
  does (under a Deny on everything but that policy, `iam:CreatePolicyVersion` on `*` remains).
- **iam-018: a permissions boundary caps a write onto oneself:** writing or attaching an admin
  policy onto oneself (`iam:Put/AttachRolePolicy`, `iam:Put/AttachUserPolicy` on one's own ARN,
  `iam:CreatePolicyVersion` / `SetDefaultPolicyVersion` on an attached policy) under a
  permissions boundary was CRITICAL even when the boundary caps the result to what the principal
  has already ("A permissions boundary does not provide permissions on its own"): identity
  `iam:PutRolePolicy` on `*`, boundary allowing it on the role's own ARN only, was "Can write an
  admin inline policy on itself". Such a write is reported now when the boundary, as the only
  limit left, admits more than the principal has: a path on other principals' resources it
  lacks, or removing, replacing or rewriting the boundary itself; a gain inside the boundary
  that is no escalation path (data access such as `s3:*`, `bedrock:*`) is not reported, the
  boundary setting the maximum permissions. A policy that another principal holds too
  (attached to another user, role or group, attached through a group, or another principal's
  boundary, read from GetAccountAuthorizationDetails; or holders unknown) is not capped:
  writing it reaches that principal. The Deny statements of the identity policies are kept for
  an attached policy and dropped for a written or rewritten one (it may be the policy holding
  them). Without a boundary, unchanged. Known limit: paths are compared by pattern, so a write
  that only widens a path the principal already has is not reported for itself (the principal
  is still reported for that path).
- **iam-018: a boundary that may be set only to named policies:** `iam:PutUserPermissionsBoundary`
  / `PutRolePermissionsBoundary` on oneself allowed only with a positive `iam:PermissionsBoundary`
  condition (StringEquals, StringLike, ArnEquals, ArnLike, `...IfExists`; literal ARNs), the
  delegated-admin guardrail of the IAM User Guide (user Zhang and `DelegatedUserBoundary`), was
  CRITICAL "Can replace its own permissions boundary", though only the named policies can be
  set. It is reported now when one of them (read from the account's policies, or the AWS-managed
  one) admits a path the current boundary blocks; a named policy kosty cannot read is not
  reported. Other condition keys, negative operators and values with wildcards are read as
  before (a conditional Allow counts), and so are the other actions of a guarded statement
  (`iam:AttachUserPolicy`, `iam:PutUserPolicy` with the same condition, which names the target
  user's boundary).
- **Every report file is confined, none written through a symbolic link:** only the `--save-to`
  value was resolved and confined to the current directory. The CSV next to an explicit report
  name (`out/report.csv` for `--save-to out/report.json`), each `.sha256` sidecar, the reports
  written to the current directory and the `audit --profiles` files were opened with a plain
  `open()`, which follows a symbolic link planted at that name (`out/report.csv ->
  ../../outside/victim`): a file outside the current directory was overwritten and kosty said
  "CSV report saved", exit 0. Each file's directory is now resolved and confined (unless
  `--allow-outside-cwd`), and the file is opened without following a symbolic link at its name
  (`O_NOFOLLOW`; an lstat check where there is none, Windows): "Refusing to write through a
  symbolic link: <path>", the report not saved, exit 1, also with `--allow-outside-cwd`. The
  `audit --profiles` directory (`./output` by default) is confined the same way. The `--save-to`
  value itself is still resolved, then confined.
- **A kosty.yaml that is there but cannot be followed:** `./kosty.yaml` as a symbolic link to a
  directory kosty cannot search, or a link loop, was skipped with the false warning "cannot
  search the current directory" and the run went on without its `role_arn` / regions (exit 0);
  with `--config-file` the message named the current directory. An entry that exists (lstat
  answers) is present now: "Config file kosty.yaml: a symbolic link kosty cannot follow
  (Permission denied)" (or "Too many levels of symbolic links"), a configuration error, exit 1,
  before the credentials. A dangling link is still no configuration file, and the warning is
  kept for a current directory that cannot itself be searched. The "cannot be searched" message
  names the directory without search permission: HOME (not `~/.kosty`) when HOME has no `x`, an
  ancestor of `--config-file` (not its directory).
- **Full-width formula characters in CSV cells:** a cell starting with `＝`, `＋`, `－` or `＠`
  was written as is; OWASP ("CSV Injection") lists these full-width forms, which "may be
  interpreted as formulas in some locales (e.g., Japanese environments)". They get the leading
  quote of `=`, `+`, `-`, `@` now, in every CSV report.
- **`--days` has a maximum:** `--days 99999999` was accepted and every check using it "could not
  run" (an OverflowError), exit 0. Every `--days` accepts 1 to 36500 (exit 2 above it), and so
  do the kosty.yaml thresholds `idle_days`, `stopped_days`, `ami_days`, `old_snapshot_days`
  (exit 1). A window read from CloudWatch metrics (the idle / oversized EC2 and RDS checks, idle
  SageMaker endpoints, the idle part of `ec2 audit` / `cost-audit`, `idle_days`) is clamped to
  455 days, the retention of their hourly data points ("Data points with a period of 3600
  seconds (1 hour) are available for 455 days", CloudWatch User Guide), with one warning on
  stderr; the stopped-instance age of `ec2 audit --days` keeps the full value.
- **Aurora Serverless v2 MinCapacity:** rds-001 / rds-002 sized a Serverless v2 reader of tier 0
  or 1 as its writer (capped at `MaxCapacity`), ignoring `MinCapacity`: "Each Aurora serverless
  writer or reader can scale between the minimum and maximum capacity values" (Aurora User Guide,
  "How Aurora serverless works"). Writer `db.r6g.large`, `MinCapacity` 64 ACUs: the Serverless
  v2 reader has at least 128 GiB, yet an idle `db.r6g.xlarge` reader (32 GiB) of its tier was
  kept as the failover target, never reported. `MinCapacity` (DescribeDBClusters
  `ServerlessV2ScalingConfiguration`, already read) is a lower bound now: above the writer's
  memory, a tier 0 / 1 reader is the writer scaled up to it; in tiers 2-15 it is a floor (the
  readers smaller than it are no target, the Serverless v2 reader still may be). No floor
  without a provisioned writer to take the vCPUs from.
- **Tests:** iam-018 with a Deny on `role/APP` keeps role `app`'s own-ARN escalation (ARNs match
  case-sensitively); the "(N patterns)" of iam-018's description, README.md, DOCUMENTATION.md
  and SERVICES.md is checked against the code's pattern count.
- **CI:** the test jobs of the release workflows (`publish.yml`, `docker-publish.yml`) checked
  out one commit without tags, so the 3.13.0 comparison skipped there too: they fetch the
  history and tags (`fetch-depth: 0`).
- **Docs:** CONFIGURATION.md named only `~/.kosty` or the directory of `--config-file` as the
  directory whose missing `x` permission exits 1 (HOME and the ancestors do too);
  ARCHITECTURE_V3.md said every IAM check is global (aws-iam-016 is regional).
- **Report files, review:** `audit --profiles` without a save_to (`./output`) ignored
  `save_to_allow_outside: true`, and an `./output` leading outside the current directory was
  refused only after the whole scan, telling to set that option: the option counts now, and
  `./output` is confined before the scan (exit 1, "Aborting scan"). A hard link of another file
  or a FIFO at a report or `.sha256` name was emptied and rewritten, or blocked kosty forever:
  the file is opened without `O_TRUNC`, with `O_NONBLOCK`, and must be a regular file with one
  link before it is emptied ("not a regular file", "it has other hard links"). On POSIX the file
  is created relative to the confined directory, opened once and checked to be the resolved
  path still. A report written whose `.sha256` is refused said "JSON report not saved": it says
  "<report> saved without its .sha256: ...". A threshold above its maximum written under the
  old name `snapshot_days` was reported as `old_snapshot_days`.
- **iam-018: a named boundary the principal may rewrite or create:** a
  `iam:Put*PermissionsBoundary` limited by an `iam:PermissionsBoundary` condition to named
  policies was judged on each named policy's current document. A principal that may also
  rewrite that policy (`iam:CreatePolicyVersion` on it, allowed by its identity policies and its
  boundary), make another of its versions the default (`iam:SetDefaultPolicyVersion`), or create
  it when the account has no such policy (`iam:CreatePolicy` on its ARN) makes it an
  administrator policy and sets it on itself: the AWS delegated-admin example denies the edit of
  the named boundary for this reason ("NoBoundaryPolicyEdit", IAM User Guide, "Permissions
  boundaries for IAM entities"). Identity `iam:*`, boundary allowing the Put of `TeamBoundary`
  (`s3:*`) and `iam:CreatePolicyVersion` on it had no finding (an earlier fix of this version
  reported every such Put; 3.13.0 had no boundary pattern). Such a Put is
  reported now (the other versions are read for SetDefaultPolicyVersion); a Deny on the named
  policy, an AWS-managed one or one of another account keeps the current document.
- **iam-018: lifting a boundary that blocks a write on a shared boundary policy:** removing or
  replacing one's boundary was compared without the grants on the boundary policy itself, even
  when another principal holds that policy too (attached to a role, another user's boundary),
  though writing such a policy is a path: a user whose identity policies allow
  `iam:CreatePolicyVersion` on her boundary `B` (which `B` does not allow), held by role `ops`
  too, and who may delete her boundary had no finding. The comparison is made with those writes too now (and
  without them, as before: a replacement admitting more than the write on `B` still counts).
- **iam-018: identity and boundary grants that meet no resource:** under a permissions boundary
  the grants on other principals' resources met by resource type: identity on
  `user/dev/*` / `role/dev-*`, boundary on `user/team/*` / `role/team-*` gave CRITICAL
  `CreateAccessKey` and `AttachRolePolicy` with no effective permission. A grant is dropped now
  when no Resource pattern of the identity Allow statements covering the action can match an
  ARN one of the boundary's matches (IAM wildcards `*` and `?`, the user's name put for
  `${aws:username}`; NotResource, any other policy variable or any doubt keeps it). A Deny of
  the boundary on another account's roles also removes the identity's AssumeRole into them, and
  the reverse ("an explicit deny in any of these policies overrides the allow"). A lift of the
  boundary these grants hid is reported now.
- **iam-018: an unreadable AWS-managed boundary:** a permissions boundary that is an AWS-managed
  policy whose read failed (AccessDenied on `iam:GetPolicy`) became an empty boundary allowing
  nothing, which hid every path, against the documented rule ("an unreadable boundary is
  ignored"). It is ignored now, as a customer-managed boundary missing from the snapshot is,
  and the error is still recorded (exit 4). iam-008 (admin without MFA) and bedrock-004 (shadow
  AI) read boundaries the same way: an administrator or AI grant under such a boundary is
  reported now.

- **bedrock-011 / bedrock-012 never queried the right period:** both `--deep` checks passed
  epoch milliseconds to CloudWatch Logs `StartQuery`, whose `startTime` / `endTime` are "epoch
  time, the number of seconds since January 1, 1970, 00:00:00 UTC" (CloudWatch Logs API
  reference): the 7-day window started in the year 58,893, so neither check ever reported a
  finding (since they were added). The window is now in seconds, and a `--days` reaching before
  1970 (up to 36500 is accepted) starts at the epoch instead of a negative time botocore
  refuses. Reading real rows for the first time: bedrock-011 ("premium model for simple
  tasks", under 500 input tokens a call) counts the prompt-cache tokens Bedrock logs apart
  (`input.cacheReadInputTokenCount`, `input.cacheWriteInputTokenCount`) as input, so an agent
  with a large cached context is not called simple, and the average is over the calls that
  logged a token count (a throttled call does not lower it); bedrock-012's baseline is the mean per
  hour with at least one call, and its text says "per active hour" (it was "avg"); a value
  such as "60.0" no longer drops the region's other rows.
- **Report in a deep current directory:** since the file was created relative to its
  directory, that directory was opened by its absolute path: in a current directory whose
  absolute path is longer than PATH_MAX (1024 bytes on macOS, 4096 on Linux) the default report
  (no `--save-to`: `audit`, per-service, `kosty ai`, public exposure) was no longer written
  ("JSON report not saved: [Errno 63] File name too long", exit 1, after the whole scan; 3.13.0
  wrote it). The directory is opened from the current directory (`.` for the default report),
  one component at a time with `O_NOFOLLOW`, the checks unchanged (no link followed at its
  name, a hard link or FIFO refused). Review: there, Python 3.13's `resolve()` cannot see a
  symbolic link (ENAMETOOLONG on its lstat), and a relative `a/b/r.json` with `a -> ../outside`
  was written outside the current directory; no link on the way is followed now, on any
  Python: a relative directory name through a link is refused ("Refusing to write through a
  symbolic link"; no command of kosty writes through one, the `--save-to` value and the
  `--profiles` directory being resolved first). A `--save-to` path or the `--profiles`
  directory in such a current directory still fails, as in 3.13.0.
- **A `.sha256` that cannot be written:** only a refused one (a link, a hard link, a FIFO) said
  "saved without its .sha256"; a read-only `.sha256` or a directory at its name said "JSON
  report not saved: [Errno 13] ..." although the report had been overwritten, and the old
  `.sha256` was left, no longer matching (`sha256sum -c` failed). Any failure of the `.sha256`
  after its report now says "<report> saved without its .sha256: <reason>" (exit 1). A refused
  one (a link, a hard link, a FIFO) is named by the reason ("Remove it, or save the report
  elsewhere."); one that failed (read-only, a directory, a full disk) gets a note on what is
  left at that name when something is: whether it still matches the report (lot 174). Nothing is
  deleted (review: removing the stale one could delete a file outside through a directory
  swapped for a link, or a `.sha256` the user had made read-only).
- **Path in a write error:** an OS error of a report write named only the file name
  ("Permission denied: 'r.json'"): it names the path written again, as 3.13.0 did.
- **`audit --profiles` write failures:** a single file that could not be written (a refused
  `.sha256` among them) stopped every remaining write (the CSV, the other profiles, the
  summary), with a message saying both "Could not write the reports" and "saved". Every file is
  tried now and each failure listed ("Reports in output not all saved:", one line per file:
  "not saved: ..." or "saved without its .sha256: ..."), exit 1. A network share that stops
  answering still stops the writes at once (each would wait for the timeout), the failures
  before it printed first.
- **Save location checked before the scan:** with an explicit report name, a symbolic link,
  a hard link, a FIFO or a directory at its CSV sibling or a `.sha256`, and a hard link or a
  FIFO at the report name, were found only after the whole scan, although "✅
  Save location validated successfully" was printed. The names the run writes for its
  `--output` are checked before the scan with the write's rules (from `lstat`: a FIFO is not
  opened; local paths), and checked again at the write. A link at the report name that
  resolves inside the current directory is followed, and an existing directory there is the
  directory written into, as in 3.13.0.
- **Report directory swapped for a link:** a directory replaced by a symbolic link between
  its check and the write failed with a raw "[Errno 20] Not a directory": it says "Refusing to
  write through a symbolic link: <directory>" (by a file: "it changed while being written"). **Tests:** the lot 169 FIFO test is
  guarded by an alarm: a regression of `O_NONBLOCK` fails it within 10 s instead of hanging.
- **Docs:** DOCUMENTATION.md said a symbolic link at any written file's name means "the report
  is not saved"; at a `.sha256` name the report is written ("saved without its .sha256", exit
  1). DOCUMENTATION.md and CONFIGURATION.md describe the checks before the scan, the `.sha256`
  failures and the `--profiles` failure list; CONFIGURATION.md says which reports a current
  directory longer than PATH_MAX allows.
- **bedrock-012 reported models without batch inference:** any bursting `modelId` was
  "batch-eligible ... 50% cheaper": a provisioned model ("Batch inference isn't supported for
  provisioned models"), models absent from the "Supported Regions and models for batch
  inference" table (Stability, Cohere Rerank / Command R+, Titan Text Express, Claude Opus 4.1
  ...) and streaming calls (`ConverseStream`, `InvokeModelWithResponseStream`, interactive) all
  counted. Only the models of that table are reported now; a model kosty cannot match to it is
  not judged (no finding: an unknown id, a context-length variant such as `:200k`, a custom or
  imported model, although the table lists batch support for some custom models), the model
  behind an application inference profile read with `GetInferenceProfile`, and the hourly counts
  are of the logged `operation`
  `Converse` and `InvokeModel` only. The burst filters (peak above 5 times the mean per active
  hour, above 50 calls) run in the query, which returns every model (`limit 10` let ten
  bursting models without batch inference hide the others). The risk text follows the AWS
  wording (select models at a 50% lower price, asynchronous). The baseline stays the mean per
  active hour: an interactive service busy by day with a trickle of calls the other hours can
  still be flagged (a median would flag it too); DOCUMENTATION.md says so.
- **bedrock-011 missed models behind an application inference profile:** the logged
  `modelId` ("The model ID or inference profile ID used for the invocation") of such a call is
  an opaque `...:application-inference-profile/<id>` ARN, never premium. It is resolved with
  `GetInferenceProfile` (`models[].modelArn`), once per profile, region and credentials and only
  for a row the token thresholds flag; an AccessDenied is recorded (exit 4, new IAM action
  `bedrock:GetInferenceProfile`), a deleted profile skipped. A row with input but no output
  token count read as "0 out" (short answers): `count(output.outputTokenCount)` is queried and
  such a model is skipped; "N calls" and the 100-call floor count the calls judged (with a token
  count), not throttled ones. The query reads every model (`limit 10000`; `limit 20` by call
  count could hide a premium model). Its description says "premium Claude models": Opus,
  Sonnet, Mythos and Fable are judged, not other providers' large models.
- **bedrock-011 / bedrock-012 with logging to Amazon S3 only:** both returned a clean "no
  findings" although nothing was analysed (they read the logs with CloudWatch Logs Insights).
  It is recorded as a check that could not analyse ("delivered to Amazon S3 only ... nothing
  analysed", a warning; the exit code is unchanged). No logging at all stays a clean result
  (bedrock-001 reports it).
- **Logs Insights query left running:** only the 30 s timeout stopped a query; a
  `GetQueryResults` error (throttling after the retries) left it running and billed. A query
  the deep checks started is now stopped when the wait times out or `GetQueryResults` fails
  (a `StopQuery` error is ignored, the first error kept). Ctrl-C / SIGTERM of kosty still
  abandon a running query (kosty exits at once and makes no AWS call on that path): AWS ends
  it, "Queries time out after 60 minutes of runtime" (CloudWatch Logs API reference,
  StartQuery).
- **A `.sha256` left in place said not to match:** when the `.sha256` could not be rewritten
  (read-only, a directory at its name), kosty said "the <name>.sha256 left there does not match
  it" whatever it held: a report rewritten byte for byte (a per-service CSV with no finding)
  keeps a matching `.sha256` (`sha256sum -c` passes). The file left there is read the way the
  report is written (no link followed, a FIFO not waited on, 64 KiB at most) and the note says
  "still matches it" when it holds the line kosty would write, "does not match it" when the
  report's digest is not in it, else "the <name>.sha256 there was not rewritten" (a link, a
  directory, a file kosty cannot read, the digest written another way). Still exit 1, nothing
  deleted.
- **Savings that add up to the cent:** each service / command row's savings were rounded to
  cents on their own, so the rows and the account "Total" could add up to a cent more or less
  than the headline (four findings of $3.796 in three rows: $7.59 + $3.80 + $3.80, Total
  $15.19, headline $15.18), in the console, the CSV, the `--profiles` CSV and JSON, and the
  dashboard cards and chart. The cents are now attributed by largest remainder from the
  unrounded amounts (each row within a cent of its exact value, the headline unchanged), the
  same way in the dashboard, whose total also rounds as Python does (it rounded `x * 100`,
  itself rounded: $10.05 for a CLI total of $10.04). Review: every savings total (headline,
  account, profile, `--profiles` summary) is added left to right as the dashboard adds it:
  `sum()` compensates rounding errors since Python 3.12, so 0.001 + 0.092 + 0.302 was $0.39 on
  Python 3.13 and $0.40 on 3.10 and on the dashboard. An infinite figure (a corrupt price) no
  longer stops the report (OverflowError): its rows are rounded alone, `$inf` as in 3.13.0.
- **`audit --profiles` and `./output` before the scan:** without save_to, `./output` was only
  checked for confinement before the scan: a read-only current directory or `./output` was
  found after scanning every profile ("Permission denied", exit 1), while `--save-to output`
  was refused at once. `./output` is validated as a save_to is now (created if absent, a test
  file written and removed). A symbolic link loop there (`ln -s output output`) raised a
  RuntimeError traceback on Python 3.10 to 3.12, whose `Path.resolve()` raises it on a loop;
  every path kosty resolves takes such a loop for an OSError (ELOOP) now: "Path access
  validation failed", exit 1, before the scan.
- **Docs:** the 3.13.1 notes said a directory or a symbolic link at the explicit report name
  is refused before the scan: an existing directory there is the directory the reports go
  into, and a link there that resolves inside the current directory is followed, as in 3.13.0
  (CONFIGURATION.md); what is refused is a name derived from the report name (its CSV
  sibling, each `.sha256`), or a report name that is a loop or leads outside. Those checks
  before the scan are for local paths: a network-share `--save-to` has them checked when
  written only. A refused `.sha256` gets no note on what is left there.
- **Tests:** the alarms of the lot 101 and lot 169 tests ended with `alarm(0)`, cancelling an
  alarm set around pytest (the merge gate's timeout); the alarm is put back, minus the time
  spent (with the default action when the handler before was not set from Python). The IAM wildcard intersection (`_patterns_meet`) is tested on pairs whose literal
  ends agree, so that the automaton decides (`?a?` and `?b?` meet nowhere).
- **iam-018: policy variables in resources (lot 175):** every Resource / NotResource holding a
  policy variable was skipped, so a guarded `iam:Put*PermissionsBoundary` naming
  `policy/dev-boundary` was missed when the user may rewrite (`iam:CreatePolicyVersion`) or
  create (`iam:CreatePolicy`) it through `policy/${aws:username}-boundary`. `${aws:username}` is
  now the user's name (a role's requests have none: the pattern matches nothing, IAM User
  Guide "Policy variables with no value"), `${aws:userid}` is read as matching no resource (an
  `AIDA...` id is a valid name: not modelled), and any
  other variable any value where that keeps a path (an Allow, a Deny's NotResource exception)
  and none where it would remove one (a Deny); the same reading on one's own user or role
  (`user/${aws:PrincipalTag/name}`) and its Deny exceptions. A Deny on
  `policy/${aws:username}-boundary` now closes the rewrite it named. Only in a document with
  `"Version": "2012-10-17"`: without it (or with 2008-10-17), "variables like ${aws:username} are
  treated as literal strings" (IAM User Guide, "Using variables in policies"); a review of this
  lot found such a Deny applied to the user's own policy, and earlier 3.13.1 builds read
  `user/${aws:username}` in such a document as one's own user. No change from 3.13.0, which did
  not model grants on one's own user or own policies.
- **`${*}`, `${?}`, `${$}` (lot 175):** IAM's special characters were read as wildcards
  (`role/${*}` as `role/*`: AttachRolePolicy, AssumeRoleWildcard); they are the literal
  characters (IAM User Guide, "Special characters"), and no IAM name holds `*` or `?`.
- **iam-018: a named boundary whose name is taken (lot 175):** a named boundary absent from
  the account was assumed creatable even when another policy has its friendly name under
  another path; IAM names are unique per account, not distinguished by case (CreatePolicy):
  CreatePolicy would fail, and the path is no longer reported. Deleting that other policy
  first (`iam:DeletePolicy`), then creating the named one, is not modelled.
- **StringLike on ARN keys (lot 175):** `StringLike aws:SourceArn "arn:aws:cloudwatch:*:<own>:*"`
  was read as pinned to the account; StringLike's `*` (or a run of `?`) crosses `:`, and a
  CloudWatch alarm name may hold `:` ("only UTF-8 characters", PutMetricAlarm): another
  account's alarm `x:<own>:y` matches. A wildcard before the account field now pins nothing,
  except behind a literal partition for S3 access point, SNS topic and SQS queue ARNs (names
  without `:`); the bucket-name reading (`arn:aws:s3:::my-bucket`) also needs a literal
  `arn:<partition>:s3:` (`arn:*:s3:::my-bucket` matches an alarm named `x:s3:::my-bucket`).
  Public exposure (SNS, SQS, S3), s3-009, lambda-002, bedrock-010 and "Deny unless"
  `StringNotLike` read it so; `ArnLike` / `ArnEquals` (per field) are unchanged.
- **rds-014 and RDS Custom (lot 175):** RDS Custom instances were reported MEDIUM "Auto minor
  version upgrade disabled", a setting AWS requires there ("If you create an RDS Custom DB
  instance, you must set `AutoMinorVersionUpgrade` to `false`", CreateDBInstance); they are
  skipped, as rds-007 does. The other RDS checks already skip RDS Custom or apply to it.
- **bedrock-005 / sagemaker-005 endpoints (lot 175):** only `com.amazonaws.<region>.bedrock-runtime`
  / `sagemaker.api` were looked for: an account with only the FIPS endpoint service
  (`bedrock-runtime-fips`, Bedrock User Guide; `sagemaker.api-fips`, PrivateLink Guide), as in
  GovCloud, was told it had none. An endpoint deleting, deleted, rejected, failed or expired
  (VpcEndpoint `State`) counted as present; it no longer does (pending or partial ones still do).
- **Public exposure rating (lot 175):** a ✗ or unknown entry counted as a protection, so a
  resource with no protection in place was HIGH "Exposed & Partially Protected": a
  world-readable S3 bucket always was (its account Block Public Access entry is ✗ or unknown).
  Only the protections that hold count now: a ✗ or unknown one counts as none, and a resource
  with none is CRITICAL "Exposed & Unprotected" (an NLB with only TCP 443, "HTTPS unknown",
  included).
- **Public exposure: EC2 behind closed security groups (lot 176):** an instance whose security
  groups admit nothing from the internet had no security-group entry (RDS and Redshift say
  "SG … restricted ✓"): with IMDSv1 its only entry, "IMDSv2 ✗", made it CRITICAL "Exposed &
  Unprotected" since lot 175 (3.13.0: HIGH). It carries "SG restricted ✓" now (HIGH with IMDSv1,
  INFO with IMDSv2); rules that could not be evaluated give "SG rules unknown".
- **Public exposure: Lambda function URLs and their resource policy (lot 176):** with AuthType
  NONE "the function's resource-based policy is always in effect and must grant public access":
  without `lambda:InvokeFunctionUrl` granted to everyone every call answers 403 Forbidden (Lambda
  Developer Guide, "Control access to Lambda function URLs"). kosty never read the policy, and
  counted "CORS restricted ✓" as a protection (CORS only tells browsers which pages may read the
  answers). It now reads the function's (or alias's) policy: no statement granting
  `lambda:InvokeFunctionUrl` to everyone (no policy, a named account, a pinned caller, a
  `lambda:FunctionUrlAuthType` condition other than NONE) means not exposed, as for a bucket or a
  queue whose policy opens nothing; a grant gives "Resource policy ✗ (…granted to everyone)"; an
  unreadable policy (AccessDenied on `lambda:GetPolicy`) is recorded and the URL kept with
  "Resource policy unknown". `lambda:InvokeFunction` is not required as well: AWS requires it for
  the URLs created since October 2025, an older URL may answer without it. A Deny statement in
  the function policy is not read.
- **iam-001: admin roles (lot 176):** a role was "admin" only with the AWS-managed
  AdministratorAccess attached: an unused role with an inline or customer-managed Allow `*` on
  `*` was HIGH "Unused role", though the check says "admin roles flagged critical". It uses
  iam-008's test now (`grants_everything`: every action on every resource, the IAM writes not
  denied, no narrower permissions boundary), from the IAM snapshot the other IAM checks share,
  else role by role (with the permissions boundary GetRole returns): such a role is
  CRITICAL, and AdministratorAccess under a Deny on `iam:*` or a narrower boundary is HIGH.
- **Public exposure: only access restrictions are rated (lot 176):** encryption at rest, HTTPS
  / TLS, throttling, audit logging, CORS and EKS's private endpoint (the public endpoint stays as
  open as its CIDR list: EKS User Guide, "Cluster API server endpoint") counted as protections:
  an RDS open to the internet but encrypted, or an EKS endpoint open to 0.0.0.0/0 with audit
  logging, was "Partially Protected". They are listed under "Not rated" in the issue and no
  longer change the rating; security groups, CIDRs, VPC, authentication, resource policies,
  Block Public Access, WAF and IMDSv2 (it keeps an SSRF from reading the instance's credentials)
  are rated. Rated now too: an API Gateway resource policy without a statement open to everyone
  ("Resource policy restricted ✓"), OpenSearch fine-grained access control (✓ unless anonymous
  access is on: OpenSearch Service Developer Guide, "Fine-grained access control"). A REST API
  with no stage is not reported: it is invoked through a stage ("Before you can invoke an API,
  you must deploy it", API Gateway Developer Guide). The S3 "Account PublicAccessBlock ✓" entry
  could not be produced (its four settings on, no bucket is public) and is gone.
- **Public exposure: load balancer security groups, CloudFront signed URLs (lot 176):** with
  HTTPS no longer rated, an NLB, a Classic LB or a CloudFront distribution without WAF had no
  rated entry and was CRITICAL whatever restricted it, because kosty never read those
  restrictions. Load balancers now carry their security groups' entry (the groups' rules
  together, as for EC2, against the listener ports; one batched DescribeSecurityGroups): "SG
  restricted ✓" (rated) when no listener port is open to the internet. An internet-facing load
  balancer exists to take internet traffic on its listeners, so a group open on them is the
  exposure itself, not a missing protection: "SG open to internet on listener ports … (public by
  design)" is shown, not rated (a WAF-protected public website stays INFO); ports that are no
  listener's reach nothing. An ALB / NLB reached over IPv4 only (or IPv6 only:
  `dualstack-without-public-ipv4`) is judged on that family, a Classic LB on IPv4 (it has no IPv6
  address in a VPC). An NLB created without security groups lets "all client traffic ... reach
  the Network Load Balancer listeners" and its targets' groups decide (ELB User Guide for Network
  Load Balancers): not read, shown as unknown, not rated, as are groups or listeners that cannot
  be read (the truth is restricted or open by design, never a missing protection). Security groups
  of EC2 instances, RDS and Redshift are unchanged: an open port there is a missing restriction.
  CloudFront: a cache behavior with a trusted key group or
  trusted signer requires signed URLs or cookies for its files ("Specify signers", CloudFront
  Developer Guide), and the first behavior a path matches wins: "Signed URLs / cookies ✓" only
  when every behavior requires them; on some paths only, the others public (the site's purpose),
  shown, not rated; no entry when none does (a public site); geo restriction is shown, not rated.
- **Public exposure and iam-001 / iam-009, review of lot 176:** an OpenSearch domain without an
  access policy had no access-policy entry (CRITICAL with lot 176's rating), though a request is
  then allowed only by an identity-based policy of the account (neither allowed nor denied in
  either policy: Deny, OpenSearch Service Developer Guide, "When policies collide"): "Access Policy
  ✓ (none: IAM principals of the account only)", as a policy naming the account's principals. A
  load balancer's listener ports were compared with the rules of any protocol (a UDP rule open to
  the internet "opened" an HTTPS listener): HTTP / HTTPS / TCP / TLS / SSL listeners now meet the
  TCP rules, UDP / QUIC (over UDP, RFC 9000) / GENEVE (UDP 6081) ones the UDP rules, TCP_UDP /
  TCP_QUIC and unknown protocols both (all-traffic rules both; ICMP none). An AWS_IAM
  Lambda URL whose policy grants `lambda:InvokeFunctionUrl` to Principal `*` without a caller
  pinned lets any principal of any AWS account invoke it (as S3 AuthenticatedUsers): "Auth AWS_IAM
  (any AWS account allowed by the policy) ✗" instead of "Auth AWS_IAM ✓"; when that policy cannot
  be read, "Auth AWS_IAM ✓" stays (authentication is known) next to "Resource policy unknown
  (unreadable)", which counts as none: HIGH "Partially Protected"; the same case for API
  Gateway AWS_IAM methods (a resource policy open to `*`) is not modelled yet. iam-001 without the
  IAM snapshot reads the permissions boundary GetRole returns (it was ignored), and looks the
  snapshot's roles up by name. iam-009 adds `gamelift:GetInstanceAccess` (a user name and a
  password or RSA private key), `gamelift:GetComputeAccess` (temporary AWS credentials) and
  `ivs:GetStreamKey` / `BatchGetStreamKey` (the stream key's value) to the sensitive reads (API
  references); `connect:GetFederationToken` (the caller's own Connect token) is not one. Known
  limits: security-group sources given as prefix lists are not expanded (a customer-managed list
  may hold 0.0.0.0/0; the CloudFront origin-facing list admits any distribution); a Lambda alias
  URL reads only the alias's policy (whether a grant on the unqualified function covers it is not
  settled); a Deny in a Lambda function policy is not read.
- **iam-009: credential-issuing reads (lot 176):** `redshift:GetClusterCredentials`,
  `GetClusterCredentialsWithIAM`, `redshift-serverless:GetCredentials` (temporary database
  credentials), `glue:GetConnection(s)` (the connection password unless `HidePassword`),
  `lambda:GetLayerVersion` (a link to the layer's code, as `GetFunction`),
  `lightsail:GetInstanceAccessDetails`, `GetRelationalDatabaseMasterUserPassword` and
  `emr-containers:GetManagedEndpointSessionCredentials` on every resource were LOW "read-only"
  (Get prefix); they are HIGH "sensitive reads" (Service Authorization Reference: access level
  Write for all but the Glue and Lambda ones).
- **cloudtrail-001 wording (lot 176):** "Zero audit trail — blind to all API activity" (no trail)
  and "No API activity is being recorded" (trail stopped) ignored the CloudTrail Event history,
  always on, separate from any trail, with the last 90 days of management events of each region
  (CloudTrail User Guide). The risk now says so: no data events, nothing kept beyond 90 days or
  delivered to S3 / CloudWatch Logs.
- **`audit --profiles` total and lines (lot 177):** whether a resource was seen by two profiles
  was decided over every finding, so a resource listed twice inside one profile (an instance
  with a cost finding and a $0 security finding), or seen by one profile with a saving and by
  another without, took the total from the raw savings: two accounts with a $1.004 idle
  instance each, lines $1.00 + $1.00, "Total Savings: $2.01" (console and summary JSON).
  Profiles that price no resource in common are now simply added; profiles linked by a
  resource both price count it once, at most the sum of their lines (profiles of one account
  with $0.004 each, $0.003 of it shared, totalled $0.01 over lines of $0.00).
- **Invalid retry settings (lot 177):** an `AWS_RETRY_MODE` such as `Adaptive` or `bogus`
  (botocore's InvalidRetryModeError), or an `AWS_MAX_ATTEMPTS` / AWS profile `max_attempts`
  that is no whole number of 1 or more, failed every check of a "completed" scan (exit 1) with
  the default chain, an `aws_profile` with keys or an SSO profile, and with an `aws_profile`
  naming a ~/.aws/config role profile (after botocore's MFA code with `mfa_serial`); with
  kosty.yaml `role_arn`, the AssumeRole STS client refused it: "Failed to assume role", exit 3
  (after the MFA code with `mfa_serial`); `--organization` without `role_arn` stopped at
  "organization: access validation failed" (exit 1); and an `AWS_RETRY_MODE`, attempts value or
  AWS profile `retry_mode` containing an error code name (`AWS_RETRY_MODE=ExpiredToken`,
  `retry_mode = ExpiredToken`) exited 3 everywhere, as expired credentials ("Failed to assume
  role" with `role_arn`). Each is a configuration error
  naming the setting and the values allowed, exit 1, before any AWS call and any MFA code, in
  single runs, `--organization` and each `--profiles` profile using it. `AWS_MAX_ATTEMPTS` and
  the profile's `max_attempts` are not read (nor checked) when kosty.yaml sets `max_retries`,
  as botocore does not read them then; 3.13.0's other clients did: with an SSO profile, a
  ~/.aws/config role profile (every check failing, exit 1), `role_arn` ("Failed to assume
  role", exit 3) and `--organization` (its access validation, exit 1). An AWS profile
  `retry_mode` that is no retry mode is replaced by `standard`, as 3.13.0 did silently for its
  check clients, now with a warning naming the profile and the value; the run goes on.
  3.13.0's other clients read that value and refused it: with an SSO profile and a
  ~/.aws/config role profile (every check failing, exit 1), with `role_arn` ("Failed to assume
  role", exit 3, for `[default]`'s or the `aws_profile`'s `retry_mode`) and with
  `--organization` (its access validation, exit 1); and one containing an error code name
  (`retry_mode = ExpiredToken`) on every path (exit 3, lot 182: measured on 3.13.0). These now
  scan.
- **Cents beyond $45 trillion a month (lot 177):** the cents left after rounding each row down
  were handed out one per row per pass: figures of about 1e25 $/month left about 1e16 cents,
  a practically endless loop (CLI and dashboard). The passes are counted instead, and a total
  of 2^52 cents or more (where floats no longer hold every cent), or an infinite one, has each
  row rounded alone, as 3.13.0 did (so are amounts whose cents, added row after row, reach
  that bound); the dashboard then rounds each card as the CLI does (`round(x, 2)`: $0.12 for
  0.125, where it showed $0.13). The dashboard rounded a total of x.5 cents up where Python's
  `round()` goes to the even cent (between $22.5 and $45 trillion a month, a card could be a
  cent off the CLI's row): it rounds as Python now.
- **Symbolic link loop message (lot 177):** a loop at `./output` or a `--save-to` directory
  said "[Errno 17] File exists" on Python 3.13 (whose `Path.resolve()` returns a loop
  unresolved) and "Too many levels of symbolic links" on 3.10 to 3.12: the latter on every
  Python (exit 1 before the scan, unchanged).
- **Dashboard amounts as the CLI writes them (lot 177):** the dashboard wrote each amount with
  `toFixed(2)`, which rounds the binary value with a tie going up: a finding of $0.125 (or
  $26.125, $7.625) read $0.13 where the CLI, which writes Python's `f"{x:.2f}"`, says $0.12.
  Every amount it writes (findings, cards, totals, annual figures, chart and its tooltip, the
  empty-report note) now has the CLI's digits: the exact value to the nearest cent, a tie to
  the even cent, figures of 1e21 and more with their exact digits, an infinite one "inf" (the
  console's thousands separators are not written). The dashboard's `round(x, 2)` of its totals
  and cards built its cents from x × 100, which is inexact from about $4.5e13 on
  ($74,567,129,437,223.83 read .81; 3.13.0 misrounded other figures there); it is now Python's `round(x, 2)` exactly.
- **Docs (lot 177):** the notes listed a report name leading outside the current directory
  among the cases 3.13.0 scanned before writing through: 3.13.0 already refused it before the
  scan with the same message.
- **Tests (lot 177):** rds-001's left-to-right cluster price is tested on the check (four
  members whose `sum()` and left-to-right sum round apart on Python 3.12+), not on its source
  text; the `--profiles` total is tested on lines whose two sums differ.
- **EBS Adaptive and Multi-AZ volumes (lot 178):** ebs-001 (detached volume) and ec2-001
  (stopped instance) priced a `gp3a` / `io2a` volume (EBS Adaptive volumes, billed for the data
  they hold) at $0.10 per provisioned GB with its IOPS unbilled (a detached 1,000 GiB io2a with
  20,000 IOPS: $100.00/mo, where its IOPS alone are $1,300), and a Multi-AZ (`multi-az-1`) gp3
  / io2 volume at the single-AZ prices (half). DescribeVolumes does not give the data an
  Adaptive volume holds: its provisioned IOPS and throughput are priced (gp3a has no free
  baseline: $0.005 per IOPS and $0.04 per MiB/s; io2a has io2's IOPS tiers) and the risk says
  "the data it holds is billed too, not included". Multi-AZ volumes have their own prices (gp3
  $0.16 per GB-month, $0.010 per IOPS above 3,000, $0.080 per MB/s above 125; io2 $0.25 per
  GB-month, IOPS $0.13 / $0.091 / $0.0637 by tier). botocore before 1.44.16 (the 1.43.1 minimum
  included) drops the Multi-AZ field: such a volume keeps the single-AZ price there. io2's IOPS above 64,000 cost
  $0.03185, the price list's figure (it was $0.032, as the pricing page rounds it). ebs-007
  (low I/O) no longer advises copying an Adaptive volume to a smaller one, which saves
  nothing: it says what is billed and that unneeded provisioned IOPS (and gp3a throughput)
  can be lowered.
- **RDS for PostgreSQL prices (lot 178):** rds-001 to rds-004 priced RDS for PostgreSQL at the
  MySQL rate, with no note, though PostgreSQL is 4% to 9% higher on the `db.t2`, `db.t3`,
  `db.m4`, `db.m5`, `db.m6g`, `db.m6i`, `db.r4`, `db.r5`, `db.r6g`, `db.r6i` and older classes
  (a `db.r5.2xlarge` $700.80/mo instead of $730.00). They use PostgreSQL's own prices (the
  newer families cost the same as MySQL).
- **RDS for Db2 and Oracle prices (lot 178):** Db2 (bring-your-own-license or AWS Marketplace,
  whose instance prices are PostgreSQL's: Standard Edition on every class, Advanced Edition
  but for 7 classes up to $0.003/hour apart) was priced at the MySQL rate, with no note for
  bring-your-own-license: up to 6.2% low (a `db.m6i.2xlarge` $499.32/mo instead of $519.76), 61
  of its 84 classes unpriced; Oracle bring-your-own-license too, with no note: up to 7.3% high
  (`db.r5`, `db.r5b`, `db.r5d`, `db.r6i` ...: a `db.r6i.24xlarge` $8,760.00 instead of
  $8,164.32), its `db.m6i.metal` / `db.r6i.metal` priced as a large size ($124.83 instead of
  $5,991.84), 197 of its 256 classes unpriced (`db.m8i`, `db.x2idn`, `db.r5.2xlarge.tpc2.mem4x`
  ...). Both use their
  own prices from the price list now (Oracle Standard Edition 2 and Enterprise Edition share
  them); the Db2 Marketplace licence is still said to be billed on top. The engines still
  priced at the MySQL baseline say so: Aurora and licence-included engines (higher, now
  "usually higher": SQL Server's `db.m8a` / `db.r8a` instance prices, whose licence is billed
  apart, are 5% below), and,
  new, SQL Server bring-your-own-media and RDS Custom for Oracle ("price differs": 7% below
  to 75% above), which had no note.
- **RDS classes priced (lot 178):** 122 Single-AZ classes of the price list were still "price
  unknown" (no saving) after the storage-optimized families (213 in 3.13.0): `db.m7i`, `db.r7i`, `db.m8g`, `db.r8g`, `db.m8a`, `db.r8a`, `db.m9g`,
  `db.r9g`, `db.x2g`, `db.r5b`, `db.m6in`, `db.r6in` and the previous-generation `db.m1`,
  `db.m2`, `db.m3`, `db.r3`, `db.t1`; the family scaling mispriced 12 others (`db.m7g`
  above large, `db.r7g` from 4xlarge, `db.m4.4xlarge` and `db.m4.10xlarge`, by up to $11.68/mo). Every
  Single-AZ class of the MySQL / PostgreSQL price list (305, us-east-1) is listed, at its
  price; the Multi-AZ DB cluster classes already were.
- **s3-001 and incomplete multipart uploads (lot 178):** a bucket whose only content is
  incomplete multipart uploads (their parts are billed until the upload is completed or
  aborted; s3-002 reports those older than 7 days) was "Empty bucket ... Minimal cost".
  s3-001 lists the bucket's multipart uploads too (`s3:ListBucketMultipartUploads`, already in
  the documented policy for s3-002) and no longer reports it; s3-003 is unchanged.
- **rds-002 smallest classes (lot 178):** when the orderable classes cannot be read, rds-002
  takes the smallest size of each family from a rule, which knew no engine: it advised
  classes the engine does not offer (a SQL Server Enterprise `db.m5.xlarge` "downsize to
  db.m5.large", an Oracle or Db2 `db.t3.small` to `db.t3.micro`, an Aurora PostgreSQL
  `db.t3.medium` to `db.t3.small`) or "a smaller class" with "price unknown" (`db.x2idn.16xlarge`,
  `db.x2iezn.2xlarge`). Each engine's smallest size of each family now comes from the price
  list (26 engines, 428 families; it differs from the rule for Aurora, RDS Custom, Db2, Oracle
  and SQL Server: SQL Server Enterprise starts at xlarge on 20 families, Standard's `db.t3` at
  xlarge, Web's `db.t2` / `db.t3` at small ...). A low-CPU class with
  no smaller class kosty knows (Oracle's `db.r5.2xlarge.tpc2.mem4x` ...) says "no smaller class
  known in its family", and a priced class whose smaller one is not priced names that one,
  where both said "price unknown for" the class itself.
- **iam-008 / iam-018: the permissions boundary without GetAccountAuthorizationDetails (lot 179):**
  when that call is denied, the per-principal path never read the boundary: ListUsers and
  ListRoles do not return it (IAM API Reference) and neither check asked GetUser / GetRole, so
  AdministratorAccess within a read-only boundary was HIGH "Admin access without MFA" (iam-008)
  and CRITICAL "full administrator access (every escalation path)" (iam-018), and a principal
  allowed to delete its own boundary was not reported (lot 176 fixed iam-001 alone). Both read
  it now, and iam-001 with them, applied as on the snapshot path (the boundary's own-policy
  scopes, the policies an `iam:PermissionsBoundary` condition names). GetUser / GetRole are
  asked only when the boundary can change the verdict: iam-008 for an administrator, iam-018 for
  a principal with a path or an Allow of `iam:Delete/Put*PermissionsBoundary`,
  `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion` or a NotAction. A boundary that cannot
  be read is ignored, the error recorded, as on the snapshot path. That path reads no policy
  versions and not who else holds a policy (each counts as held by another principal too), and
  does not model rewriting or creating a named boundary before setting it.
- **iam-009: Get actions that return secrets or stored data (lot 179):**
  `elasticmapreduce:GetClusterSessionCredentials` (a cluster password),
  `redshift:GetIdentityCenterAuthToken`, `gamelift:GetComputeAuthToken`, `ebs:GetSnapshotBlock`
  (snapshot data) and others on every resource were LOW "grants read-only actions". Get /
  BatchGet operations of botocore's models whose answer holds credentials, a password, token or
  key, or a blob / stream, were reviewed against their API reference and the Service Authorization
  Reference (a first pass; lot 182 redid the sweep): those returning a secret (session endpoints and tokens, CodePipeline job
  credentials, DataZone credentials,
  Amplify basic-auth, Glue job source-control tokens, IoT rule tokens ...) or stored data
  (Glacier job output, MediaStore objects, Kinesis Video media, HealthOmics and HealthImaging
  data, WorkMail messages, AppConfig configurations, IoT shadows, Athena result streams ...) are
  HIGH "allows sensitive reads". Credentials of the caller itself (`sts:GetSessionToken`,
  `ecr:GetAuthorizationToken` ...) or limited by its own grants (`lakeformation:GetDataAccess`,
  which AWS's suggested Lake Formation data analyst policy allows on `*`, Lake Formation's
  temporary Glue table / partition credentials and work unit results, `s3:GetDataAccess`),
  generated values and metadata stay LOW (docs/SERVICES.md).
- **cloudtrail-001 and CloudTrail Lake (lot 179):** without a logging trail the risk said "only
  the 90-day Event history of management events remains", though a CloudTrail Lake event data
  store may record them (kept up to 3,653 days). The check lists the region's event data stores
  and reads each one (`cloudtrail:ListEventDataStores`, `cloudtrail:GetEventDataStore`, added to
  the documented policy: ListEventDataStores no longer returns a store's status nor its
  selectors): ingesting (`ENABLED`) stores whose selectors take every read and every write
  management event (in one store or across several; a selector with only `eventCategory` and
  `readOnly`, compared with `Equals`) make the finding MEDIUM, naming them (no trail delivers the
  events to S3 or CloudWatch Logs: CloudTrail.1 still wants a multi-region trail); part of them
  (read or write only, or a selector narrowed by `eventName`, `eventSource`,
  `userIdentity.arn` ... or another operator), HIGH; none, CRITICAL, the text saying no trail or
  event data store of the region records them (a multi-region store of another region is not
  listed there); a list or store that cannot be read, CRITICAL (unless the stores read record
  every management event), the error recorded and the text saying the stores could not be read.
  A store counts for the scanned region when it is multi-region (`MultiRegionEnabled`) or its
  ARN names that region; one deleted between the list and its read is skipped.
  AWS closes CloudTrail Lake to new customers from May 31, 2026 (CloudTrail API Reference,
  ListEventDataStores); existing stores keep working.
- **Public exposure: wide public CIDRs (lot 179):** a security group admitting 0.0.0.0/1 (half of
  the IPv4 internet) gave "SG restricted ✓". A rule admitting a public CIDR as wide as sg-005's
  "wide CIDR" (IPv4 /16 or wider, IPv6 /48 or wider; the same helper, outside the private,
  shared, loopback, link-local and unique-local blocks) now counts as open to the internet: EC2
  "SG open ports: … (wide public CIDR …) ✗", RDS / Redshift "SG … open to wide public CIDR … ✗",
  a load balancer listener port "open to internet … (public by design)" (not rated). The ports
  it opens are added to those open to the whole internet.
- **README public exposure coverage (lot 179):** "Map everything publicly exposed … ECR … and
  snapshots": only ECR Public repositories are listed; private ECR repository policies and public
  AMIs are not checked. The README and docs/SERVICES.md say so.
- **Docs: public exposure rating (lot 179):** the upgrade note and SERVICES.md said a Lambda
  URL with AuthType NONE is reported only when its policy grants it to everyone: one whose
  policy cannot be read is reported too (CRITICAL, "Resource policy unknown (unreadable)").
  CLI_REFERENCE.md said public exposure evaluates TLS and encryption, which are shown, not
  rated; the README's rated list lacked VPC attachment and its not-rated list EKS's private
  endpoint and absent or unreadable load balancer groups; a lot 175 upgrade note said "every
  entry" for "every rated entry". README, SERVICES.md, CLI_REFERENCE.md and the notes now give
  the same rated and not-rated entries.
- **Retry setting of the credentials file (lot 180):** a `max_attempts` or `retry_mode` written
  in the shared credentials file (`[p]` of `~/.aws/credentials`, which botocore merges over the
  config file's `[profile p]`, its values winning) was said to be "in AWS profile 'p' (AWS
  config file)" by the configuration error or the warning: they name the file botocore read it
  from, "(AWS credentials file)".
- **`--profiles`: configuration errors are not credential failures (lot 180):** a profile's
  failure counted as a credentials failure (exit 3) when its message merely contained an error
  code name: a refused retry setting quotes the value (`AWS_RETRY_MODE=ExpiredToken` exited 3,
  a single run 1), a profile named `ExpiredToken` whose regions are all excluded exited 3, and
  one whose STS could not be reached 3 rather than 5. kosty's configuration errors (1) and STS
  unavailability (5) are judged by their kind, and botocore's own errors by their type, never
  by their text, which quotes profile names, endpoints and values (a source profile named
  `ExpiredToken` without credentials now says "could not be loaded", exit 3 as before, not
  "expired or unusable ... run `aws sso login`").
- **Docs (lot 180):** the lot 177 bullet and upgrade note said what 3.13.0 did with an invalid
  retry setting for the default chain and a plain `aws_profile` only: they now say it for
  kosty.yaml `role_arn` ("Failed to assume role", exit 3), an SSO profile, a ~/.aws/config
  role profile and `--organization`, where 3.13.0 also refused an invalid profile `retry_mode`
  and invalid attempts kosty.yaml `max_retries` replaces (these now scan), and for values
  containing an error code name (exit 3).
- **Names in AWS error messages (lot 180):** an AWS error whose message quoted a name containing
  a credentials error code was a credentials failure: an UnauthorizedOperation naming a
  service control policy `ExpiredTokenGuard` exited 3 (not 4), and an InvalidParameterValue
  quoting a tag value `ExpiredTokenCleanup` stopped its check as expired credentials would
  and exited 3 (not 0), in single runs and `--profiles` alike; with `--profiles`, a profile
  whose organization scan could not start (Organizations AccessDenied naming
  `ExpiredTokenGuard`) exited 3 where the single run exits 4. An AWS answer is a credentials
  error by its error code only (ExpiredToken, RequestExpired, SignatureDoesNotMatch ...), for
  the exit code and for the check that met it; errors without an AWS answer (no credentials,
  an expired SSO login, a failing credential_process) are read as before. Permission errors
  are still found in the text: an InvalidParameterValue quoting a name with `AccessDenied`
  in it still exits 4.
- **SQL Server and Oracle licence prices (lot 181):** SQL Server Developer Edition
  (`sqlserver-dev-ee`, created with the `bring-your-own-license` licence model) was priced at
  the MySQL rate with no note (no bring-your-own-license instance got one, whatever its engine),
  though the engines still priced at that baseline were to say so: it costs 1.1x to 1.75x that
  rate (an idle `db.m6i.xlarge` $249.66/mo instead of $438.00), 51 of its 97 classes "price unknown"
  (`db.m8i`, `db.r8i`, `db.x2m` ...). rds-001 to rds-004 now use the SQL Server prices of the
  price list (AmazonRDS and, for the licence fees, AmazonRDSOCPULicenseFees). On `db.m7i`,
  `db.r7i`, `db.m8a`, `db.r8a`, `db.m8i`, `db.m8id`, `db.r8i`, `db.r8id` and `db.x2m` the price
  list bills the licences apart ("Unbundled Licensing"): the instance price, the same for every
  edition and licence model offering the class, plus per vCPU of the instance the Windows
  licence ($0.046 an hour, every edition: Developer Edition, which has no SQL Server licence
  fee, and bring-your-own-media, whose SQL Server licence is the customer's, pay it too) and,
  licence-included, the SQL Server licence (Enterprise $0.375, Standard $0.12, Web $0.017 an
  hour, for 4 vCPUs at least: Microsoft's minimum). The vCPUs are the class's defaults (half
  the EC2 vCPUs from 2xlarge: RDS disables simultaneous multithreading, or half the cores on
  AMD) or the instance's `ProcessorFeatures` (Optimize CPU); when kosty cannot read them, the
  risk says "licence fees per vCPU not included: vCPU count unknown". A Multi-AZ instance
  counts the instance twice and the licence fees once: the SQL Server licence is billed for the
  active instance ("RDS optimizes to reduce SQL Server software charges for only a single
  active node", AWS, 2025-12); the standby's Windows fee, thought undocumented, was left out
  and its amount given in the risk, but the price list bills it (lot 185 below: counted now):
  rds-004 saves the standby's instance price, rds-002 the difference of the totals. rds-002 prices the smaller class with as many vCPUs as the
  instance has when Optimize CPU set them, up to what that class allows and rounded up to a
  core count it offers (a `db.m8a.12xlarge` offers 1 to 6 cores, then 12, 18 ...), and no RDS
  check reports a negative saving: a dearer smaller class is "costs more than ...: no
  saving". A Developer
  Edition `db.r7i.xlarge` was $365.00/mo (MySQL rate, no note), it is $499.32; a
  licence-included Standard `db.m7i.large` $129.94, it is $547.50; bring-your-own-media
  got the MySQL rate and "price differs". Developer Edition's `db.m6i` / `db.r6i`, whose
  licences are in the price, have their own prices too.
  Oracle Standard Edition 2 licence-included has its own prices too (2x to 2.6x the MySQL ones
  it had; 8 of its 48 classes were unpriced). Licence-included SQL Server on the older families,
  whose licence is in the price (1.2x to 8x the MySQL rate, and Multi-AZ not twice the
  Single-AZ price for Enterprise and Web, which the checks assume), Aurora and RDS Custom keep
  the MySQL baseline and its note; every other engine or licence model priced there says so
  too (SQL Server Enterprise, Standard or Web and RDS Custom for SQL Server with
  `bring-your-own-license`: "price differs").
- **rds-002: SQL Server Standard Developer's smallest classes (lot 181):** without the orderable
  classes, rds-002 took a Standard Developer (`sqlserver-dev-se`) `db.x2m.xlarge`, the smallest
  `db.x2m` of the price list, for one it could downsize to `db.x2m.large`, a class no SQL
  Server edition offers: lot 178's table of each engine's smallest classes left out
  `sqlserver-dev-se` (botocore lists the engine name). It now starts at xlarge.
- **rds-002: a smaller class at the same price (lot 181):** an Oracle bring-your-own-license
  `db.m6i.metal`, `db.m6id.metal`, `db.m6in.metal`, `db.r6i.metal`, `db.r6id.metal`,
  `db.r6in.metal`, `db.x2idn.metal` or `db.x2iedn.metal` at low CPU said "price unknown for
  db.r6i.24xlarge", the class it suggests, though that class is priced, the same as the
  `.metal` one (price list). The finding stays, with no saving, as the other downsizes without
  one (the low CPU is still reported), and says why: "(db.r6i.24xlarge costs the same as
  db.r6i.metal: no saving)".
- **Docs (lot 181):** the lot 178 upgrade note said "every RDS class of the price list is
  priced": every Single-AZ class of MySQL, MariaDB and PostgreSQL was, but licence-included SQL
  Server had 60 of its 158 Enterprise classes "price unknown", 44 of 136 Standard and 24 of 85
  Web, as had SQL Server bring-your-own-media, Developer Edition and Oracle SE2
  licence-included (above). The note now names the classes priced; it no longer says SQL Server
  bring-your-own-media is "price differs" (it has its own prices). Still "price unknown":
  licence-included SQL Server's `db.x1`, `db.x1e` and `db.z1d`, RDS Custom for Oracle's
  `db.x2iezn`.

- **iam-009: the Get sweep redone (lot 182):** the lot 179 notes and SERVICES.md said every Get /
  BatchGet of botocore's models whose answer holds a secret or a blob had been reviewed, yet
  `ivs:GetIngestConfiguration` (the ingest stream key), `iot:GetRetainedMessage` (a message
  payload), `amplifybackend:GetBackendAuth` (OAuth client secrets, an Apple private key),
  `wickr:GetOidcInfo` (a client secret), `cloudfront:GetFunction` (function code) and
  `codeartifact:GetPackageVersionAsset` (a package file) were LOW "read-only". Every Get / BatchGet
  operation of botocore 1.44.19 and 1.43.1 whose answer has a member named after a password,
  secret, credential, private key, session / access / refresh / ID token, API key, connection
  string, presigned or signed URL, passphrase, key material, key, value, user data, environment,
  body, content, payload, data, blob, certificate, code, download URL or URL, or a blob / stream
  (1,008 operations, 2026-12-11), then the members botocore marks "sensitive" whose name holds
  token, key, secret, password, credential, passphrase or private, was classified from its API
  reference: sensitive (a secret of a resource, a third party or another identity; environment
  variables returned in clear, as `lambda:GetFunctionConfiguration`; deployed code, as
  `lambda:GetFunction`; stored data, as `s3:GetObject`), caller-own, or metadata. 124 more
  actions are HIGH "allows sensitive reads" (upgrade notes; a third pass over members named after
  a link, presigned or signed URL, or download added `ses:GetArchiveMessage`, a pre-signed link to
  the raw message), and so is `apigateway:GET` on every API key written as an ARN
  (`arn:aws:apigateway:*::/apikeys`, `/apikeys/*`, `/usageplans/*`), which had no finding.
  Reviewed and not rated: `macie2:GetSensitiveDataOccurrences` (its samples also need the
  discovery result, the KMS key and, with user credentials, the S3 object, each rated on its own),
  `polly:GetVoice` (the recordings' S3 URLs, no audio),
  `cloudextensions:GetProfile` (its secret key masked), `tnb:GetSolNetworkPackageContent` (the
  descriptor only), and two known limits (docs/SERVICES.md):
  `cloudwatch:GetSpaceCredentialsForOrganization` (member-account credentials, issued to the
  management or delegated-admin account only; `cloudwatch:Get*` is in most monitoring roles) and
  the beta `invoicing:GetProcurementPortalPreference` (its shared secret unconfirmed). Not sensitive: credentials or data
  of the caller itself or limited by its own grants (`redshift-data:GetStatementResult`, whose
  results only the role that ran the statement reads, `qbusiness:GetDocumentContent`, checked
  against the document ACLs, `lakeformation:GetTemporaryGlueFunctionCredentials`,
  `cloudwatch:GetSpaceDataAccess` ...), names / ARNs of secrets, public certificates and keys,
  generated or AWS-provided content, monitoring UI links, aggregates and findings (copies of
  other resources' configuration in Security Hub findings included). Describe, List and other
  read prefixes were not swept (`states:DescribeExecution` returns an execution's input, as
  `states:GetExecutionHistory`).
- **cloudtrail-001 in an organization's member account (lot 182):** without a logging trail and
  without an event data store in the region, the risk said only the 90-day Event history
  remains, unless a multi-region store of another region records the events; an organization
  event data store of the management account may record them too, and member accounts cannot
  see it (CloudTrail User Guide, "Understanding organization event data stores"). The text
  names it (and so does the text for stores that could not be read); the severity is
  unchanged. An organization trail is listed in member accounts (DescribeTrails) and counts as
  before.
- **Exit codes: an AWS answer quoting another (lot 182):** an AWS error whose message quoted
  "An error occurred (ExpiredToken) when calling the ... operation" exited 3, the exit code
  reading every answer of the recorded text while is_credential_error judged the error by its
  own code (AccessDenied: not credentials). Only the first answer of a recorded error counts
  (an AccessDenied quoting one exits 4).
- **`aws login` sessions ending mid-scan (lot 182):** botocore raises LoginRefreshRequired,
  LoginInsufficientPermissions, LoginTokenLoadError or LoginError when an `aws login` session
  cannot be refreshed, none of them a credentials error for kosty: a failed check exited 1, one
  that went on past it 0, and the checks went on. LoginError and its subclasses (by the class
  hierarchy, so a later subclass counts) and NoAuthTokenError are credentials errors: the
  checks stop, exit 3. Every other botocore exception class about credentials, tokens, SSO,
  login, MFA or signing (botocore 1.43.1 and 1.44.19) was checked: NoCredentialsError,
  PartialCredentialsError, CredentialRetrievalError, TokenRetrievalError, SSOError (and its
  subclasses), ProfileNotFound and RefreshWithMFAUnsupportedError already were; configuration and
  programming errors (InvalidConfigError, UnknownCredentialError, UnknownSignatureVersionError
  ...) are not.
- **Exit codes: botocore errors by their type (lot 182):** an error without an AWS answer was
  read by its whole text, which carries the request URL and the names in it: a
  ConnectionClosedError or ReadTimeoutError on a Lambda function `ExpiredTokenRotator` exited 3
  (5 or 0 were right), one on `AccessDeniedAlerts` 4, and `KeyError: 'ExpiredTokenRotator'` 3. A
  recorded botocore error (other than ClientError) is judged by its type and its bases, for
  credentials and permission errors (a WaiterError by the code of the answer it records),
  another type by its name; the text counts only for an AWS answer's prefix (an organization or
  account label), for kosty's RuntimeError wrapping an aborted organization scan (what it wraps
  decides) and for a message recording no type. Permission codes quoted in an AWS answer's
  message still count (an InvalidParameterValue quoting `AccessDeniedAlerts`: 4).
- **kosty run from a zip archive (lot 183):** imported from a zip (a zipapp, a pex, a zip on
  `PYTHONPATH`), kosty skipped its plugins directory, which is no directory there: no check was
  loaded and every command said "No issues found" or scanned "0" services, exit 0 (as in
  3.13.0). The checks are loaded and integrity-checked (plugins.sha256) only from files on disk,
  so a zip is refused rather than read: "kosty cannot load its checks from <path>: it is inside
  the file <archive> ...: install kosty as a directory (pip install kosty)", exit 1. A scan that
  loaded no check at all is a loader error too ("No check loaded from ...", exit 1), and a
  per-service command or `kosty ai audit` whose service has no check loaded (its files gone
  without a plugins.sha256 to name them) exits 1, "No SNS check is available", instead of "No
  issues found".
- **Unreadable plugin file (lot 183):** a plugin file kosty could not read (chmod 000, an I/O
  error) stopped every command with a PermissionError traceback (as in 3.13.0), though a broken
  plugin is documented to be reported while the scan goes on. It is refused like a tampered
  one: "Unreadable plugin: ec2/check_old_ami.py (Permission denied)", its checks are not loaded,
  the others run, exit 1; an unreadable package `__init__.py` refuses its package.
- **STS throttled at startup (lot 183):** with default-chain, access-key, SSO or `aws_profile`
  credentials, a throttled, failing or unreachable STS at startup was left to the scan;
  GetCallerIdentity is cached only once it answers, so every check asked it again with its
  retries: `kosty audit` exited 5 after about 10 minutes (`kosty ec2 audit` after 53 s,
  `--profiles` after over 7 minutes), where a `role_arn` profile stopped at once. The startup
  call now stops the run after its own retries: "AWS STS could not be reached or is throttling
  (...); retry later.", exit 5 (after the startup call's own retries and timeouts, see lot
  186); with `--profiles` that profile fails (exit 5).
  Every check needs the account id, so none could have run. A throttling burst that outlasts
  the configured retries (`max_retries: 1` and two throttled calls) also stops the run now,
  where the checks' later calls might have been answered. Rejected or expired credentials
  still exit 3. The CI's Docker smoke test, whose offline run now stops before the plugins are
  loaded, loads them on its own (strict mode, at least 100 checks), and runs `kosty ec2 audit`
  with a fake STS on 127.0.0.1 (scripts/smoke_image_checks.py) so the checks run offline.
- **Docker image (lot 183):** the README said `~/.aws` is mounted writable so "SSO / aws login
  tokens" can be refreshed, but an `aws login` profile (`login_session`) cannot be used in the
  image: botocore's login provider needs `botocore[crt]` (awscrt), which the image does not
  ship (MissingDependencyException, exit 3). The README says so and gives the way round
  (`aws configure export-credentials --profile <name> --format env`, then the
  environment-credentials command; with pip, `pip install "botocore[crt]"`). awscrt is not
  added to the image (a native extension per architecture in the hash-locked image, for one
  login method), nor as a kosty extra (botocore's own `crt` extra pins the matching awscrt).
  The image's boto3 / botocore go from 1.44.15 to 1.44.19: 1.44.15 drops DescribeVolumes'
  `MultiAvailabilityZoneConfiguration` (added in botocore 1.44.16), so the image priced a
  100 GiB Multi-AZ gp3 volume $8.00/mo instead of $16.00 (the lot 178 bullet named the 1.43.1
  minimum only).
- **Tests (lot 183):** the test fixtures also clear the warned-once sets
  `config._DUPLICATES_WARNED` and `cloudwatch_utils._CLAMP_WARNED` (and
  `engine_scanner._PRINTED_WARNINGS` after each test too): a test reading the same relative
  kosty.yaml as an earlier one saw no duplicate-key warning.
- **iam-009: API Gateway keys under every resource pattern (lot 184):** lot 182 read
  `apigateway:GET` on every API key from three written forms (`/apikeys`, `/apikeys/*`,
  `/usageplans/*`): `/usageplans/*/keys`, `/usageplans/*/keys/*` (the UsagePlanKeys / UsagePlanKey
  resource types of the Service Authorization Reference: GetUsagePlanKeys / GetUsagePlanKey return
  the key values), `/apikeys*` and `/apikeys/?*` read every key value too and had no finding. A
  resource pattern is now matched (IAM wildcards) against ARNs of the ApiKeys, ApiKey,
  UsagePlanKeys and UsagePlanKey types written with unrelated ids of their real lengths (API key
  ids 10 characters, usage plan ids 6): one covering both forms of a type reads every key, HIGH
  "allows sensitive reads on every resource (...)" (`/usageplans/??????/keys` too, not
  `/usageplans/??????????/*`). One key
  (`/apikeys/k1`), an id prefix (`/apikeys/a*`), the keys of one usage plan
  (`/usageplans/p1/keys`, `/usageplans/p1/keys/*`) or another service's paths stay without finding.
- **iam-009: every "sensitive" member of a Get answer reviewed (lot 184):** the lot 182 sweep
  read the members botocore marks "sensitive" only when their name held token, key, secret,
  password, credential, passphrase or private, and an operation it had already classified on
  another member kept that class: the embed URLs of `quicksight:GetSessionEmbedUrl` /
  `GetDashboardEmbedUrl`, the join token of `chime:GetAttendee`, the licence keys of
  `evs:GetEnvironment`, the activation code of `thinclient:GetEnvironment`, the pre-shared keys of
  `ec2:GetVpnConnectionDeviceSampleConfiguration`, the environment variables of
  `lambda:GetWebFunctionRevision`, the task parameters of
  `ssm:GetMaintenanceWindowExecutionTaskInvocation`, the payloads of `lambda:GetDurableExecution`,
  the customer profiles of `profile:BatchGetProfile`, the records of `glue:GetEntityRecords`, the
  commands and output of `codebuild:BatchGetCommandExecutions`, the device positions of
  `geo:GetDevicePosition` and the event data of `frauddetector:GetEvent` were LOW "read-only".
  Every member that botocore 1.44.19 or 1.43.1 marks "sensitive" in a Get / BatchGet answer,
  whatever its name (581 operations, 2,275 members), was classified member by member with the
  same rules, each with its reason (2026-12-11), HIGH only for a secret, a credential or stored
  content the answer is documented to hold: 61 more actions are HIGH "allows sensitive reads" (upgrade notes),
  among them CloudFront's `GetDistribution` / `GetDistributionConfig` (origin custom header values:
  "Treat header names and values as secure credentials", CloudFront Developer Guide, "Restrict
  access to Application Load Balancers"), Amplify Gen 3's `GetDeployment` /
  `GetIntegrationConfiguration` (PLAINTEXT environment variables, as CodeBuild's; lot 182 had
  judged them on another member), MWAA's `airflow:GetEnvironment` and EMR Serverless's job runs
  (environment variables), Deadline Cloud's worker scripts and job templates, Partner Central's
  end-customer contacts, `ses:GetMessageInsights` (recipients and subjects) and
  `ses:GetExportJob` (a pre-signed link to the export file, as `ses:GetArchiveMessage`; found by
  the review, its member is not marked "sensitive"). A customer-managed copy of
  AmazonWorkSpacesThinClientReadOnlyAccess (`thinclient:GetEnvironment`) is HIGH too (iam-009
  rates inline and customer-managed policies only). Reviewed and not rated:
  `secretsmanager:BatchGetSecretValue` and `lambda:GetDurableExecutionState` (each needs more
  than the action: GetSecretValue on each secret, a runtime checkpoint token), the account's own
  contacts, the parameter values of a Deadline Cloud job or task (settings substituted into the
  job template), administrator-written transformation configuration
  (`elemental-inference:GetFunction`, `healthlake:GetDataTransformationProfile`, as rule
  expressions), `workdocs:GetDocument` / `GetResources` (the source link comes from
  `workdocs:GetDocumentVersion` only, HIGH), `frauddetector:GetListElements`, company-level Partner
  Central data (`GetCustomerAccount`, `GetEngagementInvitation`) and
  `partnercentral:GetOpportunityBulkJobReportUrl` (its report's content undocumented),
  `gamelift:GetPlayerConnectionDetails` (its PlayerGatewayToken only admits a player session's UDP
  relay traffic, for minutes; `gamelift:Get*` is HIGH anyway), and five more known limits
  (docs/SERVICES.md): `cloudwatch:GetLookupData` (a lookup table's rows, no action in the Service
  Authorization Reference yet, and `cloudwatch:Get*` is in most monitoring roles),
  `cloudformation:GetResourceRequestStatus` (a Cloud Control request's resource model, its
  properties unconfirmed), Lex V1's retired `lex:GetBotChannelAssociation(s)`,
  `launchwizard:GetDeployment` and `workspaces-web:GetIdentityProvider` (their configuration holds
  passwords, client secrets or private keys, but whether the answer returns them unmasked is
  unconfirmed). The lot 182 notes and SERVICES.md now say what each pass reviewed.
- **Credentials refreshed but still expired mid-scan (lot 184):** when a credential_process,
  container or instance-profile source hands back credentials that are already expired, botocore
  raises a plain RuntimeError ("Credentials were refreshed, but the refreshed credentials are still
  expired."), which kosty read as one of its own wrappers: every check failed on it (kosty's
  account-id lookup raised it again) and the run exited 1, where the same failure at startup exits
  3. That RuntimeError, and botocore's ValueError for a container authorization token with a line
  break ("Auth token value is not a legal header value", the token file is read again at each
  refresh), are credentials errors by their exact text and, for a live exception, their origin
  (botocore's credentials module): the checks stop, exit 3. The same text raised elsewhere, or
  quoted in another error, is not one. botocore 1.43.1 and 1.44.19's credentials, tokens and utils
  modules raise no other plain exception with a credentials meaning (the rest are configuration
  or parsing errors). The startup exit codes the audit 49 harness measured against 3.13.0 that
  the upgrade notes did not give (an expired credential_process or `aws login` session: 3, was
  1; AWS Sign-In failing while an `aws login` session is refreshed: 5, was 1; with `--profiles`,
  the other credentials failures of a profile's startup: 3, was 1) are now in the upgrade notes.
- **rds-002: the smaller classes an engine and licence model offer (lot 185):** rds-002 read
  the orderable classes without the instance's licence model and used them only to skip each
  family's smallest class; the class it suggested was the family's next size, offered or not.
  An Oracle Standard Edition 2 licence-included `db.x2iedn.4xlarge` (SE2 licence-included
  offers only that size of the family) was told "downsize to db.x2iedn.2xlarge", $6,110.10
  priced by scaling the family; a bring-your-own-license `db.r6i.32xlarge` "db.r6i.24xlarge"
  ($2,721.44) and a `db.m7i.metal-24xl` "db.m7i.16xlarge" ($519.76), classes SE2 BYOL does not
  offer. `DescribeOrderableDBInstanceOptions` now names the instance's `LicenseModel`, and the
  smaller class is the largest one of the family it lists, offered Multi-AZ for a Multi-AZ
  instance (`MultiAZCapable`); when the call fails or does not list the family, the price
  list's classes of the engine and licence model (Oracle SE2's gaps are kept in a table, every
  other engine's families follow their size ladders). The `db.r6i.32xlarge` moves to a
  `db.r6i.4xlarge` ($9,525.04), the `db.m7i.metal-24xl` to a `db.m7i.4xlarge` ($3,638.32), the
  `db.x2iedn.4xlarge`, the smallest class offered, is not reported. When the next smaller
  class offered is not the family's next size, the risk says so ("the next smaller class
  oracle-se2 offers with bring-your-own-license"), and it is suggested only while the
  instance's average CPU, scaled to the smaller class, stays below twice the threshold (the
  most the next size, half, could reach): a `db.r6i.32xlarge` at 5% CPU would run at 40% on a
  `db.r6i.4xlarge`, it is not reported. The family's next size is always suggested, as before,
  even when it is more than half smaller (`db.m4.10xlarge` to `db.m4.4xlarge`).
- **Multi-AZ SQL Server: the standby's Windows licence fee (lot 185):** lot 181 left the
  standby's Windows fee out of the Multi-AZ totals as undocumented, and named it in the risk
  ("if billed, not included"). The AmazonRDS price list bills it: its `WindowsLicenseMultiplier`
  column is 2 on all 391 Multi-AZ "Unbundled Licensing" SQL Server rows and 1 on the 431
  Single-AZ ones (the SQL Server licence has no such multiplier). rds-001 to rds-004 count the
  Windows fee on both instances, the SQL Server licence once: an idle Multi-AZ
  licence-included Enterprise `db.m7i.xlarge` costs $1,883.40 (was $1,749.08), rds-004 saves
  its standby's $259.88 instance and $134.32 Windows fee, $394.20 (was $259.88), and the "if
  billed" notes are gone.
- **Release notes: a SQL Server example (lot 185):** the notes priced a licence-included
  Enterprise `db.m7i.large`, a class SQL Server Enterprise does not offer (its `db.m7i` start at
  xlarge); the example is a licence-included Standard `db.m7i.large`, $547.50/mo.
- **sg-003: groups other groups reference (lot 185):** a security group attached to no network
  interface was called "Orphaned" even when another group's rules in the account reference it:
  deleting it fails while they do (DependencyViolation; a stale rule of a peered VPC in another
  account, which kosty does not see, does not block it). Groups referenced by another group's inbound or outbound
  rules (`UserIdGroupPairs`, read from the same DescribeSecurityGroups answer) are not reported;
  a group referencing only itself still is. Launch templates (an Auto Scaling group at zero
  capacity) and launch configurations are not read: their versions carry user data, which the
  documented policy deliberately does not grant. The risk says so: "Not attached to any network
  interface nor referenced by another group's rules: likely unused, adds confusion during audits
  (launch templates and launch configurations are not read: check them before deleting it)" (the
  text of lot 187, then of lot 190, below).
- **Release notes: 3.13.0's db.m6g / db.r6g / db.r6i / db.t4g prices (lot 185):** the upgrade
  note of lot 182 said 3.13.0 had these 26 classes "0.6% to 6.5% too high", dividing by 3.13.0's
  price, where the other notes divide by the right one (Oracle bring-your-own-license "7.3%
  high", Db2 "6.2% low"). On the right price the range is 0.6% to 6.9% (`db.m6g.16xlarge`:
  $3,796.00 against $3,550.72, 6.9% too high); the note says so.
- **YAML aliases in kosty.yaml (lot 186):** an alias reuses a block without copying it, but the
  validation printed every value it expanded to: nine nested lists of nine aliases under
  `exclude.arns` (a "billion laughs") used 8.3 GB of memory and printed 3.16 GB of "Invalid ARN"
  lines, and six levels (304 bytes) 4.3 MB (as in 3.13.0). Validation errors now name a list
  or a mapping where one text is expected by its type and size ("Invalid ARN: expected a
  string, got a list of 9 items"; an `exclude.accounts` entry, a threshold or `output`
  likewise), cut any value longer than 200 characters ("… (5000 characters)"; unknown keys,
  duplicate keys, profile names and save_to values too), and each kind of error is listed 20
  times at most ("… and 12 more invalid ARNs"; the other kinds are still listed): six levels
  are 6 lines. Aliases are also counted while the file is read, before anything expands them:
  more than 1,000,000 values or 100,000,000 characters added by aliases (seven levels and more)
  is a configuration error naming the file read (kosty.yaml, ~/.kosty/config.yaml or the
  `--config-file` path): "kosty.yaml uses YAML aliases (*f ...) that expand to more than 1000000
  values (line 11): write the values out, or reuse fewer aliases; exclusions shared by every
  profile can go in the top-level `exclude:` (added to each profile's)", exit 1. A real
  configuration stays far below: 1,996 profiles sharing a list of 500 ARNs through an alias add
  999,996 values. An alias inside the block it names (`regions: &r [us-east-1, *r]`, a
  recursive alias) is refused too (3.13.0 printed "Invalid region: ['us-east-1', [...]]", or
  ran with one under an unknown key). kosty.yaml is the only YAML / JSON file kosty reads from
  the user (JSON has no aliases; AWS answers are parsed by botocore).
- **Docs: STS at startup (lot 186):** the lot 183 notes said a startup STS that is unavailable
  ends the run "in a few seconds": true when STS refuses the connection, fails or throttles,
  not when it accepts the connection and never answers, where the call waits `read_timeout` ×
  attempts (4 minutes with kosty's defaults, 60 s × 4; about 4 s with `read_timeout: 2,
  max_retries: 1`). The upgrade note, the lot 183 bullet and CONFIGURATION.md say so.
- **Unreadable plugin directory (lot 186):** a plugin directory kosty cannot list (chmod 000)
  was skipped without a word: 3.13.0 did not run its checks and said "No issues found", exit 0
  (`chmod 000 services/sns; kosty sns audit`); the 3.13.1 check of the manifest (lot 116) then
  named each of its files a "Missing plugin: ... listed in plugins.sha256 but was not found
  (deleted, or in a symlinked directory)", the wrong cause, and without a manifest its checks
  still silently vanished. It is "Unreadable plugin directory: ec2 (Permission denied): its
  checks are not loaded; fix its permissions or reinstall kosty", once, the other checks run,
  exit 1.
- **Proxy variable botocore cannot parse (lot 186):** a malformed `HTTPS_PROXY`
  (`http://[bad`, a port that is no number) passed the startup STS check (an HTTPClientError is
  no credentials problem): every check then failed with "HTTPClientError: ... Invalid IPv6 URL"
  and kosty exited 1 with nothing naming the variable; with `role_arn` it was "Failed to assume
  role", exit 3. Before any AWS call (and before an MFA code is asked), the proxy botocore would
  use for the startup STS endpoint is parsed as botocore does: "HTTPS_PROXY is 'http://[bad':
  not a proxy URL botocore can use (Invalid IPv6 URL); write http://host:port, or unset it", a
  configuration error, exit 1 (with `--profiles`, each profile fails). The variable named is
  the one botocore reads (`HTTP_PROXY` for `http://` endpoints, the lower-case one first); a
  proxy `NO_PROXY` bypasses, or the other scheme's, is not used and not checked. A value with
  user info (`http://alice:pass@host:port`) is never echoed with it, nor is urllib3's reason
  (which quotes it): "HTTPS_PROXY is 'http://***': not a proxy URL botocore can
  use; write http://host:port (percent-encode special characters of the user name / password:
  %2F, %23, %40), or unset it" (a review found the password of a '/' in it on stdout and in
  `audit --profiles`' kosty_summary_*.json). kosty.yaml has no proxy setting. The test suite
  clears the shell's proxy variables, as its AWS ones.
- **Tests: order dependence (lot 186):** two tests of the `kosty ai audit` total
  (test_regress_lot95) patched the plugin loader, so run alone the lot 183 guard said "No
  Bedrock, SageMaker check is available" (exit 1); they passed in the suite only because an
  earlier test had loaded the checks. They request the loaded registry, and every test now
  starts with the real checks registered (a session fixture of tests/conftest.py), run alone
  or in the suite: run with an empty registry before every test, then each failure alone in a
  fresh process, these two were the only ones failing alone.
- **Known limit: click 8.0 in an ASCII locale (lot 186):** with click 8.0.x (the oldest
  supported, `click>=8.0.0`) and Python configured for ASCII (`LC_ALL=C` with `PYTHONUTF8=0`
  on Python 3.10), click stops every command at start ("Click will abort further execution
  because Python was configured to use ASCII", a traceback, exit 1); click 8.1 removed that
  check. The dependency floor is unchanged; README.md and docs/DOCUMENTATION.md say to use a
  UTF-8 locale (`LC_ALL=C.UTF-8`), `PYTHONUTF8=1`, or click 8.1 or later.
- **Docs: exit code 1 and plugin integrity (lot 186):** CLI_REFERENCE.md's exit code 1 and
  CONFIGURATION.md's "Plugin integrity" did not name the lot 183 cases: kosty run from a zip
  archive, a scan or a per-service command with no check loaded, an unreadable plugin file
  (now also a directory); they do, with the proxy variable above.
- **sg-003: groups referenced only by unused groups (lot 187):** lot 185 took a security group
  for in use as soon as any other group's rules referenced it, even a group attached to
  nothing: the unattached pair whose rules reference each other (web's egress to db, db's
  ingress from web), which 3.13.0 reported, was hidden, and so was any reference cycle among
  unused groups. A group is now in use when it is attached to a network interface or
  referenced by a group in use (transitively, across VPCs); a rule of an unused group (default
  groups included, which are still never reported) does not count. The pair, a cycle and a
  chain of unattached groups are reported; a group an attached one references, directly or
  through others, is not. As deleting a referenced group fails while the rule exists, the risk
  of a group referenced by unused groups names them (three at most, "and N more"): "... (referenced
  by rules of unused groups: sg-web; remove those rules before deleting it)", after the risk
  text (since lot 190: "Not attached to any network interface, nor referenced by a group in use
  or named in the configuration of ...: likely unused, ...", below).
- **rds-002: the instances of a Multi-AZ DB cluster (lot 187):** rds-002 kept only the classes
  offered Multi-AZ (`MultiAZCapable`) for an instance whose `MultiAZ` is true. If
  DescribeDBInstances reports it for a Multi-AZ DB cluster's instances (rds-004 already skips
  that case; not observed), a cluster on a class offered for Multi-AZ DB clusters only
  (`db.c6gd`) had no smaller class and was not reported. `MultiAZCapable` now applies to
  Multi-AZ DB instance deployments only; a cluster's instances move to a class offered for
  Multi-AZ DB clusters (`SupportsClusters`, same DescribeOrderableDBInstanceOptions answer, no
  new IAM action). The cluster finding also named and priced the family's next size rather
  than the class checked for its instances: with the orderable classes skipping a size (a
  `db.r6gd.4xlarge` cluster, no `db.r6gd.2xlarge` offered), it said "modify the DB cluster's
  instance class to db.r6gd.2xlarge" and saved $2,108.97; it now says `db.r6gd.xlarge`, saves
  $3,163.82, and the risk says why ("the next smaller class postgres offers for Multi-AZ DB
  clusters").
- **sg-001: every admin port open; sg-002: all traffic through several rules (lot 187):**
  sg-001 stopped at the first rule open to the internet and named its ports only: port 22
  open by one rule and 3389 by another was "Port 22 open to 0.0.0.0/0". It now names every
  admin port open, by a rule alone or by several together (lot 144), the ports with the same
  sources together, in port order: "Port 22/3389 open to 0.0.0.0/0", "Port 22 open to
  0.0.0.0/0, port 3389 open to ::/0"; "(several rules together)" follows a port a source opens
  only through several rules ("Port 22 open to 0.0.0.0/0, port 3389 open to 0.0.0.0/0 (several
  rules together)"; since lot 190 it qualifies only those sources: "Port 22 open to 0.0.0.0/0
  and to ::/0 (several rules together)"). sg-002 called two all-traffic rules (`-1`) on `0.0.0.0/1` and
  `128.0.0.0/1` "All tcp ports open to 0.0.0.0/0 (several rules together)": they open every
  protocol, "All traffic open to 0.0.0.0/0 (several rules together)" now; all traffic on one
  half and every tcp port on the other stays "All tcp ports". Each address family fully open
  through several rules is named, with its own wording: `-1` halves on IPv4 and tcp halves on
  IPv6 are "All traffic open to 0.0.0.0/0, all tcp ports open to ::/0 (several rules
  together)", tcp halves on IPv4 and udp halves on IPv6 "All tcp ports open to 0.0.0.0/0, all
  udp ports open to ::/0" (before: the first protocol's families only, "All tcp ports open
  to 0.0.0.0/0"); a family with every tcp and every udp port open is named "all tcp ports",
  as before. Severity and the findings
  reported are unchanged. sg-004 (database ports): see lot 188 below.
- **iam-009: Inspector code snippets; uncertain reads LOW (lot 188):** `inspector2:BatchGetCodeSnippet`
  returns the code snippets of Amazon Inspector code-vulnerability findings, which "can show
  hardcoded credentials and other sensitive materials" (Amazon Inspector User Guide, "Amazon
  Inspector Lambda code scanning"); it was LOW "read-only" and is HIGH "sensitive reads" (so is
  `inspector2:BatchGet*`, and a customer-managed copy of AmazonInspector2ReadOnlyAccess).
  `iot:GetPackageVersion`, HIGH since lot 184 on botocore's "sensitive" trait alone, is LOW again:
  no AWS page documents a secret or code in its recipe or attributes. `codeguru-security:GetFindings`
  / `BatchGetFindings` (CodeGuru Security was discontinued on 2025-11-20) and
  `continuum:GetCodeFinding` stay LOW for the same lack of a source; the three are listed in
  SERVICES.md's known limits. `agent-registry:GetDiscoverableRegistryRecord`, which has no botocore
  operation, is the IAM action of `BatchGetDiscoverableRegistryRecord` (which has none of its own:
  Amazon Bedrock AgentCore Developer Guide), so `agent-registry:BatchGet*`, which grants nothing, is
  LOW. The generated upgrade note lists 250 actions and 30 AWS-managed policy documents.
- **Every proxy variable checked, its user info never shown (lot 188):** lot 186 parsed only the
  proxy botocore used for the startup STS endpoint: with STS in `NO_PROXY` (or an `HTTP_PROXY` and
  https endpoints) a proxy URL urllib3 cannot parse passed, every other check failed with
  "HTTPClientError: ... Failed to parse: 'alice:S3' is not a valid host or port" (part of the user
  name and password), written to the JSON report's errors and printed by `--debug`, and the run
  exited 0 (the checks contained the error). Both proxies botocore reads (`HTTPS_PROXY`,
  `HTTP_PROXY`, the lower-case variable first; one it shadows is never read) are parsed before the
  scan when botocore would use them: for STS, EC2 and S3 of the first region (that of the session,
  else the first scanned one: the AssumeRole base session of `role_arn` has none, and a China or
  GovCloud scan was checked against us-east-1, review 3 of lot 188), the global endpoints of the
  partition (IAM, the global STS), EC2 of every other scanned region (a `NO_PROXY` of the
  first region's hosts, `.us-east-1.amazonaws.com`, does not cover them), an endpoint URL set in
  the environment or the AWS profile, or (`HTTP_PROXY`) the instance
  metadata endpoint botocore fetches instance role credentials from through it (its container
  credentials fetcher uses no proxy); `NO_PROXY` bypassing every one of them (`*`,
  `.amazonaws.com`) leaves the proxy unused and unchecked (review of lot 188: refused, exit 1,
  where 3.13.0 ran). "HTTP_PROXY is 'http://***': not a proxy URL botocore can use ...", exit 1.
  Every recorded error (report errors, `--debug` lines, the account and profile failure lines)
  masks the user info of a URL (`scheme://user:pass@host` is `scheme://***@host`; an `@` of a path
  or query is not user info) and, wherever it appears, that of the proxy variables in use, whole
  or up to its first '/', '?' or '#' (the part urllib3 quotes as the host; not what follows, which
  masked words such as `Token` in `(ExpiredToken)`: review of lot 188). HTTPClientError, botocore's wrapper of an
  exception of the HTTP client before AWS answered, counts as AWS not reached, as
  EndpointConnectionError: a check that failed with it, or a scan every check of which hit it,
  exits 5 (exit code 5: "an AWS endpoint could not be reached"; a configuration error, exit 1, is
  what the startup check above refuses).
- **acm-001: ACME and Amazon N2 certificates (lot 188):** ListCertificates leaves out
  ACME-origin certificates unless `CertificateKeyPairOrigins` names them, and lists Amazon N2
  certificates only when `RootHierarchyTypes` asks for them (ACM API Reference): acm-001 never
  saw either expire. It lists every origin, then the N2 certificates (each reported once), when
  the client's model has the filters (botocore 1.43.1's has not: one listing, as before); a
  listing AWS refuses is recorded and the other still reported, but a filter this ACM does not
  take (ValidationException, InvalidArgsException) gives the 3.13.0 listing instead (review of lot
  188: no certificate of the region was reported) or, for the N2 one, no N2 certificate.
- **ebs-004: volumes of AWS-managed resources (lot 188):** a volume attached to an AWS-managed
  resource (an ECS Fargate task) has no `InstanceId` in its attachment: ebs-004 raised KeyError
  and no later volume of the region was reported. It names the resource ("Unencrypted volume
  attached to an AWS-managed resource (arn:aws:ecs:...)"), every instance of a Multi-Attach volume,
  and goes on. No other check reads `Attachments[0]['InstanceId']` (ec2-001 already skips
  attachments without instance).
- **waf-001: Amplify Gen 3 apps and distribution tenants (lot 188):** a CloudFront-scope Web ACL
  used only by an Amplify Gen 3 app (ListResourcesForWebACL `AMPLIFY_GEN_3`) or by a CloudFront
  distribution tenant (its `Customizations.WebAcl` override, read with
  ListDistributionTenantsByCustomization) was HIGH "Web ACL not associated with any resource".
  Both are read (a tenant whose WebAcl customization is `disable` runs without it); an error on
  either leaves the association unknown (recorded, no finding), as for the regional types. New
  permission: `cloudfront:ListDistributionTenantsByCustomization`.
- **waf-004: managed logging (lot 188):** GetLoggingConfiguration returns the customer's own
  configuration unless `LogScope` names another: a Web ACL logged through Amazon Security Lake or
  a CloudWatch telemetry rule was HIGH "WAF logging not enabled". The `SECURITY_LAKE` and
  `CLOUDWATCH_TELEMETRY_RULE_MANAGED` configurations are asked for before reporting; a scope
  answered WAFInvalidParameterException (not offered there) has none, another error leaves the
  answer unknown (recorded, no finding).
- **apigateway-009: methods, not validator objects (lot 188):** "Find methods without request
  validation" only asked whether a REST API had a request validator: one no method used left the
  API clean. It reads the methods (GetResources with `embed=methods`, one call per page, as
  apigateway-003) and reports the methods, OPTIONS aside, whose `requestValidatorId` names no
  validator of the API that checks the body or the parameters ("No request validation on 2
  method(s): POST /orders, PUT /orders/{id}", five named at most), among the methods a validator
  has something to check on: request parameters or a request model (API Gateway validates the
  required parameters and the body against the model); a plain GET is not reported, so ordinary
  REST APIs do not all get a MEDIUM (review of lot 188).
- **Backups, WAF overrides, TLS waiting for a reboot (lot 188):** ebs-006 counted a recent snapshot
  in State `error` (or still `pending`) as a backup, ec2-012 a `failed` or `pending` AMI: only a
  completed snapshot and an available AMI count. waf-005 looked for rules overridden to Count
  only: a critical managed group's rules overridden to Allow (their matches let through) are
  reported too ("has 1 rule(s) overridden to Count and 1 to Allow"). rds-016 trusted
  `rds.force_ssl=1` on a SQL Server instance whose parameter group is `pending-reboot` (a static
  parameter, applied at the next reboot): LOW "SSL/TLS may not be enforced yet" (which change waits
  is not said, hence "may"). sg-004 named the ports of the first rule open to the internet only
  ("ports 3306" hid PostgreSQL open to `::/0` in a second rule): it names every such rule's ports,
  each source with its own ("0.0.0.0/0 (ports 3306) and ::/0 (ports 5432)"). The ElastiCache catalogue said "Redis clusters": elasticache-001 covers Redis and
  Valkey (Memcached has no encryption at rest), elasticache-002 Memcached too.
- **Exit code of a botocore credentials text raised elsewhere (lot 188):** a RuntimeError /
  ValueError with the exact text of a botocore credentials failure (lot 184) raised by other code
  was contained by the check (is_credential_error reads its origin) but its record read as
  credentials: exit 3. The record now says "(not raised by botocore's credentials)", and the exit
  code follows the check's decision.
- **Proxy values urllib3 parses but cannot use (lot 188):** a proxy variable without host
  (`http://:3128`, `HTTPS_PROXY=http://$PROXY_HOST:3128` with `PROXY_HOST` unset, `http://u:p@`)
  passed the startup check: urllib3 builds a proxy manager for it and fails only at each request
  ("No host specified"), so every check failed (exit 1) with nothing naming the variable, and
  `role_arn` failed with "Failed to assume role" (exit 3). It is refused before the scan like an
  unparsable value ("HTTP_PROXY is 'http://:3128': not a proxy URL botocore can use (no host)",
  exit 1, with `--profiles` each profile), and so are port 0 and a scheme botocore does not read
  (`socks5://host:1080`, `HTTP://host:3128`: botocore puts "http://" before anything not
  starting with "http:", "https:" or "//", so the scheme's name became the host; decided from the
  value itself: `http://proxy:3128//` is used as written, review of lot 188).
- **Credential refresh failures in botocore's credentials code (lot 188):** a credential_process,
  container or instance-profile refresh during the scan whose answer has an Expiration botocore
  cannot parse ("garbage", "2020-13-45T99:99:99Z") raises dateutil's ParserError from
  RefreshableCredentials, outside botocore's own error handling, on every later call: each
  check recorded it and the run exited 1 (organization: "account not scanned: ParserError"),
  while the same failure at startup exits 3; lot 184 matched two exact texts only. An exception
  whose innermost frame outside dateutil / six is RefreshableCredentials._set_from_data, which
  stores a refresh's answer (botocore 1.43.1 to 1.44.19), is a credentials error: the checks stop
  and the run exits 3 (its record says "(a failure of botocore's credentials)", so the exit code
  reads the check's decision). A programming error elsewhere in botocore.credentials
  (create_from_metadata without a key, a refresh function of the wrong arity: review of lot 188),
  the same types raised by kosty, a plugin or another botocore module (a response's timestamp),
  and an error raised further down a refresh (an AWS answer to its AssumeRole, a connection
  error), are judged as before. The credential and exit-code matrices of audits 47 to 49 (214 cases) give
  the same exit codes as before; of audit 50's 60 refresh cases only those with an unparsable
  Expiration change, to 3. At startup the wording stays "The AWS credentials could not be
  loaded: ParserError: ...".
- **Docs: stale refresh at startup (lot 188):** the upgrade note of the stale-refresh exit code
  said the same failure at startup "already exited 3" in 3.13.0; an expired credential_process at
  startup exited 1 in 3.13.0 (the next note), now corrected.
- **A line break in the access key or session token (review of lot 188):** http.client refuses a
  header value with a CR / LF (a `.env` file with Windows line ends: `AWS_SESSION_TOKEN=...\r`) and
  botocore wraps it as HTTPClientError, which lot 188 counted as AWS out of reach: "AWS STS could
  not be reached or is throttling ... retry later", exit 5, the token printed in full in the
  message, the report's errors and `--debug` (3.13.0: 1 for a token that held it from the start,
  every check failing; 0 for a refresh that brought it during the scan, the checks containing the
  error). A refused header value
  of the access key (Authorization) or the session token is a credentials error: "The AWS
  credentials hold a line break or an invalid character (in the access key or session token):
  check their value, or the .env file they come from", exit 3 at startup (`--profiles` too) and
  during the scan (the checks stop); one of the user agent (a botocore `user_agent_extra` set by
  code: botocore cleans the app id it reads) is a configuration error, exit 1. The header value is never shown (every
  recorded error, console line and `--debug` line says `Invalid header value ***`); the other
  HTTPClientError causes still exit 5.
- **Tests: no network, loudly (review of lot 188):** a test that looks up or connects to a host
  other than the loopback fails (tests/conftest.py), whatever the code under test did with the
  refused connection (kosty contains it and goes on, so a test that reached the real STS could
  pass); `tests/test_regress_lot177_core._cli` sends STS to 127.0.0.1 (the `--profiles` path made
  a real STS call when the startup refusal it tests regressed).
- **Organization scans: memory per account scanned at once (lot 189):** each account of an
  organization scan got a botocore session of its own, which parsed again the service models
  of its clients, and the check threads that start together on an empty model cache each
  parsed the same models side by side (the same model was parsed many times: in a 12-account
  scan, thousands of parses of 122 files). Peak memory grew by about 150 MiB per
  account scanned at once (measured on a fake organization, `--max-workers 20`, one region:
  1.2-1.4 GiB with 4 accounts at once, 2.0 GiB with 10, 2.9 GiB with 20 of 50 accounts; a single
  account 450-570 MiB), and docs/CLI_REFERENCE.md said "~500MB-1GB". The accounts' sessions
  now share the scanning session's model cache (botocore's data loader, which reads
  botocore's JSON files only), and its model loads take one lock, so each file is parsed once
  (122 parses of 122 files); credentials, configuration and clients stay per account (each
  account's calls are signed with its own role credentials, from concurrent threads too: a
  stress test of 10,000 requests from 50 accounts saw no other account's key). Measured
  again (50 accounts, with idle and with busy CPU cores, figures of lot 192): about 10-15 MiB
  per account scanned at once, up to about 400 MiB with 4 at once, 560 MiB with 20, 1 GiB with
  50; up to about 280 MiB for a single account and 160 MiB for `kosty ec2 audit`; scans are
  faster (12 accounts: 12-14 s instead of 48-61 s). CLI_REFERENCE.md's "Memory Usage" gives
  the measured figures.
- **Reports of the same second (lot 189):** two runs saving in the same second (two
  per-service scans, a cron job and a manual run) wrote the same default report name
  (`kosty_<...>_<timestamp>`, the time to the second): both said "saved", the second silently
  replaced the first report and its `.sha256`. A default report name is now created, never
  rewritten (O_EXCL, through the same checked open as every report): when a run of the same
  second already wrote it, the report gets the next free name (`..._2.json`, `_3` ...) with its
  own `.sha256`, and the name printed is the one written (current directory, a `--save-to`
  directory, a network share, the `audit --profiles` reports and summary). The other files of
  the run (its CSV, the other `--profiles` reports and the summary) try the suffix its first
  file got, so one run's files share one name unless another run holds it for one of them; a
  name found gone between the check and the write is tried again exclusively. A symbolic link, a
  FIFO or a directory at the name is refused as before. An explicit report name
  (`--save-to out/report.json`) is rewritten as documented, and an S3 upload under a default
  name still replaces an object of that name. Per-service JSON reports now record the regions
  scanned (`regions`, after kosty.yaml `exclude.regions`): two reports of one account and
  service could not be told apart.
- **Plugin directory that cannot be listed: no "no plugins.sha256" warning (lot 189):** with
  the whole plugin directory unreadable (chmod 000), "no plugins.sha256 in <dir> — plugin
  integrity not verified" preceded "Unreadable plugin directory: <dir> (Permission denied)":
  the manifest is there, the directory cannot be read. Only the error is given now (strict
  mode still says "no readable plugins.sha256").
- **Tests: nothing left in the source tree (lot 189):** a `kosty audit --profiles` test run from
  the source root (test_regress_lot17_core, a report write error) left an empty `output/`
  there: `--profiles` creates its directory before the scan. It runs in its temporary
  directory, and a
  session guard of tests/conftest.py fails the suite (an error at teardown naming what
  appeared) when a run adds a file or directory to the source tree (hidden ones and bytecode
  caches aside).
- **Docs: the click 8.0 locale limit (lot 189):** README.md and docs/DOCUMENTATION.md said an
  ASCII locale such as plain `LC_ALL=C` stops click 8.0 at start; Python turns UTF-8 mode on
  for the C / POSIX locale (PEP 540), so `LC_ALL=C`, `LC_ALL=POSIX` and `LANG=C` work. They now
  say what the known limit above says: Python configured for ASCII (`LC_ALL=C` with
  `PYTHONUTF8=0`).
- **EC2 prices: every current-generation instance type (lot 190):** ec2-002 and ec2-003 said
  "price unknown" ($0) for 827 of the 1,290 non-accelerated instance types of the us-east-1 EC2
  On-Demand pricing page (`m8i` / `c8i` / `r8i` and their `-flex`, `-id`, `-in`, `-ib`, `m8a` /
  `c8a` / `r8a`, `m7gd` / `c7gd` / `r7gd`, `m8gd`, `c7gn`, `m8gn`, `c6in` / `m6in` / `r6in`,
  `m6idn` / `r6idn`, `r5b`, `r7iz`, `m5zn`, `x2gd` / `x2idn` / `x2iedn`, `x8g`, `i4g` / `i7i` /
  `i8g`, `d3`, `h1`, `t8i`, `u7i`, 101 metal sizes): the price table listed about 200 types and a
  family with no listed size was not priced. The table is now every instance type of the public
  AWS price list of the EC2 On-Demand pricing page (us-east-1, Linux, shared tenancy, no
  pre-installed software, published 2026-12-11: 1,392 types, accelerated ones included), the
  current generations: generated into `kosty/providers/aws/services/_ec2_prices.py` by
  `scripts/generate_ec2_prices.py` (from the price list URL, gzip-encoded or not, or `--input` a
  saved copy; `--check` compares; a file that is not that price list, a price that is not a
  positive number, a missing publication date, or a table of fewer than 1,000 types or a tenth
  smaller than the committed one is refused, exit 2, nothing written), each price exactly the
  price list's. The page does not list the previous generations (`a1`, `c1`, `c3`, `cr1`, `d2`,
  `g2`, `i2`, `m1`, `m2`, `m3`, `r3`, `t1`, `u-9tb1` / `u-12tb1` / `u-18tb1` / `u-24tb1`): with no
  size of their family in the table, they stay "price unknown", as in 3.13.0. A type missing
  from the table (a previous generation, one launched after it, one offered only in other
  regions) is scaled from another size of its family, as before, only when the family's listed
  prices are linear in size (within 1%); otherwise it stays "price unknown": accelerated
  families (ec2-002 shows no saving for accelerated instances and ec2-003 skips them, as
  before), `hpc7g` (every size at one price), `u-6tb1` (a `u-6tb1.metal` would have been $67,750
  a month scaled from the 56xlarge, its 112xlarge size is $39,858), `x8i`, and a family with one
  size (`u7i-*`). The `c4`, `i4i`, `c7i-flex`, `c7g.medium`, `r7g.medium` and `r7a.medium`
  types, scaled from another size, are at their list price (they were up to 0.6% off). The size
  ladders already knew these families: for each of the 1,290 non-accelerated types of the
  table, the next smaller size ec2-003 / ec2-013 suggest is a type of the table that costs less
  (none for the 145 smallest sizes).
- **sg-003: groups held by a resource configuration (lot 190):** sg-003 reported as "likely
  unused" the security group of an Inactive VPC Lambda function: after 14 idle days Lambda
  reclaims the function's Hyperplane ENIs (Lambda Developer Guide, "Giving Lambda functions
  access to resources in an Amazon VPC", "Lambda function states"), so no network interface
  carries the group, and deleting it breaks the function when it is next invoked. A group is
  now in use, with the groups it references, when the configuration of one of these names it:
  a Lambda function, every version (`ListFunctions` with `FunctionVersion=ALL`: a published
  version keeps the VPC configuration it was published with), an ECS service (the `awsvpc`
  network configuration of the service, its deployments and task sets: a service at zero
  tasks), an RDS, Aurora, DocumentDB or Neptune DB instance or cluster and a Redshift cluster
  (stopped, paused, a cluster without instances), an EKS cluster or node group (its remote
  access groups: a node group at zero nodes), a SageMaker notebook instance (stopped) or Studio
  domain (default user and space settings, domain settings, domain boundary group). Deleted
  between its listing and its description, a
  resource is skipped (SageMaker answers a deleted notebook instance with a ValidationException
  "RecordNotFound"), and so is an ECS cluster deleted meanwhile. They are read only in a
  region where a group looks unused, with actions of the documented policy (`lambda:List*`,
  `ecs:List*` / `Describe*`, `rds:Describe*`, `redshift:Describe*`, `eks:List*` / `Describe*`,
  `sagemaker:List*` / `Describe*`; no new IAM action); a service with no endpoint in the
  region is skipped. When one cannot be read (AccessDenied, a failed call), the error is
  recorded with "sg-003: no group of this region reported: <what> could not be read" and no
  group of the region is reported: unknown, not unused (as when the network interfaces cannot
  be read; a denial exits 4). The risk says what is read and what is not: launch templates,
  launch configurations, AWS Batch compute environments, EMR, Glue connections, CodeBuild
  projects, Redshift Serverless workgroups, DocumentDB elastic clusters and other services'
  configurations (their actions are not in the documented policy), and SageMaker user profiles
  (one call each): "check them before deleting it".
- **sg-001: "(several rules together)" names its sources (lot 190):** with port 22 open to
  0.0.0.0/0 by one rule and to ::/0 only through two halves (`::/1` + `8000::/1`), sg-001 said
  "Port 22 open to 0.0.0.0/0 and ::/0 (several rules together)", as if both took several rules.
  The note now follows only the sources that do: "Port 22 open to 0.0.0.0/0 and to ::/0
  (several rules together)". Ports with the same text are still grouped ("Port 22/3389 ..."),
  and a port every source of which opens it by one rule, or only through several rules, reads
  as before.
- **Invalid characters in the credentials themselves (lot 191):** lot 188 handled a line break in
  the access key or session token, which http.client refuses in a header. Any other character
  outside printable ASCII went unseen: the byte of a `.env` file not saved as UTF-8 (`é` in Latin-1,
  read by Python as a lone surrogate) made botocore's SigV4 signer raise AttributeError "'Header'
  object has no attribute 'split'" (session token) or UnicodeEncodeError "surrogates not allowed"
  (secret key; kosty's account-id cache for the access key), the startup STS check passed it over,
  every check failed, exit 1 with no hint (3.13.0 the same; 0 when a refresh brought it during the
  scan, the checks containing the error); other characters (an accented letter, a DEL) were sent to
  AWS. The credentials a request would be signed with are now checked before it is signed, whatever
  provides them (environment, profile, credential_process, SSO, an assumed role), at startup and at
  each request (a refresh during the scan): a character outside printable ASCII in the access key,
  secret key or session token is a credentials error, exit 3, "The AWS credentials hold a line break
  or an invalid character (in the access key, secret key or session token ...)", the part named in
  the recorded error, the value never shown. The same AttributeError or UnicodeEncodeError raised
  by anything else is not a credentials error. Known limit: a secret key with a valid non-ASCII
  character is refused too (AWS issues none; only a non-AWS endpoint could take one).
- **Proxy check: the global STS only where botocore calls it (lot 188 follow-up, lot 191):** the
  proxy check probed `https://sts.amazonaws.com` unless the region started with `cn-`, `us-gov-` or
  `us-iso`: a malformed `HTTPS_PROXY` that `NO_PROXY` bypasses for every endpoint of an
  `eu-isoe-west-1` (aws-iso-e) or `eusc-de-east-1` (aws-eusc) scan, or of a scan that
  `AWS_ENDPOINT_URL` sends elsewhere, was refused (exit 1) although kosty never calls that host. The
  global STS is now a target only when botocore's endpoint data gives the region's partition one
  (aws only), resolved as botocore resolves an STS client, so an endpoint URL that replaces it
  (`AWS_ENDPOINT_URL`, `AWS_ENDPOINT_URL_STS`, a profile's `endpoint_url`) is probed instead: with a
  LocalStack-like `AWS_ENDPOINT_URL=http://...`, an unusable `HTTPS_PROXY` (`http://:3128`,
  `socks5://h:1080`) that no request uses no longer stops the run (3.13.0 ran, exit 0). The refusals
  of lot 188 stay, and so does the refusal when an endpoint kosty calls still uses the proxy (only
  STS sent to an endpoint URL: EC2, S3 and IAM still go through it). Known limit: with
  `AWS_USE_FIPS_ENDPOINT` the probed global STS is `sts-fips.aws-global.amazonaws.com`, a name that
  does not exist (probing it only decides whether the proxy is checked).
- **Regions of every botocore partition, and their ARNs (lot 191):** kosty.yaml and `--regions`
  refused `eusc-de-east-1` (the AWS European Sovereign Cloud, in botocore's endpoint data) as an
  invalid region: exit 2 for `--regions`, 1 in kosty.yaml, as in 3.13.0, while CONFIGURATION.md says
  new regions are accepted. A region name of the documented shape with an area of any length
  (`<area>-[<qualifier>-]<direction>-<n>`, at most two digits) that matches the region pattern of one
  of botocore's partitions is accepted besides the documented format; typos are still refused
  (`us-east1-1`, `us-1-1`, `eu-central-100`: the aws partition's own pattern accepts them). A trailing
  line break (`us-east-1\n`) is refused too (3.13.0 accepted it). The ARNs kosty builds (S3 / EC2 findings, public exposure, apigateway-009, sqs-001, the
  classic load balancers ...) took `aws` as the partition of every region but `cn-` / `us-gov-` ones:
  `arn:aws:s3:::b` for a bucket in `eu-isoe-west-1`, which an `exclude.arns` entry
  `arn:aws-iso-e:s3:::b` did not match. The partition is now botocore's (aws-iso, aws-iso-b,
  aws-iso-e, aws-iso-f, aws-eusc ...).
- **sg-004: a database port open through several rules next to single-rule ports (lot 191):** the
  "several rules together" reading (two `/1` halves) ran only when no rule alone opened a database
  port: with MySQL open to `0.0.0.0/0` by one rule and PostgreSQL by two halves, sg-004 said
  "Database ports open to 0.0.0.0/0 (ports 3306)" (3.13.0 the same). Every database port open to the
  internet is named, for each source, by one rule or by several together:
  "0.0.0.0/0 (ports 3306; several rules together: ports 5432)", "0.0.0.0/0 (ports 3306) and ::/0
  (several rules together) (ports 5432)".
- **iam-009: `NotAction` rated as the wildcard on the same resources (lot 191):** an Allow with
  `NotAction` was HIGH "uses NotAction" whatever its Resource, while `Action: "*"` on the same named
  resources is MEDIUM. It is now rated as `Action: "*"` on its resources: HIGH on every resource (as
  before), MEDIUM "... on specific resources" on named ones, and HIGH when they are IAM roles, users,
  groups or customer-managed policies on which an action it allows escalates (a role's trust policy
  or policies, passing it with `iam:PassRole`, a user's keys, password or policies, a group's members
  or policies, a policy's versions): "... on IAM roles (privilege escalation)"; a name pattern
  counts for every type it may name (`*admin*`). Service-linked roles and AWS managed policies
  (`arn:aws:iam::aws:policy/...`), which no customer can change, stay MEDIUM. The same applies to
  `Action: "*"` and `iam:*` on such IAM resources (3.13.0: MEDIUM). A `NotAction` excluding every
  action (`"*"`, `"*:*"`) allows nothing: no finding (3.13.0: HIGH). iam-014, iam-015 and iam-018
  report their escalation paths as before.
- **iam-014 wording (lot 191):** a PassRole limited by `StringLike` `iam:PassedToService` `"*"` (which
  matches every service) said "Can pass any role to * — privilege escalation"; it says "to any
  service" (3.13.0 named no service).
- **Warning hint: the cause of the exit code (lot 192):** the "N check(s) could not complete
  or returned partial results (...)" hint looked for a permission error before a credentials
  one, while the exit code ranks credentials (3) above permissions (4): one AccessDenied and
  eight ExpiredToken exited 3 with "(e.g. missing permissions)". The hint now follows the exit
  code: "(the AWS credentials failed)", with "; missing permissions too" when checks were also
  refused, then "(e.g. missing permissions)", then "(AWS could not be reached or did not
  answer in time)".
- **A CA bundle kosty cannot read: check it, not "retry later" (lot 192):** `AWS_CA_BUNDLE`
  (or a profile's `ca_bundle`, or `REQUESTS_CA_BUNDLE`, which botocore reads when neither is
  set) naming a missing or unreadable file, a directory, a link loop, `/dev/null` or a file
  without PEM certificate exits 5, as a TLS failure, but said "AWS STS could not be reached or
  is throttling (SSLError: ... No such file or directory); retry later.": retrying never fixes
  a local file. When the TLS failure comes from such a file (urllib3 loads the bundle once the
  connection is up and reports its error as an SSLError), the startup message (`kosty audit`,
  the per-service commands, `--profiles`) says "AWS STS could not be reached (...); check
  AWS_CA_BUNDLE / ca_bundle / REQUESTS_CA_BUNDLE (the CA certificate bundle file: missing,
  unreadable or not PEM).", and so does the kosty.yaml `role_arn` block ("Failed to assume
  role"). A TLS failure of the network (a handshake refused, a certificate that does not
  verify) still says "retry later"; the exit code is 5 either way.
- **Docs: report names (lot 192):** docs/CLI_REFERENCE.md and these notes (the 3.6.0 notes
  too) showed a per-service report name with the service in lower case (`ec2`); kosty names it
  after the service as it names it, `kosty_EC2_...` (`S3`, `PublicExposure` ...), and a
  case-sensitive file system or glob tells them apart: the examples now give the names kosty
  writes, and CLI_REFERENCE.md
  names each kind (per-service, `kosty ai`, full audit, organization, `--profiles` reports and
  summary). A test compares every report name the docs give with the code's.
- **Docs: memory figures (lot 192):** the figures of docs/CLI_REFERENCE.md ("Memory Usage")
  and of the lot 189 bullet were exceeded (`kosty ec2 audit` up to 145 MiB for "about 130 MB",
  a single account up to 259 MiB for "about 240 MB", 50 accounts at once up to 895 MiB for "up
  to about 800 MB"). Measured again with two fake AWS endpoints (one answering every call, one
  refusing most), three runs each with idle CPU cores and one with every core busy, beside an
  independent run, all in one unit (MiB: the measures were MiB, the docs said MB): the figures
  are now upper bounds with a margin of 8 % or more over every run (up to about 160 MiB for
  `kosty ec2 audit`, 280 MiB for one account, 400 / 420 / 560 MiB and 1 GiB with 4 / 10 / 20 /
  50 accounts at once, about 10-15 MiB per account scanned at once), with the conditions of
  the measure and the highest figure measured.
- **Tests: loopback ports, network guard, current directory (lot 193):** one suite opened about
  8,900 loopback connections, mostly kosty subprocesses against the fake AWS servers (kosty
  builds a botocore client per check, each with its own connection, and the lot 132 fake AWS
  closed the connection after every answer): macOS keeps each closed connection's port in
  TIME_WAIT for 30 s, so several suites at once ran out of ephemeral ports and kosty exited 5
  ("Could not connect to the endpoint URL: http://127.0.0.1...") at its first STS call. The fake
  servers keep connections alive and the subprocesses' botocore clients share one keep-alive pool
  per HTTP configuration (tests/loopback_connections.py, test-only: kosty builds the same clients
  and sends the same requests): about 1,100 connections per suite instead of 8,900 (`kosty audit`
  in one region: a handful instead of 176). A failure with that
  message (or EADDRNOTAVAIL) carries the machine's TIME_WAIT count in its report (a label: nothing
  is skipped or retried). The conftest network guard now covers the whole session (module- and
  session-scoped fixtures ran unguarded; the test whose setup or teardown made the attempt fails,
  an attempt during collection fails the session), parses addresses (`127.evil.example` passed as
  the loopback; `::ffff:127.0.0.1` was refused) and refuses UDP `sendto` / `sendmsg` to other
  hosts; the subprocess guards of the lot 132 / 136 tests parse addresses too. The suite runs from
  a scratch current directory: a test leaving a file there fails by name; the source-tree check
  stays strict and says that an entry may also come from another process writing in the tree.

## Version 3.13.0 — Sixth audit: IAM by resource type, S3 meaning of public, reproducible image (2026)

Minor release fixing the medium and low findings of a sixth audit. No check ID or option
change.

### Upgrade notes (behaviour changes)
- **IAM broadness is per resource type.** `iam:*` on `role/app-*` covers the role escalation
  paths only (iam-018 reported 9 false user / group / policy paths); a Deny on `role/*`
  removes PassRole / AssumeRole.
- **S3 "public" follows the S3 user guide** (s3-009, public exposure, bedrock-010):
  `aws:SourceIdentity` no longer restricts (the caller sets it); an `aws:SourceIp` range
  broader than /8 (IPv4) or /32 (IPv6) outside RFC1918 is public;
  `arn:aws:s3:*:*:my-bucket` (the notification docs' form) restricts by its bucket name.
- **More findings:** AllUsers / AuthenticatedUsers `WRITE_ACP` is public write (s3-005,
  public exposure); iam-009 sees grants on every resource written as an ARN wildcard
  (`arn:aws:s3:::*/*`, `secret:*`); bedrock-004 sees roles inside a NotAction boundary;
  public Aurora cluster snapshots (public exposure, 16 resource types).
- **Fewer findings:** vpc-001 skips VPCs shared with the account through RAM; bedrock-004
  no longer flags a policy for its name ("DenyBedrockAll"); apigateway-010 accepts the
  deny-unless-Referer form (and no longer a `StringNotEquals` / `Null` Referer); lb-001
  skips load balancers created within the hour and targets still registering.
- **Costs:** nat-002 keeps a gateway of unknown traffic over a known idle one; ebs-002 says
  the computed saving ("~$3.00/mo (8%)") instead of a fixed 20%; ec2-003 / ec2-013 know
  the smallest sizes of m7a / c7a / r7a / m8a / a1 (medium) and i4g / im4gn / i8g (large).
- **`audit --profiles`:** `--save-to` must be a directory (one report per profile); an S3
  `save_to` no longer stops a console-only run; each profile report has a `summary`.
- **Docker image:** dependencies installed from `requirements-docker.txt` with
  `--require-hashes` (refresh with `scripts/update_docker_requirements.sh`).

### Fixes
- The console "Total issues found" counts findings after `exclude.arns`.
- The `.sha256` sidecar is written as UTF-8 (non-ASCII profile names on cp1252 systems).
- Configuration warnings are printed once under `--profiles`.
- Report names use the scanned account for a clean scan, `org` for a per-service report
  of several accounts.

### Tests, CI, packaging, docs
- The Docker image is built and run on amd64 **and** arm64 before the push, from base
  images pinned by digest and hashed dependencies; `actions/checkout` v7 and
  `docker/setup-buildx-action` v4 (SHAs checked); Python 3.14 in CI and classifiers.
- `scripts/check_static.py` fails on any syntax error (Python's own wording) and on a
  missing path.
- New tests: bedrock-011 / bedrock-012 findings, the release workflows' guarantees
  (tests before publishing, tag vs version, manifest, IAM policy, coverage floor), the
  dashboard's per-service organization reports.
- Docs: `--output all` on every command, the missing global options, UTC timestamps,
  MULTI_PROFILE_GUIDE file names, the Windows `--save-to` example, kosty.yaml.example
  exclusions; README links and images are absolute (they broke on PyPI); demo reports
  carry `accounts_with_findings` and `errors`; the unused `kosty_test_profiles.yaml` is gone.

## Version 3.12.1 — Administrator detection, GPU instances, organization failures (2026)

Patch release fixing the high findings of a sixth audit and regressions of 3.11.1 / 3.12.0.
No check ID or option change.

### Fixes
- **Administrators without MFA are reported again** (iam-008, iam-018). 3.12.0 required
  `s3:GetObject`, `ec2:RunInstances` and `lambda:CreateFunction` to call a principal
  administrator, so `Allow *` with a guardrail Deny (for example on `ec2:RunInstances`)
  was missed although the principal keeps `iam:*`; and `Allow NotAction X` was never
  administrator while the equivalent `Allow *` + `Deny X` was. Administrator now means
  everything allowed with the IAM write actions not denied, within no narrower boundary.
- **A Deny on every role is honoured.** `Deny iam:PassRole` on `role/*` (any account or
  this one) covers every role: iam-014/018 no longer report the wildcard PassRole it
  neutralises. A `NotResource` Deny on the caller's own user is kept.
- **GPU instances are no longer priced as idle** (ec2-002). A GPU busy on its accelerators
  runs at 1-3% CPU: those instances are kept at **$0**, MEDIUM, "GPU/accelerator use not
  measured" (a p3.16xlarge was reported at $17,870/mo).
- **Capacity Blocks and Dedicated Host instances** (ec2-002/003) carry no On-Demand saving:
  the block is prepaid, the host is billed. They are kept at $0 with a note, like Spot.
- **SageMaker endpoints scaled to zero instances** (sagemaker-001) are no longer reported
  "billed 24/7".
- **`role_arn` with a missing `aws_profile`** exits 3 (it crashed with a traceback, exit 1),
  with `--profiles` too.
- **`kosty ai audit --organization`** writes no report when the organization scan never
  started (3.12.0 fixed the other commands only).
- **Organizations unreachable or throttled exits 5**, as documented (it exited 1); with
  `--profiles`, an organization AccessDenied exits 4, as for `audit --organization`.
- **Dashboard:** a banner shows the report's `errors` ("N checks or accounts could not
  complete"): an account that was not scanned no longer looks clean.
- **Dependabot** no longer proposes Python base-image upgrades the distroless runtime
  (Python 3.11) cannot run; up to 10 open PRs per ecosystem.

## Version 3.12.0 — Fifth audit: IAM accuracy, Spot and GWLB pricing, honest reports (2026)

Minor release fixing the medium and low findings of a fifth full audit. No check ID or
option change.

### Upgrade notes (behaviour changes)
- **IAM findings change.**
  - **Reported again:** an `Allow *` administrator with a narrow Deny (for example
    `organizations:LeaveOrganization`) is administrator again for iam-008 and iam-018.
  - **No longer administrator:**
    - an attached `AdministratorAccess` inside a read-only permissions boundary;
    - a *customer* policy named `AdministratorAccess`, which is now read by its content.
  - **iam-009:** `s3:*` (or `Action *`) on named resources is **MEDIUM**, no longer HIGH.
  - **iam-012:** only an `ExternalId` or a pinned organization (`aws:PrincipalOrgID`,
    `aws:PrincipalOrgPaths`) protects a cross-account trust; other caller conditions no
    longer do.
- **Fewer false positives:**
  - **Public buckets:** S3 access-point delegation (`s3:DataAccessPointAccount`,
    `s3:DataAccessPointArn`) is not public.
  - **Address families:** IPv6 rules no longer count against IPv4-only instances in
    public exposure and eip-003.
- **More findings:**
  - apigateway-010 reports an API while any statement still opens it to everyone;
  - bedrock-004 reports a role allowed to invoke one model;
  - s3-012 reports a replication whose rules are all disabled.
- **Costs:**
  - Spot instances (ec2-002/003) keep their finding at **$0**, with "price varies"
    (they were priced On-Demand);
  - Gateway Load Balancers (lb-001) are **$9.13/mo**;
  - BYOIP addresses on stopped instances (eip-002) are **$0**.
- **Reports:**
  - `summary.total_accounts` counts the accounts **scanned**; the new
    `accounts_with_findings` holds the old meaning;
  - the JSON report (and each `--profiles` report) has an `errors` list;
  - file names and `scan_timestamp` are **UTC** everywhere.
  - **route53-001:** the resource id is the hosted zone id; the name is in `ResourceName`.
- **Configuration:**
  - public exposure honours `exclude.tags` for EC2 instances and RDS databases;
  - `output:` / `save_to:` in a profile block are reported as ignored by `--profiles`.

### Fixes
- **`kosty ai audit` honours `exclude.services`.**
- **No reports after an aborted organization scan:**
  - an organization scan that never started writes no report on the per-service commands;
  - with `--profiles`, it fails that profile.
- **`<service> … --organization` loads the plugins once:** loader warnings were printed twice.
- **The S3 legacy location `EU` is reported as `eu-west-1`.**

### Tests, CI and packaging
- **Finding paths now tested:**
  - **Checks:** kms-001, iam-010, iam-011, iam-013, ec2-004, ec2-010, s3-001, s3-008,
    s3-011, s3-012, sg-003, sg-006, cloudtrail-003, apigateway-009, rds-004, rds-006,
    backup-002 and bedrock-007.
  - **Public-exposure sections:** CloudFront, OpenSearch, Redshift and EKS.
  - **Proof:** 49 mutations of these conditions now fail the suite; before, inverting
    them left it green.
- **Credentials and exit codes:**
  - a failed `role_arn` or `aws_profile` exits 3 and never scans with the ambient
    credentials (now tested);
  - so does the 3 > 4 > 5 > 1 precedence.
- **CI static gate:** `scripts/check_static.py` fails if pyflakes is missing or crashes.
- **`check_iam_policy.py`:** operation names held in variables are reported as unresolved,
  and the pytest suite asserts there are none.
- **Packaging:**
  - the sdist no longer ships the README screenshots;
  - `install.sh` stops at the first error.
- **Docker:**
  - base images are pinned by digest, and Dependabot keeps them and the actions current;
  - the image is run before it is pushed.
- **Docs:**
  - a contained AccessDenied still exits 4;
  - the README breaks the 151 checks into 105 security and 46 cost;
  - MULTI_PROFILE_GUIDE fixes.
- **Dashboard:**
  - "Accounts scanned" comes from `summary.total_accounts`;
  - the demo data uses real check IDs with their real types.

### Not changed
- **Cross-region replication (s3-012):** the region of the destination bucket is not
  checked (it may belong to another account).
- **iam-010:** does not require lowercase characters.

## Version 3.11.1 — IAM Deny scope, expired SSO, `--profiles` parity (2026)

Patch release fixing the high-severity findings of a fifth audit and the 3.11.0 fixes that
only reached `kosty audit`. No check ID or option change.

### Fixes
- **A Deny on some resources no longer hides an escalation path** (iam-008, iam-014, iam-015,
  iam-018). Since 3.11.0 any unconditional Deny was subtracted: `iam:PassRole` on `*` plus a
  Deny on `role/admin-*` was reported as safe, although every other role can still be passed.
  Only a Deny covering every resource (`*`, an ARN ending in `:*`, or `NotResource` on exact
  ARNs) now removes an action.
- **The AWS self-service credentials policy is no longer a CRITICAL escalation** (iam-018,
  iam-014). `arn:aws:iam::*:user/${aws:username}` names the user itself, and a role name in
  any account (`arn:aws:iam::*:role/orders-exec`) names one role for `iam:` actions; it stays
  broad for `sts:AssumeRole`, which crosses accounts.
- **An expired SSO login exits 3 before the scan.** It passed the startup check, every check
  failed, the report said "0 issues" and the exit code was 1. Expired tokens (`ExpiredToken`)
  also stop before the scan now. The message suggests `aws sso login`.
- **`audit --profiles` matches `audit`:**
  - `--save-to` without `--output` writes JSON (it wrote nothing);
  - rejected keys or expired credentials stop that profile and the run exits 3 (it reported
    the profile as successful with 0 issues and exited 4);
  - Ctrl-C cancels the profiles already running (they used to finish their whole scan).
- **`--save-to reports`** (an existing directory, no trailing slash) is validated where the
  report is written; a read-only directory now fails before the scan, not after it.
- **`kosty ai … --days` must be at least 1** (exit 2), as for the other commands: `--days 0`
  made sagemaker-001 report busy endpoints as idle. An empty metric window is now unknown,
  never "no traffic", for every check.
- **Dashboard:** a service card whose savings all belong to another card showed them again
  (the header said $60, the cards $60 + $10); with a severity filter, cards are re-attributed
  so they still add up.

## Version 3.11.0 — Fourth audit: policy semantics, honest exit codes, consistent savings (2026)

Minor release fixing the findings of a fourth full audit (about 60). No check ID changes.
Several **behaviours change on purpose**; read the upgrade notes before updating a CI job.

### Upgrade notes (behaviour changes)
- **Incomplete scans no longer exit 0.** A check that failed outright (not a contained error)
  or an organization account that could not be scanned now exits **5** when AWS could not
  answer (timeout, throttling after retries) and **1** otherwise (a plugin bug, a disabled
  region ...). Contained errors (the check went on) still leave the code unchanged.
- **Rejected access keys exit 3 before the scan** (one STS GetCallerIdentity at start-up,
  reused by every check), instead of "permission denied" (4) on every check.
- **New IAM action** in the documented policy: `s3:ListBucketVersions` (s3-001 / s3-003 read
  noncurrent versions). Without it those two checks record a permission error.
- **More security findings**: resource policies whose caller condition only matches
  wildcards (`arn:aws:iam::*:role/*`, `o-*`, `vpce-*`, two IP halves covering the internet)
  are now public; customer roles named `aws-...` are audited (only `/aws-service-role/` roles
  are skipped); Allow + NotResource is reported by iam-009.
- **Fewer false findings**: "Deny unless from my VPC endpoint / CloudFront" policies are not
  public; IAM Deny statements and permissions boundaries are applied; `Action *` on one S3
  bucket is not administrator access; unattached policies (iam-014/015), private APIs
  (apigateway-003), READ_ACP-only ACLs, IPv4-only instances behind `::/0` rules, busy NLBs,
  tables read through a GSI, versioned buckets holding old versions are no longer reported.
- **Config**: `profiles: default:` is applied as the default profile; `duration_seconds` must
  be 900–43200; unknown keys under `exclude:` / `thresholds:` and invalid excluded regions
  are reported; tag values written unquoted (`true`, `1234`) match.
- **CLI**: `--save-to` without any output format writes JSON (it wrote nothing);
  per-service commands accept `--output all` and honour `exclude.services`; `--days`,
  `--cpu-threshold`, `--max-metrics` must be >= 1; `--org-admin-account-id` must be 12 digits.
- **Packaging**: building from source needs setuptools >= 77 (SPDX license); PyYAML >= 6.0.1.

### Security checks
- `restricts_caller` only accepts values pinned to an account, an organization or an endpoint;
  `public_statements()` honours "Deny unless" statements (s3-009, public exposure, lambda-002,
  apigateway-006/010, bedrock-010, iam-012).
- IAM effective permissions: unconditional Deny subtracted, permissions boundary intersected
  (snapshot path), resources only broad for actions of their own service (iam-008/014/015/018,
  bedrock-004). iam-012 requires a literal `sts:ExternalId` with a positive operator.
- s3-006 no longer swallows AccessDenied and keeps scanning after one bucket's location error;
  lb-004 detects FIPS / post-quantum TLS 1.0/1.1 policies; the IAM fallback path paginates.

### Cost checks
- nat-002 keeps the busiest gateway (an idle extra one is counted once with nat-001).
- Prices for instance-storage, network-optimised, Graviton 4, flex and accelerated families;
  an unpriced type says "price unknown" instead of $0; ec2-003 skips GPU / accelerator
  instances; io2 IOPS tiered; gp2 -> gp3 saving buys the gp2 throughput.
- CloudWatch fallback splits windows longer than 1440 periods; lambda-004 averages per
  invocation; rds-002 records an orderable-options error; ebs-001 skips volumes created within
  the hour; BYOIP addresses are not priced; route53-001 keeps public and private zones apart;
  secretsmanager-001 honours tag exclusions; `ec2 audit --cpu-threshold` reaches ec2-013.

### Core, CLI
- The session / STS region is the first region actually scanned; Ctrl-C stops
  `audit --profiles`; refused plugins exit 1 with `--profiles`; output no longer crashes on a
  non-UTF-8 console (Windows redirection); short AssumeRole sessions do not re-assume on every
  request; no report is written after an aborted organization scan; the organization admin
  account is not assumed into when it is the caller; multi-account progress is throttled;
  `--save-to reports/2026.11` is a directory; ARN exclusions accept `arn:*:` and are
  case-sensitive on every OS.

### Dashboard, docs, tests, packaging
- Dashboard: severity colours follow the label, Info is its own category (with a filter), the
  severity filter filters the findings of each group, per-service and `--profiles` reports read
  correctly, string savings no longer crash.
- The suite ignores the developer's AWS environment; new cases for CRITICAL / HIGH branches
  that a mutation left green; the packaging test fails on a broken build; the policy checker
  reports client calls it cannot attribute; the sdist ships what its tests read (and no
  screenshots).
- Workflows: actions pinned by commit, read-only token for the tests, the Docker image is
  only pushed after the tests pass.

### Not changed
- rds-007 (Performance Insights) and bedrock-009 (TPM throttling) stay typed `cost`: findings
  only have the `cost` / `security` types.
- `ai audit --organization` still lists the accounts once per service (Bedrock, SageMaker).

## Version 3.10.1 — Organization accounts, consistent savings, Docker `latest` (2026)

Patch release. No check, option or exit-code change beyond the fixes below.

### Fixes
- **Organization scans list accounts by `State`.** AWS Organizations retires the account
  `Status` field (September 9, 2026) in favour of `State`. Kosty read `Status` only: once it is
  gone, `audit --organization` and `<service> ... --organization` found no account to scan.
  `State` is now read, `Status` kept as a fallback.
- **Organization failures keep their cause.** A failed access validation or account listing was
  recorded as a fixed message and always exited 1; the AWS error is now part of it, so expired
  credentials exit 3 and a denied ListAccounts exits 4, as documented.
- **Savings add up everywhere.** The headline total counted each resource once, but the
  per-account "Total", the "Top cost savings" list, the CSV rows (including `--profiles`
  reports) and the dashboard's service cards still added the same resource twice (an instance
  flagged idle and oversized; a stopped instance's volume and ebs-002 on that volume). A resource
  now counts once, in the row or card of its largest saving, so every breakdown adds up to the
  total.
- **Docker `latest`.** `docker/metadata-action` adds `latest` to every stable version by
  default, so the 3.10.0 rule meant to keep it to releases from main had no effect. The default
  is disabled and `latest` is set only when the released commit is on main.

### Corrections to the 3.10.0 notes
- "counted once … in the dashboard" held for the header total and the savings chart, not for
  the per-service cards (fixed above).
- "Docker `latest` only for stable releases from main" did not hold (fixed above).
- The sdist ships the test helpers, but not every file some tests read (`scripts/`,
  `install.sh`, `Dockerfile`); running the full suite from the sdist needs the repository.

## Version 3.10.0 — Third audit: missed findings, robust scans, narrower IAM policy (2026)

Minor release fixing the findings of a third full audit of 3.9.0. No check ID changes; several
**behaviours change on purpose** and many findings change: missed security findings are now
reported, cost false positives disappear, savings totals drop where they were double counted.

### Upgrade notes (behaviour changes)
- **A denied resource no longer discards the check's findings.** One bucket whose policy denies
  the scanner used to make s3-009 (and every per-resource check) report nothing. The denial is
  now recorded (exit code 4, as before) and the other resources are still reported.
- **IAM policy narrowed.** The documented policy lists exact actions instead of wildcards that
  also read data (`ec2:Describe*` user data, `bedrock:Get*` agent sessions, `ssm:List*` command
  output, `wafv2:Get*` request samples, `cloudtrail:Get*` events). `apigateway:GET` is limited to
  APIs and custom domains; Logs Insights (`--deep` only) is an optional statement. A role built
  from the 3.9 policy keeps working.
- **`external_id`** (new kosty.yaml key) is sent with every AssumeRole (`role_arn` and member
  accounts). The trust policy example of the docs requires one; without the key such a trust
  policy refuses Kosty.
- **kosty.yaml validation is stricter**: account ids must be 12-digit strings (YAML reads an
  unquoted id with a leading 0 as an octal number: quote it), `org_admin_account_id`, `save_to`,
  `output`, `external_id` and booleans are type-checked, unknown keys are reported, `exclude:` and
  `thresholds:` written under `default:` now apply.
- **ebs-007 (low I/O)**: average IOPS over 7 days below `ebs_iops` (new threshold, default 1). The
  3.8.0 fix compared 10 to IOPS per GB and reported busy volumes.
- **Resources created inside the analysis window are not idle / unused** (EC2, RDS, NAT, LB,
  DynamoDB, API Gateway, EBS volumes, S3 multipart uploads younger than 7 days).
- **Minimum boto3 1.41.2** (bedrock `ListEnforcedGuardrailsConfiguration`); older versions gave
  partial results with exit code 0. CI now runs the suite with the declared minimum.
- iam-018 reports a full administrator once ("full administrator access") instead of once per
  escalation pattern (21 findings).

### Security checks: missed findings now reported
- Resource policies: only positive operators with non-wildcard values restrict the caller.
  `StringNotEquals aws:PrincipalOrgID`, `StringLike aws:PrincipalArn "*"`, `IpAddress 0.0.0.0/0`,
  `Null`, `...IfExists` and `ForAllValues:` no longer hide a public policy; `Allow` + `NotPrincipal`
  is public (s3-009, lambda-002, iam-012, SNS / SQS / OpenSearch exposure, bedrock-010,
  apigateway-010).
- iam-018 / iam-008 read the AWS-managed policies a principal holds (IAMFullAccess ...), once
  per scan; iam-014/015 also read inline policies; iam-009: `Allow` + `NotAction` and secret reads
  (`GetSecretValue`, `s3:GetObject`, `ssm:GetParameter*`, `kms:Decrypt`) on `*` are HIGH.
- bedrock-004 reads policy documents (customer- and AWS-managed, inline), not only names;
  bedrock-010 reports buckets shared with other accounts.
- cloudtrail-001: a stopped multi-region trail is no multi-region coverage.
- Lambda: resource policies and function URLs of aliases (lambda-002, public exposure).
- apigateway-006: a private API whose policy allows any principal without a VPC endpoint
  condition is HIGH (no policy at all is LOW: every call is rejected); apigateway-007: routes
  without authorization, not "an authorizer exists"; routes are paginated.
- Security groups: CIDRs covering the whole space (`0.0.0.0/1` + `128.0.0.0/1`) are the
  internet; sg-005 reports one finding per group, IPv6 included.
- ecs-001 reads the revisions services still run, not only the latest.

### False positives removed
- ec2-005/006/007 only report running instances with a public address.
- bedrock-001/003/005, bedrock-008 and sagemaker-005 only report regions where the service is
  used; VPC endpoint names work in the China partition.
- ec2-003 / ec2-013 skip the smallest size of a family; rds-002 compares with the smallest class
  of the instance's own family; ec2-013 reads `ec2_cpu`.
- sagemaker-001 skips idle serverless endpoints (no idle cost); secretsmanager-001 skips
  service-managed secrets; snapshots-001 skips AWS Backup snapshots; eip-002 only reports
  instances stopped for over an hour; dev/test names are matched as whole words
  (`prod-device-db` is production).

### Savings
- A physical resource is counted once across services (a stopped instance's volumes and
  ebs-002), in the CLI, the reports and the dashboard.
- Prices added (t2, t4g, Graviton, AMD, 7th-generation x86, more RDS classes, RDS family
  fallback); public IPv4 $3.65; gp2 to gp3 savings include gp3 IOPS above 3000; archive-tier
  snapshots priced at the archive rate; rds-001 has a savings figure; rds-005 claims none (gp2 and
  gp3 cost the same on RDS).
- Texts: lambda-004 says what it measures (duration), lambda-005, sagemaker-002.

### Engine, CLI and robustness
- **Ctrl-C stops `kosty audit`** (single account and organization). 3.9.0 only did it for
  per-service commands: the engine ran in an asyncio executor thread that never saw the
  interrupt.
- AssumeRole sessions refresh their credentials (role_arn without MFA, member accounts): long
  scans no longer end in ExpiredToken; `duration_seconds` is sent to member accounts.
- STS and sessions use the scan's first region: GovCloud / China with `role_arn`, `aws_profile`
  or the default chain.
- `audit --profiles` honours the group `--output`, kosty.yaml `output` / `save_to` and
  `--verbose`; a profile with every region excluded fails.
- An organization scan with every account excluded is an error (exit 1), as per service.
- Plugin integrity covers package `__init__.py` files.
- Smaller fixes: GetMetricData StatusCode, CSV injection with a leading TAB / CR, s3:// save-to
  keys, local save validation no longer overwrites `<name>.test`, MFA prompt without a terminal
  (exit 3), `AWS_MAX_ATTEMPTS` / profile `max_attempts` honoured, expired IAM snapshots evicted.

### Documentation, packaging
- Output formats documented as the code writes them; dashboard instructions; `sha256sum -c`;
  plugin template uses `handle_check_error`; `--allow-outside-cwd` in the examples that need it.
- `scripts/check_iam_policy.py` also reads kosty/core and kosty/cli, resolves ambiguous clients
  and fails on calls it cannot resolve; a test records every runtime call and requires it in the
  policy.
- Publishing: tests and a tag / version check before PyPI, re-runs skip uploaded files, Docker
  `latest` only for stable releases from main; the sdist ships its test helpers; the dashboard
  loads pinned scripts with Subresource Integrity (the Tailwind Play CDN, which sends no CORS
  header, is pinned only: an integrity attribute would make the browser block it).

### Tests
- `tests/test_regress_lot14_high.py` to `lot17_core.py`: a regression test per fix, confirmed to
  fail on 3.9.0 (SIGINT tested on a real subprocess); CRITICAL / HIGH branches not covered before
  (`tests/checks/test_critical_high_more.py`); coverage gate 84 %.

## Version 3.9.0 — Fewer API calls, tests that cover every check (2026)

Minor release with no check ID, finding field or exit code change. A full audit makes
far fewer AWS API calls. On the synthetic inventory of the test suite (every listing
returns 5 resources, 1 region), the count drops from 2,416 to about 730; with
10 resources and 2 regions, from 13,798 to 2,135. Findings stay the same.

### Upgrade notes
- **New IAM permission `cloudwatch:GetMetricData`** in the documented policy. Without it
  the CloudWatch-based checks fall back to one `GetMetricStatistics` per resource, as
  before (slower, same results), so roles built from the 3.8 policy keep working.
  `iam:GetAccountAuthorizationDetails` is already covered by `iam:Get*`; without it the
  IAM checks use their per-resource calls.
- **Retries use botocore's `standard` mode** (botocore's own default is `legacy`):
  throttling and transient errors are retried with backoff and a retry quota.
  `max_retries` still counts the retries after the first attempt. A mode you set
  yourself still wins: `AWS_RETRY_MODE`, then `retry_mode` in the AWS profile.
- **Organization scans run at most `max_accounts` accounts at once** (new `kosty.yaml`
  key and `kosty audit --max-accounts`, 1-50, default `min(max_workers, 4)`) on an
  executor of their own. Before, up to `max_workers` accounts ran at once, each with
  `max_workers` threads, on asyncio's shared default executor.

### Fewer API calls
- **IAM**: one `GetAccountAuthorizationDetails` per account is shared by iam-008, iam-009,
  iam-013, iam-014/015, iam-018 and bedrock-004. Each of these checks used to walk every
  user, group and role and fetch every policy itself (thousands of calls on a large
  account; iam-018 alone set the length of a full audit).
- **CloudWatch**: the 14 metric-based checks (EC2 idle/oversized/IMDSv1, RDS idle/oversized/
  replicas, Lambda unused/memory, NAT, load balancers, DynamoDB, EBS I/O, API Gateway,
  SageMaker) read every resource of a region in one `GetMetricData` call per 500 metrics,
  instead of one or two calls per resource. A metric CloudWatch could not answer
  (`InternalError` / `Forbidden`) is unknown, never "no traffic": the resource is skipped
  and the error reported. A failed batch is retried one query at a time, as before.
- **Security groups** are described in batches of 200 (public exposure, rds-011, eip-003,
  ec2-008); eip-003 reads its instances in batches of 500. A group or instance deleted
  meanwhile is retried one at a time; any other failure is reported and the resources are
  still checked (public exposure lists them without SG details, ec2-008 skips an instance
  whose groups are unknown), as with the per-resource calls.
- **S3**: the bucket region is looked up once per bucket and account, not once per bucket
  per check (12 checks).
- **Listing filters** instead of one attribute call per resource: public EBS snapshots
  (`RestorableByUserIds=['all']`, ebs-005 and public exposure), unencrypted volumes
  (ec2-011, `encrypted=false` filter), API Gateway methods
  (`get_resources(embed=['methods'])`, apigateway-003 and public exposure). Public RDS
  snapshots keep one attribute call per manual snapshot: `SnapshotType='public'` would list
  the public snapshots of every AWS account in the region.
- **Scheduling**: one thread pool for every (check, region) pair, with global checks (IAM,
  S3) queued first. Before, each region waited for the slowest check of the previous one.
  Ctrl-C cancels the queued checks at once; with every region excluded nothing runs.

### Fixed
- `scripts/check_iam_policy.py` now also reads the shared helpers under
  `kosty/providers/aws/`, so a call made there cannot escape the policy check. It is how
  the missing `cloudwatch:GetMetricData` was found.
- lb-003 no longer queries CloudWatch with an empty `LoadBalancer` dimension when an ARN
  has no `:loadbalancer/` part.
- Logs Insights polling (bedrock-011/012) resolves `time.sleep` at call time (tests and
  embedders can stub it).

### Tests
- **Contract test for all 151 checks** (`tests/test_contract_all_checks.py`): real boto3
  clients whose responses are generated from the botocore models validate every request
  parameter and run each check with empty and populated inventories, offline.
- Positive and negative cases for the 23 CRITICAL/HIGH checks; reporter and progress bars.
- `test_regress_lot12_performance.py` and `test_regress_lot13_review.py`: every call
  reduction, and the error handling of every batch (a failed batch neither drops nor
  invents findings).
- **API call budget** (`tests/test_perf_budget.py`): a full audit of the synthetic
  inventory must stay under 850 calls, and per-resource calls (GetMetricStatistics,
  GetPolicyVersion, DescribeSnapshotAttribute, GetMethod ...) must not come back.
- Coverage gate in CI (`--cov-fail-under=82`, 83 % today).

## Version 3.8.0 — CLI/config precedence, accurate checks, full pagination (2026)

Minor release fixing the bugs found by a full code and documentation audit. No check ID or
finding field changed, but several **behaviours change on purpose** (see Upgrade notes), and
many findings change: false negatives are now reported, false positives disappear, and savings
totals drop where they were double counted. Expect totals to differ from 3.7.0.

### Upgrade notes (behaviour changes)
- **`--region` is honoured** by `kosty audit`, every service command and `--profiles`. It used to
  be ignored in favour of `regions` (or the built-in us-east-1).
- **kosty.yaml values are no longer overridden by CLI defaults**: `organization`, `max_workers`,
  `cross_account_role`, `output`, `save_to` and `thresholds:` now apply when the flag is not
  given. `--organization` gained `--no-organization` to turn a yaml `organization: true` off.
- **Group options reach subcommands**: `kosty --region X --max-workers N ec2 audit`.
  `kosty --all <subcommand>` is now a usage error (exit 2).
- **No more silent fallback**: an invalid kosty.yaml, a missing `--config-file` or an unknown
  `--profile` stops with exit 1 instead of scanning the default account; a failed
  `role_arn` / `aws_profile` exits 3.
- **Exit codes follow the documentation**: 0 success, 1 config / save / plugin / failed
  profile, 2 usage, 3 credentials, 4 permission denied (some checks were refused), 5 service
  unreachable. CI jobs that relied on "always 0" with partial permissions will now see 4.
- `exclude.services` really stops the excluded checks (single account and organization).
- `kosty ec2 audit --days/--cpu-threshold` only target the stopped/idle/oversized checks;
  `ec2 security-audit --days` only the AMI age. Standalone defaults match the audit
  (snapshots 30 days, RDS idle 7 days, EC2 idle 7 days).
- Region names are validated by format, so recent regions (eu-south-1, il-central-1,
  ap-southeast-5, GovCloud, China) are accepted.
- IAM: the documented policy already covers every new call (checked by
  `scripts/check_iam_policy.py`); roles built from it need no change.

### Security checks: missed findings now reported
- Security groups (sg-001/002/004, ec2-005/006/007/008, eip-003, public exposure): port
  ranges, all-traffic (`-1`) rules and IPv6 `::/0` are evaluated. An instance open to the
  world on every port is no longer classified "Exposed & Protected".
- `aws-iam-018` matches partial wildcards (`iam:Put*`), `NotAction`, broad resource patterns
  and group policies; `aws-iam-012` reports trust policies open to `Principal: *` (CRITICAL);
  `aws-iam-009` also covers roles, groups and customer-managed policies.
- S3 ACLs: `FULL_CONTROL` and `AuthenticatedUsers` count as public.
- WAF: CloudFront-scope Web ACLs are audited (once per scan); association checks cover
  AppSync, Cognito, App Runner, Verified Access and CloudFront distributions; Firewall Manager
  groups and per-rule Count overrides are read.
- ACM lists ECDSA and RSA-3072/4096 certificates; SSM patch compliance works (it failed with
  a missing `InstanceIds` in every region).
- CloudTrail reports stopped trails; EKS endpoints with `0.0.0.0/0` among other CIDRs are
  not "restricted".

### False positives removed
- CloudTrail multi-region / organization trails homed elsewhere; Bedrock custom models with a
  CMK (wrong response key); SageMaker endpoints with traffic (missing `VariantName`
  dimension); NLB/GWLB "0 requests"; every RDS instance "SSL not verified" (now reads
  `rds.force_ssl` / `require_secure_transport`); KMS keys that cannot auto-rotate; write-heavy
  DynamoDB tables; CORS `OPTIONS` methods; HTTP APIs using Lambda or IAM auth; Lambda policies
  with caller conditions or `Deny`; S3 policies pinned by `aws:SourceVpce` /
  `aws:PrincipalOrgID` and buckets neutralised by Block Public Access; AccessDenied reported as
  "no lifecycle / object lock / replication"; brand-new secrets, keys and users reported as
  unused; inactive keys as CRITICAL; same-region backup copies; EC2 instances with a recent AMI
  ("No AMI backup").
- Outdated engines are compared by major version per exact engine (MySQL < 8.4,
  PostgreSQL < 14, MariaDB < 10.6, Aurora MySQL 2, Aurora PostgreSQL < 14); Lambda runtime
  and ELB TLS policy lists are up to date (reviewed 2026-11).
- `aws-cloudwatch-003` could never fire; it now reports published custom metrics that no
  alarm uses. `aws-bedrock-007` is a single INFO advisory per scan.

### Savings
- Totals count each resource once (an idle + oversized instance reported 150%).
- Unknown EC2 sizes scale from a sibling (c5.24xlarge was priced as c5.large).
- EBS priced per volume type incl. provisioned IOPS; snapshot savings attributed once per
  source volume and AMI-backed snapshots skipped (30 daily snapshots of 1 TB claimed
  ~$1,500/mo).

### Coverage
- ~85 list/describe calls are paginated (RDS > 100 instances, API Gateway > 25 APIs,
  Lambda > 50 functions, SNS, Route53, DynamoDB, S3, EC2, EBS, Backup, CloudFront ...).
  OpenSearch domains are described in batches of 5.
- Global checks (Route53, Bedrock budgets) run once per scan; the Lambda shared-role check
  runs in every region; CloudFront / ECR Public exposure run on the primary region.

### Engine and robustness
- Plugin loading is serialised across threads (`--profiles`), every file is verified before
  any runs, refused files cannot be imported by a sibling, and already-imported tampered
  modules are unregistered. Per-service commands report loader errors.
- Network-share timeouts return (they hung forever); `.sha256` sidecars match the bytes on
  disk on every OS; a failed JSON save no longer skips the CSV; `--output csv` with no
  finding writes a header-only file; AI JSON reports group findings by account.
- Expired / missing credentials and SNS `AuthorizationError` are reported as errors, and
  "No issues found" is not printed when checks failed. Organization accounts that could not be
  assumed are counted as errors; loader errors are reported once per scan.
- Organization scans work in GovCloud / China (partition-aware role ARNs, regional STS);
  `role_arn` is assumed from `aws_profile` when both are set; `--max-workers` is range-checked.

### Packaging and documentation
- The Docker image ships `plugins.sha256` (missing before, so `strict_plugins` refused all
  checks); the wheel no longer installs a `tests` package; `python -m kosty` works.
- The service-command list of `CLI_REFERENCE.md` and the check catalogue of `SERVICES.md`
  are generated from the code (`scripts/generate_cli_reference.py`). Every `kosty ...`
  example in the docs and `install.sh` now exists (99 did not).

### Fixed before publication (second audit)
A second full audit (code, docs, Docker image) found more issues; all are fixed in 3.8.0.
- **Critical:** the account-id cache keyed sessions on `id()` (`creds.resolve()` does not exist),
  so in organization scans a finding could carry another account's id and the cache never hit
  (one STS call per check). It is now keyed on the credentials.
- **Fail fast without credentials:** checked once before any scan (exit 3 in seconds instead of
  every check probing the credential chain for ~6 s).
- **Exit codes:** contained endpoint errors (Bedrock in a region without it) no longer give 5;
  an organization scan that cannot start exits 1; `kosty audit` exits 1 on refused plugins;
  `--profiles` keeps each profile's errors (AccessDenied -> 4).
- **Reports:** save errors (S3 `ClientError`, read-only directory, share timeout) are reported
  with exit 1 instead of a traceback; `--save-to` is validated before scanning on every command;
  `--save-to out/report.json --output all` writes `report.json` and `report.csv` (the CSV used to
  overwrite the JSON); S3 uploads use the scan's session (role_arn / aws_profile).
- **Public exposure:** one denied section no longer discards the others; public SNS topics and
  SQS queues are detected again (the scan stopped at AWS's default statement); OpenSearch honours
  conditions; NLBs are not "WAF ✗", TLS listeners count as HTTPS, TLS 1.3 CloudFront passes.
- **Policies:** a single-object `Statement` is read everywhere; iam-014/015 and iam-008 use the
  same permission logic as iam-018 (wildcards, NotAction, admin by content, not by name).
- **False positives removed:** Lambda targets / redirect-only ALBs, TLS 1.3 API Gateway domains,
  S3 grants neutralised by Block Public Access, new roles / Lambda functions / SageMaker endpoints,
  read replicas without backups, `db.serverless`, cross-account trust inside the organization,
  CloudFront-bypass with VPC endpoint conditions, read-only `Resource: *` (now LOW), IMDS disabled,
  GWLB / NLB access logs, delegation-only hosted zones.
- **False negatives removed:** standalone ElastiCache clusters, accounts with no budget at all,
  wide IPv6 ranges on RDS, redundant NAT gateways in one AZ, group inline policies, Claude 4.x
  premium models, more deprecated Lambda runtimes.
- **Numbers:** EBS low-I/O uses real IOPS/GB (was 3600x off); stopped-instance and NAT savings are
  per type and no longer double counted; read replicas use connections; TPM quotas are per minute.
- **WAF / snapshots:** unsupported resource types no longer hide unassociated ACLs; newer
  association types are checked; disabled AMIs protect their snapshots; snapshot copies are not
  grouped by their placeholder volume.
- **CLI / config:** service commands honour `output:` / `save_to:`; `--region` values validated
  and de-duplicated; every region excluded is an error; group `--output` applies; `--deep`-only
  checks require `--deep`; scalar YAML exclusions accepted; profile `region:` wins; config errors
  printed once; ASCII RoleSessionName <= 64.
- **Platform:** Windows manifest paths; regional STS for GovCloud / China; the management account
  is scanned with the current session; Logs Insights queries are stopped on timeout
  (`logs:StopQuery` added to the documented policy).

### Tests
- 356 new offline tests (531 in total) in `tests/test_regress_*.py`, `test_docs_cli_consistency.py`
  and `test_packaging.py`. Every fixed bug has at least one test that fails on 3.7.0 (run
  before each fix); the remaining tests pin behaviour that must not regress.
- Shared Stubber helpers in `tests/aws_stubs.py`; `pip install -e '.[dev]'`; a GitHub Actions
  workflow runs the suite on Python 3.10–3.13, pyflakes and the manifest check.

## Version 3.7.0 — `--deep` and `--organization` restored, scan accuracy fixes (2026)

Minor release. Two documented features work again: privilege escalation detection without
`--deep`, and `--organization` on per-service commands. Several checks also report more
accurately. No check ID, finding field or command name changed, but some findings change on
purpose (see below), so totals can differ from 3.6.1.

### Upgrade notes
- Update the IAM policy of the scanning role from `docs/DOCUMENTATION.md`. New actions:
  `cloudfront:ListDistributions`, `budgets:ViewBudget`, `backup:GetBackupPlan`,
  `kms:GetKeyRotationStatus`, `es:List*`/`es:Describe*`, `organizations:DescribeEffectivePolicy`,
  and `logs:StartQuery`/`logs:GetQueryResults` for `--deep`. `s3:Get*` is replaced by
  bucket-level actions, so the role no longer needs (or gets) `s3:GetObject`.
- `--save-to s3://` needs `s3:DeleteObject` on the `kosty_access_test.txt` probe key.
- `aws-bedrock-003` now emits one finding per region, including an INFO finding when a
  guardrail is enforced.
- Checks that hit a non-permission error now show up in the "could not complete" count.

### Wrong results and crashes
- `aws-iam-018` (privilege escalation) runs on every IAM and full audit. It was registered as
  deep-only, so it ran only under `kosty iam check-privilege-escalation --deep`. Pattern matching
  always runs; `--deep` adds `SimulatePrincipalPolicy` confirmation and drops rejected paths.
- New `kosty audit --deep`, passed to the engine (also through `--profiles`). `kosty iam audit`
  and `kosty iam security-audit` now accept the `--deep` the docs already showed.
- `aws-bedrock-011` / `aws-bedrock-012` stay `--deep` only (Logs Insights queries are billed);
  their unreachable "Run with --deep" hint is removed.
- `--save-to s3://…` no longer crashes after the scan: the save path creates its S3 client.
  The documented S3 policy adds `s3:DeleteObject`, limited to the `kosty_access_test.txt` probe.
- `aws-ec2-001`: a stopped instance's `monthly_savings` is the cost of its attached EBS volumes
  ($0.10/GB-month), not the compute price, and `0.0` when no estimate is possible.
- Wildcard principals written as a list (`{"AWS": ["*"]}`) are detected by `aws-s3-009`,
  `aws-bedrock-010` and the public-exposure S3/OpenSearch/SNS/SQS scans. `aws-s3-009` no
  longer reports `Deny` statements.
- `aws-iam-012` flags cross-account trust that names a bare 12-digit account ID.

### Duplicates, coverage and misleading output
- `aws-bedrock-004` (shadow AI) runs once per scan (`region_scope="global"`), not once per region.
- `aws-exposure-001` lists S3 buckets once per scan; each public bucket is reported once, under
  its own region. The engine passes `primary_region` to checks for this.
- `aws-sagemaker-001` / `aws-sagemaker-008` paginate `list_endpoints`.
- SageMaker instance types come from `describe_endpoint_config`; `describe_endpoint` has no
  `CurrentInstanceType`, so `aws-sagemaker-001` showed `unknown` and `aws-sagemaker-008` never
  fired. The idle-endpoint risk text drops the flat "$500-5000/mo" and says "GPU" only for
  `ml.g*` / `ml.p*` instances.
- `--organization` on per-service and `kosty ai` commands scans every member account, through
  the same validation, exclusions and AssumeRole path as `kosty audit --organization`. It was
  accepted and ignored.
- `aws-bedrock-003` reports account-level (`ListEnforcedGuardrailsConfiguration`) and
  organization-level (`BEDROCK_POLICY` effective policy) guardrail enforcement: HIGH (no
  guardrail), MEDIUM (guardrails, none enforced) or INFO (enforced).
- Errors a check contains and continues past (throttling, unexpected responses) are recorded in
  `ScanResult.errors` with check ID and region. `kosty audit` prints their count without `--debug`.

### Documentation and integrity
- The minimum IAM policy is derived from the checks' boto3 calls. It adds
  `cloudfront:ListDistributions`, `budgets:ViewBudget`, `logs:StartQuery`,
  `logs:GetQueryResults`, `backup:GetBackupPlan`, `kms:GetKeyRotationStatus`, `es:*` (was
  `opensearch:*`, which grants nothing) and `organizations:DescribeEffectivePolicy`; replaces
  `s3:Get*` (which granted `s3:GetObject`) with bucket-level actions; narrows `lambda:Get*`; and
  references `sts:AssumeRole` for organization mode. `scripts/check_iam_policy.py` and a test
  fail when a check calls an API the policy does not grant.
- Every report written to disk gets a `.sha256` sidecar, including `--save-to` local paths and
  `--profiles` reports. The docs explain that a sidecar detects corruption, not tampering.
- `strict_plugins: true` refuses every plugin when `plugins.sha256` is missing or unreadable.
  The docs state that the OSS manifest is unsigned and sits next to the plugins.

### Tests
- 15 new offline test files (Stubber or MagicMock, no AWS call); 175 tests in total.
- `clean_registry` restores the evicted check modules, removing spurious duplicate-check_id
  warnings; two reporter tests close the files they read.

## Version 3.6.1 — Hygiene patch: plugin-loading and datetime cleanup (2026)

Hygiene patch. No change to which checks run or what they find; the duplicate
warning it removes was only observable inside a pytest session.

### Plugin loading
- Fixed the root cause of the duplicate plugin-loading warning. The loader
  imported every in-tree check file under a synthetic `kosty_plugins.*` module
  name, distinct from the native `kosty.providers.aws.services.*` path that the
  test suite imports directly. The same file then ran its `@register_check`
  decorator twice (once per module identity), which the registry reported as a
  `Duplicate check_id` warning. The loader now derives a check file's module
  name from its on-disk package layout, so an in-tree file is imported under its
  real package path and registers exactly once. Out-of-tree plugin directories
  (no `__init__.py`) keep a synthetic prefix and are unaffected.
- Added a defensive net: the loader tracks each executed file by its real path
  and skips re-running a file already loaded under another module name. Two
  different files that declare the same `check_id` still have different real
  paths, so a genuine conflict still warns.
- When a check file is already imported (native import or an earlier load in
  the same process), the loader reuses that single module identity and counts
  it toward `loaded_count` instead of silently skipping it, so a directory load
  reports the modules whose checks are present as a result of the call.
- Added `tests/conftest.py` with offline, opt-in fixtures (a session-scoped
  directory load and a registry snapshot/restore) and a regression test that
  loads the real services directory and asserts no duplicate registration. The
  `clean_registry` fixture clears both `registry._checks` and
  `registry._warnings` and evicts the native check modules from `sys.modules`,
  so a subsequent load re-executes them and repopulates the empty registry.

### Deprecation cleanup
- Replaced deprecated `datetime.datetime.utcnow()` with timezone-aware
  `datetime.datetime.now(datetime.timezone.utc)` across the code base. Age and
  CPU-window math is unchanged. Two outputs now carry true UTC: the bedrock
  CloudWatch Logs query window (`.timestamp()`) and the multi-profile report
  timestamps (`.isoformat()` now ends with `+00:00`). The previous naive form
  treated UTC wall-clock as local time, so this is a correctness fix.
- The `ScanResult.timestamp` default factory was the last remaining
  `datetime.utcnow()` call; it is now timezone-aware, so `ScanResult.to_dict()`
  reports `scan_timestamp` with a `+00:00` offset. The warning it emitted
  surfaced as `<string>:3` because the factory runs inside the dataclass-
  synthesized `__init__`.

## Version 3.6.0 — Timeout wiring, report integrity, and scan-path fixes (2026)

### Engine and reports
- The `connect_timeout`, `read_timeout`, and `max_retries` keys from `kosty.yaml`
  are now applied at boto3 client construction. They were parsed and documented
  since 3.4.0 but never passed to any `session.client(...)` call, so they had no
  effect. A session proxy injected once at the engine's per-check boundary now
  supplies the botocore `Config` to every check's clients, without touching any of
  the ~150 check functions. Unconfigured runs keep the historical 60s/60s/3
  defaults, so behavior is unchanged unless the keys are set.
- Per-service commands (`kosty ec2`, `kosty s3`, …) now surface plugin
  load/integrity errors in their results, matching the full `kosty audit` path.
  A broken or tampered plugin is no longer silently invisible on the per-service
  path.
- A per-service report saved to a local path now gets the same `.sha256` sidecar
  that full-audit reports already wrote (e.g. `kosty_EC2_*.json` alongside
  `kosty_EC2_*.json.sha256`). The sidecar records the file basename and verifies
  with `sha256sum -c`. Reports saved to S3 or network shares keep no sidecar,
  unchanged. Report JSON/CSV content is byte-for-byte identical to before.
- Multi-profile audit (`kosty audit --profiles`) now writes its per-profile and
  summary report-path notices to stderr instead of stdout, so piping the summary
  stays clean. The cross-profile summary table remains on stdout.

### Testing
- Added a fully offline regression suite built on `botocore.stub.Stubber`. Stubber
  ships with boto3/botocore, so the suite adds no new runtime dependency (moto was
  deliberately not introduced). It covers the timeout seam, the service-path
  sidecar and loader-error symmetry, and a representative sample of real checks by
  pattern: one cost check, one security check, and one `AccessDenied` response that
  must surface in `ScanResult.errors` rather than be swallowed.
- Added `tests/README.md` documenting the suite: the offline guarantee (no STS, no
  boto3-live, no network), the Stubber-over-moto rationale, what is and is not
  covered, how to run it, and the rule that every new test stays offline.

### Developer notes
- Reviewed the remaining business-layer `print()` calls (C18) and the
  multi-profile CSV schema (C20). The multi-profile file-path notices moved to
  stderr (above); the cross-profile summary table stays on stdout as the
  command's intended output, and `kosty audit`'s scan banner and completion
  summary stay on stdout as user-facing output. The multi-profile CSV keeps its
  extra leading `Profile` column on purpose and is not unified with the
  single-profile CSV schema.

## Version 3.5.1 — Documentation and asset patch (2026)

A documentation-only patch with no code or behavior change.

- Fixed the README version banner, which was still stuck at v3.4.0 and now reads
  v3.5.1.
- Replaced the three dashboard screenshots in the README with captures of the
  redesigned 3.5.0 UI: the Overview landing page (header image) and the Security
  and Cost drill-down views. The two caption labels and image alt text were updated
  to match ("Security View" and "Cost View").

## Version 3.5.0 — Dashboard redesign (2026)

Reworks the web dashboard (`dashboard/index.html`) around an overview landing
page with two drill-down views, rewrites the UI in English, regenerates the demo
data from a new offline generator, and fixes a set of accessibility gaps. No
Python model, engine, check, or plugin manifest changes — the cost/security split
is a frontend concern driven by the existing `type` field on each finding.

### Dashboard

- Loading a report now lands on an Overview page with two large clickable summary
  cards: a Security card (total findings with a critical/high/medium/low breakdown)
  and a Cost card (estimated monthly and annual savings, number of optimizations,
  top wasteful service). Selecting a card opens the matching view with a "Back to
  Overview" breadcrumb. Navigation is modeled as a `view` state
  (`overview` | `security` | `cost`).
- Each view is coherent end to end: its stat cards, charts, and findings grid all
  reflect that view's finding type. This fixes the previous behavior where the stat
  cards counted everything while the grid showed a single type. The green "Total
  Estimated Savings" banner now appears only in the Cost view.
- The UI is now entirely in English (`<html lang="en">`).

### Demo data

- Added `scripts/generate_demo_dashboard.py`, a fully offline generator (no boto3,
  no network) that builds finding dicts matching `Finding.to_dict` and wraps them in
  the `save_json_report` envelope, so the demos match real audit output by
  construction.
- Regenerated `dashboard/demo_full_audit.json` (mixed cost and security across many
  services; every cost finding now carries a coherent `monthly_savings`) and
  `dashboard/demo_ai_audit.json` (Bedrock/SageMaker focus). Both use real
  `check` = `check_id` values, generic anonymized resource names, fixed fake ARN
  suffixes, and a fixed neutral scan timestamp.
- Removed the undocumented `dashboard/test_dashboard_costs.json` (it used the
  non-emitted `monthly_cost` key).
- The "View Demo" buttons now fetch a generated demo file instead of an embedded
  data block, which has been removed.

### Accessibility

- The two overview cards are real buttons with keyboard focus and Enter/Space
  activation.
- Modals use `role="dialog"` with `aria-modal`, close on Escape, trap focus, and
  restore focus to the triggering element on close.
- Icon-only buttons carry `aria-label`; decorative icons are marked `aria-hidden`;
  Chart.js canvases expose an `aria-label` text alternative.
- `formatDate` now guards against a missing or invalid `scan_timestamp` instead of
  rendering "Invalid Date".

### Quality

- Chart creation is consolidated into a single effect keyed on the current data,
  view, and filters, removing the previous double-instantiation path.
- React and ReactDOM are loaded from the production CDN builds (still no build
  step).

## Version 3.4.0 — Single scan execution path (2026)

Unifies the two scan execution paths. Before 3.4.0, `kosty audit` ran through
`ScanEngine` while the per-service commands (`kosty ec2 …`, `kosty s3 …`,
`kosty ai …`, etc.) used a separate hand-rolled executor that behaved
differently. All commands now run through the same engine, so the per-service
behavior matches the full audit.

### Bugs / regressions

- Per-service commands now route check errors into the scan result the same way
  `kosty audit` does. A check that cannot complete (for example, missing
  permissions) is reported as a count on stderr, with full per-check detail under
  `--debug`, instead of the error being tied to a divergent executor.
- Global checks (IAM, S3, and other `region_scope: global` checks) run once per
  scan on a per-service command, not once per region. In multi-region mode
  (`--regions`), a service command no longer duplicates these checks and their
  findings across every region.
- `--save-to s3://bucket/path` now works on the per-service commands and on
  `kosty ai …`, matching `kosty audit`. Previously a service command treated an
  `s3://` value as a local path and wrote a directory literally named `s3:`.
- `kosty ai …` local `--save-to` is confined to the current working directory
  again (honoring `--allow-outside-cwd` / `save_to_allow_outside`). The AI command
  had kept a raw path resolution that bypassed the 3.3.0 confinement, and its CSV
  output now neutralizes spreadsheet formula injection like the other paths.

### Quality

- Added `ScanEngine.run_service()`, a typed entry point that runs a filtered
  subset of checks (one service, a single `check_id`, or a cost/security slice) and
  returns a `ScanResult`. It shares the region iteration, global/regional split, and
  error routing with `ScanEngine.run()` through a single private helper.
- Removed the duplicated per-service executor (`cli/utils._run_checks`) and the
  hand-rolled executor in `cli/ai_commands`. There is now a single execution path
  and a single file-write path (`StorageManager`) across all commands. The
  human-readable console output and the JSON/CSV report shapes are unchanged.

## Version 3.3.0 — Security and quality fixes (2026)

### Bugs / regressions

- `PyYAML` is now declared as a runtime dependency in `setup.py` and
  `pyproject.toml`. It was imported by the config layer but missing from the install
  requirements, so a clean `pip install kosty` could fail to parse `kosty.yaml`.

### Security / hardening

- `--save-to` with a local path now confines report output to the current working
  directory (and its subdirectories) by default. A destination that resolves
  outside is rejected. Use `--allow-outside-cwd` (or set `save_to_allow_outside:
  true` in `kosty.yaml`) to write elsewhere. `s3://` destinations are unaffected
  (FEAT-003).
- CSV reports neutralize spreadsheet formula injection: a cell whose value starts
  with `=`, `+`, `-`, or `@` is prefixed with an apostrophe so AWS-provided strings
  cannot execute as formulas (FEAT-003).
- Report `.sha256` sidecars now record the file basename, so `sha256sum -c` works
  from the report directory regardless of where the report was written (FEAT-003).
- Per-service commands now surface a count of checks that could not complete (for
  example, missing permissions) without requiring `--debug`; full per-check detail
  stays under `--debug` (FEAT-003).
- The plugin loader surfaces a warning (to stderr) for files not listed in
  `plugins.sha256` but still loads them by default, so local contributors adding a
  check are not blocked by a stale manifest. An opt-in strict mode (`strict_plugins:
  true` in `kosty.yaml`) refuses unlisted files instead. A plugin whose hash does not
  match the manifest is always refused (FEAT-002).
- The S3 IAM policy in the documentation no longer requests `s3:PutObjectAcl`.
  Uploads use SSE AES256 and set no ACL, so `s3:PutObject` alone is sufficient.
- The PyPI publish workflow verifies the plugin manifest by regenerating it and
  failing on any `git diff` in `plugins.sha256`, instead of silently regenerating
  it at build time.

### Quality

- New configurable boto3 client timeout keys `connect_timeout`, `read_timeout`,
  and `max_retries` in `kosty.yaml`, with defaults preserving the previous ~60s
  behaviour. A `build_boto_config()` helper turns them into a botocore `Config`
  for client construction (FEAT-003).
- `pyproject.toml` metadata reconciled with `setup.py`: `requires-python` is
  `>=3.10`, the Python classifiers cover 3.10–3.13, and the description matches the
  32-service count.

## Version 3.2.0 — Region exclusion and thresholds restored (2026)

Restores two documented `kosty.yaml` capabilities that had no effect in the v3 scan
path, and fixes two cosmetic bugs in organization and multi-profile mode.

- `exclude.regions` is wired into the scan path. Excluded regions are now dropped from
  the resolved region list for single-account, organization, and per-service scans.
- `thresholds:` in `kosty.yaml` now drive the checks. Each threshold-using check
  resolves its cutoff with precedence: per-service CLI flag > `kosty.yaml` value >
  hardcoded default. Checks affected: EC2 oversized (`ec2_cpu`), EC2 stopped
  (`stopped_days`), EC2 old AMI (`ami_days`), RDS oversized (`rds_cpu`), RDS idle
  (`idle_days`), old snapshots (`old_snapshot_days`), Lambda memory (`lambda_memory`).
- Threshold key names reconciled across `config.py`, `kosty.yaml.example`, and the
  docs. `ami_days` is now part of the defaults (180). The old snapshot default is 30
  days (`old_snapshot_days`), matching the documentation; the snapshot check previously
  hardcoded 90 days, so snapshots between 30 and 90 days old are now flagged by default.
  The legacy key `snapshot_days` is still read as a fallback for `old_snapshot_days`,
  so existing config files keep working.
- Organization progress bar denominator now excludes services listed in
  `exclude.services`, matching single-account mode. Results were already correct; this
  is display only.
- `--debug` now works under `--profiles`; the flag was previously dropped when building
  the per-profile scanner.

Upgrade with `pip install --upgrade kosty`.

## Version 3.1.0 — Resource exclusion restored (2026)

Restores resource exclusion in the v3 plugin scan path. Tag and ARN exclusion
rules in `kosty.yaml` were documented but had no effect since the v2→v3 plugin
migration; this release wires them back into the scan.

- Tag-based exclusion (`exclude.tags`) is applied again inside the plugins, matching
  the v2 behavior. A resource whose tags match an exclusion rule is skipped before a
  finding is produced. Covered services (tags present inline in the describe
  response): EC2, EBS, RDS, NAT, SG, Snapshots, EIP. Services whose tags require a
  separate API call are not covered in 3.1.0: S3, Lambda, IAM, DynamoDB, API Gateway,
  CloudWatch, Backup, Route53, Load Balancer.
- ARN-based exclusion (`exclude.arns`) is applied as a centralized filter at the
  reporter choke point, dropping any finding whose `arn` matches a configured pattern
  (fnmatch wildcards supported). Only findings that carry an ARN are affected.
- `--debug` reports the number of findings dropped by ARN exclusion.

Upgrade with `pip install --upgrade kosty`.

## Version 3.0.1 — Maintenance (2026)

Patch release. No functional changes to the scan engine or checks.

- Repository hygiene: anonymized the bundled demo reports (`dashboard/demo_*.json`) so they contain only fictional account IDs, resource IDs, and project names.
- Removed a real AWS account ID from the documentation examples.
- Packaging version aligned across `pyproject.toml`, `setup.py`, and `kosty.__init__`.

Upgrade with `pip install --upgrade kosty`.

## Version 3.0.0 — Plugin Engine (2026)

### Architecture rewrite

v3 replaces the monolithic service classes with a plugin-based engine. Every check is now an independent function that self-registers at import time via `@register_check`. The core (`ScanEngine`) has no CLI dependency and can be imported directly.

```python
from kosty.core.engine import ScanEngine
import boto3

engine = ScanEngine()
engine.load_plugins('kosty/providers/aws/services')
result = engine.run(session=boto3.Session(), regions=['eu-west-3'])
```

### What changed

- **151 checks across 32 services** — all rewritten as standalone plugin functions
- **Global checks run once** — IAM and S3 checks have `region_scope='global'` and execute only on the first region in multi-region scans, eliminating N duplicate API calls
- **Pagination everywhere** — `list_functions`, `list_users`, `list_roles` and all other paginated APIs now use boto3 paginators; no more silent truncation at 50/100 results
- **Progress bar accuracy** — total check count accounts for `region_scope` and `requires_deep`, so the bar reaches 100%
- **Auth transparency** — Kosty prints the auth method and config file at startup (`🔑 Auth: AssumeRole → ...`) without exposing any credentials
- **Plugin integrity** — SHA-256 manifest at `providers/aws/services/plugins.sha256` verified before `exec_module()`. Hash mismatch refuses the plugin. Manifest is regenerated automatically in the release workflow.
- **Report integrity** — local JSON and CSV reports get a `.sha256` sidecar. Verify with `sha256sum -c kosty_full_*.json.sha256`.
- **Security hardening** — `max_workers` capped at 200, `duration_seconds` capped at 43200, `RoleSessionName` sanitised, `save_to` paths resolved to prevent traversal, reporter no longer mutates in-memory findings
- **Dead code removed** — `cost_calculator.py`, `pricing.py`, `progress.py`, `provider.py` deleted; `--all` flag delegates to `audit` instead of duplicating logic

### Breaking changes

- Python 3.7–3.9 no longer supported. Minimum is **Python 3.10**.
- `kosty/core/provider.py` removed — `CloudProvider` abstract class is gone
- `kosty/core/cost_calculator.py` and `pricing.py` removed — plugins set `monthly_savings` directly on `Finding`

---
## Version 2.0.0 - AI/ML Audit: Bedrock & SageMaker (2025-XX-XX)

### 🤖 New Command: `kosty ai`

Dedicated AI/ML audit covering Bedrock and SageMaker. Detects GenAI cost waste, shadow AI usage, and security misconfigurations that standard audits miss entirely.

```bash
kosty ai audit                              # full Bedrock + SageMaker
kosty ai bedrock check-no-guardrails        # prompt injection protection
kosty ai bedrock check-shadow-ai            # unapproved AI usage
kosty ai sagemaker check-idle-endpoints     # GPU instances burning cash
```

**Bedrock** (12 checks)
- `check-no-logging` — Model invocation logging disabled
- `check-no-budget-limits` — No AWS Budget for Bedrock spend
- `check-no-guardrails` — No Guardrails configured (prompt injection, PII leakage)
- `check-shadow-ai` — IAM roles with bedrock/sagemaker permissions not tagged as approved
- `check-no-vpc-endpoint` — Bedrock runtime traffic over public internet
- `check-custom-model-no-kms` — Custom models not encrypted with customer-managed KMS
- `check-no-prompt-caching` — Cache-compatible models available but caching not verified
- `check-no-inference-profiles` — No Application Inference Profiles for cost attribution
- `check-tpm-quota` — TPM quota usage above 80% (approaching throttling)
- `check-cross-account-model-access` — Training data S3 buckets with cross-account or wildcard access
- `check-model-sizing [--deep] [--days]` — Premium models used for simple tasks (heuristic, requires --deep)
- `check-batch-eligible [--deep] [--days]` — On-Demand burst workloads eligible for Batch Inference API (requires --deep)

**SageMaker** (8 checks)
- `check-idle-endpoints` — Endpoints with zero invocations (GPU running 24/7 for nothing)
- `check-zombie-notebooks` — Running notebook instances (billed even when idle)
- `check-no-spot-training` — Long training jobs not using Spot instances (up to 90% savings)
- `check-no-checkpointing` — Spot training without checkpointing (preemption = lost progress)
- `check-no-inference-components` — GPU endpoints not using Inference Components (up to 80% savings)
- `check-no-vpc-endpoint` — SageMaker API calls over public internet
- `check-notebook-direct-internet` — Notebooks with direct internet access (exfiltration risk)
- `check-notebook-root-access` — Notebooks with root access (container escape risk)

### 📊 Summary
- **Total services**: 31 (was 30)
- **New checks**: 20 (Bedrock 12 + SageMaker 8)
- **Total checks**: ~210+

### 📝 Report Improvements
- Audit report now shows cost/security split: `Total Issues: 185 (🔐 169 security, 💰 16 cost)`
- Security findings deduplicated and grouped by type with resource count
- Separate `💰 TOP COST SAVINGS` and `🔐 TOP SECURITY FINDINGS` sections
- Console output shows all issues (no longer truncated at 5)
- Removed `kosty bedrock` standalone CLI — use `kosty ai bedrock` instead

---

## Version 1.9.2 - Foundational Security Services & Bedrock Audit (2025-01-XX)

### 🌟 13 New Services

**CloudTrail** (3 checks)
- `check-not-enabled` — No multi-region trail configured (CIS 3.1)
- `check-no-log-validation` — Log file integrity validation disabled (CIS 3.2)
- `check-no-encryption` — Logs not encrypted with KMS (CIS 3.7)

**VPC** (2 checks)
- `check-no-flow-logs` — VPC without Flow Logs enabled (CIS 3.9)
- `check-default-sg-open` — Default security group has inbound rules (CIS 5.3)

**GuardDuty** (1 check)
- `check-not-enabled` — Threat detection not active in region (CIS 4.15)

**AWS Config** (1 check)
- `check-not-enabled` — Configuration recorder not active (CIS 3.5)

**Secrets Manager** (2 checks)
- `check-unused-secrets` — Secrets never accessed but billed $0.40/mo each
- `check-no-rotation` — Automatic rotation not enabled

**Amazon Bedrock** (2 checks)
- `check-no-logging` — Model invocation logging disabled
- `check-no-budget-limits` — No AWS Budget for Bedrock spend

**KMS** (1 check)
- `check-no-key-rotation` — Customer-managed keys without automatic rotation

**ACM** (1 check)
- `check-expiring-certificates` — Certificates expiring within 30 days (configurable via `--days`)

**ElastiCache** (2 checks)
- `check-no-encryption-at-rest` — Redis replication groups without encryption at rest
- `check-no-encryption-in-transit` — Redis replication groups without encryption in transit

**SNS** (1 check)
- `check-no-encryption` — Topics without server-side encryption

**SQS** (1 check)
- `check-no-encryption` — Queues without server-side encryption

**ECS** (1 check)
- `check-privileged-tasks` — Task definitions with privileged containers (container escape risk)

**SSM** (1 check)
- `check-non-compliant-patches` — Instances with missing security patches

### 🔧 Enhanced Checks

**IAM `check-unused-roles`**
- Default threshold reduced from 90 to 30 days
- Roles with AdministratorAccess or `*:*` now flagged as `critical` instead of `high`
- Admin detection via attached policies and inline policy analysis

**EC2 `check-imdsv1-oversized`** (new)
- Cross-references IMDSv1 + low CPU utilization into a single `critical` finding
- Instances that are both SSRF-vulnerable and wasting money get highest remediation priority

**RDS `check-no-event-subscription`** (new)
- Detects missing RDS event subscriptions for instance events

**S3 `check-no-account-public-access-block`** (new)
- Checks if account-level S3 Block Public Access is fully enabled
- Flags as critical if not configured at all

### 📊 Summary
- **Total services**: 30 (was 17)
- **New checks this release**: 25+
- **Total commands**: ~240+

---

## Version 1.9.0 - Security Audit Expansion, WAFv2 & Public Exposure (2025-01-XX)

### 🌐 New Command: `kosty public-exposure`
Full external attack surface mapping. Scans 15 resource types across your AWS account, identifies everything reachable from the internet, and evaluates protection layers for each exposed resource.

**Resources scanned:**
- ALB/NLB (internet-facing) — checks WAF, HTTPS
- EC2 (public IP) — checks SG port restrictions, IMDSv2
- S3 (public ACL/policy) — checks CloudFront, PublicAccessBlock
- RDS (PubliclyAccessible) — checks SG, encryption
- RDS & EBS Snapshots (public) — always critical
- API Gateway (public endpoints) — checks WAF, throttling, auth
- Lambda Function URLs — checks auth type, CORS
- CloudFront distributions — checks WAF, HTTPS, TLS 1.2
- OpenSearch domains (no VPC) — checks access policy, encryption, HTTPS
- Redshift clusters (PubliclyAccessible) — checks SG, encryption
- EKS (public API endpoint) — checks private endpoint, CIDR restrictions, audit logging
- ECR Public repositories — always flagged
- SNS topics (wildcard policy) — no-condition Allow to *
- SQS queues (wildcard policy) — no-condition Allow to *

**Findings are classified into three tiers:**
- 🔴 **Exposed & Unprotected** — no protections detected, immediate action required
- 🟡 **Exposed & Partially Protected** — some protections in place, gaps remain
- 🟢 **Exposed & Protected** — all evaluated protections are active

```bash
kosty public-exposure --region eu-west-3 --output console
kosty public-exposure --organization --output json
```

### 🛡️ New Service: AWS WAFv2 (6 checks)
- `check-unassociated-acls` — Web ACLs not attached to any resource
- `check-missing-managed-rules` — Missing Core Rule Set or IP Reputation
- `check-no-rate-based-rule` — No DDoS/brute-force rate limiting (Critical)
- `check-no-logging` — WAF logging disabled
- `check-default-count-action` — Critical rules set to Count instead of Block
- `check-no-bot-control` — No Bot Control rule group configured
- Handles both REGIONAL and CLOUDFRONT scopes automatically

### 🔐 IAM: +8 Security Checks
- `check-root-mfa` — Root account MFA status (Critical)
- `check-all-users-mfa` — Console users without MFA
- `check-unused-access-keys` — Active keys unused for 90+ days
- `check-inline-policies` — Inline policies on users, roles, and groups
- `check-passrole-permissions` — iam:PassRole with wildcard resource (Critical)
- `check-shared-lambda-roles` — Lambda functions sharing execution roles
- `check-multiple-active-keys` — Users with multiple active access keys
- `check-wildcard-assume-role` — sts:AssumeRole with wildcard resource (Critical)

### 🔐 IAM: Privilege Escalation Detection (21 patterns)
- `check-privilege-escalation` — Scans all users and roles for 21 known escalation paths
- Detects direct escalation (CreatePolicyVersion, AttachUserPolicy, AddUserToGroup, etc.)
- Detects credential theft (CreateAccessKey, CreateLoginProfile for other users)
- Detects compute-based escalation (PassRole + Lambda/EC2/ECS/CloudFormation/Glue)
- Checks for permission boundaries as a mitigating factor
- Optional `--deep` flag confirms findings via `iam:SimulatePrincipalPolicy` (zero false positives)

### 🌐 API Gateway: +8 Security Checks
- `check-no-waf` — Stages not protected by WAF
- `check-no-authorization` — Endpoints with AUTH_TYPE=NONE
- `check-no-logging` — Access/execution logging disabled
- `check-no-throttling` — No custom throttling (cost-bleeding risk)
- `check-private-api-no-policy` — Private APIs without resource policy
- `check-http-api-no-jwt` — HTTP APIs (v2) without JWT authorizer
- `check-custom-domain-no-tls12` — Custom domains not enforcing TLS 1.2
- `check-missing-request-validation` — Methods without request validation
- `check-cloudfront-bypass` — APIs behind CloudFront without resource policy restricting direct access

### 🛡️ WAFv2: Enhanced Managed Rules Check
- `check-missing-managed-rules` now verifies 4 rule groups: Core Rule Set, IP Reputation, SQLi Rule Set, and Known Bad Inputs (Log4j, etc.)

### 🗃️ RDS: +2 Checks
- `check-no-auto-minor-upgrade` — Auto minor version upgrade disabled (Security)
- `check-no-performance-insights` — Performance Insights disabled (Cost)

### 🗄️ S3: +2 Checks
- `check-no-object-lock` — Object Lock not enabled, no ransomware protection (Security)
- `check-no-cross-region-replication` — No cross-region replication configured (DR)

### 🛡️ WAFv2: +1 Check
- `check-no-bot-control` — No Bot Control rule group configured

### ⚡ Performance Fix
- Fixed CloudWatch `check-unused-custom-metrics` hanging on accounts with many custom metrics
- Added configurable `--max-metrics` parameter (default: 50) via CLI or `kosty.yaml`
- Comprehensive scan now completes reliably on all account sizes

### 📊 Summary
- **Total services**: 17 (was 16)
- **New checks this release**: 26+
- **New standalone command**: `kosty public-exposure` (15 resource types)
- **Total commands**: ~240+

### 📖 Documentation
- Updated README.md with all new commands and examples
- Updated CLI_REFERENCE.md with WAFv2, IAM, API Gateway, RDS, S3 sections
- Internal PENDING_FEATURES.md tracker for audit coverage

---

## Version 1.6.1 - Bug Fixes (2025-01-16)

### 🐛 Bug Fixes
- **Profile Configuration**: Fixed profile settings not being applied in service commands
  - `execute_service_command` now properly merges profile config with CLI args
  - Ensures profile settings (regions, role_arn, MFA, exclusions) are respected
  - CLI arguments still take priority over profile settings

- **Audit Command**: Fixed undefined variables in audit command
  - Resolved NameError for 'org' and 'admin_account' variables
  - JSON and CSV report generation now works correctly

### 🔧 Technical Details
- Added `merge_with_cli_args()` call in `execute_service_command`
- Consistent behavior between `audit` command and individual service commands
- Profile-based AWS session (AssumeRole/MFA) now works for all commands

---

## Version 1.6.0 - Tag-Based Resource Exclusion (2025-01-16)

### 🏷️ Major Feature: Tag-Based Exclusion Filtering
- **Resource Filtering by Tags**: Skip resources based on AWS tags before auditing
  - Filter resources BEFORE expensive API calls (CloudWatch metrics, etc.)
  - Support for exact match (key + value) or key-only matching
  - Works across all 16 services with tag support
  - Cumulative exclusions: profile tags add to global tags

### 🎯 Configuration Format
```yaml
exclude:
  tags:
    # Exact match (key + value)
    - key: "kosty_ignore"
      value: "true"
    
    # Key match (any value)
    - key: "Environment"
      value: "production"
    
    # Key exists (no value specified)
    - key: "Protected"
```

### 🚀 Usage Examples
```bash
# Tag your resources
aws ec2 create-tags --resources i-1234567890abcdef0 \
  --tags Key=kosty_ignore,Value=true

# Run audit - tagged resource will be skipped
kosty audit

# Per-profile tag exclusions
kosty audit --profile production
```

### 📊 Implementation Coverage
- **16 Services Updated**: ~160 methods modified across all services
- **Performance Optimized**: Resources filtered before expensive operations
- **Universal Support**: Works with EC2, S3, RDS, Lambda, EBS, and all other services

### 💡 Use Cases
- **Skip Production Resources**: Exclude production environment from audits
- **Protected Infrastructure**: Mark critical resources to skip
- **Temporary Resources**: Exclude temporary/testing resources
- **Customer-Specific**: Different exclusions per customer profile

### 🔧 Technical Implementation
- **tag_utils Module**: New utility module for tag filtering logic
- **ConfigManager Enhancement**: Tag exclusion support in configuration
- **Service Integration**: All services pass config_manager and filter by tags
- **Early Filtering**: Skip resources before CloudWatch/API calls

### 📖 Documentation Updates
- Updated `kosty.yaml.example` with tag exclusion examples
- Enhanced `CONFIGURATION.md` with comprehensive tag filtering guide
- Added examples for common use cases

---

## Version 1.5.1 - Multi-Profile Parallel Execution (2025-01-15)

### 🔄 Major Feature: Multi-Profile Audits
- **Parallel Profile Execution**: Run audits across all profiles simultaneously
  - New `--profiles` flag to execute all configured profiles
  - Parallel execution with configurable concurrency (default: 3 profiles at once)
  - Individual reports per profile with timestamp suffixes
  - Aggregated summary report across all profiles
  - Continue on errors - failed profiles don't stop others

### 📊 Enhanced Reporting
- **Profile-Specific Reports**: Each profile gets its own output file
  - Format: `output/kosty_audit_<profile>_<timestamp>.json`
  - Includes profile name, timestamp, and configuration metadata
  - Separate CSV reports per profile when using `--output csv`
  
- **Summary Report**: Consolidated view across all profiles
  - Total issues and savings aggregated
  - Per-profile breakdown with success/failure status
  - Error tracking for failed profiles
  - Format: `output/kosty_summary_<timestamp>.json`

### 🚀 Usage Examples
```bash
# Run all profiles in parallel
kosty audit --profiles --output all

# Control parallel execution
kosty audit --profiles --max-parallel-profiles 5

# Multi-profile with custom config
kosty audit --config-file /path/to/config.yaml --profiles

# Override settings for all profiles
kosty audit --profiles --max-workers 10 --output json
```

### 📈 Console Output
- Real-time progress tracking per profile
- Individual profile completion status with issue counts and savings
- Final summary table showing all profiles with totals
- Error reporting for failed profiles

### 🔧 Technical Implementation
- **MultiProfileRunner Class**: New module for parallel profile execution
- **ThreadPoolExecutor**: Efficient parallel processing with configurable workers
- **Profile Isolation**: Each profile runs independently with its own config
- **Error Resilience**: Exceptions in one profile don't affect others

### 💡 Use Cases
- **Multi-Customer Audits**: Run audits for all customers in one command
- **Environment Comparison**: Compare dev, staging, and production simultaneously
- **Regional Analysis**: Audit multiple regions with different configurations
- **Time Efficiency**: Reduce total audit time with parallel execution

---

## Version 1.4.0 - Cost Quantification Engine & Phase 2 Services (2025-11-02)

### 💰 Major Feature: Cost Quantification Engine
- **Financial ROI Calculations**: Transform Kosty from "linter" to "FinOps ROI tool"
  - Real monthly and annual savings calculations in USD
  - AWS Pricing API integration with intelligent fallbacks
  - 11 services now provide quantified cost savings
  - Dashboard displays total estimated savings prominently

### 🚀 Phase 2 Services - Complex Cost Analysis
- **RDS Cost Optimization**: Oversized database instance detection
  - CPU utilization analysis (<20% = oversized)
  - 50% savings estimation for rightsizing
  - Support for 10+ common instance types (db.t3.micro → db.r5.8xlarge)
  - Fallback pricing for API reliability

- **Lambda Cost Optimization**: Over-provisioned memory detection
  - Memory optimization analysis (>512MB threshold)
  - Free tier calculations (1M requests + 400K GB-seconds/month)
  - Request and duration cost components
  - 50% memory reduction savings estimation

- **DynamoDB Cost Optimization**: Idle table detection
  - Provisioned capacity analysis (RCU/WCU)
  - Free tier support (25 RCU + 25 WCU + 25 GB/month)
  - On-demand optimization recommendations (80% savings)
  - Low utilization threshold detection

### 💵 Enhanced Cost Calculation Coverage
**11 Services with Cost Quantification:**
- **Phase 1**: EBS, EC2, EIP, NAT Gateway, Load Balancer, S3, Snapshots, Backup
- **Phase 2**: RDS, Lambda, DynamoDB

**Services with Audit Only** (no cost calculation):
- IAM, CloudWatch, Route53, API Gateway, Security Groups

### 🎨 Dashboard Cost Integration
- **Total Estimated Savings Card**: Prominent green card showing monthly/annual savings
- **Individual Cost Display**: Each cost issue shows "$X.XX/month" in green
- **Cost Aggregation**: Service-level cost summaries and totals
- **ROI Calculator**: Visual impact representation with piggy bank icons

### 📊 Enhanced Reporting
- **Console Reports**: Cost savings included in summary with top issues by savings
- **JSON Reports**: `monthly_cost` and `cost_currency` fields added to cost findings
- **CSV Reports**: "Monthly Cost (USD)" and "Annual Cost (USD)" columns
- **All Formats**: Backward compatible with existing workflows

### ⚠️ Cost Calculation Disclaimer
**Important**: Cost estimates are based on AWS Pricing API and standard rates. Actual costs may vary due to:
- Reserved Instance discounts
- Savings Plans
- Volume discounts
- Regional pricing variations
- Custom enterprise agreements
- Spot instance pricing

Use estimates for relative comparison and optimization prioritization.

### 🔧 Technical Implementation
- **PricingService Class**: AWS Pricing API wrapper with intelligent caching
- **CostCalculator Class**: Service-specific cost calculation logic
- **Fallback Pricing**: Fixed prices for unreliable API services (EIP, S3, Snapshots)
- **Free Tier Support**: Accurate calculations for AWS Free Tier limits
- **Regional Pricing**: Support for 16+ AWS regions with location mapping

### 📈 Example Cost Savings
```bash
# Real examples from cost calculations:
RDS db.r5.4xlarge (5% CPU): $700.80/month savings
EC2 m5.2xlarge stopped: $280.32/month savings  
Lambda 3008MB→1024MB: $0.68/month savings
EBS 100GB orphaned: $10.00/month savings
EIP unattached: $3.60/month savings
```

---

## Version 1.3.8 - Enterprise Storage Support with Network Share Compatibility (2025-01-XX)

### 🌐 Enterprise Storage Features
- **Universal Storage Support**: Added `--save-to` parameter supporting multiple storage types
  - **S3 Buckets**: `kosty audit --save-to s3://my-bucket/reports/`
  - **Local Paths**: `kosty audit --save-to /home/user/reports/`
  - **Network Shares**: `kosty audit --save-to \\server\share\reports\` (Windows UNC)
  - **Network Mounts**: `kosty audit --save-to /mnt/nas/reports/` (Linux/macOS)

### 🔒 Advanced Storage Features
- **S3 Integration**: Full S3 support with enterprise-grade security
  - Automatic AES256 server-side encryption
  - Proper IAM permission validation
  - Clear error messages for access issues
  - Support for custom S3 paths and prefixes

- **Network Share Support**: Robust handling of enterprise network storage
  - Windows UNC path detection (`\\server\share` and `//server/share`)
  - Linux/macOS mount point detection (`/mnt/`, `/media/`, `/Volumes/`)
  - Network connectivity validation with timeouts
  - Automatic directory creation for network paths

### ⚡ Performance & Reliability
- **Upfront Validation**: Storage access validated before starting scans
  - Prevents wasted time on failed scans
  - Clear error messages with actionable suggestions
  - Test write operations to verify permissions

- **Timeout Management**: Smart timeout handling for network operations
  - 10-second timeout for connectivity validation
  - 30-second timeout for file write operations
  - Prevents hanging on unreachable network shares

### 🏢 Enterprise Workflow Integration
- **All 147 Commands**: Every service command supports `--save-to`
  - Individual services: `kosty ec2 check-oversized-instances --save-to \\nas\reports\`
  - Complete audits: `kosty audit --organization --save-to s3://audit-bucket/`
  - Targeted audits: `kosty s3 security-audit --save-to /mnt/shared/s3/`

- **Flexible File Management**: Intelligent file handling
  - Automatic directory creation for local and network paths
  - Descriptive filenames with timestamps
  - Support for both directory and specific file paths

### 🔧 Technical Improvements
- **StorageManager Class**: New centralized storage management
  - Async operations for better performance
  - Unified interface for all storage types
  - Comprehensive error handling and validation

- **Enhanced Reporter**: Updated reporting system
  - Async save methods for custom storage locations
  - Integration with StorageManager for all output formats
  - Maintains backward compatibility with existing workflows

### 📝 Usage Examples
```bash
# S3 storage with organization scan
kosty audit --organization --save-to s3://company-audits/2025/

# Network share for individual service
kosty ec2 audit --save-to \\fileserver\aws-reports\ec2\

# Linux NAS mount for security audit
kosty iam security-audit --save-to /mnt/nas/security/iam/

# macOS network volume
kosty s3 check-public-buckets --save-to /Volumes/SharedDrive/s3-audit/
```

---

## Version 1.3.3 - PyPI Distribution & Individual Service Cross-Account Support (2025-10-29)

### 📦 PyPI Distribution
- **Official PyPI Package**: Kosty is now available on PyPI for easy installation
  - Install with: `pip install kosty`
  - Automatic dependency management
  - No need to clone repository for basic usage
  - Simplified installation process for end users

### 🔧 Cross-Account Role Support for Individual Services
- **Fixed Individual Service Commands**: All service commands now support cross-account parameters
  - `--cross-account-role` and `--org-admin-account-id` work with all services
  - Enables independent service scanning in large organizations
  - Perfect for splitting long-running organization scans into smaller chunks
  - Example: `kosty ec2 audit --organization --cross-account-role MyRole`

### 📚 Documentation Updates
- Updated installation instructions to prioritize pip installation
- Enhanced examples with pip-based workflow
- Improved getting started guide for new users

---

## Version 1.3.1 - Organization Pagination Fix (2025-10-29)

### 🐛 Critical Bug Fix
- **Organization Account Pagination**: Fixed issue where only the first 20 accounts were scanned in large organizations
  - Replaced direct `list_accounts()` call with `get_paginator('list_accounts')`
  - Now properly retrieves all accounts regardless of organization size
  - Maintains filtering of suspended accounts (`Status == 'ACTIVE'`)
  - Ensures complete coverage for organizations with 20+ accounts

### 🏢 Impact
- Organizations with more than 20 accounts now get full audit coverage
- No performance impact for smaller organizations
- Maintains existing async execution and error handling

---

## Version 1.3.0 - Cross-Account Role Configuration & Enhanced Error Handling (2025-10-29)

### 🔐 New Cross-Account Features
- **Configurable Cross-Account Roles**: Added `--cross-account-role` parameter to specify custom role names
  - Default remains `OrganizationAccountAccessRole` for backward compatibility
  - Example: `kosty audit --organization --cross-account-role MyCustomRole`
  - Addresses environments with different role naming conventions

- **Separate Organizational Admin Account**: Added `--org-admin-account-id` parameter
  - Supports scenarios where the current account lacks Organizations API access
  - Example: `kosty audit --organization --org-admin-account-id 123456789012`
  - Kosty first assumes a role in the specified admin account before listing organization accounts

### ⚡ Enhanced Error Handling
- **Upfront Organizations Validation**: Added pre-flight checks for Organizations API access
  - Fails fast with clear error messages instead of letting each service fail individually
  - Provides actionable suggestions for permission issues
  - Detects common scenarios: not in organization, insufficient permissions, role not found

### 🔧 Technical Improvements
- **Smart Permission Validation**: Validates access before starting comprehensive scans
- **Improved Error Messages**: Clear, actionable feedback for configuration issues
- **Better User Experience**: Immediate feedback on access problems with suggested solutions
- **Flexible IAM Support**: Works with various organizational structures and role configurations

### 📝 Documentation Updates
- Added comprehensive cross-account role configuration guide
- Enhanced troubleshooting section with common scenarios
- Updated examples for various organizational setups
- Added IAM policy examples for cross-account access

### 🐛 Bug Fixes
- Fixed CSV export errors with varying field structures across services
- Resolved "Unknown" resource name display issues in EBS and other services
- Fixed CloudWatch timezone comparison errors
- Improved resource name extraction from AWS tags

---

## Version 1.2.0 - Multi-Region Support & Modular CLI Architecture (2025-10-26)

### 🏗️ Architecture Improvements
- **Modular CLI Structure**: Refactored monolithic CLI (2000+ lines) into 19 organized files
  - One file per AWS service (~100 lines each) for better maintainability
  - Centralized common utilities in `utils.py` to reduce code duplication
  - Improved extensibility for adding new services and commands
  - Better collaboration with reduced Git conflicts

### 🌍 New Features
- **Multi-Region Support**: Added `--regions` parameter to scan multiple AWS regions simultaneously
  - Example: `kosty audit --regions us-east-1,eu-west-1,ap-southeast-1`
  - Workers are automatically distributed across regions for optimal performance
  - Compatible with all commands (audit, cost-audit, security-audit, individual checks)
  - Works with organization mode: `kosty audit --organization --regions us-east-1,eu-west-1`

### 📊 Dashboard Improvements
- **Enhanced Issue Navigation**: Added "View all issues" modal for services with 3+ issues
  - Modern, responsive design with grid layout
  - Click-through navigation: Dashboard → View All → Issue Details → Back to View All
  - Maintains context when navigating between issue details
- **Improved Data Compatibility**: Fixed dashboard parsing for mixed case field names
- **Better User Experience**: Smooth navigation flow with intuitive back buttons

### 🔧 Technical Improvements
- **CLI Maintainability**: Organized CLI commands by AWS service for better code organization
- **Standardized Output Format**: All services now output consistent lowercase field names (`type`, `severity`)
- **Performance Optimization**: Multi-region scanning with intelligent worker distribution
- **Code Quality**: Cleaned up field naming inconsistencies across all 16 services

### 📖 Documentation Updates
- Updated README.md with multi-region examples and usage patterns
- Enhanced DOCUMENTATION.md with comprehensive multi-region guidance
- Added troubleshooting section for multi-region scenarios

### 🐛 Bug Fixes
- Fixed dashboard chart rendering issues with mixed case JSON fields
- Resolved severity badge color display problems
- Corrected filter functionality for lowercase field names

---

## Version 1.1.0 - Dashboard & Organization Support (2025-10-25)

### 🎨 New Features
- **Visual Dashboard**: Modern React-based web dashboard with interactive charts
- **Organization Mode**: Scan entire AWS Organizations with `--organization` flag
- **Multiple Output Formats**: Console, JSON, CSV, and combined output with `--output all`

### 📊 Dashboard Features
- Interactive charts for service distribution, issue types, and severity levels
- Responsive design for desktop and mobile
- Issue filtering by service, type, and severity
- Detailed issue modals with comprehensive information
- Professional reporting capabilities

### 🏢 Organization Support
- Multi-account scanning across entire AWS Organizations
- Parallel processing with configurable worker counts
- Cross-account role assumption for secure access
- Consolidated reporting across all accounts

---

## Version 1.0.0 - Initial Release (2025-10-24)

### 🚀 Core Features
- **16 AWS Services**: Comprehensive coverage of core AWS infrastructure
- **147 Total Commands**: Complete audit, targeted audits, and individual checks
- **Cost Optimization**: Identify unused resources, oversized instances, and waste
- **Security Analysis**: Detect misconfigurations, public access, and vulnerabilities

### 🔍 Service Coverage
- **Compute**: EC2, Lambda
- **Storage**: S3, EBS, Snapshots  
- **Database**: RDS, DynamoDB
- **Network**: EIP, Load Balancer, NAT Gateway, Security Groups, Route53
- **Security**: IAM
- **Management**: CloudWatch, Backup
- **Application**: API Gateway

### ⚡ Performance Features
- Parallel processing with configurable workers
- Read-only operations for safe analysis
- Efficient API usage with intelligent throttling
- Comprehensive error handling and logging

### 📋 Command Structure
- Global audit command for all services
- Service-specific audit commands
- Individual check commands for granular analysis
- Flexible output formats and filtering options

---

## Upcoming

- `--verbose` flag for debug output (check-by-check timing, errors, session details)
- Compliance mapping (CIS, PCI-DSS, GDPR) on findings via `compliance_ids`
- Plugin integrity signing for the Pro version (GPG-signed manifest)

---

## 🤝 Contributing

We welcome contributions! See the [Contributing section of the README](https://github.com/kosty-cloud/kosty#-contributing) for details on:
- Reporting bugs and feature requests
- Adding new service checks
- Improving documentation
- Code contributions and pull requests

## 📞 Support

- **Documentation**: [DOCUMENTATION.md](DOCUMENTATION.md)
- **Issues**: [GitHub Issues](https://github.com/kosty-cloud/kosty/issues)
- **Discussions**: [GitHub Discussions](https://github.com/kosty-cloud/kosty/discussions)

---

**💰 Happy cost optimizing with Kosty!**