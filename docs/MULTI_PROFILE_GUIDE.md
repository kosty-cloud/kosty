# Multi-Profile Audit Guide

Run audits across multiple profiles in parallel for efficient multi-customer or multi-environment analysis.

## Quick Start

```bash
# Run all profiles from config file
kosty audit --profiles --output all

# Control parallel execution (default: 3)
kosty audit --profiles --max-parallel-profiles 5

# Use custom config file
kosty --config-file /path/to/config.yaml audit --profiles
```

## Configuration

Create a config file with multiple profiles:

```yaml
# kosty.yaml
profiles:
  customer01:
    regions:
      - us-east-1
    max_workers: 10
    exclude:
      services:
        - route53
  
  customer02:
    regions:
      - eu-west-1
    max_workers: 8
    thresholds:
      ec2_cpu: 15
  
  production:
    regions:
      - us-east-1
      - eu-west-1
    max_workers: 15
    role_arn: "arn:aws:iam::123456789012:role/AuditRole"
```

With only `profiles:`, the profiles listed run (3 here). A top-level `default:` block
is a profile too: add one and `default` is audited as well, with the ambient
credentials. `output:`, `save_to:` and `save_to_allow_outside:` are read from `default:` and
the command line only (one format and one folder for every profile); set in a profile block,
they are reported as ignored, and not validated (`output: xml`, `save_to: 123` or
`save_to_allow_outside: "yes"` in a profile block does not stop its scan). Used alone
(`kosty audit --profile b`), the profile's `output` and `save_to_allow_outside` are validated
(exit 1), and its `save_to`, whatever its type (`123`, an unquoted `~`, `""`), only where it is
used: `--save-to` replaces it, and it is then not validated.

## Output Structure

With `--profiles --output json`, Kosty writes one report per profile, a summary, and a
`.sha256` sidecar next to each file (see [Verify Reports](#best-practices)):

```
output/
├── kosty_audit_customer01_20250115_103000.json
├── kosty_audit_customer01_20250115_103000.json.sha256
├── kosty_audit_customer02_20250115_103000.json
├── kosty_audit_customer02_20250115_103000.json.sha256
├── kosty_audit_production_20250115_103000.json
├── kosty_audit_production_20250115_103000.json.sha256
├── kosty_summary_20250115_103000.json
└── kosty_summary_20250115_103000.json.sha256
```

With `--output csv`, each profile gets a `.csv` report (and its `.csv.sha256`) instead of the
`.json` one; `--output all` writes both. The summary is always JSON. `--output console`
writes no file.

### Individual Profile Reports

Each profile gets its own report with:
- Profile name and timestamp (UTC)
- All issues found, per account and service
- Total savings calculated (each resource counted once)
- The checks or accounts that could not complete (`errors`)

```json
{
  "profile": "customer01",
  "timestamp": "2025-01-15T10:30:00+00:00",
  "total_issues": 15,
  "total_savings": 1234.56,
  "results": { ... },
  "summary": {"total_accounts": 1, "accounts_with_findings": 1, "total_issues": 15},
  "errors": [],
  "pricing_basis": "estimates at us-east-1 On-Demand list prices, in USD; ..."
}
```

`pricing_basis` (also in the summary report) says what the savings figures are: us-east-1
On-Demand list prices, in USD, whatever the region.

### Summary Report

Aggregated view across all profiles. `errors` holds the profiles that failed (credentials,
configuration); `incomplete_profiles` the ones that ran but whose checks, accounts or plugins
could not all run (the console says "(incomplete …)" for them).

`total_issues` and `total_savings` count a resource seen by several profiles once: two
profiles of one account, or an organization profile and a member account's profile, scan the
same resources. A finding is the same when its account, region, check and resource (id or ARN)
are; savings are deduplicated per resource as within one report. The `profiles` lines keep
each profile's own figures, so they may add up to more than the totals (`totals_note` says
so), never to less. Profiles of different accounts are simply added: profiles that price no
resource in common (a saving above $0 in each) count `total_savings` as the sum of their
lines, to the cent, in the console, the summary and their CSV reports; profiles that do share
one count it once.

```json
{
  "timestamp": "2025-01-15T10:31:00+00:00",
  "total_profiles": 3,
  "successful_profiles": 3,
  "failed_profiles": 0,
  "total_issues": 46,
  "total_savings": 5257.89,
  "totals_note": "A resource seen by several profiles (profiles of one account, an organization profile and a member account's) is counted once in the totals: the profiles' figures may add up to more.",
  "pricing_basis": "estimates at us-east-1 On-Demand list prices, in USD; ...",
  "profiles": {
    "customer01": {
      "issues": 15,
      "savings": 1234.56,
      "timestamp": "2025-01-15T10:30:00+00:00"
    },
    "customer02": { ... },
    "production": { ... }
  },
  "errors": {},
  "incomplete_profiles": ["customer02"]
}
```

## Console Output

Real-time progress tracking (abridged). Each profile's scan lines carry its name,
since profiles run in parallel and their lines interleave:

```
🚀 Running audits for 3 profiles in parallel (max 3 concurrent)
📋 Profiles: customer01, customer02, production

[customer01] Starting audit...
[customer02] Starting audit...
[production] Starting audit...
🚀 [customer01] KOSTY - AWS Cost Optimization Comprehensive Scan
🌍 [customer01] Regions: us-east-1
...
⚠️  [customer02] 2 check(s) could not complete or returned partial results (e.g. missing permissions); re-run with --debug for per-check details.
⚠️  [customer02] Comprehensive scan completed: 2 check(s) could not run or were incomplete
[customer01] ✓ Completed: 15 issues, $1,234.56/month
[customer02] ✓ Completed: 8 issues, $567.00/month (incomplete: see the warnings above)
[production] ✓ Completed: 23 issues, $3,456.33/month

======================================================================
MULTI-PROFILE AUDIT SUMMARY
======================================================================
Total Profiles: 3
Successful: 3
Failed: 0
⚠️  Incomplete: 1 profile(s) (customer02): checks, accounts or plugins could not run, see their warnings

Total Issues: 46
Total Savings: $5,257.89/month ($63,094.68/year)
A resource seen by several profiles (profiles of one account, an organization profile and a member account's) is counted once in the totals: the profiles' figures may add up to more.

----------------------------------------------------------------------
Profile              Issues     Monthly Savings     
----------------------------------------------------------------------
customer01           15         $  1,234.56/month
customer02           8          $    567.00/month
production           23         $  3,456.33/month
======================================================================
```

## Use Cases

### Multi-Customer Audits

Run audits for all customers in one command:

```yaml
profiles:
  acme_corp:
    role_arn: "arn:aws:iam::111111111111:role/AuditRole"
    regions: [us-east-1]
  
  globex_inc:
    role_arn: "arn:aws:iam::222222222222:role/AuditRole"
    regions: [eu-west-1]
  
  initech:
    role_arn: "arn:aws:iam::333333333333:role/AuditRole"
    regions: [ap-southeast-1]
```

```bash
kosty audit --profiles --output all
```

### Environment Comparison

Compare dev, staging, and production:

```yaml
profiles:
  development:
    regions: [us-east-1]
    thresholds:
      ec2_cpu: 30  # More lenient for dev
  
  staging:
    regions: [us-east-1]
    thresholds:
      ec2_cpu: 25
  
  production:
    regions: [us-east-1, eu-west-1]
    thresholds:
      ec2_cpu: 15  # Stricter for prod
```

### Regional Analysis

Audit multiple regions with different configurations:

```yaml
profiles:
  us_regions:
    regions: [us-east-1, us-west-2]
    max_workers: 10
  
  eu_regions:
    regions: [eu-west-1, eu-central-1]
    max_workers: 10
  
  apac_regions:
    regions: [ap-southeast-1, ap-northeast-1]
    max_workers: 10
```

## Performance Tuning

### Parallel Profile Execution

Control how many profiles run simultaneously:

```bash
# Conservative (good for limited resources)
kosty audit --profiles --max-parallel-profiles 2

# Balanced (default)
kosty audit --profiles --max-parallel-profiles 3

# Aggressive (good for powerful machines)
kosty audit --profiles --max-parallel-profiles 5
```

### Per-Profile Workers

Each profile can have its own worker count (capped at 200 globally):

```yaml
profiles:
  small_account:
    max_workers: 5
  
  large_account:
    max_workers: 20
```

### Organization Profiles (`max_accounts`)

A profile with `organization: true` scans `max_accounts` member accounts at the
same time (default `min(max_workers, 4)`), each with `max_workers` threads. With
`--profiles`, the profiles add up: at most `--max-parallel-profiles` ×
`max_accounts` × `max_workers` API calls in flight.

```yaml
profiles:
  org_prod:
    organization: true
    max_workers: 10
    max_accounts: 3      # 3 accounts × 10 threads for this profile
```

### Profiles with MFA

A profile that asks an MFA code (`mfa_serial` with `role_arn` in kosty.yaml, or a
`~/.aws/config` role with `mfa_serial` reached through `aws_profile`, `AWS_PROFILE` or a
`source_profile` chain) asks it on the terminal when the profile starts, that is when one of
the `--max-parallel-profiles` slots frees. Prompts never overlap and Ctrl-C at a prompt stops
the run. The profiles without MFA start first and do not wait for you; the MFA profiles
start after them, as slots free. Stay at the terminal until the last MFA profile has
started; an empty code fails that profile (exit 3).

## Error Handling

Multi-profile execution continues even if one profile fails:

```
[customer01] ✓ Completed: 15 issues, $1,234.56/month
[customer02] ✗ Failed: Access denied for role assumption
[production] ✓ Completed: 23 issues, $3,456.33/month

----------------------------------------------------------------------
ERRORS:
  [customer02] Access denied for role assumption
```

Failed profiles are tracked in the summary report:

```json
{
  "failed_profiles": 1,
  "errors": {
    "customer02": {
      "profile": "customer02",
      "status": "error",
      "error": "Access denied for role assumption",
      "timestamp": "2025-01-15T10:30:45+00:00"
    }
  }
}
```

## CLI Override

Override config settings for all profiles:

```bash
# Override regions for all profiles
kosty audit --profiles --regions us-east-1

# Override max workers for all profiles
kosty audit --profiles --max-workers 15

# Override output format
kosty audit --profiles --output csv
```

## Best Practices

1. **Start Small** — test with 2–3 profiles before scaling up
2. **Monitor Resources** — watch CPU and memory during parallel execution
3. **Adjust Concurrency** — use `--max-parallel-profiles` based on your machine
4. **Profile Naming** — use descriptive names (`customer01`, `prod_us`, `dev_eu`)
5. **Error Tracking** — check the summary report for failed profiles
6. **Verify Reports** — each JSON/CSV report gets a `.sha256` sidecar; verify before reading in CI: `(cd output && sha256sum -c kosty_audit_*.json.sha256)` (the sidecar holds the file name only)
7. **Regular Audits** — schedule multi-profile audits for consistent monitoring

## Troubleshooting

### Profile Not Found

```
❌ Configuration validation failed:

  • Profile 'customer01' not found (kosty.yaml). Known profiles: default, production, staging

🛑 Fix errors before running Kosty.
```

Kosty stops with exit code 1 instead of scanning with another profile.

Check your config file has the profile defined under `profiles:`.

### Too Many Parallel Profiles

If you see performance issues:
- Reduce `--max-parallel-profiles`
- Reduce `max_workers` per profile
- Run profiles in batches

### Permission Errors

Each profile needs proper IAM permissions:
- Organizations API access (if using `--organization`)
- Cross-account role assumption (if using `role_arn`)
- Service-specific read permissions

## Examples

### Basic Multi-Profile

```bash
kosty audit --profiles
```

### With Custom Config

```bash
kosty --config-file ~/audits/config.yaml audit --profiles
```

### JSON Output Only

```bash
kosty audit --profiles --output json
```

### All Formats

```bash
kosty audit --profiles --output all
```

### Override Settings

```bash
kosty audit --profiles --regions us-east-1,eu-west-1 --max-workers 10
```
