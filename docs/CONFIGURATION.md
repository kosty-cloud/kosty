# Kosty Configuration Guide

Complete guide to configuring Kosty with YAML profiles for persistent settings, exclusions, and AWS authentication.

## Table of Contents

- [Quick Start](#quick-start)
- [Configuration File Location](#configuration-file-location)
- [Profile System](#profile-system)
- [Exclusions](#exclusions)
- [Thresholds](#thresholds)
- [AWS Authentication](#aws-authentication)
- [Priority Order](#priority-order)
- [Examples](#examples)
- [Troubleshooting](#troubleshooting)

## Quick Start

### Create Configuration File

```bash
# Copy example file
cp kosty.yaml.example kosty.yaml

# Edit with your settings
vim kosty.yaml
```

### Basic Usage

```bash
# Use default profile
kosty audit

# Use specific profile
kosty audit --profile customer01

# Use custom config file
kosty --config-file /path/to/config.yaml audit

# Override config with CLI args
kosty audit --profile customer01 --regions eu-west-1 --max-workers 30
```

## Configuration File Location

Kosty searches for configuration files in this order:

1. **Explicit path** (highest priority)
   ```bash
   kosty --config-file /etc/kosty/prod.yaml audit
   ```

2. **Current directory**
   - `./kosty.yaml`
   - `./kosty.yml`
   - `./.kosty.yaml`
   - `./.kosty.yml`

3. **Home directory** (lowest priority)
   - `~/.kosty/config.yaml`

If no configuration file is found, Kosty uses hardcoded defaults. A directory on the way to
`~/.kosty/config.yaml` or to `--config-file` without `x` (search) permission — `~/.kosty`,
the home directory itself, the directory of `--config-file` or one of its ancestors — is a
configuration error (exit 1, "cannot tell whether it exists", naming that directory), not a
run without the file: fix the permissions, or name another file with `--config-file`. A
current directory kosty cannot search holds no `kosty.yaml` for it (a run from another user's
directory, cron, `sudo -u`): it says so once on stderr ("cannot search the current directory
(permission denied): no config file read from it") and goes on to `~/.kosty/config.yaml`. A
`kosty.yaml` that is there but cannot be read is a configuration error, a symbolic link kosty
cannot follow included (to a directory it cannot search, a loop: "a symbolic link kosty cannot
follow"); a symbolic link to a file that does not exist is no configuration file.
The file is looked for and read once: the "Config:" line printed with the credentials names the
file read, without looking for it again.

YAML anchors and aliases (`&arns [...]`, then `arns: *arns`) can reuse a block. Aliases that
add more than 1,000,000 values or 100,000,000 characters to the file once expanded (nested
aliases of aliases: a "billion laughs"), or an alias inside the block it names (a recursive
alias), are a configuration error (exit 1) when the file is read. Exclusions shared by every
profile need no alias: the top-level `exclude:` is added to each profile's. Validation errors
name a value that should be one text by its type ("Invalid ARN: expected a string, got a list
of 9 items"), cut a value longer than 200 characters, and list each kind of error 20 times at
most ("… and 12 more invalid ARNs").

## Profile System

### Default Profile

The `default` profile is used when no `--profile` is specified:

```yaml
default:
  organization: true
  regions:
    - us-east-1
    - eu-west-1
  max_workers: 20
  output: json
```

```bash
kosty audit  # Uses 'default' profile
```

### Additional Profiles

Define multiple profiles for different environments:

```yaml
profiles:
  customer01:
    organization: false
    regions:
      - us-east-1
    role_arn: "arn:aws:iam::123456789012:role/MyRole"
    max_workers: 10
  
  production:
    organization: true
    regions:
      - us-east-1
      - us-west-2
    max_workers: 30
```

```bash
kosty audit --profile customer01
kosty audit --profile production
```

A `default:` entry under `profiles:` is the default profile, like the top-level
`default:` block (a key set differently in both is a configuration error).

Profile names are kept as written: `123456789012:` or `012345670123:` (account ids),
`no:` or `1.50:` are the profile names `123456789012`, `012345670123`, `no` and `1.50`,
not the numbers or booleans YAML would read. A profile name must be UTF-8 text: a `"\udcff"`
escape (a lone surrogate), or `--profile` with bytes that are not UTF-8, is a configuration
error (exit 1) before the credentials. YAML does not join a JSON-style escape pair
(`"\ud83d\ude00"`): write the character itself, or `"\U0001F600"`. A key written twice in kosty.yaml (two
`default:` blocks, two profiles with the same name) is warned about: the last one wins.

### Profile Configuration Options

| Option | Type | Description | Default |
|--------|------|-------------|---------|
| `organization` | boolean | Scan organization accounts | `false` |
| `regions` | list | AWS regions to scan (a comma-separated string, `"us-east-1,eu-west-1"`, is read as `--regions` reads it) | `['us-east-1']` |
| `max_workers` | integer | Concurrent workers, 1–200 | `5` |
| `output` | string | Output format (console/json/csv/all) | `console` |
| `save_to` | string | S3 (`s3://bucket/path`) or local path for reports; a value starting with `s3:` but not exactly `s3://` (`S3://bkt/`, `s3:/bkt/`), or an `s3:` value with spaces or invisible characters around it (`" s3://bkt/"`), is a configuration error, and so is a value of invisible characters only (as an empty one) or a path segment made of invisible characters or with one around it (`"reports\u200b/"`), an S3 URL without a bucket name (`s3://`, `s3:///x/`), a value that is not UTF-8 text (a `"\udcff"` escape), and a null value (an unquoted `save_to: ~`, `save_to: null`, nothing after the colon: quote `"~"` for your home) | unset |
| `cross_account_role` | string | Role name for cross-account | `OrganizationAccountAccessRole` |
| `org_admin_account_id` | string | Org admin account ID | `null` |
| `role_arn` | string | Role ARN to assume (the identity running Kosty needs `sts:AssumeRole` on it; the role needs the audit policy of docs/DOCUMENTATION.md) | `null` |
| `aws_profile` | string | AWS CLI profile name | `null` |
| `mfa_serial` | string | MFA device ARN | `null` |
| `duration_seconds` | integer | AssumeRole session duration for `role_arn` (900 to 43200, the AWS bounds; member accounts of an organization scan: at most 3600, the AWS role-chaining limit). Credentials refresh themselves before they expire, except with `mfa_serial` | `3600` |
| `external_id` | string | `sts:ExternalId` sent with every AssumeRole (`role_arn` and organization member roles), for trust policies that require one | `null` |
| `connect_timeout` | number | boto3 client connect timeout, seconds | `60` |
| `read_timeout` | number | boto3 client read timeout, seconds | `60` |
| `max_retries` | integer | Retries per API call after the first attempt (botocore `standard` retry mode) | `3` |
| `max_accounts` | integer | Organization scans: accounts scanned at the same time, 1-50 (each runs `max_workers` threads) | `min(max_workers, 4)` |
| `strict_plugins` | boolean | Refuse plugins absent from `plugins.sha256`, and refuse all plugins when the manifest is missing or unreadable | `false` |
| `save_to_allow_outside` | boolean | Permit `--save-to` local paths outside the current directory | `false` |

An empty string (`role_arn: ""`, `aws_profile: ""`, `cross_account_role: ""`, `external_id: ""`,
`mfa_serial: ""`, under `default:` or a profile) is a configuration error, as an empty `save_to`:
it is not "unset" (a profile with `role_arn: ""` would scan the ambient account instead of the
role of `default:`). To unset a key a profile inherits from `default:`, write `null` (`role_arn:
null`) or remove it. Not `save_to`: an unquoted `save_to: ~` is YAML null, not your home
directory, so a null `save_to` is a configuration error (exit 1, a profile's where it is used);
write `save_to: "~"` for your home, `save_to: "."` for the current directory.

### Plugin integrity (`strict_plugins`)

Before importing a check file, the loader compares its SHA-256 with
`kosty/providers/aws/services/plugins.sha256`. A file whose hash does not match is always
refused. With `strict_plugins: false` (default), a file missing from the manifest, or a
missing manifest, only produces a warning. With `strict_plugins: true`, such a file is
refused, and a missing or unreadable manifest refuses every plugin and records an error, so
the scan runs no check. In both modes a check file listed in the manifest but missing from
disk is an error (exit 1): its checks would silently not run. After removing or renaming a
check on purpose, regenerate the manifest (`python scripts/generate_manifest.py`).

A check file or a plugin directory kosty cannot read (chmod 000, an I/O error) is refused like a
modified one: "Unreadable plugin: <file>" or "Unreadable plugin directory: <dir>", its checks
are not loaded, the others run, exit 1. Checks are loaded and verified only from a directory:
kosty run from a zip archive (a zipapp, a pex, a zip on `PYTHONPATH`) loads none and exits 1
("install kosty as a directory"). A scan that loaded no check at all, and a per-service command
(or `kosty ai audit`) whose service has no check loaded ("No SNS check is available"), exit 1
instead of reporting "No issues found".

The open-source manifest is unsigned and sits in the same directory as the plugins. It
detects stray, edited or corrupted files. It does not stop someone who can write to that
directory, because they can rewrite the manifest too; file permissions on the directory
remain the control against that.

## boto3 Client Timeouts

Kosty builds a botocore `Config` from these keys and applies it at client
construction: it is the default client config of the session kosty builds (`role_arn`,
`aws_profile` or the default credential chain), so every AWS client of the run gets it: the
checks' and the Organizations clients (the engine passes the same `Config`), the startup STS
calls (account id, rejected credentials), the AssumeRole STS client of `role_arn`, and the
`--save-to s3://` upload. A slow or degraded account can therefore be tuned from
`kosty.yaml` instead of only the `AWS_DEFAULT_SOCKET_TIMEOUT` environment variable.
The timeout defaults are boto3's own (60 s); retries are described below.

```yaml
default:
  connect_timeout: 60   # seconds to establish a connection
  read_timeout: 60      # seconds to wait for a response
  max_retries: 3        # retries after the first attempt (4 attempts in all)
```

Retries use botocore's `standard` mode: throttling and transient errors are
retried with exponential backoff and a retry quota (botocore's own default is the
older `legacy` mode). A mode you chose yourself wins, in botocore's order: the
`AWS_RETRY_MODE` environment variable, then `retry_mode` in the AWS profile
(`~/.aws/config`); `adaptive` adds client-side rate limiting. The attempts are
`max_retries` + 1 unless `AWS_MAX_ATTEMPTS` or the AWS profile's `max_attempts` is set and
kosty.yaml does not set `max_retries`. A value botocore refuses (an `AWS_RETRY_MODE` other
than `legacy`, `standard` or `adaptive`, written in lower case; attempts that are not a whole
number of 1 or more) is a configuration error, exit 1, before the scan (with `--profiles`, the
profiles using it fail). An AWS profile `retry_mode` that is no such mode is replaced by
`standard`, with a warning on stderr; the run goes on.

A proxy variable botocore cannot parse or use (`HTTPS_PROXY=http://[bad`, a port that is no
number or 0, an unencoded `/` in the password, no host: `http://:3128`, a scheme other than
`http://` / `https://` in lower case: `socks5://`) is a configuration error too, exit 1 before the scan, naming the
variable (a value holding a user name and password is shown as `http://***`, nothing after the
scheme; percent-encode their special characters: `%2F`, `%23`, `%40`). Both variables botocore
reads are checked, `HTTPS_PROXY` and `HTTP_PROXY` (the lower-case variable first; an upper-case
one it shadows is never read), when botocore would use them: for STS, EC2 and S3 of the first
region, IAM and the global STS, EC2 of every other scanned region or an endpoint URL you set (a
proxy bypassed for STS alone, or for the first region's hosts only, still serves the other
endpoints), and, for `HTTP_PROXY`, the instance metadata endpoint, through which botocore
fetches instance role credentials (its container credentials fetcher uses no proxy; set
`AWS_EC2_METADATA_DISABLED=true` or add `169.254.169.254` to `NO_PROXY` when no instance role is
used). A proxy `NO_PROXY` bypasses for all of them (`*`, `.amazonaws.com`) is never used and not
checked. Errors kosty records or prints never show the user info of a URL nor that of these
variables (`***`), nor a request header value http.client refuses (a line break in the access key
or session token: a credentials error, exit 3).

The startup STS call (account id, rejected credentials) uses these timeouts and retries: when
STS throttles, fails or refuses the connection the run stops (exit 5) within seconds, but an STS
that accepts the connection and never answers holds it for up to `read_timeout` × attempts (4
minutes with the defaults: 60 s × 4).

## Organization Scan Concurrency

An organization scan runs `max_accounts` accounts at the same time, each with
`max_workers` threads, on an executor of its own. The default,
`min(max_workers, 4)`, keeps the number of concurrent API calls reasonable
(at most 4 × `max_workers` per scan), which avoids throttling on large
organizations. With `kosty audit --profiles`, each profile runs its own scan:
up to `--max-parallel-profiles` × `max_accounts` × `max_workers` calls at once.

```yaml
default:
  max_workers: 10
  max_accounts: 6       # or: kosty audit --organization --max-accounts 6
```

Lower the timeouts to fail faster on unresponsive endpoints, or raise them for
regions that are consistently slow. A check that still times out is recorded as a
scan error rather than crashing the run.

## Save Location Confinement

By default `--save-to` with a local path confines report writes to the current
working directory (and its subdirectories). A destination that resolves outside is
rejected. Set `save_to_allow_outside: true` (or pass `--allow-outside-cwd`) to write
elsewhere. `s3://` destinations are unaffected. The rule holds for every file kosty writes,
not only the `--save-to` value: the CSV next to an explicit report name (`out/report.csv` for
`--save-to out/report.json`), each `.sha256` sidecar, the reports written to the current
directory without `--save-to`, and the `audit --profiles` reports and summary (`./output` by
default). The directory of each file is resolved and confined, and the file is opened without
following a symbolic link at its name: a symbolic link planted there (`out/report.csv` pointing
outside) is refused, even with `--allow-outside-cwd` ("Refusing to write through a symbolic
link"; at the report's name the report is not saved, exit 1), and so is a hard link of another
file ("it has other hard links") or anything that is not a regular file, a FIFO ("not a regular
file"): an existing file is emptied only once checked. A default report name (no explicit
`--save-to` file name) already taken by a regular file, another run's report of the same
second, is left alone: the report gets the next free name (`_2`, `_3` ...). A report written whose `.sha256` cannot
be written (refused as above, read-only, a directory at its name, a full disk) says "<report>
saved without its .sha256: …", exit 1, and kosty deletes nothing. When the `.sha256` failed
otherwise than refused and something is at its name, the message says what is left there:
"the <name>.sha256 left there still matches it" (the report rewritten byte for byte), "… left
there does not match it", or "the <name>.sha256 there was not rewritten" (a directory, a file
kosty cannot read); a refused `.sha256` (a link, a hard link, a FIFO) gets no such note, its
reason saying "Remove it, or save the report elsewhere." With an explicit report name
(`--save-to out/report.json`) the names the run writes for its `--output` (the report once
resolved, the CSV sibling, each `.sha256`) are checked before the scan with the same rules
(from `lstat`: a FIFO is not opened), and checked again when written; a network-share
`--save-to` has them checked when written only. An existing directory at the report name is
the directory the reports go into. `audit --profiles` validates its directory (`./output`, or
the save_to) before the scan as a `--save-to` is, `save_to_allow_outside: true` included:
confined, created if absent and a test file written (a read-only current directory stops it
before the scan); a file it cannot write does not stop the others: each failure is listed
("Reports in output not all saved:"), exit 1. The `--save-to` value itself
is your own path: a symbolic link given there is resolved, then confined. On POSIX the file is
created relative to its directory, which is opened from the current directory one component at
a time without following a symbolic link (a link on the way that was not resolved first is
refused: "Refusing to write through a symbolic link"), and checked to be the same directory
still; in a directory kosty can search but not read, the components below are checked with
`lstat` and the file is opened by its path. On Windows (no `dir_fd`) the file is opened by its
path, and a directory on the way swapped for a link between the check and the write is not
detected there. In a current directory whose absolute path is longer than PATH_MAX (1024
bytes on macOS, 4096 on Linux) the reports written without `--save-to` (`audit`, per-service,
`kosty ai`, public exposure) are saved, as in 3.13.0; a `--save-to` path and the
`audit --profiles` directory still fail there (exit 1, before the scan for `--save-to`), as in
3.13.0. `~` and `~/…` are your home directory
(`~backup/…` is a folder named `~backup`; in kosty.yaml, quote it: an unquoted `save_to: ~` is
YAML null, a configuration error, exit 1); an empty `save_to` (or one of invisible characters
only, a zero-width space: it was a directory of that name) is a configuration error, and so is
a mistyped S3 URL (`S3://bkt/`, `s3:/bkt/`, `s3:bkt`: anything starting with `s3:`, in any case,
but not exactly `s3://`; or an `s3:` value with spaces or invisible characters around it,
`" s3://bkt/"`, a zero-width space or word joiner before `s3:`), which was written to a local
`./S3:/bkt/` directory and reported "saved" (`--save-to` exits 2, `save_to:` in kosty.yaml
exits 1), and so is an S3 URL without a bucket name (`s3://`, `s3:///x/`: it failed after the
credentials; `s3://bkt//a/`, an empty key segment, is a valid key) or with a bucket name no
bucket can have (a character other than ASCII letters, digits, `.`, `-` and `_`, or more than
255 of them: `s3://my bucket/x`; an access point ARN,
`s3://arn:aws:s3:<region>:<account>:accesspoint:<name>/path`, is valid). At the end of the value,
a variation selector or tag characters are part of the key
only with the character they belong to: U+FE0E / U+FE0F after an emoji (`s3://bkt/❤️`), a
flag's tag characters (digits and lowercase letters, then a cancel tag) after the black flag, an
ideographic variation selector (or U+FE00–FE02) after a CJK unified ideograph, a free variation
selector after a Mongolian letter, a ZWJ / ZWNJ after a virama (a half form or a chillu,
`क्‌`). Anywhere else (`s3://bkt/reports` followed by U+FE0F, or a
math symbol followed by U+FE00) they are invisible characters around the URL: the report was
uploaded under an invisible key. The same holds for every path segment of the value, local or
S3, between `/` or `\`: a segment made of invisible characters, or beginning or ending with one
(a space, a zero-width space, U+2800 braille blank, U+1D159 null notehead: `"\u200b/"`,
`"reports\u200b/"`, `" reports/"`, `"s3://bkt/\u200b/"`), is a configuration error (`--save-to`
exits 2), as it made a folder or key that looks like another. Drawn characters are not
invisible there: a prepended concatenation mark (Unicode Prepended_Concatenation_Mark: the
Arabic number, year or page signs U+0600–0605, the end of ayah U+06DD, the Syriac abbreviation
mark, the Kaithi number signs) starting a segment (`out/؁٢٠٢٦/`), a ZWJ ending a segment after
a letter that joins to the next one (Joining_Type dual or left joining, ArabicShaping.txt:
the initial form `ه‍`, also with combining marks of the letter's script between them, `هَ‍`
with a fatha; after an alef, a digit or a Latin letter, or after a mark of another script, it
shows nothing and is refused). The Hangul fillers stay invisible, even with the jamo of their syllable (`ᄀᅠ`
displays as `ᄀ`). Before `s3:` and around an S3 bucket name any format character counts as
invisible, a prepended concatenation mark included (`$'\u0600s3://bkt/'` is a mistyped S3 URL;
`s3://\u0600/x` has no bucket name). These rules use Unicode 17.0 tables (format characters,
viramas, joining letters ...), the same on every Python: a ZWJ after a Kawi conjoiner is kept,
an Egyptian hieroglyph format control (U+13439–1343F) ending a segment is refused, whatever the
Python's own Unicode version. A save_to that is not UTF-8 text (a `"\udcff"` escape; on the
command line, bytes that are not UTF-8) is a configuration error too (`--save-to` exits 2).

`~` is expanded before kosty recognises a network share (UNC `\\server\share` or `//server`,
`/mnt/`, `/media/`, `/net/`, `/Volumes/`): `save_to: "~/reports"` with HOME on a share gets the
network timeouts (10 s check, 30 s writes). A kosty.yaml on a network share (`--config-file`,
`./kosty.yaml`, `~/.kosty/config.yaml`) is read under a 10 s timeout: a share that does not
answer is a configuration error (exit 1), "not read, the network share does not answer";
`audit --profiles` reads it once.

## Exclusions

### Global Exclusions

Applied to **all profiles**:

```yaml
exclude:
  accounts:
    - "123456789012"
  regions:
    - "ap-south-1"
  services:
    - "route53"
  arns:
    - "arn:aws:ec2:*:123456789012:instance/i-protected*"
```

### Profile-Specific Exclusions

Profile exclusions are added to global exclusions (cumulative):

```yaml
# Global
exclude:
  services:
    - "route53"

# Profile
profiles:
  customer01:
    exclude:
      services:
        - "dynamodb"

# Result when using --profile customer01:
# Both "route53" AND "dynamodb" are excluded
```

### Exclusion Types

#### 1. Account Exclusions

```yaml
exclude:
  accounts:
    - "123456789012"  # Sandbox
    - "987654321098"  # Legacy
```

**Effect**: These accounts are skipped during organization scans.

#### 2. Region Exclusions

```yaml
exclude:
  regions:
    - "ap-south-1"
    - "sa-east-1"
```

**Effect**: These regions are skipped in all scans.

#### 3. Service Exclusions

```yaml
exclude:
  services:
    - "route53"
    - "apigateway"
    - "dynamodb"
```

**Effect**: These services are completely skipped.

**Valid services:**
- `ec2`, `s3`, `rds`, `lambda`, `ebs`, `iam`, `eip`
- `lb`, `nat`, `sg`, `cloudwatch`, `dynamodb`
- `route53`, `apigateway`, `backup`, `snapshots`
- `bedrock`, `sagemaker`, `waf`, `ecs`, `sns`, `sqs`
- `kms`, `acm`, `elasticache`, `cloudtrail`, `vpc`
- `guardduty`, `config`, `secretsmanager`, `ssm`, `publicexposure`

#### 4. ARN Exclusions (with Wildcards)

```yaml
exclude:
  arns:
    # All EC2 instances in account
    - "arn:aws:ec2:*:123456789012:instance/*"
    
    # All buckets starting with "prod-"
    - "arn:aws:s3:::prod-*"
    
    # All RDS databases in us-east-1
    - "arn:aws:rds:us-east-1:*:db:*"
    
    # Specific protected instances
    - "arn:aws:ec2:us-east-1:123456789012:instance/i-protected123"
```

**Effect**: Findings whose ARN matches one of these patterns are dropped before
reporting. This applies to any finding that carries an ARN, across every service.
Findings that do not include an ARN cannot be matched by an ARN rule — use a tag rule
for those. Patterns support `fnmatch` wildcards (`*`, `?`).
A Multi-AZ DB cluster (not Aurora) is one rds-001 / rds-002 finding with the cluster's
ARN (`arn:aws:rds:<region>:<account>:cluster:<name>`): a pattern of the cluster ARN drops
it, and so does a pattern matching one of its DB instances (`...:db:*`), as a tag rule on
one of them does (the cluster is deleted or resized only as a whole). rds-006 reports an
Aurora or Multi-AZ DB cluster under its cluster ARN too: a pattern of the cluster ARN drops
it, and a member matching a `...:db:...` pattern is skipped as one excluded by tags, so the
cluster is not reported when all its members match.

#### 5. Tag Exclusions

```yaml
exclude:
  tags:
    # Exclude resources with exact tag key and value
    - key: "kosty_ignore"
      value: "true"
    
    # Exclude resources with this tag key and value
    - key: "Environment"
      value: "production"
    
    # Exclude if tag key exists (regardless of value)
    - key: "Protected"
    
    # Exclude temporary resources
    - key: "Temporary"
```

**Effect**: Resources with matching tags are skipped during audits. A rule has only `key` and an optional `value`
(lower case, compared as written), each one text: one rule per value; any other field, a
list or an empty key is a configuration error.

**How it works:**
- If `value` is specified: Tag must match both key AND value
- If `value` is omitted: Tag key must exist (any value matches)
- Case-sensitive matching
- Applied inside the plugin, using the tags already present in the service's describe
  response. A matched resource is skipped before its finding is produced (and before
  any follow-up metric call), so excluded resources cost no extra API calls.

**Example use cases:**
```yaml
exclude:
  tags:
    # Skip all production resources
    - key: "Environment"
      value: "production"
    
    # Skip resources explicitly marked to ignore
    - key: "kosty_ignore"
      value: "true"
    
    # Skip all resources owned by specific team
    - key: "Team"
      value: "platform"
    
    # Skip any resource with "DoNotAudit" tag
    - key: "DoNotAudit"
```

**Supported services:**

Tag exclusion is applied for services whose describe response already includes the
resource's tags inline:

- EC2 instances (public exposure included)
- EBS volumes
- EBS/EC2 snapshots
- RDS databases (public exposure included)
- NAT Gateways
- Security Groups
- Elastic IPs
- Secrets Manager secrets (unused secrets, aws-secretsmanager-001)

**Not covered:** services whose tags require a separate API call are not
tag-excluded — S3 buckets, Lambda functions, IAM users/roles, DynamoDB tables, API
Gateway, CloudWatch, Backup, Route53, and Load Balancers. Use an ARN exclusion rule
for findings on those services that carry an ARN.

## Thresholds

### Global Thresholds

Applied to **all profiles** by default:

```yaml
thresholds:
  ec2_cpu: 20              # EC2 oversized if CPU < 20%
  rds_cpu: 20              # RDS oversized if CPU < 20%
  lambda_memory: 512       # Lambda over-provisioned if > 512MB
  stopped_days: 7          # EC2 stopped for 7+ days
  idle_days: 7             # RDS idle window (days analyzed)
  old_snapshot_days: 30    # Snapshots older than 30 days
  ami_days: 180            # AMIs older than 180 days
  ebs_iops: 1              # EBS volume "low I/O" below 1 IOPS on average
  max_metrics: 50          # Unused CloudWatch custom metrics reported per region
```

Thresholds are resolved per check with this precedence: a per-service CLI flag
(`--cpu-threshold`, `--days`) wins, then the value from `kosty.yaml`, then the
hardcoded default shown above. Thresholds apply to the `kosty audit` scan path and to
the per-service commands.

Day counts are at most 36500 (100 years): above it, `--days` exits 2 and a `kosty.yaml`
day threshold (`idle_days`, `stopped_days`, `ami_days`, `old_snapshot_days`) is a configuration
error (exit 1); a value such as `--days 99999999` made every check "could not run" (exit 0). A
window read from CloudWatch metrics uses at most 455 days, the retention of their hourly data
points ("Data points with a period of 3600 seconds (1 hour) are available for 455 days (15
months)", CloudWatch User Guide): a larger `--days` of the idle / oversized EC2 and RDS checks,
the idle SageMaker endpoints or `kosty ec2 audit` / `cost-audit`, or a larger `idle_days`, is
clamped to 455 with one warning on stderr. On `ec2 audit` / `cost-audit`, `--days` also sets
the stopped-instance age, which keeps the full value.

### Profile Threshold Overrides

Profile thresholds replace global thresholds (only specified ones):

```yaml
# Global
thresholds:
  ec2_cpu: 20
  rds_cpu: 20
  stopped_days: 7

# Profile
profiles:
  customer01:
    thresholds:
      ec2_cpu: 15      # Override (more strict)
      stopped_days: 30 # Override (more lenient)
      # rds_cpu not specified, uses global value (20)

# Result when using --profile customer01:
# ec2_cpu: 15 (profile override)
# rds_cpu: 20 (global value)
# stopped_days: 30 (profile override)
```

### Available Thresholds

| Threshold | Service | Description | Default |
|-----------|---------|-------------|---------|
| `ec2_cpu` | EC2 | Oversized CPU utilization threshold (`check-oversized-instances`) | `20` |
| `rds_cpu` | RDS | Oversized CPU utilization threshold (`check-oversized-instances`) | `20` |
| `lambda_memory` | Lambda | Memory above which a function with short runs is reported, MB (`aws-lambda-004`) | `512` |
| `stopped_days` | EC2 | Days a stopped instance must sit before it is flagged | `7` |
| `idle_days` | RDS | Days analyzed when flagging idle instances | `7` |
| `old_snapshot_days` | Snapshots | Snapshot age, days | `30` |
| `ami_days` | EC2 | AMI age, days (`check-old-ami`) | `180` |
| `ebs_iops` | EBS | Low I/O: average IOPS (reads + writes) over 7 days below this value (`aws-ebs-007`) | `1` |
| `max_metrics` | CloudWatch | Maximum number of unused custom metrics `aws-cloudwatch-003` reports per region (CLI `--max-metrics`) | `50` |

Earlier config files used `snapshot_days` for `old_snapshot_days`. The old name is
still read as a fallback, so existing `kosty.yaml` files keep working; prefer
`old_snapshot_days` going forward.

## AWS Authentication

Kosty supports three authentication methods (in priority order):

### 1. AssumeRole (Recommended for Multi-Account)

Best for managing multiple customer accounts securely:

```yaml
profiles:
  customer01:
    role_arn: "arn:aws:iam::123456789012:role/MyRole"
    duration_seconds: 3600  # 1 hour
```

```bash
kosty audit --profile customer01
# → Assumes role without MFA prompt
```

### 2. AWS CLI Profile

Best for local development with multiple AWS accounts:

```yaml
profiles:
  customer01:
    aws_profile: "customer01-prod"  # References ~/.aws/credentials
    regions:
      - us-east-1
```

```bash
kosty audit --profile customer01
# → Uses credentials from ~/.aws/credentials profile "customer01-prod"
```

**Setup AWS CLI profile:**
```bash
# Configure profile
aws configure --profile customer01-prod

# Or edit ~/.aws/credentials
[customer01-prod]
aws_access_key_id = AKIAIOSFODNN7EXAMPLE
aws_secret_access_key = wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
```

### 3. Default Credentials

Best for CI/CD pipelines or EC2 instances with IAM roles:

```yaml
profiles:
  customer01:
    regions:
      - us-east-1
    # No role_arn or aws_profile = uses default credentials
```

Kosty will use credentials from:
1. Environment variables (`AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`)
2. `~/.aws/credentials` (default profile)
3. `~/.aws/config` (default profile)
4. IAM role (if running on EC2/Lambda/ECS)

### AssumeRole with MFA

```yaml
profiles:
  customer01:
    role_arn: "arn:aws:iam::123456789012:role/MyRole"
    mfa_serial: "arn:aws:iam::123456789012:mfa/device"
    duration_seconds: 28800  # 8 hours
```

```bash
kosty audit --profile customer01
# → Prompts: "🔐 Enter MFA token for arn:aws:iam::123456789012:mfa/device (profile customer01): "
# → User enters: 123456 (an empty code is refused: exit 3)
# → Assumes role with MFA right away
# With `kosty audit --profiles`, a profile that asks an MFA code (kosty.yaml
# mfa_serial, or a ~/.aws/config role with mfa_serial) asks it when the profile
# starts, i.e. when a parallel slot frees: stay at the terminal until the last
# MFA profile has started. Its code is used as soon as it is typed.
```

### Organization Scanning

```yaml
default:
  organization: true
  cross_account_role: "OrganizationAccountAccessRole"
  org_admin_account_id: "999999999999"  # Optional
```

**How it works:**
1. If `org_admin_account_id` is set, assume role in that account first
2. List all organization accounts
3. Assume `cross_account_role` in each account
4. Run scans in parallel

## Priority Order

Configuration values are resolved in this order (highest to lowest priority):

```
1. CLI Arguments (--region us-east-1)
   ↓
2. Profile Configuration (profiles.customer01.regions)
   ↓
3. Default Configuration (default.regions)
   ↓
4. Hardcoded Defaults (['us-east-1'])
```

### Example

```yaml
# Config file
default:
  regions:
    - us-east-1
    - eu-west-1
  max_workers: 20

profiles:
  customer01:
    regions:
      - us-west-2
    max_workers: 10
```

```bash
# Uses profile regions + max_workers
kosty audit --profile customer01
# → regions: [us-west-2], max_workers: 10

# CLI overrides profile
kosty audit --profile customer01 --regions eu-west-1 --max-workers 30
# → regions: [eu-west-1], max_workers: 30

# Uses default profile
kosty audit
# → regions: [us-east-1, eu-west-1], max_workers: 20
```

## Examples

### Example 1: Multi-Customer Setup

```yaml
exclude:
  services:
    - "route53"  # Never scan Route53

default:
  organization: false
  max_workers: 10

profiles:
  customer01:
    regions: [us-east-1]
    role_arn: "arn:aws:iam::111111111111:role/Audit"
    mfa_serial: "arn:aws:iam::999999999999:mfa/device"
  
  customer02:
    regions: [eu-west-1]
    role_arn: "arn:aws:iam::222222222222:role/Audit"
    mfa_serial: "arn:aws:iam::999999999999:mfa/device"
  
  customer03:
    regions: [ap-southeast-1]
    role_arn: "arn:aws:iam::333333333333:role/Audit"
    mfa_serial: "arn:aws:iam::999999999999:mfa/device"
```

```bash
kosty audit --profile customer01  # Scan customer 1
kosty audit --profile customer02  # Scan customer 2
kosty audit --profile customer03  # Scan customer 3
```

### Example 2: Environment-Based Thresholds

```yaml
thresholds:
  ec2_cpu: 20
  stopped_days: 7

profiles:
  production:
    regions: [us-east-1, us-west-2]
    thresholds:
      ec2_cpu: 30      # More lenient for prod
      stopped_days: 3  # More strict for prod
  
  development:
    regions: [us-east-1]
    thresholds:
      ec2_cpu: 10      # More strict for dev
      stopped_days: 30 # More lenient for dev
```

### Example 3: Protected Resources

```yaml
exclude:
  arns:
    # Protect all production databases
    - "arn:aws:rds:*:*:db:prod-*"
    
    # Protect specific EC2 instances
    - "arn:aws:ec2:us-east-1:123456789012:instance/i-critical123"
    
    # Protect all S3 buckets in specific account
    - "arn:aws:s3:::*"  # If in excluded account context
  
  tags:
    # Protect all production resources
    - key: "Environment"
      value: "production"
    
    # Protect critical infrastructure
    - key: "Critical"
      value: "yes"
```

### Example 4: Tag-Based Exclusions

```yaml
# Global tag exclusions
exclude:
  tags:
    - key: "kosty_ignore"
      value: "true"

profiles:
  production:
    regions: [us-east-1, eu-west-1]
    exclude:
      tags:
        # Additional exclusions for production profile
        - key: "Environment"
          value: "production"
        - key: "Critical"
  
  development:
    regions: [us-east-1]
    exclude:
      tags:
        # Exclude temporary dev resources
        - key: "Temporary"
        - key: "Testing"
```

**Usage:**
```bash
# Tag your resources
aws ec2 create-tags --resources i-1234567890abcdef0 \
  --tags Key=kosty_ignore,Value=true

# Run audit - tagged resource will be skipped
kosty audit --profile production
```

## Troubleshooting

### Configuration Not Found

```
❌ Configuration validation failed:

  • Profile 'customer01' not found (kosty.yaml). Known profiles: default, production, staging

🛑 Fix errors before running Kosty.
```

Kosty stops with exit code 1 instead of scanning with another profile.

**Solution:** Check profile name spelling in `kosty.yaml`

### Validation Errors

```
❌ Configuration validation failed:
  • Invalid region: us-east-x
  • Unknown service: bedrok
```

**Solution:** Fix invalid values in config file. Kosty exits with code 1 and
scans nothing. Regions are validated by format (`<area>-<direction>-<n>`, e.g.
`eu-south-1`, `us-gov-west-1`), or by the region pattern of one of botocore's partitions
(`eusc-de-east-1`, the AWS European Sovereign Cloud), in lower case, so new AWS regions are
accepted.

### AssumeRole Failed

```
Error: Failed to assume role
  Reason: ClientError: An error occurred (AccessDenied) when calling the AssumeRole operation
Cannot proceed without valid role access. Aborting.
```

Kosty exits with code 3 and never falls back to the default credentials.

**Solutions:**
- Check role ARN is correct
- Verify trust relationship allows your account
- Check MFA token is valid
- Verify role has required permissions

### MFA Prompt Not Appearing

**Cause:** `mfa_serial` not configured

**Solution:** Add `mfa_serial` to profile:
```yaml
profiles:
  customer01:
    role_arn: "arn:aws:iam::123456789012:role/MyRole"
    mfa_serial: "arn:aws:iam::123456789012:mfa/device"  # Add this
```

### Services Still Scanned Despite Exclusion

**Check:**
1. Service name is correct (lowercase: `ec2`, not `EC2`)
2. Config file is in correct location
3. Using correct profile: `--profile customer01`

### Regions Not Excluded

**Check:**
1. Region code is correct: `us-east-1` (not `us-east-1a`)
2. Exclusion is in correct section (global `exclude` or profile `exclude`)

## Additional Resources

- [Main Documentation](DOCUMENTATION.md)
- [CLI Reference](CLI_REFERENCE.md)
- [Release Notes](RELEASE_NOTES.md)
- [Example Config File](../kosty.yaml.example)

## Need Help?

- 📧 Email: yassir@kosty.cloud
- 🐛 Issues: https://github.com/kosty-cloud/kosty/issues
- 💬 Discussions: https://github.com/kosty-cloud/kosty/discussions
