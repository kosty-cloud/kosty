# Kosty v3 — Plugin Architecture

## Overview

Kosty v3 is a plugin-based scan engine. Each check is an independent Python function that self-registers at import time. The core is an importable library with no CLI dependency: callers import the engine, inject a boto3 session, and get JSON results. Extra plugin directories (for example paid features) load through additional `load_plugins()` calls, and a new check is a `.py` file dropped into a plugins directory.

## Architecture Diagram

```
┌─────────────────────────────────────────────────────────────┐
│                         CLI Layer                             │
│  kosty audit            │  per-service commands               │
│                         │  (kosty ec2/s3/iam/ai/...)          │
└───────────┬─────────────┴──────────────┬────────────────────┘
            │                            │
┌───────────▼──────────────┐  ┌──────────▼────────────────────┐
│      EngineScanner        │  │   cli/utils.execute_engine_    │
│  - Progress display       │  │   command + StorageManager     │
│  - Org / cross-account    │  │  - Per-service console output  │
│  - Feeds the reporter     │  │  - s3:// / local file writes   │
└───────────┬──────────────┘  └──────────┬────────────────────┘
            │                            │
    ScanEngine.run()            ScanEngine.run_service()
            │                            │
┌───────────▼────────────────────────────▼────────────────────┐
│                      ScanEngine                               │
│  - Loads plugins from one or more directories                │
│  - Queries the CheckRegistry                                 │
│  - Executes checks in parallel (ThreadPoolExecutor)          │
│  - Applies the global/regional split and error routing       │
│    in one shared helper (run() and run_service())            │
│  - Returns ScanResult (list of Findings)                     │
└──────────────────────────┬──────────────────────────────────┘
                           │
          ┌────────────────┼────────────────┐
          │                │                │
┌─────────▼────┐  ┌───────▼──────┐  ┌──────▼───────────────┐
│ CheckRegistry │  │ PluginLoader │  │ session_utils         │
│ (singleton)   │  │ (importlib)  │  │ (cached account_id)  │
└─────────┬────┘  └───────┬──────┘  └──────────────────────┘
          │                │
          │    ┌───────────▼───────────────────────┐
          │    │        Plugin Sources              │
          │    │                                    │
          │    │  kosty/providers/aws/services/     │
          │    │  /opt/kosty-pro/plugins/ (Pro)     │
          │    └────────────────────────────────────┘
          │
┌─────────▼──────────────────────────────────────────┐
│              Registered Checks                       │
│  167 native checks across 37 services               │
└─────────────────────────────────────────────────────┘
```

## Key Components

### CheckRegistry (`kosty/core/registry.py`)

Global singleton. Checks self-register at import time via the `@register_check` decorator.

```python
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id

@register_check(
    check_id="aws-s3-004",
    service="S3",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Detect publicly readable S3 buckets",
)
def check_public_read(session, region, **kwargs):
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    # ... boto3 logic ...
    return findings
```

### PluginLoader (`kosty/core/loader.py`)

Recursively imports `.py` files from a directory. On import, decorated functions register themselves. Supports multiple paths for OSS/Pro gating. In-tree checks are imported under their real package path (e.g. `kosty.providers.aws.services.ebs.check_orphan_volumes`), so a directory load and a direct import share one module identity and register once; out-of-tree plugin directories keep a synthetic prefix.

```python
from kosty.core.engine import ScanEngine

engine = ScanEngine()
engine.load_plugins('kosty/providers/aws/services')       # OSS checks
engine.load_plugins('/opt/kosty-pro/plugins')             # Pro (if present)
```

### ScanEngine (`kosty/core/engine.py`)

The importable core. No CLI dependency. Runs checks in parallel and returns structured results.

```python
from kosty.core.engine import ScanEngine
import boto3

engine = ScanEngine(max_workers=20)
engine.load_plugins('kosty/providers/aws/services')

result = engine.run(
    session=boto3.Session(),
    regions=['eu-west-3', 'us-east-1'],
    services=['iam', 's3'],  # optional filter
    deep=True,
)

print(result.total_issues)
print(result.total_savings)
for finding in result.findings:
    print(finding.to_dict())
```

`run()` powers `kosty audit` (via `EngineScanner`). The per-service commands
(`kosty ec2 …`, `kosty s3 …`, `kosty ai …`, etc.) call `run_service()`, which
runs a filtered subset of checks — one service, a single `check_id`, or a
cost/security slice — and returns the same `ScanResult`:

```python
result = engine.run_service(
    session=boto3.Session(),
    regions=['eu-west-3', 'us-east-1'],
    service='EC2',                 # or check_id='aws-ec2-001'
    finding_type=FindingType.COST, # optional cost/security filter
)
```

`run()` and `run_service()` share one private region-iteration helper, so the
global/regional split (global checks like IAM/S3 run once per scan, not once per
region) and error routing into `ScanResult.errors` behave identically on every
command. This is what "zero legacy execution paths" below refers to: there is a
single executor and a single file-write path (`StorageManager`) across the CLI.

`ScanResult.errors` holds two kinds of entries, never findings:
- a check that raised (a bug, expired credentials, an error the check did not contain):
  `"<check_id> [<region>]: <Type>: <message>"`;
- an error a check contained and continued past (`handle_check_error` under the engine:
  a permission error on one resource, throttling, an unexpected response): the same prefix, followed by
  `(check continued; results may be incomplete)`. It is recorded once per check, region and
  error code. Errors meaning "no such configuration" (codes starting with `NoSuch`, or
  containing `NotFound` or `Nonexistent`) are a normal answer and are not recorded.
  When AWS answered no call of the scan (every check that returned found nothing, recorded
  an "AWS could not answer" error: unreachable endpoint or TLS failure, 5xx whatever its
  error code, 429, throttling, a proxy's error page without AWS request id and AWS error
  code, or one botocore cannot parse (`ResponseParserError`; `refuse_html_page`, a
  `before-parse` handler registered on every session kosty builds and on its STS,
  Organizations and S3 save clients, raises it for an HTML page answered with HTTP 200
  without AWS request id: the block page of a TLS-inspecting proxy), and got no other HTTP answer: `record_aws_answer`, a botocore `after-call` handler
  the engine's session puts on each non-STS client, credits the check running the call;
  a check that called no observable client, per `record_aws_call` on `before-call`, answered
  nothing either), those
  entries end with `(check failed: AWS answered no check of the scan)` instead: nothing was
  scanned, exit code 5 (`ScanEngine._run_tasks`, once per account and per profile).
  `error_utils.is_unavailable_error` (exceptions) and `exit_codes.is_unreachable_error`
  (recorded messages) classify the same errors: a recorded message whose error code does
  not say it carries `error_utils.unanswered_note`, `(HTTP 500)` or `(HTTP 403, not an AWS
  answer)`. Public exposure (`aws-exposure-001`) contains the errors of its sections like
  every other check: one region down is a partial outage (exit 0 with warnings).

`kosty audit` and the per-service commands print the number of such entries to stderr after
the scan; `--debug` prints each one.

### Data Models (`kosty/core/models.py`)

- `Finding` — single audit finding with standardized fields
- `CheckMetadata` — describes a registered check (check_id, service, finding_type, region_scope, requires_deep)
- `ScanResult` — aggregated scan output with helper properties
- `Severity` / `FindingType` — enums for type safety

## Writing a New Plugin

### Step 1: Create the directory

```
kosty/providers/aws/services/my_service/
├── __init__.py                    # empty file
└── check_something.py             # one check per file
```

### Step 2: Write the check

```python
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.session_utils import get_account_id


@register_check(
    check_id="aws-myservice-001",       # unique across all plugins
    service="MyService",                 # groups checks in CLI output
    provider="aws",                      # provider filter
    finding_type=FindingType.SECURITY,   # SECURITY or COST
    description="Short description for CLI help",
)
def check_something(session, region, **kwargs):
    """One-line docstring explaining what this flags."""
    client = session.client('myservice', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        for resource in iter_items(client, 'list_resources', 'Items'):   # every page
            if excluded_by_tags(resource, kwargs):
                continue
            try:
                detail = client.describe_resource(Id=resource['Id'])  # per-resource call
            except Exception as exc:
                handle_check_error(exc)  # recorded; the check goes on with the next resource
                continue
            if resource_is_bad(detail):
                findings.append(Finding(
                    check_id="aws-myservice-001",
                    service="MyService",
                    resource_id=resource['Id'],
                    region=region,
                    account_id=account_id,
                    issue="What is wrong",
                    severity=Severity.HIGH,
                    finding_type=FindingType.SECURITY,
                    risk="Why it matters",
                    arn=resource.get('Arn', ''),
                ))
    except Exception as exc:
        handle_check_error(exc)  # never `except: pass`: errors must reach the scan report

    return findings
```

### Step 3: Register the CLI command (optional)

Add to `kosty/cli/{service}_commands.py`:

```python
@myservice.command('check-something')
@common_options
@click.pass_context
def myservice_check_something(ctx, profile, ...):
    """Short description"""
    execute_engine_command(ctx, 'MyService', None, output, ..., check_id='aws-myservice-001')
```

### Rules

1. Always return `List[Finding]`, even if empty
2. Never let an error escape directly — wrap AWS calls in try/except and pass the exception to
   `handle_check_error(exc)`: it records permission errors (the check continues with the other
   resources, exit code 4) and re-raises credential errors, as described below
3. Use `get_account_id(session)` — never call STS directly
4. Check ID format: `aws-{service}-{number:03d}`
5. One check per file (or closely related checks in one file)
6. After adding, modifying, removing or renaming a plugin, regenerate the manifest: `python scripts/generate_manifest.py`
7. The `compliance_ids` field is reserved for the Pro version

### Finding Fields Reference

| Field | Required | Description |
|-------|----------|-------------|
| `check_id` | ✅ | Must match the decorator |
| `service` | ✅ | Service display name |
| `resource_id` | ✅ | AWS resource identifier |
| `region` | ✅ | AWS region |
| `account_id` | ✅ | AWS account ID |
| `issue` | ✅ | Human-readable problem statement |
| `severity` | ✅ | CRITICAL / HIGH / MEDIUM / LOW / INFO |
| `finding_type` | ✅ | SECURITY or COST |
| `risk` | Optional | Why this matters (impact) |
| `arn` | Optional | Full ARN of the resource |
| `resource_name` | Optional | Friendly name (defaults to resource_id) |
| `details` | Optional | Dict of extra context (flattened in JSON output) |
| `monthly_savings` | Optional | For COST findings only: USD at us-east-1 On-Demand list prices, whatever the resource's region (`models.PRICING_BASIS`, the reports' `pricing_basis`) |
| `compliance_ids` | Reserved | Pro version — maps to CIS/PCI/GDPR controls |

## Gating (OSS vs Pro)

The engine loads plugins from directories. No conditional logic in core.

```python
# OSS mode (default)
engine.load_plugins('kosty/providers/aws/services')

# Pro mode (adds a second path)
engine.load_plugins('kosty/providers/aws/services')
engine.load_plugins('/opt/kosty-pro/plugins')
```

Pro plugins follow the exact same format. They live in a private repo that's mounted/installed only in the Pro environment.

### Error convention

Wrap each AWS call in `try` / `except Exception as exc: handle_check_error(exc)`. Under the
engine, the error is recorded in the scan report and the check continues: a permission error
on one resource sets exit code 4 without discarding the findings of the other resources;
credential errors stop the check (exit code 3). A bare `except: pass` hides AccessDenied, and
the user never learns the results are partial.

After adding, editing, removing or renaming a plugin file, run `python scripts/generate_manifest.py`
(the loader refuses files whose SHA-256 differs from `plugins.sha256`, and a listed file that is
missing is an error) and `python scripts/check_iam_policy.py`
(the documented IAM policy must grant every new API call).

## Current State (v3.14.0)

- **167 native plugin checks** across 37 services
- **CLI fully wired to engine** — zero legacy execution paths. `kosty audit` uses `ScanEngine.run()`; every per-service command (and `kosty ai …`) uses `ScanEngine.run_service()`. There is a single executor and a single file-write path (`StorageManager`).
- **1 STS call per scan** via `session_utils.get_account_id()` cache; one IAM
  `GetAccountAuthorizationDetails` snapshot per account, CloudWatch `GetMetricData` in batches of 500,
  batched security-group / instance lookups
- **One thread pool for every (check, region) pair**, global checks first; Ctrl-C cancels the queued checks
- **Progress bars** on TTY (silent when piped)
- **Global checks run once** — the IAM and S3 checks (except `aws-iam-016`, regional: it lists each region's Lambda functions) have `region_scope='global'` and execute only on the first region, avoiding N duplicate scans in multi-region mode. This now applies to per-service commands too, not just `kosty audit`. The engine also passes `primary_region` (that first region) to every check in `**kwargs`, so a regional check with an account-wide part can run that part once; the public-exposure scan (`aws-exposure-001`) uses it to list S3 buckets once and report each public bucket under its own region.
- **Plugin integrity** — SHA-256 manifest at `providers/aws/services/plugins.sha256` (every `.py` file, package `__init__.py` included) verified at load time; with `strict_plugins: true` a missing or unreadable manifest refuses every plugin. The manifest is unsigned and stored next to the plugins, so it detects stray or edited files; directory permissions remain the control against someone with write access
- **Plugins from disk only** — the loader hashes each plugin file and runs the bytes it hashed, so kosty imported from a zip (zipapp, pex) does not read its checks from the archive: it says so ("kosty cannot load its checks ...: install kosty as a directory", exit 1) instead of a clean scan of no check; an unreadable plugin file is refused like a modified one, and a scan (or a service) with no check loaded exits 1, never "No issues found"
- **Report integrity** — every JSON/CSV report written to a filesystem path (current directory, local or network `--save-to`, `--profiles` output) gets a `.sha256` sidecar through `reporter._write_with_hash`; S3 uploads do not. A sidecar next to the report detects corruption; it shows tampering only when the digest is also kept through a separate channel.
- **All legacy code removed** — no `kosty/core/services/` (old monolithic classes), no adapter, no bridge
