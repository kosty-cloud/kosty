# Kosty test suite

## Offline guarantee

Every test in this directory is **fully offline**. No test performs an STS call,
a live boto3/AWS API call, or any network I/O. The suite is designed to run with
no AWS credentials, no `~/.aws` profile, and no connectivity.

This is a hard rule, not a convention: Kosty scans production accounts read-only,
and its tests must never depend on (or accidentally reach) a real account.

## How responses are exercised without AWS: botocore Stubber

Where a test needs to drive a real check function through real boto3 response
parsing, it uses [`botocore.stub.Stubber`](https://botocore.amazonaws.com/v1/documentation/api/latest/reference/stubber.html).
Stubber queues canned responses (or client errors) on a real boto3 client and
validates every queued payload against the service's own API model, so a stubbed
response that does not match the real API shape fails the test.

`Stubber` ships inside **botocore**, which is already a dependency of boto3, so
it adds no new dependency.

## What is covered

Mechanisms (the engine, loader, config, reporter, storage plumbing):

- **Plugin loader trust boundary** — `test_loader.py` (manifest/SHA-256 integrity,
  strict vs. lenient loading, loader errors).
- **Engine error isolation and the global/regional split** — `test_engine_run_service.py`
  (a failing check is recorded in `ScanResult.errors` rather than swallowed,
  global checks run once across regions, `run` vs. `run_service` parity, check_id /
  finding_type / deep filtering, loader-error surfacing).
- **Registry** — `test_registry.py` (duplicate `check_id` handling).
- **Exclusions** — `test_config_exclusions.py` and `test_config_honoring.py`
  (ARN fnmatch, tag Key/key casings, account/region/service), plus
  `test_tag_utils.py` for tag normalisation.
- **Reporter and storage** — `test_reporter.py` and `test_cli_run_checks.py`
  (CSV injection sanitisation, the `.sha256` sidecar, save-to confinement to the
  working directory, and `s3://` routing at the StorageManager boundary).
- **Permission-error convention** — `test_error_utils.py` and
  `test_session_utils.py`.
- **Timeout seam** — `test_boto_session.py` (the `TimeoutClientSession` proxy
  injects the configured botocore `Config`, preserves a caller-supplied
  `config=`, is idempotent, and delegates non-client attributes).

Representative check samples (one per pattern), in `test_checks_stubber.py`:

- **Cost** — an orphaned EBS volume yields a `Finding` with positive
  `monthly_savings`.
- **Security** — a security group with SSH open to `0.0.0.0/0` yields a security
  `Finding`.
- **Permission denied** — a Bedrock `AccessDeniedException` is recorded by
  `handle_check_error` (the check continues) and lands in `ScanResult.errors`
  (not swallowed).

Regression tests added in 3.8.0 (every fixed bug has a test that fails on 3.7.0):

- `test_regress_cli_resolution.py` — CLI / group / kosty.yaml precedence, `--region`,
  exit on invalid config, scoped `--days` / `--cpu-threshold`.
- `test_regress_exclusions_multiprofile.py` — `exclude.services`, multi-profile isolation,
  `--save-to` with `--profiles`, report filename collisions.
- `test_regress_sg_rules.py`, `test_regress_iam.py`, `test_regress_s3_waf_acm_ssm.py` —
  security false negatives.
- `test_regress_false_positives.py` — false positives, scopes and savings figures.
- `test_regress_pagination.py` — every page of list/describe calls is read.
- `test_regress_engine_robustness.py` — loader, storage timeouts, sidecars, exit codes,
  partitions.
- `test_docs_cli_consistency.py` — every documented `kosty ...` command exists; generated
  doc sections are up to date.
- `test_packaging.py` — wheel / Docker image contents, `python -m kosty`.
- `test_regress_lot8.py`, `test_regress_lot9.py`, `test_regress_lot10_*.py` — findings of
  the second audit: account-id cache, fail-fast credentials, exit codes, report saving, public
  exposure isolation, remaining false positives / negatives, figures, CLI / config edge cases,
  Windows / GovCloud.
- `test_regress_lot12_performance.py` — 3.9.0 call reductions: GetMetricData batches, shared
  IAM snapshot, bucket region cache, listing filters, one pool for all regions, retries,
  `max_accounts`.
- `test_regress_lot13_review.py` — review of the 3.9.0 changes: a failed batch (security
  groups, instances, metrics) neither drops nor invents findings, RDS public snapshots,
  Ctrl-C, no region left, the AWS profile's `retry_mode`, `--max-accounts` wiring.
- `test_perf_budget.py` — API call budget of a full audit on a fixed synthetic inventory.
- `test_regress_lot14_high.py` … `test_regress_lot17_core.py` — third audit (3.10.0): a denied
  resource keeps the check's findings, policy conditions / NotPrincipal, AWS-managed policies,
  Ctrl-C (real SIGINT on a subprocess through `_sigint_scan.py`), `__init__.py` integrity,
  security / cost checks, kosty.yaml validation, regional STS, refreshing AssumeRole sessions,
  `--profiles` options, reports, dashboard (node, skipped without it).
- `test_regress_lot19_*.py` … `test_regress_lot75_*.py` — the fix lots of 3.10.1 → 3.13.1
  (a lot's tests may live in a neighbouring lot's file); each test's docstring names the bug
  it pins, and docs/RELEASE_NOTES.md describes the lot.
- `tests/checks/test_critical_high_more.py` — CRITICAL / HIGH branches no other test reached
  (s3-006/007/013, s3-003, guardduty-001, cloudtrail-001, rds-002/012, apigateway-010) and the
  organization account listing.

Regression tests added in 3.7.0, one file per fix:

- `test_privilege_escalation_deep.py` — `aws-iam-018` runs without `--deep`; `--deep` confirms or
  drops paths; `kosty audit --deep` and `kosty iam audit|security-audit --deep` reach the engine;
  `aws-bedrock-011`/`012` stay deep-only.
- `test_storage_s3_save.py` — end-to-end `s3://` save through `_persist_report` and
  `save_json_report` (S3 client mocked, `save_file` not mocked).
- `test_stopped_instance_savings.py` — `aws-ec2-001` savings are the attached EBS cost.
- `test_wildcard_principal.py` — `"*"`, `{"AWS": "*"}`, `{"AWS": ["*"]}`; `Deny` ignored.
- `test_cross_account_external_id.py` — ARN and bare account-ID principals in `aws-iam-012`.
- `test_shadow_ai_scope.py` — `aws-bedrock-004` reports each role once across regions.
- `test_public_exposure_s3_once.py` — one finding per public bucket across regions.
- `test_sagemaker_pagination.py` — `list_endpoints` pages are all processed.
- `test_sagemaker_instance_types.py` — instance types from `describe_endpoint_config`; no "GPU"
  or price in the idle text for CPU instances.
- `test_organization_per_service.py` — `--organization` on per-service and `kosty ai` commands.
- `test_bedrock_enforced_guardrails.py` — the three `aws-bedrock-003` states.
- `test_contained_check_errors.py` — contained errors are recorded in `ScanResult.errors`.
- `test_iam_policy_doc.py` — the documented IAM policy covers every API the checks call
  (via `scripts/check_iam_policy.py`) and grants no `s3:GetObject`.
- `test_report_sidecars.py` — sidecars for `--save-to` local paths and `--profiles` reports.
- `test_loader_strict_manifest.py` — strict mode refuses all plugins without a readable manifest.

## What is NOT covered

- **Not every branch of every check.** All 151 checks run in the contract test
  (`tests/contract.py`, synthetic inventory), and every CRITICAL / HIGH branch has a
  positive and a negative case; lower-severity branches are covered by sample.
- **No live AWS.** Nothing here contacts a real account, region, or endpoint.
- **The dashboard is only partly covered.** `dashboard/index.html` is a single-file
  React page; its data helpers (between the `kosty:data-begin` / `kosty:data-end`
  markers) are run with node by the suite, the rendering is checked in a browser.

## How to run

From the repository root:

```bash
pip install -e '.[dev]'     # installs kosty + pytest + pyflakes
pytest                      # full suite
pytest tests/<file> -q      # a single file, e.g. pytest tests/test_boto_session.py -q
pytest -k regress -q        # only the regression tests (tests/test_regress_*.py)
```

No credentials or network access are required. CI (`.github/workflows/tests.yml`)
runs the same suite on Python 3.10 → 3.14 for pull requests and for pushes to
`main`, `release/**` and `fix/**`, plus a job at the minimum declared dependency
versions, and fails if `plugins.sha256` is out of date. The suite neutralises the
developer's AWS environment: profiles, config and credentials files, exported keys and
role / web-identity / container credentials, endpoint overrides; instance metadata is
disabled.

## Writing a check test with `tests/aws_stubs.py`

`StubbedAWS` builds real boto3 clients wrapped in `botocore.stub.Stubber` behind
one fake session, stubs STS `get_caller_identity` for you, and asserts on exit
that every queued response was consumed:

```python
from tests.aws_stubs import StubbedAWS
from kosty.providers.aws.services.sg.check_security_groups import check_ssh_rdp_open

def test_ssh_open_via_ipv6_is_flagged():
    aws = StubbedAWS()
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [{
        'GroupId': 'sg-1', 'GroupName': 'web', 'Description': 'd',
        'IpPermissions': [{'IpProtocol': 'tcp', 'FromPort': 22, 'ToPort': 22,
                           'Ipv6Ranges': [{'CidrIpv6': '::/0'}]}],
    }]})
    with aws:
        findings = check_ssh_rdp_open(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ['sg-1']
```

Because Stubber validates against the real API model, a check that calls an
operation without a required parameter, or a test payload using a wrong key,
fails the test. Pass `expected_params` to `add_response` to pin the exact
request (e.g. that a paginated call sends the `NextToken` of page 1).

`aws.stub_regional(service, region)` serves a client only for one `region_name`
(e.g. `wafv2` in `us-east-1` for CloudFront scope).

## Contract test: every check against the AWS API model (`tests/contract.py`)

`test_contract_all_checks.py` runs **every registered check** (new ones too,
automatically) against real boto3 clients whose responses are generated from
the botocore output shapes:

- botocore validates every request against the service model, so a missing
  required parameter or an unknown operation fails the test;
- responses follow the real output shapes, so reading a key the API never
  returns, or parsing a value with the wrong type, fails the test;
- two modes: `empty` (all lists empty) and `one` (one generated element per
  list, so per-resource logic and finding construction run).

`FakeAWS` options used by the performance and robustness tests:

- `mode='many', n=N` — top-level inventories get N distinct elements;
- `credentials=True` — the session has credentials, so the per-account caches
  (account id, IAM snapshot, bucket regions) work as in a real scan;
- `metric_status` / `metric_values` — the answer of every GetMetricData query
  (by default `Complete` with `[1.0]`, or `[]` in `empty` mode); `calls` lists
  every (service, operation) made.

It takes about a second for all 151 checks. It would have caught the 3.7.0
SSM bug (`describe_instance_patch_states` without `InstanceIds`). Behaviour
(is the finding right?) is tested separately: `tests/checks/` holds positive /
negative cases for the CRITICAL and HIGH checks.

## Coverage

```bash
pytest --cov=kosty --cov-report=term-missing
```

CI fails below the floor set in `.github/workflows/tests.yml`
(`--cov-fail-under`); raise it when coverage improves, never lower it.

## Regression tests (`tests/test_regress_*.py`)

Every bug fix ships with a regression test, written **before** the fix and
confirmed to fail on the unfixed code. Each test docstring states the bug and
the expected behaviour (`Bug: … / Expected: …`), so a failure explains itself.

## The offline rule for new tests

Every new test **must stay offline**. In practice:

- Construct `Finding` / `ScanResult` objects directly, or drive a check through
  `botocore.stub.Stubber`.
- Build a `ConfigManager` from a `kosty.yaml` written under `tmp_path`.
- Use a `MagicMock` where a boto3 `Session` is expected, and have its `.client`
  return a stubbed client when a real response shape is needed.
- **Never** reach for STS, a live boto3 call, or the network, and **never** add a
  new runtime dependency.
