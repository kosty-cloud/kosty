"""API call budget of a full audit on a fixed synthetic inventory.

Every check runs in one session (like ``kosty audit``) against the contract
harness: each top-level listing returns 5 resources, every other answer is
generated from the botocore model. The numbers are a ceiling, not a target:
a change that brings back per-resource calls (one CloudWatch call per
instance, IAM walked user by user, one attribute call per snapshot ...)
breaks this test before it slows real scans down.

Reference (5 resources, 1 region): 2 416 calls in 3.9.0's predecessor,
~730 after lot 12.
"""

import collections

import pytest

from tests.contract import FakeAWS, no_sleep

CALL_BUDGET = 850

# Operations that must not grow with the inventory any more.
AT_MOST = {
    ('iam', 'GetAccountAuthorizationDetails'): 1,   # shared IAM snapshot
    ('sts', 'GetCallerIdentity'): 1,                # account id cached per credentials
    ('cloudwatch', 'GetMetricStatistics'): 5,       # only bedrock TPM quotas (one per model)
    ('cloudwatch', 'GetMetricData'): 15,            # one batch per check and region
    ('s3', 'GetBucketLocation'): 5,                 # at most once per bucket
    ('ec2', 'DescribeSnapshotAttribute'): 0,        # RestorableByUserIds=['all']
    ('rds', 'DescribeDBSnapshotAttributes'): 5,     # public exposure lists public snapshots directly
    ('apigateway', 'GetMethod'): 0,                 # get_resources(embed=['methods'])
    ('iam', 'GetPolicyVersion'): 0,                 # documents come with the snapshot
    ('iam', 'GetUserPolicy'): 0,
    ('ec2', 'DescribeSecurityGroups'): 20,          # batched by group ids
}


@pytest.fixture(scope="module")
def full_audit():
    from kosty.core.engine import ScanEngine
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    from pathlib import Path
    services = Path(__file__).resolve().parents[1] / 'kosty' / 'providers' / 'aws' / 'services'
    if len(registry.get_checks_by_provider('aws')) < 151:  # another test cleared the registry
        PluginLoader().load_directory(str(services))
    assert len(registry.get_checks_by_provider('aws')) == 151
    with no_sleep(), FakeAWS('many', n=5, credentials=True) as aws:
        result = ScanEngine(max_workers=8).run(aws.session, ['us-east-1'], deep=True)
    return aws.calls, result


def test_full_audit_stays_within_call_budget(full_audit):
    calls, result = full_audit
    assert result.errors == []
    assert len(calls) <= CALL_BUDGET, (
        f"{len(calls)} API calls (budget {CALL_BUDGET}); top operations: "
        f"{collections.Counter(calls).most_common(10)}")


@pytest.mark.parametrize("operation,limit", sorted(AT_MOST.items()), ids=lambda v: '.'.join(v) if isinstance(v, tuple) else str(v))
def test_per_resource_calls_do_not_come_back(full_audit, operation, limit):
    calls, _ = full_audit
    assert collections.Counter(calls)[operation] <= limit
