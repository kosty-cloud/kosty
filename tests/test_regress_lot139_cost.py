"""Regression tests for lot 139 (3.13.1, 34th audit): ec2-003 / rds-002 / ec2-013
on burstable instances (T2, T3, T3a, T4g, db.t2 / db.t3 / db.t4g).

A burstable instance under 20% CPU was told to downsize although the smaller
size's CPU baseline is below its load: a t3.large (2 vCPU) at 15% would run a
t3.medium (2 vCPU, baseline 20%) fine, but a t3.small (2 vCPU) at 15% runs a
t3.micro (baseline 10%) above its baseline: Unlimited mode (the default of T3 /
T4g, always on RDS) bills the surplus credits (EC2 $0.05 / vCPU-hour for T2 / T3,
$0.04 for T4g; RDS $0.075), Standard mode throttles to the baseline. No downsize
when avg CPU x vCPUs / vCPUs of the target > baseline % of the target.

Baselines and vCPUs: EC2 User Guide, "Key concepts for burstable performance
instances", credit table
(https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/burstable-credits-baseline-concepts.html);
RDS classes: "Hardware specifications for DB instance classes"
(https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/Concepts.DBInstanceClass.Summary.html).
Offline: botocore Stubber (StubbedAWS).
"""

from datetime import datetime, timedelta, timezone

import sys
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)

# AWS credit table: size -> (vCPUs, baseline % per vCPU); t2.2xlarge earns 81.6
# credits an hour over 8 vCPUs: 17%.
T3 = {'nano': (2, 5), 'micro': (2, 10), 'small': (2, 20), 'medium': (2, 20),
      'large': (2, 30), 'xlarge': (4, 40), '2xlarge': (8, 40)}
T2 = {'nano': (1, 5), 'micro': (1, 10), 'small': (1, 20), 'medium': (2, 20),
      'large': (2, 30), 'xlarge': (4, 22.5), '2xlarge': (8, 17)}
SMALL_ONLY = ('nano', 'micro', 'small', 'medium')   # t8i / t9g
DOC = {'t2': T2, 't3': T3, 't3a': T3, 't4g': T3,
       't8i': {s: T3[s] for s in SMALL_ONLY}, 't9g': {s: T3[s] for s in SMALL_ONLY}}
ORDER = ('nano', 'micro', 'small', 'medium', 'large', 'xlarge', '2xlarge')


def _pairs():
    """(family, size, next smaller size) for every documented burstable size but the smallest."""
    for family, table in DOC.items():
        sizes = [s for s in ORDER if s in table]
        for smaller, size in zip(sizes, sizes[1:]):
            yield family, size, smaller


PAIRS = list(_pairs())


def _limit(family, size, smaller):
    """Highest average CPU of *size* that *smaller* still runs at or under its baseline."""
    vcpus = DOC[family][size][0]
    target_vcpus, baseline = DOC[family][smaller]
    return baseline * target_vcpus / vcpus


# --------------------------------------------------------------------------
# 1. The rule, size by size (the documented table)
# --------------------------------------------------------------------------

@pytest.mark.parametrize('prefix', ['', 'db.'])
@pytest.mark.parametrize('family, size, smaller', PAIRS, ids=[f'{f}.{s}' for f, s, _ in PAIRS])
def test_downsize_only_within_the_smaller_size_baseline(family, size, smaller, prefix):
    """Bug: any burstable size under 20% CPU was "oversized", whatever the baseline
    of the size it was told to move to."""
    from kosty.providers.aws.services._pricing import fits_burst_baseline, next_smaller_size
    current = f'{prefix}{family}.{size}'
    target = next_smaller_size(current)
    assert target == f'{prefix}{family}.{smaller}'   # one size down, never two
    limit = _limit(family, size, smaller)
    assert fits_burst_baseline(current, target, limit) is True       # at the baseline: credits break even
    assert fits_burst_baseline(current, target, limit + 0.01) is False
    assert fits_burst_baseline(current, target, 0.0) is True


@pytest.mark.parametrize('current, target, avg', [
    ('m5.xlarge', 'm5.large', 19.9), ('db.r6g.2xlarge', 'db.r6g.xlarge', 19.9),
    ('c7g.medium', None, 50.0),
    ('t3.large', None, 50.0), ('t3.large', 't3.jumbo', 50.0), ('t3.jumbo', 't3.large', 50.0),
    ('t1.micro', None, 50.0), ('', '', 50.0), (None, None, 50.0),
])
def test_other_families_and_unknown_sizes_are_unchanged(current, target, avg):
    """Non-burstable families, an unknown size or no target: the rule does not apply."""
    from kosty.providers.aws.services._pricing import fits_burst_baseline
    assert fits_burst_baseline(current, target, avg) is True


def test_table_is_the_documented_one():
    """Every burstable family and size the credit table lists (a 2xlarge baseline is never
    a target, but must still say what AWS says)."""
    from kosty.providers.aws.services._pricing import _BURSTABLE
    assert {f: dict(t) for f, t in _BURSTABLE.items()} == DOC


# --------------------------------------------------------------------------
# 2. ec2-003 and ec2-013
# --------------------------------------------------------------------------

def _ec2(check, instance_type, cpu, **kwargs):
    from kosty.providers.aws.services.ec2 import check_oversized_instances, check_security
    func = {'oversized': check_oversized_instances.check_oversized_instances,
            'imdsv1': check_security.check_imdsv1_oversized}[check]
    inst = {'InstanceId': 'i-1', 'InstanceType': instance_type, 'LaunchTime': OLD,
            'State': {'Name': 'running', 'Code': 16}, 'MetadataOptions': {'HttpTokens': 'optional'}}
    aws = StubbedAWS()
    aws.stub('ec2').add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]},
                                 {'Filters': [{'Name': 'instance-state-name', 'Values': ['running']}]})
    stub_metric_data(aws.stub('cloudwatch'), [('AWS/EC2', 'CPUUtilization', [{'Name': 'InstanceId', 'Value': 'i-1'}])],
                     [[cpu] * 4], 3600, 'Average')
    with aws, collect_contained_errors('t', 'us-east-1') as errors:
        findings = func(session=aws.session, region=aws.region, **kwargs)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize('check', ['oversized', 'imdsv1'])
@pytest.mark.parametrize('instance_type, cpu', [
    ('t3.small', 15.0),     # -> t3.micro, baseline 10%
    ('t3.large', 25.0),     # threshold 30 below: -> t3.medium, baseline 20%
    ('t2.medium', 18.0),    # 2 vCPU -> t2.small, 1 vCPU at 20%: 36% of it
    ('t4g.xlarge', 15.5),   # 4 vCPU -> t4g.large, 2 vCPU at 30%: 31% of it
])
def test_burstable_above_the_smaller_baseline_is_not_oversized(check, instance_type, cpu):
    """Bug: a t3.small at 15% was told "downsize to t3.micro" (baseline 10%): the
    smaller instance runs on surplus credits ($0.05 / vCPU-hour) or is throttled."""
    assert _ec2(check, instance_type, cpu, cpu_threshold=30) == []


@pytest.mark.parametrize('check', ['oversized', 'imdsv1'])
@pytest.mark.parametrize('instance_type, cpu, target', [
    ('t3.small', 10.0, 't3.micro'),      # exactly the target's baseline
    ('t3.large', 15.0, 't3.medium'),
    ('t2.medium', 10.0, 't2.small'),
    ('t4g.xlarge', 15.0, 't4g.large'),   # 15% of 4 vCPU = 30% of 2
    ('m5.xlarge', 19.0, 'm5.large'),     # not burstable: unchanged
])
def test_low_enough_cpu_is_still_oversized(check, instance_type, cpu, target):
    [finding] = _ec2(check, instance_type, cpu, cpu_threshold=30)
    assert finding.resource_id == 'i-1'
    if check == 'oversized':
        assert finding.risk.startswith(f'Low CPU — downsize to {target}')
        assert finding.monthly_savings > 0


def test_threshold_above_20_on_a_2xlarge():
    """t3.2xlarge (8 vCPU) -> t3.xlarge (4 vCPU at 40%): 20% at most."""
    assert _ec2('oversized', 't3.2xlarge', 20.5, cpu_threshold=50) == []
    [finding] = _ec2('oversized', 't3.2xlarge', 20.0, cpu_threshold=50)
    assert 't3.xlarge' in finding.risk


# --------------------------------------------------------------------------
# 3. rds-002
# --------------------------------------------------------------------------

def _rds(instance_class, cpu, multi_az=False):
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    family = instance_class.rpartition('.')[0]
    db = {'DBInstanceIdentifier': 'app-db', 'DBInstanceClass': instance_class, 'Engine': 'mysql',
          'EngineVersion': '8.0.35', 'DBInstanceStatus': 'available', 'MultiAZ': multi_az,
          'InstanceCreateTime': OLD, 'DBInstanceArn': f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:app-db'}
    aws = StubbedAWS()
    rds = aws.stub('rds')
    rds.add_response('describe_db_instances', {'DBInstances': [db]}, {})
    smallest = 'large' if family == 'db.r6g' else 'micro'
    # (lot 185: the answer lists every class offered, the next smaller one included)
    from kosty.providers.aws.services._pricing import next_smaller_size
    offered = dict.fromkeys([f'{family}.{smallest}', next_smaller_size(instance_class), instance_class])
    rds.add_response('describe_orderable_db_instance_options', {'OrderableDBInstanceOptions': [
        {'DBInstanceClass': klass} for klass in offered]},
        {'Engine': 'mysql', 'EngineVersion': '8.0.35'})
    stub_metric_data(aws.stub('cloudwatch'), [('AWS/RDS', 'CPUUtilization',
                                               [{'Name': 'DBInstanceIdentifier', 'Value': 'app-db'}])],
                     [[cpu] * 4], 3600, 'Average')
    # no Blue/Green deployment (lot 163: read when a database would be downsized)
    module = sys.modules[check_oversized_instances.__module__]
    with aws, collect_contained_errors('t', 'us-east-1') as errors, \
            patch.object(module, 'blue_green_members', lambda rds: {}):
        findings = check_oversized_instances(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize('instance_class, cpu', [
    ('db.t3.small', 15.0),     # -> db.t3.micro, baseline 10%: surplus credits at $0.075 / vCPU-hour
    ('db.t4g.medium', 19.0),   # -> db.t4g.small, baseline 20%: fine
])
def test_rds_burstable_class_follows_the_smaller_baseline(instance_class, cpu):
    """Bug: a db.t3.small at 15% CPU was told "downsize to db.t3.micro" (baseline
    10%): RDS runs burstable classes in Unlimited mode, the surplus is billed."""
    findings = _rds(instance_class, cpu)
    assert [f.resource_id for f in findings] == ([] if instance_class == 'db.t3.small' else ['app-db'])


def test_rds_burstable_at_the_baseline_and_other_classes_unchanged():
    [small] = _rds('db.t3.small', 10.0, multi_az=True)
    assert small.risk.startswith('Low CPU — downsize to db.t3.micro (Multi-AZ: both instances)')
    assert _rds('db.t3.small', 10.01) == []
    [r6g] = _rds('db.r6g.2xlarge', 19.0)
    assert r6g.risk.startswith('Low CPU — downsize to db.r6g.xlarge')
