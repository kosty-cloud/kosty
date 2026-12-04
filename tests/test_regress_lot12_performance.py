"""Lot 12 — performance: the same findings with far fewer API calls.

Each test pins one optimisation so it cannot silently come back:
per-resource calls turned into batched / shared ones, the scheduling of
(check, region) pairs, retries, and the concurrency of organization scans.
"""

import asyncio
import threading
import time
from unittest.mock import MagicMock

import pytest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_ec2_network, stub_metric_data


def _with_credentials(aws: StubbedAWS, key: str = "AKIATESTLOT12") -> StubbedAWS:
    """Per-account caches are keyed on the credentials: give the session some."""
    aws.session.get_credentials.return_value = Credentials(key, "secret")
    return aws


# --------------------------------------------------------------------------
# CloudWatch: GetMetricData by batches of 500
# --------------------------------------------------------------------------

def test_metric_values_batches_500_queries_per_call():
    """Bug: one GetMetricStatistics per resource (1 200 instances = 1 200 calls).
    Expected: 500 queries per GetMetricData call, values mapped back by key."""
    from kosty.providers.aws.cloudwatch_utils import metric_values
    cw = MagicMock()
    cw.can_paginate.return_value = False
    sizes = []

    def answer(MetricDataQueries, **kwargs):
        sizes.append(len(MetricDataQueries))
        return {'MetricDataResults': [{'Id': q['Id'], 'Values': [float(q['Id'][1:])]}
                                      for q in MetricDataQueries] + [{'Id': 'unknown', 'Values': [9.0]}]}

    cw.get_metric_data.side_effect = answer
    queries = [(f"i-{n}", 'AWS/EC2', 'CPUUtilization', [{'Name': 'InstanceId', 'Value': f"i-{n}"}])
               for n in range(1200)]
    values = metric_values(cw, queries, 'start', 'end', 3600, 'Average')
    assert sizes == [500, 500, 200]
    assert values['i-0'] == [0.0] and values['i-1199'] == [1199.0] and len(values) == 1200


def test_metric_values_merges_paginated_results():
    """GetMetricData pages by NextToken: values of the same query are merged."""
    from kosty.providers.aws.cloudwatch_utils import metric_values
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    from botocore.stub import ANY
    cw.add_response("get_metric_data", {"MetricDataResults": [{"Id": "q0", "Values": [1.0]}], "NextToken": "t"},
                    {"MetricDataQueries": ANY, "StartTime": ANY, "EndTime": ANY})
    cw.add_response("get_metric_data", {"MetricDataResults": [{"Id": "q0", "Values": [2.0]}]},
                    {"MetricDataQueries": ANY, "StartTime": ANY, "EndTime": ANY, "NextToken": "t"})
    from datetime import datetime, timedelta, timezone
    now = datetime.now(timezone.utc)
    with aws:   # a real window: start == end is now "unknown" without any call (lot 26)
        values = metric_values(aws.client("cloudwatch"), [("vol-1", "AWS/EBS", "VolumeReadOps", [])],
                               now - timedelta(hours=1), now, 3600, "Sum")
    assert values == {"vol-1": [1.0, 2.0]}


def test_metric_values_falls_back_when_get_metric_data_is_denied():
    """Expected: a role still on the 3.8 documented policy (GetMetricStatistics
    only) keeps working: AccessDenied on GetMetricData falls back to one
    GetMetricStatistics per query, with the same values."""
    from kosty.providers.aws.cloudwatch_utils import metric_values
    cw = MagicMock()
    cw.can_paginate.return_value = False
    cw.get_metric_data.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "GetMetricData")
    cw.get_metric_statistics.side_effect = lambda **kw: {"Datapoints": [
        {"Sum": 3.0 if kw["Dimensions"][0]["Value"] == "a" else 0.0}]}
    values = metric_values(cw, [(k, "AWS/NATGateway", "BytesOutToDestination", [{"Name": "NatGatewayId", "Value": k}])
                                for k in ("a", "b")], "start", "end", 86400, "Sum")
    assert values == {"a": [3.0], "b": [0.0]}
    assert cw.get_metric_statistics.call_count == 2


def test_metric_values_throttled_batch_is_retried_per_query():
    """A throttled batch (after botocore's retries) is not lost: the queries
    are retried one by one (lot 13) and the batch error stays visible."""
    from kosty.providers.aws.cloudwatch_utils import metric_values
    from kosty.providers.aws.error_utils import collect_contained_errors
    cw = MagicMock()
    cw.can_paginate.return_value = False
    cw.get_metric_data.side_effect = ClientError({"Error": {"Code": "Throttling", "Message": "slow"}}, "GetMetricData")
    cw.get_metric_statistics.return_value = {"Datapoints": [{"Average": 3.0}]}
    with collect_contained_errors("aws-ec2-002", "us-east-1") as errors:
        values = metric_values(cw, [("a", "AWS/EC2", "CPUUtilization", [])], "start", "end", 3600, "Average")
    assert values == {"a": [3.0]}
    assert any("Throttling" in m for m in errors.messages)


def test_ec2_idle_reads_every_instance_in_one_metric_call():
    """Bug: ec2-002 made one CloudWatch call per running instance.
    Expected: one GetMetricData for the region; only the idle instance is flagged.
    Lot 135: plus one GetMetricData for the network I/O of the low-CPU instances only."""
    from kosty.providers.aws.services.ec2.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": f"i-{n}", "InstanceType": "t3.micro"} for n in (1, 2, 3)]}]},
        {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    stub_metric_data(aws.stub("cloudwatch"),
                     [("AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": f"i-{n}"}]) for n in (1, 2, 3)],
                     [[1.0, 2.0], [60.0], []], 3600, "Average")
    stub_ec2_network(aws.stub("cloudwatch"), ["i-1"])
    with aws:
        findings = check_idle_instances(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["i-1"]


# --------------------------------------------------------------------------
# IAM: one GetAccountAuthorizationDetails shared by the IAM checks
# --------------------------------------------------------------------------

# URL-encoded JSON, as IAM returns it
_ADMIN_DOC = "%7B%22Version%22%3A%222012-10-17%22%2C%22Statement%22%3A%5B%7B%22Effect%22%3A%22Allow%22%2C%22Action%22%3A%22%2A%22%2C%22Resource%22%3A%22%2A%22%7D%5D%7D"


def _gaad_page():
    return {
        "UserDetailList": [{"UserName": "bob", "UserId": "AIDABOB0000000000001", "Path": "/",
                            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "CreateDate": "2020-01-01T00:00:00Z",
                            "UserPolicyList": [{"PolicyName": "inline-admin", "PolicyDocument": _ADMIN_DOC}],
                            "GroupList": [], "AttachedManagedPolicies": []}],
        "GroupDetailList": [], "RoleDetailList": [], "Policies": [], "IsTruncated": False,
    }


def test_iam_checks_share_one_authorization_snapshot():
    """Bug: iam-009 and iam-013 each walked every user and fetched every inline
    policy (ListUsers, ListUserPolicies, GetUserPolicy ... per check).
    Expected: one GetAccountAuthorizationDetails for both checks, same findings."""
    from kosty.providers.aws.services.iam.check_inline_policies import check_inline_policies
    from kosty.providers.aws.services.iam.check_wildcard_policies import check_wildcard_policies
    aws = _with_credentials(StubbedAWS())
    aws.stub("iam").add_response("get_account_authorization_details", _gaad_page(),
                                 {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    with aws:
        inline = check_inline_policies(session=aws.session, region=aws.region)
        wildcard = check_wildcard_policies(session=aws.session, region=aws.region)
    # a second GetAccountAuthorizationDetails (or any per-user call) would
    # have hit the Stubber with no queued answer and produced no finding
    assert [f.resource_id for f in inline] == ["bob"]
    assert any("bob" in f.resource_id or "inline-admin" in f.resource_id for f in wildcard)


def test_iam_falls_back_to_per_resource_calls_when_snapshot_is_denied():
    """Expected: without iam:GetAccountAuthorizationDetails the checks still
    work through the per-resource calls, and the denial is not an error."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.iam.check_inline_policies import check_inline_policies
    aws = _with_credentials(StubbedAWS())
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied", "denied", 403)
    iam.add_response("list_users", {"Users": [{"UserName": "bob", "UserId": "AIDABOB0000000000001", "Path": "/",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob",
                                               "CreateDate": "2020-01-01T00:00:00Z"}]})
    iam.add_response("list_user_policies", {"PolicyNames": ["inline-admin"]}, {"UserName": "bob"})
    iam.add_response("list_groups", {"Groups": []})
    iam.add_response("list_roles", {"Roles": []})
    with aws, collect_contained_errors("aws-iam-013", "us-east-1") as errors:
        findings = check_inline_policies(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["bob"]
    assert errors.messages == []


# --------------------------------------------------------------------------
# S3: bucket region looked up once
# --------------------------------------------------------------------------

def test_bucket_region_from_list_buckets_needs_no_call():
    """Expected: ListBuckets' BucketRegion answers without GetBucketLocation."""
    from kosty.providers.aws.services.s3._regions import bucket_location
    s3 = MagicMock()
    assert bucket_location(MagicMock(), s3, {"Name": "b", "BucketRegion": "eu-west-3"}) == \
        {"LocationConstraint": "eu-west-3"}
    assert bucket_location(MagicMock(), s3, {"Name": "b", "BucketRegion": "us-east-1"}) == \
        {"LocationConstraint": None}
    s3.get_bucket_location.assert_not_called()


def test_bucket_region_is_cached_per_account():
    """Bug: 12 S3 checks asked GetBucketLocation for the same bucket.
    Expected: one call per bucket per account; another account asks again."""
    from kosty.providers.aws.services.s3._regions import bucket_location
    s3 = MagicMock()
    s3.get_bucket_location.return_value = {"LocationConstraint": "eu-west-1"}
    first = MagicMock(); first.get_credentials.return_value = Credentials("AKIAONE", "s")
    other = MagicMock(); other.get_credentials.return_value = Credentials("AKIATWO", "s")
    for _ in range(12):
        assert bucket_location(first, s3, {"Name": "b"}) == {"LocationConstraint": "eu-west-1"}
    assert s3.get_bucket_location.call_count == 1
    bucket_location(other, s3, {"Name": "b"})
    assert s3.get_bucket_location.call_count == 2


# --------------------------------------------------------------------------
# Listing filters instead of one attribute call per resource
# --------------------------------------------------------------------------

def test_ec2_unencrypted_volumes_read_in_one_call():
    """Bug: ec2-011 called DescribeVolumes once per attached volume.
    Expected: one listing of the unencrypted in-use volumes (a filter, not a
    list of ids: a volume deleted meanwhile cannot fail the whole call)."""
    from kosty.providers.aws.services.ec2.check_security import check_unencrypted_ebs
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-a"}}, {"Ebs": {"VolumeId": "vol-b"}}]},
        {"InstanceId": "i-2", "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-c"}}]}]}]})
    ec2.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-c", "Encrypted": False}]},
                     {"Filters": [{"Name": "encrypted", "Values": ["false"]},
                                  {"Name": "status", "Values": ["in-use"]}]})
    with aws:
        findings = check_unencrypted_ebs(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["i-2"]


def test_security_group_batch_survives_a_deleted_group():
    """Expected: if one group of a batch no longer exists (InvalidGroup.NotFound
    fails the whole DescribeSecurityGroups), the others are still described."""
    from kosty.providers.aws.sg_utils import security_groups_by_id
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_client_error("describe_security_groups", "InvalidGroup.NotFound", "sg-gone not found", 400,
                         expected_params={"GroupIds": ["sg-gone", "sg-ok"]})
    ec2.add_client_error("describe_security_groups", "InvalidGroup.NotFound", "sg-gone not found", 400,
                         expected_params={"GroupIds": ["sg-gone"]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-ok", "GroupName": "ok"}]},
                     {"GroupIds": ["sg-ok"]})
    with aws:
        groups = security_groups_by_id(aws.client("ec2"), ["sg-ok", "sg-gone"])
    assert list(groups) == ["sg-ok"]


def test_public_exposure_lists_public_ebs_snapshots_directly():
    """Bug: public exposure called DescribeSnapshotAttribute per EBS snapshot.
    Expected: RestorableByUserIds=['all'] lists the account's public ones.
    (RDS keeps one attribute call per manual snapshot: see lot 13.)"""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_snapshots", {"Snapshots": [
        {"SnapshotId": "snap-pub", "VolumeSize": 8}]},
        {"OwnerIds": [ACCOUNT_ID], "RestorableByUserIds": ["all"]})
    # no snapshot Block Public Access in the region: the snapshot stays public
    aws.stub("ec2").add_response("get_snapshot_block_public_access_state", {"State": "unblocked"})
    with aws:
        ebs = PublicExposureService()._check_ebs_snapshots_public(aws.session, aws.region)
    assert [r['ResourceId'] for r in ebs] == ["snap-pub"]


# --------------------------------------------------------------------------
# Engine: one pool for every (check, region) pair
# --------------------------------------------------------------------------

def test_checks_of_different_regions_run_concurrently(clean_registry):
    """Bug: regions ran one after the other (one pool per region), so a slow
    check in the first region delayed every other region.
    Expected: the same check runs in two regions at the same time."""
    from kosty.core.engine import ScanEngine
    from kosty.core.models import FindingType
    from kosty.core.registry import register_check
    barrier = threading.Barrier(2, timeout=3)

    @register_check(check_id="lot12-barrier", service="Test", provider="aws",
                    finding_type=FindingType.COST, description="waits for the other region")
    def waits_for_other_region(session, region, **kwargs):
        barrier.wait()  # BrokenBarrierError if the other region is not running
        return []

    started = time.monotonic()
    result = ScanEngine(max_workers=4).run(session=MagicMock(), regions=["eu-west-1", "eu-west-3"])
    assert result.errors == []
    assert time.monotonic() - started < 3


def test_global_checks_are_queued_first(clean_registry):
    """Expected: global checks (the longest ones: IAM, S3) start before the
    regional ones instead of ending up last on the critical path."""
    from kosty.core.engine import ScanEngine
    from kosty.core.models import FindingType
    from kosty.core.registry import register_check
    order = []

    @register_check(check_id="lot12-regional", service="Test", provider="aws",
                    finding_type=FindingType.COST, description="regional")
    def regional(session, region, **kwargs):
        order.append("regional")
        return []

    @register_check(check_id="lot12-global", service="Test", provider="aws",
                    finding_type=FindingType.COST, description="global", region_scope="global")
    def global_check(session, region, **kwargs):
        order.append("global")
        return []

    ScanEngine(max_workers=1).run(session=MagicMock(), regions=["eu-west-1", "eu-west-3"])
    assert order[0] == "global" and order.count("regional") == 2


# --------------------------------------------------------------------------
# Retries
# --------------------------------------------------------------------------

def test_retries_use_standard_mode_and_count_the_first_attempt(monkeypatch):
    """Bug: retries ran in botocore's 'legacy' mode (fewer throttling codes
    retried, no retry quota).
    Expected: 'standard' mode, max_retries retries after the first attempt."""
    from kosty.core.config import build_boto_config
    monkeypatch.delenv("AWS_RETRY_MODE", raising=False)
    assert build_boto_config().retries == {"total_max_attempts": 4, "mode": "standard"}
    monkeypatch.setenv("AWS_RETRY_MODE", "adaptive")
    assert build_boto_config().retries["mode"] == "adaptive"


# --------------------------------------------------------------------------
# Organization scans: bounded concurrency
# --------------------------------------------------------------------------

def _org_scanner(max_workers=10, **kwargs):
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], max_workers, session=MagicMock(), **kwargs)
    return scanner


def test_org_scan_bounds_accounts_scanned_at_once(monkeypatch, clean_registry):
    """Bug: up to max_workers accounts at once, each with max_workers threads
    (10 x 10 = 100 threads hammering the API), on the shared default executor.
    Expected: at most max_accounts accounts at the same time."""
    from kosty.core.engine import ScanResult
    scanner = _org_scanner(max_workers=10, max_accounts=2)
    running, peak, lock = [0], [0], threading.Lock()

    def run(**kwargs):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        with lock:
            running[0] -= 1
        return ScanResult()

    async def accounts(session):
        return [f"{n:012d}" for n in range(8)]

    async def session_for(session, account_id, caller):
        return MagicMock()

    async def caller(session):
        return "000000000099"

    monkeypatch.setattr(scanner._engine, "run", run)
    monkeypatch.setattr(scanner, "_list_org_accounts", accounts)
    monkeypatch.setattr(scanner, "_session_for", session_for)
    monkeypatch.setattr(scanner, "_caller_account", caller)
    asyncio.run(scanner._run_organization_scan([]))
    assert peak[0] == 2


def test_max_accounts_default_and_config(tmp_path):
    """Expected: a conservative default (at most 4 accounts at once), the
    kosty.yaml key max_accounts, and validation of its value."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    assert _org_scanner(max_workers=10).max_accounts == 4
    assert _org_scanner(max_workers=2).max_accounts == 2
    path = tmp_path / "kosty.yaml"
    path.write_text("default:\n  max_accounts: 7\n")
    assert _org_scanner(config_manager=ConfigManager(str(path))).max_accounts == 7
    path.write_text("default:\n  max_accounts: 0\n")
    with pytest.raises(ConfigValidationError):
        ConfigManager(str(path))


def test_audit_accepts_max_accounts():
    from click.testing import CliRunner
    from kosty.cli import cli
    result = CliRunner().invoke(cli, ["audit", "--help"])
    assert "--max-accounts" in result.output
