"""Regression tests (lot 13): problems found by the review of the 3.9.0 changes.

Lot 12 batched API calls; these tests pin the error handling the batching
lost (one failed batch must not drop or invent findings), the scheduling
edge cases (Ctrl-C, no region left) and the retry mode of the AWS profile.
"""

import threading
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from botocore.stub import ANY
from click.testing import CliRunner

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _collector(check_id="test"):
    from kosty.providers.aws.error_utils import collect_contained_errors
    return collect_contained_errors(check_id, "us-east-1")


# --------------------------------------------------------------------------
# Security groups: a failed batch must not drop the region's findings
# --------------------------------------------------------------------------

def _public_instance(groups):
    return {"InstanceId": "i-1", "PublicIpAddress": "1.2.3.4", "InstanceType": "t3.micro",
            "SecurityGroups": [{"GroupId": g, "GroupName": g} for g in groups]}


def test_sg_lookup_error_keeps_public_exposure_findings():
    """Bug: DescribeSecurityGroups failing (InternalError, throttling after
    retries) for the batch dropped every public instance of the region.
    Expected: the instance is still reported (without SG details) and the
    error is recorded, as before the batching."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [_public_instance(["sg-1"])]}]},
                     {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    ec2.add_client_error("describe_security_groups", "InternalError", "boom", 500)
    with aws, _collector() as errors:
        results = PublicExposureService()._check_ec2_public_ips(aws.session, aws.region)
    assert [r["ResourceId"] for r in results] == ["i-1"]
    assert any("InternalError" in m for m in errors.messages)


def test_sg_lookup_error_keeps_public_rds_findings():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [{
        "DBInstanceIdentifier": "db1", "PubliclyAccessible": True, "Engine": "mysql", "DBInstanceClass": "db.t3.micro",
        "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1", "Status": "active"}]}]})
    aws.stub("ec2").add_client_error("describe_security_groups", "InternalError", "boom", 500)
    with aws, _collector():
        results = PublicExposureService()._check_rds_public(aws.session, aws.region)
    assert [r["ResourceId"] for r in results] == ["db1"]


def test_sg_lookup_permission_error_still_raises():
    """AccessDenied keeps failing the section (exit code 4), as before."""
    from botocore.exceptions import ClientError
    from kosty.providers.aws.sg_utils import security_groups_contained
    aws = StubbedAWS()
    aws.stub("ec2").add_client_error("describe_security_groups", "UnauthorizedOperation", "no", 403)
    with aws, pytest.raises(ClientError):
        security_groups_contained(aws.client("ec2"), ["sg-1"])


def test_ec2_008_skips_instance_whose_groups_are_unknown():
    """Bug: when one of an instance's groups could not be described (deleted
    meanwhile), ec2-008 judged the instance on its other groups and could call
    a web server 'non-web'. Expected: unknown groups -> instance skipped, as
    the per-instance lookup did."""
    from kosty.providers.aws.services.ec2.check_public_non_web import check_public_non_web
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [_public_instance(["sg-ssh", "sg-web"])]}]})
    ec2.add_client_error("describe_security_groups", "InvalidGroup.NotFound", "sg-web gone", 400,
                         expected_params={"GroupIds": ["sg-ssh", "sg-web"]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-ssh", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]}]}]},
        {"GroupIds": ["sg-ssh"]})
    ec2.add_client_error("describe_security_groups", "InvalidGroup.NotFound", "sg-web gone", 400,
                         expected_params={"GroupIds": ["sg-web"]})
    with aws:
        assert check_public_non_web(session=aws.session, region=aws.region) == []


def test_eip_instance_batch_survives_a_terminated_instance():
    """Bug: one instance terminated between DescribeAddresses and the batched
    DescribeInstances (InvalidInstanceID.NotFound) failed the whole batch, so
    no address of the region was checked. Expected: the other ones still are."""
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_with_dangerous_sg
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_addresses", {"Addresses": [
        {"PublicIp": "1.1.1.1", "InstanceId": "i-gone"}, {"PublicIp": "2.2.2.2", "InstanceId": "i-ok"}]})
    ec2.add_client_error("describe_instances", "InvalidInstanceID.NotFound", "i-gone", 400,
                         expected_params={"InstanceIds": ["i-gone", "i-ok"]})
    ec2.add_client_error("describe_instances", "InvalidInstanceID.NotFound", "i-gone", 400,
                         expected_params={"InstanceIds": ["i-gone"]})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-ok", "SecurityGroups": [{"GroupId": "sg-1"}]}]}]}, {"InstanceIds": ["i-ok"]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]},
        {"GroupIds": ["sg-1"]})
    with aws:
        findings = check_eips_with_dangerous_sg(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["2.2.2.2"]


# --------------------------------------------------------------------------
# CloudWatch: a failed metric is unknown, not zero
# --------------------------------------------------------------------------

def _cw(answer):
    cw = MagicMock()
    cw.can_paginate.return_value = False
    cw.get_metric_data.side_effect = answer
    return cw


def test_metric_result_in_error_is_unknown_not_empty():
    """Bug: a GetMetricData result with StatusCode InternalError / Forbidden
    and no values read as 'no traffic'. Expected: the key is left out (unknown)
    and the error is recorded."""
    from kosty.providers.aws.cloudwatch_utils import metric_values
    cw = _cw(lambda **kw: {"MetricDataResults": [
        {"Id": "q0", "Values": [], "StatusCode": "InternalError"},
        {"Id": "q1", "Values": [], "StatusCode": "Complete"}]})
    queries = [(k, "AWS/Lambda", "Invocations", []) for k in ("broken", "idle")]
    with _collector() as errors:
        values = metric_values(cw, queries, "s", "e", 86400, "Sum")
    assert values == {"idle": []}
    assert any("InternalError" in m for m in errors.messages)


def test_failed_metric_batch_falls_back_per_query():
    """Bug: one bad query (ValidationError) or a throttled batch failed every
    resource of the region. Expected: the batch is retried one query at a
    time; only the failing query is unknown."""
    from botocore.exceptions import ClientError
    from kosty.providers.aws.cloudwatch_utils import metric_values
    cw = _cw(ClientError({"Error": {"Code": "ValidationError", "Message": "bad"}}, "GetMetricData"))

    def stats(**kw):
        if kw["Dimensions"][0]["Value"] == "bad":
            raise ClientError({"Error": {"Code": "InvalidParameterValue", "Message": "bad"}}, "GetMetricStatistics")
        return {"Datapoints": [{"Sum": 7.0}]}

    cw.get_metric_statistics.side_effect = stats
    queries = [(k, "AWS/NATGateway", "BytesOutToDestination", [{"Name": "NatGatewayId", "Value": k}])
               for k in ("good", "bad")]
    with _collector() as errors:
        values = metric_values(cw, queries, "s", "e", 86400, "Sum")
    assert values == {"good": [7.0]}
    assert errors.messages


# Checks that read "no datapoint" as "idle / unused": with every metric in
# error they must report nothing.
# (lb-003 is tested below: the harness ARNs have no ':loadbalancer/' part.)
ZERO_MEANS_IDLE = ["aws-lambda-001", "aws-nat-001", "aws-apigateway-001",
                   "aws-dynamodb-001", "aws-rds-003", "aws-sagemaker-001", "aws-ebs-007"]


def _run(check_id, **fake):
    from kosty.core.engine import ScanEngine
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    from tests.contract import FakeAWS, no_sleep
    if registry.get_check(check_id) is None:
        import kosty
        import os
        PluginLoader().load_directory(os.path.join(os.path.dirname(kosty.__file__), 'providers', 'aws', 'services'))
    with no_sleep(), FakeAWS('many', n=3, **fake) as aws:
        return ScanEngine(max_workers=1).run_service(aws.session, ['us-east-1'], check_id=check_id)


@pytest.mark.parametrize("check_id", ZERO_MEANS_IDLE)
def test_metric_errors_do_not_make_resources_idle(check_id):
    clean = _run(check_id, metric_values=[0.0])
    assert clean.findings, "sanity: with zero traffic the check reports the resources"
    failed = _run(check_id, metric_status='InternalError', metric_values=[])
    assert failed.findings == []
    assert failed.errors  # the metric errors are visible


def test_lb_with_metric_error_is_not_underutilized():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    aws = StubbedAWS()
    arn = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/abc"
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [
        {"LoadBalancerArn": arn, "LoadBalancerName": "web", "Type": "application"}]})
    aws.stub("cloudwatch").add_response("get_metric_data", {"MetricDataResults": [
        {"Id": "q0", "Values": [], "StatusCode": "InternalError"}]},
        {"MetricDataQueries": ANY, "StartTime": ANY, "EndTime": ANY})
    with aws:
        assert check_underutilized_lbs(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# RDS public snapshots: the account's own manual snapshots
# --------------------------------------------------------------------------

def test_rds_public_snapshots_read_from_own_manual_snapshots():
    """Bug: SnapshotType='public' lists every public snapshot of every AWS
    account in the region (thousands of pages in us-east-1) and is not
    documented to include the caller's own. Expected: the account's manual
    snapshots and their 'restore' attribute, as before 3.9.0."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_snapshots", {"DBSnapshots": [
        {"DBSnapshotIdentifier": "pub", "Engine": "mysql"}, {"DBSnapshotIdentifier": "priv", "Engine": "mysql"}]},
        {"SnapshotType": "manual"})
    rds.add_response("describe_db_snapshot_attributes", {"DBSnapshotAttributesResult": {
        "DBSnapshotIdentifier": "pub", "DBSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": ["all"]}]}},
        {"DBSnapshotIdentifier": "pub"})
    rds.add_response("describe_db_snapshot_attributes", {"DBSnapshotAttributesResult": {
        "DBSnapshotIdentifier": "priv", "DBSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": []}]}},
        {"DBSnapshotIdentifier": "priv"})
    # no Aurora cluster snapshot
    rds.add_response("describe_db_cluster_snapshots", {"DBClusterSnapshots": []}, {"SnapshotType": "manual"})
    with aws:
        results = PublicExposureService()._check_rds_snapshots_public(aws.session, aws.region)
    assert [r["ResourceId"] for r in results] == ["pub"]


# --------------------------------------------------------------------------
# IAM snapshot: one bad entry must not abort the check
# --------------------------------------------------------------------------

def test_iam_snapshot_skips_one_malformed_entry(monkeypatch):
    """Bug: the snapshot loops had no per-item try: one unexpected entry
    aborted iam-009 / iam-013 / iam-014 / bedrock-004 for the whole account.
    Expected: the entry is skipped (error recorded), the others are checked."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_inline_policies import check_inline_policies
    from kosty.providers.aws.services.iam.check_wildcard_policies import check_wildcard_policies
    good = {"UserName": "bob", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "UserPolicyList": [
        {"PolicyName": "admin", "PolicyDocument": {"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}}]}
    bad = {"UserName": "eve", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/eve", "UserPolicyList": [None]}
    snap = _authz.AuthzSnapshot([{"UserDetailList": [bad, good]}])
    monkeypatch.setattr(_authz, "snapshot", lambda session, iam: snap)
    aws = StubbedAWS()
    aws.stub("iam")
    with aws, _collector() as errors:
        assert [f.resource_id for f in check_inline_policies(session=aws.session, region=aws.region)] == ["bob"]
        assert [f.resource_id for f in check_wildcard_policies(session=aws.session, region=aws.region)] == ["bob"]
    assert errors.messages


# --------------------------------------------------------------------------
# Engine scheduling
# --------------------------------------------------------------------------

def test_ctrl_c_cancels_the_queued_checks(clean_registry):
    """Bug: with one pool for every (check, region) pair, Ctrl-C waited for
    all the queued pairs of every region before stopping.
    Expected: queued checks are cancelled, the interrupt propagates at once."""
    from kosty.core.engine import ScanEngine
    from kosty.core.models import FindingType
    from kosty.core.registry import register_check
    ran = []

    @register_check(check_id="lot13-slow", service="Test", provider="aws",
                    finding_type=FindingType.COST, description="slow")
    def slow(session, region, **kwargs):
        ran.append(region)
        time.sleep(0.5)  # 8 regions x 0.5 s = 4 s if the queue were not cancelled
        return []

    def interrupt(service):
        raise KeyboardInterrupt

    regions = [f"eu-west-{n}" for n in range(1, 9)]
    started = time.monotonic()
    with pytest.raises(KeyboardInterrupt):
        ScanEngine(max_workers=1).run(session=MagicMock(), regions=regions, on_check_complete=interrupt)
    assert time.monotonic() - started < 2.5  # margin for a loaded CI runner; the full run is 4 s
    assert len(ran) <= 2


def test_no_region_left_runs_no_check(clean_registry):
    """Bug: with every region excluded (e.g. one profile of --profiles), the
    global checks still ran, with region=None. Expected: nothing runs."""
    from kosty.core.engine import ScanEngine
    from kosty.core.models import FindingType
    from kosty.core.registry import register_check
    ran = []

    @register_check(check_id="lot13-global", service="Test", provider="aws",
                    finding_type=FindingType.COST, description="global", region_scope="global")
    def global_check(session, region, **kwargs):
        ran.append(region)
        return []

    result = ScanEngine(max_workers=2).run(session=MagicMock(), regions=[])
    assert ran == [] and result.findings == []


# --------------------------------------------------------------------------
# Retries: the AWS profile's retry_mode is honoured
# --------------------------------------------------------------------------

def test_retry_mode_from_aws_profile_is_honoured(tmp_path, monkeypatch):
    """Bug: 'standard' was forced, so retry_mode = adaptive in ~/.aws/config
    was silently lost. Expected: env var, then the profile, then 'standard'."""
    import boto3
    from kosty.providers.aws.boto_session import wrap_session
    monkeypatch.delenv("AWS_RETRY_MODE", raising=False)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    config = tmp_path / "config"
    config.write_text("[default]\nretry_mode = adaptive\n\n[profile plain]\nregion = eu-west-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))

    def mode(profile):
        session = boto3.Session(profile_name=profile, region_name="us-east-1",
                                aws_access_key_id="AKIA", aws_secret_access_key="s")
        return wrap_session(session).client("sts").meta.config.retries["mode"]

    assert mode("default") == "adaptive"
    assert mode("plain") == "standard"
    monkeypatch.setenv("AWS_RETRY_MODE", "legacy")
    assert mode("default") == "legacy"


# --------------------------------------------------------------------------
# --max-accounts reaches the scanner
# --------------------------------------------------------------------------

def _scanner_mock():
    reporter = MagicMock()
    reporter.generate_summary_report.return_value = "summary"
    scanner = MagicMock()
    scanner.errors = []
    scanner.run_comprehensive_scan = AsyncMock(return_value=reporter)
    return scanner


def test_audit_passes_max_accounts_to_the_scanner(tmp_path):
    from kosty.cli import cli
    config = tmp_path / "kosty.yaml"
    config.write_text("default:\n  max_accounts: 7\n")
    with patch("kosty.core.engine_scanner.EngineScanner", return_value=_scanner_mock()) as scanner_cls, \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "audit", "--max-accounts", "3"])
        assert outcome.exit_code == 0, outcome.output
        assert scanner_cls.call_args.kwargs["max_accounts"] == 3
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "audit"])
        assert scanner_cls.call_args.kwargs["max_accounts"] == 7


def test_profiles_pass_their_max_accounts(tmp_path):
    from kosty.cli import cli
    config = tmp_path / "kosty.yaml"
    config.write_text("default:\n  max_accounts: 7\nprofiles:\n  prod:\n    max_accounts: 2\n")
    seen = {}

    def fake(*args, **kwargs):
        seen.setdefault(kwargs["config_manager"].profile, kwargs["max_accounts"])
        return _scanner_mock()

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=fake):
        CliRunner().invoke(cli, ["--config-file", str(config), "audit", "--profiles"])
    assert seen.get("prod") == 2 and seen.get("default") == 7


def test_per_service_org_scan_bounds_accounts(monkeypatch):
    """run_service_across_organization (kosty <service> ... --organization)
    also scans at most max_accounts accounts at once."""
    import asyncio
    from kosty.core.engine import ScanResult
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 10, session=MagicMock(), max_accounts=3)
    running, peak, lock = [0], [0], threading.Lock()

    def run_service(*args, **kwargs):
        with lock:
            running[0] += 1
            peak[0] = max(peak[0], running[0])
        time.sleep(0.05)
        with lock:
            running[0] -= 1
        return ScanResult()

    async def accounts(session):
        return [f"{n:012d}" for n in range(9)]

    async def session_for(session, account_id, caller):
        return MagicMock()

    async def caller(session):
        return "000000000099"

    monkeypatch.setattr(scanner._engine, "run_service", run_service)
    monkeypatch.setattr(scanner, "_list_org_accounts", accounts)
    monkeypatch.setattr(scanner, "_session_for", session_for)
    monkeypatch.setattr(scanner, "_caller_account", caller)
    asyncio.run(scanner.run_service_across_organization(service="EC2"))
    assert peak[0] == 3
