"""Regression tests for lot 53 (3.13.1, iteration 5): cost and security findings of the 11th audit."""

from datetime import datetime, timedelta, timezone

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data
from tests.test_regress_lot25_iam import _iam_018, _user

OLD = datetime.now(timezone.utc) - timedelta(days=400)


def _clean(run):
    with collect_contained_errors("t", "us-east-1") as errors:
        out = run()
    assert errors.messages == []
    return out


# --------------------------------------------------------------------------
# 1. nat-001: regional NAT gateways publish their metrics per AZ
# --------------------------------------------------------------------------

def _regional(zones="abc"):
    return {"NatGatewayId": "nat-r", "VpcId": "vpc-1", "State": "available", "ConnectivityType": "public",
            "AvailabilityMode": "regional", "CreateTime": OLD,
            "NatGatewayAddresses": [{"AllocationId": f"eipalloc-{z}", "PublicIp": f"1.2.3.{i}",
                                     "AvailabilityZone": f"us-east-1{z}"} for i, z in enumerate(zones)]}


def _dims(zone):
    return [{"Name": "AvailabilityZone", "Value": zone}, {"Name": "NatGatewayId", "Value": "nat-r"}]


def _list_series(cw, zones="abc", form="us-east-1{}"):
    """ListMetrics answer: the per-AZ series CloudWatch holds for nat-r (lot 56)."""
    cw.add_response("list_metrics", {"Metrics": [
        {"Namespace": "AWS/NATGateway", "MetricName": "BytesOutToDestination", "Dimensions": _dims(form.format(z))}
        for z in zones]}, {"Namespace": "AWS/NATGateway", "MetricName": "BytesOutToDestination",
                           "Dimensions": [{"Name": "NatGatewayId", "Value": "nat-r"}]})


def _nat_001(gateway, queries, values, listed="abc", form=None):
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_nat_gateways", {"NatGateways": [gateway]})
    cw = aws.stub("cloudwatch")
    _list_series(cw, listed, form or ("use1-az{}" if listed.isdigit() else "us-east-1{}"))
    if queries:
        stub_metric_data(cw, queries, values, 86400, "Sum")
    with aws:
        return _clean(lambda: check_unused_nat_gateways(session=aws.session, region=aws.region))


def _per_az(zones="abc", form="us-east-1{}"):
    return [("AWS/NATGateway", "BytesOutToDestination", _dims(form.format(z))) for z in zones]


def test_busy_regional_nat_gateway_is_not_idle():
    """Bug: a regional NAT gateway's metrics carry NatGatewayId + AvailabilityZone
    (VPC user guide): the NatGatewayId-only query returned no datapoint and every
    regional gateway was HIGH "unused", priced $32.85 per AZ."""
    assert _nat_001(_regional(), _per_az(), [[5e10], [0.0], [3e9]]) == []


def test_idle_regional_nat_gateway_is_still_reported():
    [finding] = _nat_001(_regional(), _per_az(), [[], [], []])
    assert finding.monthly_savings == pytest.approx(98.55)


def test_regional_nat_gateway_without_any_series_is_not_judged():
    assert _nat_001(_regional(zones=""), [], [], listed="") == []


# --------------------------------------------------------------------------
# 2. iam-018: an admin policy written on one's own user
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action", ["iam:PutUserPolicy", "iam:AttachUserPolicy", "iam:*"])
def test_policy_on_own_user_is_an_escalation(action):
    """Bug: user/${aws:username} was "one resource": PutUserPolicy / AttachUserPolicy on
    oneself (write an admin policy for yourself) was not reported."""
    statement = {"Effect": "Allow", "Action": action, "Resource": "arn:aws:iam::*:user/${aws:username}"}
    issues = [issue for _severity, issue in _iam_018(users=[_user("alice", statement)])]
    assert any("PutUserPolicy" in issue or "AttachUserPolicy" in issue for issue in issues), issues


def test_self_service_credentials_policy_stays_clean():
    statement = {"Effect": "Allow", "Action": ["iam:CreateAccessKey", "iam:ChangePassword", "iam:ListAccessKeys"],
                 "Resource": "arn:aws:iam::*:user/${aws:username}"}
    assert _iam_018(users=[_user("alice", statement)]) == []


# --------------------------------------------------------------------------
# 3. ebs-005 / public exposure: snapshot Block Public Access
# --------------------------------------------------------------------------

def _public_snapshot_aws(state):
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_snapshots", {"Snapshots": [{
        "SnapshotId": "snap-1", "OwnerId": ACCOUNT_ID, "VolumeSize": 8, "State": "completed", "Encrypted": False}]},
        {"OwnerIds": [ACCOUNT_ID], "RestorableByUserIds": ["all"]})
    ec2.add_response("get_snapshot_block_public_access_state", {"State": state}, {})
    return aws


@pytest.mark.parametrize("state,public", [("block-all-sharing", False), ("block-new-sharing", True),
                                          ("unblocked", True)])
def test_ebs_005_honours_block_all_sharing(state, public):
    """Bug: under block-all-sharing, snapshots still listed as "all" are "treated as
    private and are no longer publicly available" (EBS user guide): CRITICAL anyway."""
    from kosty.providers.aws.services.ebs.check_public_snapshots import check_public_snapshots
    aws = _public_snapshot_aws(state)
    with aws:
        out = _clean(lambda: check_public_snapshots(session=aws.session, region=aws.region))
    assert bool(out) is public


def test_public_exposure_honours_block_all_sharing():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = _public_snapshot_aws("block-all-sharing")
    with aws:
        out = _clean(lambda: PublicExposureService()._check_ebs_snapshots_public(aws.session, aws.region))
    assert out == []


# --------------------------------------------------------------------------
# 4. lambda-003: provided.al2 deprecated on 2026-07-31
# --------------------------------------------------------------------------

def test_provided_al2_is_deprecated():
    from kosty.providers.aws.services.lambda_func.check_functions import DEPRECATED_RUNTIMES
    assert "provided.al2" in DEPRECATED_RUNTIMES


# --------------------------------------------------------------------------
# 5. iam-009: telemetry-only writes are LOW
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statement", [
    {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": f"arn:aws:logs:us-east-1:{ACCOUNT_ID}:*"},
    {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"], "Resource": "*"},
    {"Effect": "Allow", "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords"], "Resource": "*"},
])
def test_lambda_basic_execution_policy_is_low(statement):
    """The Lambda console's execution policy (logs:CreateLogGroup on the account's
    logs) was HIGH "privilege escalation risk": one per function role."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Version": "2012-10-17", "Statement": [statement]})[0] == "low"


def test_other_writes_on_every_resource_stay_high():
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    doc = {"Statement": [{"Effect": "Allow", "Action": ["logs:PutLogEvents", "s3:PutObject"], "Resource": "*"}]}
    assert _wildcard_finding(doc)[0] == "high"


# --------------------------------------------------------------------------
# lot 56 (iteration 6): series listed, active AZs priced, 8th-gen Graviton ladders
# --------------------------------------------------------------------------

def test_regional_nat_series_are_listed_not_guessed():
    """The AvailabilityZone value of the regional series is not documented (name or
    AZ id): the series CloudWatch lists are queried, whatever their form."""
    queries = _per_az("123", form="use1-az{}")
    assert _nat_001(_regional(), queries, [[7.0], [0.0], [0.0]], listed="123") == []
    [finding] = _nat_001(_regional(), queries, [[], [], []], listed="123")
    assert finding.monthly_savings == 98.55


def test_regional_nat_priced_on_active_azs_only():
    gateway = _regional()
    for address, status in zip(gateway["NatGatewayAddresses"], ("succeeded", "failed", "disassociating")):
        address["Status"] = status
    [finding] = _nat_001(gateway, _per_az(), [[], [], []])
    assert finding.monthly_savings == pytest.approx(32.85)


def test_regional_nat_active_in_no_az_is_not_priced():
    gateway = _regional()
    for address in gateway["NatGatewayAddresses"]:
        address["Status"] = "failed"
    assert _nat_001(gateway, _per_az(), [[], [], []]) == []


@pytest.mark.parametrize("family", ["m8gd", "c8gd", "m8gn", "c8gn", "r8gn", "m8gb", "c8gb", "r8gb"])
def test_graviton4_variants_have_no_32xlarge(family):
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(f"{family}.48xlarge") == f"{family}.24xlarge"
