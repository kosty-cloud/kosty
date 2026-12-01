"""Regression tests for lot 35 (3.13.0): low cost findings of the 6th audit."""

from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY

from tests.aws_stubs import StubbedAWS

OLD = datetime.now(timezone.utc) - timedelta(days=400)


# --------------------------------------------------------------------------
# nat-002: keep the busy gateway even when its metric is unknown
# --------------------------------------------------------------------------

def test_nat_002_keeps_a_gateway_of_unknown_traffic_over_a_known_idle_one():
    """Bug: a known 0 bytes sorted before unknown traffic: nat-002 kept the idle
    gateway and flagged the other one, whose query had failed; with nat-001 flagging
    the idle one, both gateways of the AZ were "to remove" ($65.70).
    Expected: known busy > unknown > known idle; the idle one is flagged."""
    from kosty.providers.aws.services.nat.check_redundant_nat_gateways import check_redundant_nat_gateways
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": "nat-idle", "VpcId": "vpc-1", "SubnetId": "subnet-a", "State": "available",
         "ConnectivityType": "public", "CreateTime": OLD},
        {"NatGatewayId": "nat-busy", "VpcId": "vpc-1", "SubnetId": "subnet-b", "State": "available",
         "ConnectivityType": "public", "CreateTime": OLD + timedelta(days=1)}]},
        {"Filters": [{"Name": "state", "Values": ["available"]}]})
    ec2.add_response("describe_subnets", {"Subnets": [{"SubnetId": "subnet-a", "AvailabilityZone": "us-east-1a"},
                     {"SubnetId": "subnet-b", "AvailabilityZone": "us-east-1a"}]}, {"SubnetIds": ["subnet-a", "subnet-b"]})
    aws.stub("cloudwatch").add_response("get_metric_data", {"MetricDataResults": [
        {"Id": "q0", "Values": [0.0], "StatusCode": "Complete"},
        {"Id": "q1", "Values": [], "StatusCode": "InternalError"}]},
        {"MetricDataQueries": ANY, "StartTime": ANY, "EndTime": ANY})
    with aws:
        findings = check_redundant_nat_gateways(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["nat-idle"]


# --------------------------------------------------------------------------
# smallest_size: families that break the letter rule
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,smallest", [
    ("m7a.large", False), ("c7a.large", False), ("r7a.large", False), ("m8a.large", False), ("a1.large", False),
    ("m7a.medium", True), ("a1.medium", True),
    ("i4g.large", True), ("im4gn.large", True), ("i8g.large", True),
    ("m5.large", True), ("m6g.medium", True), ("t3.nano", True), ("c7g.large", False),
])
def test_smallest_size_exceptions(instance_type, smallest):
    """Bug: m7a/c7a/r7a/m8a/a1 have a .medium (an idle m7a.large was never told to
    downsize); i4g/im4gn/i8g start at .large (i4g.large was told to downsize)."""
    from kosty.providers.aws.services._pricing import is_smallest_size
    assert is_smallest_size(instance_type) is smallest


# --------------------------------------------------------------------------
# ebs-002: the text follows the computed saving
# --------------------------------------------------------------------------

@pytest.mark.parametrize("size,saving,percent", [(100, 2.0, 20), (400, 3.0, 8), (2000, 20.0, 10)])
def test_ebs_002_text_matches_the_saving(size, saving, percent):
    """Bug: the risk always said "20% overpaying vs gp3", also when the saving
    (gp3 IOPS / throughput extras included) was 7.5% of the gp2 price."""
    from kosty.providers.aws.services.ebs.check_gp2_volumes import check_gp2_volumes
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Size": size, "VolumeType": "gp2"}]},
                                 {"Filters": [{"Name": "volume-type", "Values": ["gp2"]}]})
    with aws:
        [finding] = check_gp2_volumes(session=aws.session, region=aws.region)
    assert finding.monthly_savings == saving
    assert f"({percent}%)" in finding.risk


# --------------------------------------------------------------------------
# lb-001: targets still registering
# --------------------------------------------------------------------------

def _lb_001(states, created=OLD):
    from kosty.providers.aws.services.lb.check_load_balancers import check_no_healthy_targets
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc"
    tg = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/web/def"
    aws = StubbedAWS()
    elb = aws.stub("elbv2")
    elb.add_response("describe_load_balancers", {"LoadBalancers": [
        {"LoadBalancerArn": arn, "LoadBalancerName": "web", "Type": "application", "CreatedTime": created}]})
    elb.add_response("describe_target_groups", {"TargetGroups": [{"TargetGroupArn": tg}]}, {"LoadBalancerArn": arn})
    elb.add_response("describe_target_health", {"TargetHealthDescriptions": [
        {"Target": {"Id": f"i-{n}"}, "TargetHealth": {"State": s}} for n, s in enumerate(states)]},
        {"TargetGroupArn": tg})
    # 3.13.1 (lot 99): a load balancer without healthy target is checked for fixed responses
    elb.add_response("describe_listeners", {"Listeners": [{"DefaultActions": [{"Type": "forward"}]}]},
                     {"LoadBalancerArn": arn})
    elb.assert_no_pending_responses = lambda: None   # a new load balancer is skipped before these calls
    with aws:
        return [f.resource_id for f in check_no_healthy_targets(session=aws.session, region=aws.region)]


@pytest.mark.parametrize("states,created,flagged", [
    (["initial"], OLD, False),                                          # registering
    (["unhealthy"], datetime.now(timezone.utc) - timedelta(minutes=10), False),   # created minutes ago
    (["unhealthy"], OLD, True),
    (["draining"], OLD, True),
])
def test_lb_001_targets_still_registering_are_not_unused(states, created, flagged):
    """Bug: a load balancer whose targets were still `initial` (or created minutes
    ago) was reported "No healthy targets" at $16.43/mo."""
    assert bool(_lb_001(states, created)) is flagged
