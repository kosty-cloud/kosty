"""Regression tests for lot 28 (3.12.0): cost findings of the 5th audit."""

from datetime import datetime, timedelta, timezone

import pytest

from tests.aws_stubs import StubbedAWS, stub_ec2_network, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=90)


# --------------------------------------------------------------------------
# Spot instances (ec2-002 / ec2-003)
# --------------------------------------------------------------------------

def _ec2(check, lifecycle):
    from kosty.providers.aws.services.ec2 import check_idle_instances, check_oversized_instances
    module = {"idle": check_idle_instances, "oversized": check_oversized_instances}[check]
    inst = {"InstanceId": "i-1", "InstanceType": "m5.4xlarge", "LaunchTime": OLD,
            "State": {"Name": "running", "Code": 16}}
    if lifecycle:
        inst.update(InstanceLifecycle=lifecycle, SpotInstanceRequestId="sir-1")
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [inst]}]},
                                 {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/EC2", "CPUUtilization",
                     [{"Name": "InstanceId", "Value": "i-1"}])], [[1.0, 1.5]], 3600, "Average")
    if check == "idle":
        stub_ec2_network(aws.stub("cloudwatch"), ["i-1"])   # lot 135: low network I/O too
    func = getattr(module, {"idle": "check_idle_instances", "oversized": "check_oversized_instances"}[check])
    with aws:
        return [(f.monthly_savings, f.risk) for f in func(session=aws.session, region=aws.region)]


@pytest.mark.parametrize("check", ["idle", "oversized"])
def test_spot_instances_are_not_priced_on_demand(check):
    """Bug: an idle Spot m5.4xlarge was reported at its On-Demand price
    ($560.64/mo), 2-10x what it costs. Expected: kept, no dollar figure, and
    the text says why."""
    [(savings, risk)] = _ec2(check, "spot")
    assert savings == 0
    assert "Spot" in risk


@pytest.mark.parametrize("check,expected", [("idle", 560.64), ("oversized", 280.32)])
def test_on_demand_instances_keep_their_price(check, expected):
    [(savings, _)] = _ec2(check, None)
    assert savings == expected


# --------------------------------------------------------------------------
# eip-002: BYOIP addresses are not billed
# --------------------------------------------------------------------------

@pytest.mark.parametrize("pool,savings", [("ipv4pool-ec2-0123456789abcdef0", 0), ("amazon", 3.65), (None, 3.65)])
def test_eip_002_byoip_address_has_no_ipv4_charge(pool, savings):
    """Bug: the 3.11.0 BYOIP rule only reached eip-001; eip-002 priced a BYOIP
    address on a stopped instance at $3.65."""
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_on_stopped_instances
    address = {"AllocationId": "eipalloc-1", "PublicIp": "203.0.113.5", "InstanceId": "i-1",
               "AssociationId": "eipassoc-1"}
    if pool:
        address["PublicIpv4Pool"] = pool
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_addresses", {"Addresses": [address]})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-1", "State": {"Name": "stopped", "Code": 80},
        "StateTransitionReason": "User initiated (2025-01-01 00:00:00 GMT)"}]}]}, {"InstanceIds": ["i-1"]})
    with aws:
        [finding] = check_eips_on_stopped_instances(session=aws.session, region=aws.region)
    assert finding.monthly_savings == savings
    assert ("BYOIP" in finding.risk) is (savings == 0)


# --------------------------------------------------------------------------
# lb-001: price per load balancer type
# --------------------------------------------------------------------------

@pytest.mark.parametrize("lb_type,savings,word", [("gateway", 9.13, "Gateway"), ("application", 16.43, "ALB"),
                                                   ("network", 16.43, "NLB")])
def test_lb_001_priced_by_type(lb_type, savings, word):
    """Bug: a Gateway Load Balancer ($0.0125/h = $9.13/mo) was priced and
    described as an ALB ($16.43/mo)."""
    from kosty.providers.aws.services.lb.check_load_balancers import check_no_healthy_targets
    arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/x/fw/abc"
    tg = "arn:aws:elasticloadbalancing:us-east-1:123456789012:targetgroup/fw-tg/def"
    aws = StubbedAWS()
    elb = aws.stub("elbv2")
    elb.add_response("describe_load_balancers", {"LoadBalancers": [
        {"LoadBalancerArn": arn, "LoadBalancerName": "fw", "Type": lb_type}]})
    elb.add_response("describe_target_groups", {"TargetGroups": [{"TargetGroupArn": tg}]}, {"LoadBalancerArn": arn})
    # 3.13.1 (lot 96): no registered target (unhealthy ones are still served: fail-open)
    elb.add_response("describe_target_health", {"TargetHealthDescriptions": []}, {"TargetGroupArn": tg})
    elb.add_response("describe_listeners", {"Listeners": [{"DefaultActions": [{"Type": "forward"}]}]},
                     {"LoadBalancerArn": arn})
    with aws:
        [finding] = check_no_healthy_targets(session=aws.session, region=aws.region)
    assert finding.monthly_savings == savings
    assert word in finding.risk


# --------------------------------------------------------------------------
# route53-001: two zones of the same name
# --------------------------------------------------------------------------

def test_route53_001_zones_of_the_same_name_are_two_resources():
    """Bug: two empty public zones named example.com (a leftover after
    re-creating a zone) were one resource: $0.50 instead of $1.00, and no way
    to tell which one to delete. Expected: the zone id is the resource id."""
    from kosty.core.models import total_savings_of
    from kosty.providers.aws.services.route53.check_unused_hosted_zones import check_unused_hosted_zones
    aws = StubbedAWS()
    r53 = aws.stub("route53")
    zones = [{"Id": f"/hostedzone/{z}", "Name": "example.com.", "CallerReference": z, "Config": {"PrivateZone": False}}
             for z in ("Z1", "Z2")]
    r53.add_response("list_hosted_zones", {"HostedZones": zones, "IsTruncated": False, "Marker": "", "MaxItems": "100"})
    for zone in zones:
        r53.add_response("list_resource_record_sets", {"ResourceRecordSets": [
            {"Name": "example.com.", "Type": "NS"}, {"Name": "example.com.", "Type": "SOA"}],
            "IsTruncated": False, "MaxItems": "10"}, {"HostedZoneId": zone["Id"], "MaxItems": "10"})
    with aws:
        findings = check_unused_hosted_zones(session=aws.session, region=aws.region)
    assert sorted((f.resource_id, f.resource_name) for f in findings) == [("Z1", "example.com"), ("Z2", "example.com")]
    assert total_savings_of(findings) == 1.0
