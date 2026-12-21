"""Regression tests for lot 22 (3.11.0): cost / AI findings of the 4th audit."""

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_ec2_network, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)
NAT_DIMS = lambda gw: [{"Name": "NatGatewayId", "Value": gw}]  # noqa: E731


# --------------------------------------------------------------------------
# nat-001 + nat-002: one gateway, one saving
# --------------------------------------------------------------------------

def _nat_gateways(ec2, with_subnets):
    ec2.add_response("describe_nat_gateways", {"NatGateways": [
        {"NatGatewayId": "nat-old", "VpcId": "vpc-1", "SubnetId": "subnet-a", "State": "available",
         "ConnectivityType": "public", "CreateTime": OLD},
        {"NatGatewayId": "nat-new", "VpcId": "vpc-1", "SubnetId": "subnet-b", "State": "available",
         "ConnectivityType": "public", "CreateTime": OLD + timedelta(days=30)}]},
        {"Filters": [{"Name": "state", "Values": ["available"]}]})
    if with_subnets:
        ec2.add_response("describe_subnets", {"Subnets": [
            {"SubnetId": "subnet-a", "AvailabilityZone": "us-east-1a"},
            {"SubnetId": "subnet-b", "AvailabilityZone": "us-east-1a"}]},
            {"SubnetIds": ["subnet-a", "subnet-b"]})


def test_nat_redundant_keeps_the_busy_gateway_and_counts_once():
    """Bug: nat-002 always kept the oldest gateway and flagged the newer one,
    even when the oldest carried no traffic (flagged by nat-001 too): two
    findings, two resource ids, 65.70 of savings for one removable gateway.
    Expected: nat-002 flags the idle gateway, the total is 32.85."""
    from kosty.core.models import total_savings_of
    from kosty.providers.aws.services.nat.check_redundant_nat_gateways import check_redundant_nat_gateways
    from kosty.providers.aws.services.nat.check_unused_nat_gateways import check_unused_nat_gateways
    traffic = [[0.0], [5e9]]
    findings = []
    for check, subnets in ((check_unused_nat_gateways, False), (check_redundant_nat_gateways, True)):
        aws = StubbedAWS()
        _nat_gateways(aws.stub("ec2"), subnets)
        stub_metric_data(aws.stub("cloudwatch"), [("AWS/NATGateway", "BytesOutToDestination", NAT_DIMS(g))
                                                  for g in ("nat-old", "nat-new")], traffic, 86400, "Sum")
        with aws:
            findings += check(session=aws.session, region=aws.region)
    assert sorted((f.check_id, f.resource_id) for f in findings) == [
        ("aws-nat-001", "nat-old"), ("aws-nat-002", "nat-old")]
    assert total_savings_of(findings) == 32.85


# --------------------------------------------------------------------------
# Pricing gaps, accelerated instances
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type", [
    "m5d.xlarge", "c5n.large", "r5d.2xlarge", "i3.large", "i4i.xlarge", "m6gd.large", "c6gn.medium",
    "m6id.large", "r6id.large", "z1d.large", "m8g.large", "c8g.xlarge", "r8g.large", "m7i-flex.large",
    "c7i-flex.xlarge", "c5d.large", "c6gd.large", "r6gd.large", "g4dn.xlarge", "g5.2xlarge", "p3.2xlarge",
    "inf2.xlarge", "trn1.2xlarge"])
def test_common_instance_types_are_priced(instance_type):
    """Bug: families with no sibling in the price table cost $0, so idle
    m5d / i4i / Graviton 4 / GPU instances reported no saving."""
    from kosty.providers.aws.services._pricing import ec2_monthly
    assert ec2_monthly(instance_type) > 0


def test_accelerated_sizes_are_not_scaled_linearly():
    """GPU prices are not linear in size (g4dn.2xlarge is not 2x g4dn.xlarge):
    an unknown accelerated size is unpriced rather than guessed (g6e.xlarge, unpriced
    here before, is in the price list table since lot 190)."""
    from kosty.providers.aws.services._pricing import ec2_monthly
    assert ec2_monthly("g4dn.2xlarge") == round(0.752 * 730, 2)
    assert ec2_monthly("g6e.64xlarge") == 0.0


def _cpu_run(check, instance_type, cpu=3.0):
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "InstanceType": instance_type, "LaunchTime": OLD, "State": {"Code": 16, "Name": "running"}}]}]},
        {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    aws.stub("cloudwatch")  # no query expected: the instance is skipped before
    return aws


def test_ec2_003_skips_accelerated_instances():
    """Bug: a g4dn.xlarge (the smallest of its family) with low CPU was
    "Oversized — downsize to next smaller type"; low CPU on a GPU instance
    says nothing about its size."""
    from kosty.providers.aws.services.ec2.check_oversized_instances import check_oversized_instances
    aws = _cpu_run(check_oversized_instances, "g4dn.xlarge")
    with aws:
        assert check_oversized_instances(session=aws.session, region=aws.region) == []


def test_ec2_002_says_when_the_price_is_unknown():
    """Bug: an unpriced type showed "$0" savings as if nothing could be saved."""
    from kosty.providers.aws.services.ec2.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "InstanceType": "u-6tb1.metal", "LaunchTime": OLD,
         "State": {"Code": 16, "Name": "running"}}]}]},
        {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": "i-1"}])],
                     [[1.0]], 3600, "Average")
    stub_ec2_network(aws.stub("cloudwatch"), ["i-1"])   # lot 135: low network I/O too
    with aws:
        findings = check_idle_instances(session=aws.session, region=aws.region)
    assert len(findings) == 1
    assert findings[0].monthly_savings == 0
    assert "price unknown" in findings[0].risk


# --------------------------------------------------------------------------
# EBS pricing: io2 tiers, gp3 throughput
# --------------------------------------------------------------------------

@pytest.mark.parametrize("volume,monthly", [
    ({"VolumeType": "io2", "Size": 1000, "Iops": 64000}, 125 + 32000 * 0.065 + 32000 * 0.0455),
    ({"VolumeType": "io2", "Size": 4000, "Iops": 256000}, 500 + 32000 * 0.065 + 32000 * 0.0455 + 192000 * 0.03185),
    ({"VolumeType": "io1", "Size": 1000, "Iops": 64000}, 125 + 64000 * 0.065),   # io1 is flat
])
def test_io2_iops_are_tiered(volume, monthly):
    """Bug: io2 IOPS were billed at the first-tier $0.065 for every IOPS
    (+68% on a 256k IOPS volume). AWS bills 0.065 / 0.0455 / 0.03185 (the price list; the
    pricing page rounds the last one to 0.032, lot 178)."""
    from kosty.providers.aws.services._pricing import ebs_volume_monthly
    assert ebs_volume_monthly(volume) == round(monthly, 2)


@pytest.mark.parametrize("size,saving", [(500, 5.0), (100, 2.0), (2000, 20.0)])
def test_gp2_to_gp3_saving_buys_the_gp2_throughput(size, saving):
    """Bug: gp2 >= 334 GiB delivers 250 MiB/s, gp3 includes 125: matching it
    costs 125 * $0.04 = $5/month, which the saving ignored (500 GB: $10 -> $5)."""
    from kosty.providers.aws.services._pricing import gp2_to_gp3_monthly_saving
    assert gp2_to_gp3_monthly_saving(size) == saving


# --------------------------------------------------------------------------
# lb-003: NLBs with long-lived connections
# --------------------------------------------------------------------------

@pytest.mark.parametrize("processed_bytes,flagged", [(5e11, False), (1000.0, True)])
def test_lb_003_nlb_needs_low_bytes_too(processed_bytes, flagged):
    """Bug: NLBs were judged on NewFlowCount alone: a few long-lived
    connections (database, MQTT) moving terabytes looked underutilized."""
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    arn = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/net/db/abc"
    dims = [{"Name": "LoadBalancer", "Value": "net/db/abc"}]
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [
        {"LoadBalancerArn": arn, "LoadBalancerName": "db", "Type": "network", "CreatedTime": OLD}]})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/NetworkELB", "NewFlowCount", dims),
                                              ("AWS/NetworkELB", "ProcessedBytes", dims)],
                     [[10.0], [processed_bytes]], 86400, "Sum")
    if flagged:   # lot 135: a quiet NLB also needs no flow held open (none here)
        stub_metric_data(aws.stub("cloudwatch"), [("AWS/NetworkELB", "ActiveFlowCount", dims)],
                         [[0.0] * 7], 86400, "Maximum")
    with aws:
        assert bool(check_underutilized_lbs(session=aws.session, region=aws.region)) is flagged


# --------------------------------------------------------------------------
# dynamodb-001: reads through a GSI
# --------------------------------------------------------------------------

def test_dynamodb_001_counts_index_consumption():
    """Bug: only the table-level metrics were read; a table queried through
    its global secondary index looked idle."""
    from kosty.providers.aws.services.dynamodb.check_idle_tables import check_idle_tables
    aws = StubbedAWS()
    ddb = aws.stub("dynamodb")
    ddb.add_response("list_tables", {"TableNames": ["orders"]})
    ddb.add_response("describe_table", {"Table": {
        "TableName": "orders", "CreationDateTime": OLD, "TableArn": "arn:aws:dynamodb:us-east-1:1:table/orders",
        "GlobalSecondaryIndexes": [{"IndexName": "by-user"}]}}, {"TableName": "orders"})
    table = [{"Name": "TableName", "Value": "orders"}]
    gsi = table + [{"Name": "GlobalSecondaryIndexName", "Value": "by-user"}]
    stub_metric_data(aws.stub("cloudwatch"), [
        ("AWS/DynamoDB", "ConsumedReadCapacityUnits", table), ("AWS/DynamoDB", "ConsumedWriteCapacityUnits", table),
        ("AWS/DynamoDB", "ConsumedReadCapacityUnits", gsi), ("AWS/DynamoDB", "ConsumedWriteCapacityUnits", gsi)],
        [[0.0], [0.0], [50000.0], [0.0]], 86400, "Sum")
    with aws:
        assert check_idle_tables(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# s3-001 / s3-003: versioned buckets holding only old versions
# --------------------------------------------------------------------------

def _s3_versions_only(check_name):
    from kosty.providers.aws.services.s3 import _regions, check_cost
    _regions.clear_cache()
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    if check_name == "check_no_lifecycle":
        s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
        s3.add_client_error("get_bucket_lifecycle_configuration", "NoSuchLifecycleConfiguration",
                            expected_params={"Bucket": "b"})
    s3.add_response("list_objects_v2", {"KeyCount": 0}, {"Bucket": "b", "MaxKeys": 1})
    s3.add_response("list_object_versions", {"Versions": [{"Key": "k", "VersionId": "v1", "IsLatest": False}]},
                    {"Bucket": "b", "MaxKeys": 1})
    with aws:
        return getattr(check_cost, check_name)(session=aws.session, region=aws.region)


def test_s3_001_bucket_with_old_versions_is_not_empty():
    """Bug: list_objects_v2 only sees current versions: a versioned bucket
    holding only noncurrent versions (billed) was "Empty bucket"."""
    assert _s3_versions_only("check_empty_buckets") == []


def test_s3_003_old_versions_are_data_without_lifecycle():
    """Bug: the same bucket was skipped by s3-003 (no data), although it is
    exactly where a lifecycle rule expiring old versions saves money."""
    assert [f.resource_id for f in _s3_versions_only("check_no_lifecycle")] == ["b"]


# --------------------------------------------------------------------------
# CloudWatch fallback: windows longer than 1440 periods
# --------------------------------------------------------------------------

def test_statistics_fallback_splits_long_windows():
    """Bug: GetMetricStatistics accepts at most 1440 datapoints; an hourly
    90-day window (2160) was rejected and every resource became unknown
    on roles without cloudwatch:GetMetricData."""
    from kosty.providers.aws.cloudwatch_utils import metric_values
    end = datetime(2026, 11, 1, tzinfo=timezone.utc)
    start = end - timedelta(days=90)
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_client_error("get_metric_data", "InternalFailure", http_status_code=500)
    for chunk in range(2):
        cw.add_response("get_metric_statistics", {"Label": "CPUUtilization", "Datapoints": [
            {"Timestamp": start, "Average": float(chunk + 1)}]}, {
            "Namespace": "AWS/EC2", "MetricName": "CPUUtilization", "Dimensions": ANY, "StartTime": ANY,
            "EndTime": ANY, "Period": 3600, "Statistics": ["Average"]})
    with aws:
        client = aws.session.client("cloudwatch")
        values = metric_values(client, [("i-1", "AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": "i-1"}])],
                               start, end, 3600, "Average")
    assert values == {"i-1": [1.0, 2.0]}


# --------------------------------------------------------------------------
# rds-002: orderable options unreadable
# --------------------------------------------------------------------------

def test_rds_002_smallest_class_when_orderable_options_fail():
    """Bug: an error listing orderable classes was swallowed and every class
    became a candidate: db.t3.micro was "Oversized" with a 50% saving.
    Expected: the error is recorded, and the family's smallest size is known."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [{
        "DBInstanceIdentifier": "tiny", "DBInstanceClass": "db.t3.micro", "DBInstanceStatus": "available",
        "Engine": "mysql", "EngineVersion": "8.0.35", "InstanceCreateTime": OLD}]})
    rds.add_client_error("describe_orderable_db_instance_options", "Throttling", http_status_code=400,
                         expected_params={"Engine": "mysql", "EngineVersion": "8.0.35"})
    aws.stub("cloudwatch")  # no query: the only database is the smallest of its family
    with aws, collect_contained_errors("aws-rds-002", "us-east-1") as errors:
        assert check_oversized_instances(session=aws.session, region=aws.region) == []
    assert any("Throttling" in m for m in errors.messages)


# --------------------------------------------------------------------------
# lambda-004: invocation-weighted average duration
# --------------------------------------------------------------------------

def test_lambda_004_weights_the_average_by_invocations():
    """Bug: the daily Average durations were averaged without weights: one
    day of 1M calls at 5 s and six days of one 10 ms call gave ~723 ms
    (flagged against a 15 s timeout) for a true mean of ~5 s."""
    from kosty.providers.aws.services.lambda_func.check_lambda_advanced import check_over_provisioned_memory
    aws = StubbedAWS()
    aws.stub("lambda").add_response("list_functions", {"Functions": [{
        "FunctionName": "f", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:f", "MemorySize": 2048,
        "Timeout": 15}]})
    dims = [{"Name": "FunctionName", "Value": "f"}]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/Lambda", "Duration", dims), ("AWS/Lambda", "Invocations", dims)],
                     [[5e9] + [10.0] * 6, [1e6] + [1.0] * 6], 86400, "Sum")
    with aws:
        assert check_over_provisioned_memory(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# Smaller items
# --------------------------------------------------------------------------

def test_cloudwatch_003_description_matches_what_it_checks():
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    import kosty
    import os
    if registry.get_check("aws-cloudwatch-003") is None:
        PluginLoader().load_directory(os.path.join(os.path.dirname(kosty.__file__), "providers", "aws", "services"))
    description = registry.get_check("aws-cloudwatch-003")["metadata"].description.lower()
    assert "no data" not in description and "alarm" in description


def test_route53_001_public_and_private_zones_are_distinct():
    """Bug: the resource id was the zone name, so a public and a private zone
    of the same name were one resource for the savings deduplication."""
    from kosty.providers.aws.services.route53.check_unused_hosted_zones import check_unused_hosted_zones
    aws = StubbedAWS()
    r53 = aws.stub("route53")
    r53.add_response("list_hosted_zones", {"HostedZones": [
        {"Id": "/hostedzone/ZPUB", "Name": "example.com.", "CallerReference": "a", "Config": {"PrivateZone": False}},
        {"Id": "/hostedzone/ZPRIV", "Name": "example.com.", "CallerReference": "b", "Config": {"PrivateZone": True}}],
        "IsTruncated": False, "MaxItems": "100", "Marker": ""})
    for zone in ("/hostedzone/ZPUB", "/hostedzone/ZPRIV"):
        r53.add_response("list_resource_record_sets", {"ResourceRecordSets": [
            {"Name": "example.com.", "Type": "NS"}, {"Name": "example.com.", "Type": "SOA"}],
            "IsTruncated": False, "MaxItems": "10"}, {"HostedZoneId": zone, "MaxItems": "10"})
    with aws:
        findings = check_unused_hosted_zones(session=aws.session, region=aws.region)
    assert len({f.resource_id for f in findings}) == 2


def test_secretsmanager_001_honours_tag_exclusions():
    from kosty.providers.aws.services.secretsmanager.check_unused_secrets import check_unused_secrets
    config = MagicMock()
    config.should_exclude_by_tags.return_value = True
    aws = StubbedAWS()
    aws.stub("secretsmanager").add_response("list_secrets", {"SecretList": [{
        "Name": "keep", "ARN": "arn:aws:secretsmanager:us-east-1:1:secret:keep", "CreatedDate": OLD,
        "Tags": [{"Key": "keep", "Value": "true"}]}]})
    with aws:
        assert check_unused_secrets(session=aws.session, region=aws.region, config_manager=config) == []


def test_ebs_001_skips_volumes_created_minutes_ago():
    """Bug: a volume created a few minutes ago (not yet attached) was orphaned."""
    from kosty.providers.aws.services.ebs.check_orphan_volumes import check_orphan_volumes
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_volumes", {"Volumes": [
        {"VolumeId": "vol-new", "Size": 100, "VolumeType": "gp3",
         "CreateTime": datetime.now(timezone.utc) - timedelta(minutes=10)},
        {"VolumeId": "vol-old", "Size": 100, "VolumeType": "gp3", "CreateTime": OLD}]},
        {"Filters": [{"Name": "status", "Values": ["available"]}]})
    with aws:
        assert [f.resource_id for f in check_orphan_volumes(session=aws.session, region=aws.region)] == ["vol-old"]


def test_eip_001_byoip_address_is_not_billed():
    """Bug: a BYOIP address (pool other than amazon) was priced $3.65/month."""
    from kosty.providers.aws.services.eip.check_unattached_eips import check_unattached_eips
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_addresses", {"Addresses": [
        {"AllocationId": "eipalloc-1", "PublicIp": "1.2.3.4", "PublicIpv4Pool": "ipv4pool-ec2-0123"},
        {"AllocationId": "eipalloc-2", "PublicIp": "5.6.7.8", "PublicIpv4Pool": "amazon"}]})
    with aws:
        savings = {f.resource_id: f.monthly_savings for f in check_unattached_eips(session=aws.session, region=aws.region)}
    assert savings == {"eipalloc-1": 0, "eipalloc-2": 3.65}


def test_ec2_cpu_threshold_also_reaches_ec2_013():
    """Bug: `ec2 audit --cpu-threshold` changed ec2-003 but not ec2-013
    (IMDSv1 + oversized), so the two disagreed on what "oversized" means."""
    from kosty.cli.ec2_commands import _ec2_cost_overrides
    overrides = _ec2_cost_overrides(None, 10)
    assert overrides["aws-ec2-013"] == {"cpu_threshold": 10}


def test_rds_unknown_class_says_the_price_is_unknown():
    """Classes missing from the price table (a family the price list does not have yet:
    db.r8g was one until lot 178) are not guessed: the finding says the price is unknown
    instead of showing $0."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [{
        "DBInstanceIdentifier": "db1", "DBInstanceClass": "db.r99g.large", "DBInstanceStatus": "available",
        "Engine": "mysql", "InstanceCreateTime": OLD, "DBInstanceArn": "arn:aws:rds:us-east-1:1:db:db1"}]})
    rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})   # lot 163
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "CPUUtilization",
                                               [{"Name": "DBInstanceIdentifier", "Value": "db1"}])],
                     [[0.5]], 3600, "Average")
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "DatabaseConnections",
                                               [{"Name": "DBInstanceIdentifier", "Value": "db1"}])],
                     [[0.0]], 3600, "Maximum")   # 3.13.1: idle also needs no connection
    with aws:
        findings = check_idle_instances(session=aws.session, region=aws.region)
    assert findings and "price unknown for db.r99g.large" in findings[0].risk
