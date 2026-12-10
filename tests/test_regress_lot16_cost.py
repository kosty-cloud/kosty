"""Regression tests (lot 16): cost / AI findings of the third audit (3.9.0)."""

import os
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)


def _thresholds(**values):
    """A config manager answering get_threshold from *values*."""
    return SimpleNamespace(get_threshold=lambda key, default=None: values.get(key, default))


# --------------------------------------------------------------------------
# ebs-007: average IOPS, not IOPS/GB against 10
# --------------------------------------------------------------------------

def _io_volume(aws, iops_average, size=1000):
    aws.stub("ec2").add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Size": size}]},
                                 {"Filters": [{"Name": "status", "Values": ["in-use"]}]})
    total = iops_average * 7 * 86400 / 2  # split between reads and writes
    dims = [{"Name": "VolumeId", "Value": "vol-1"}]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/EBS", "VolumeReadOps", dims), ("AWS/EBS", "VolumeWriteOps", dims)],
                     [[total], [total]], 3600, "Sum")


@pytest.mark.parametrize("iops,flagged", [(3000, False), (5, False), (0.4, True)])
def test_low_io_is_average_iops(iops, flagged):
    """Bug (3.8.0 fix gone wrong): the threshold 10 was compared to IOPS/GB, so a
    1 TB gp3 volume sustaining 3000 IOPS (3 IOPS/GB) was 'Low I/O'.
    Expected: average IOPS over the window below ebs_iops (default 1)."""
    from kosty.providers.aws.services.ebs.check_low_io_volumes import check_low_io_volumes
    aws = StubbedAWS()
    _io_volume(aws, iops)
    with aws:
        findings = check_low_io_volumes(session=aws.session, region=aws.region)
    assert bool(findings) is flagged
    if flagged:
        assert findings[0].issue == "Low I/O volume (0.4 IOPS average over 7 days)"


def test_low_io_threshold_from_config():
    from kosty.providers.aws.services.ebs.check_low_io_volumes import check_low_io_volumes
    aws = StubbedAWS()
    _io_volume(aws, 5)
    with aws:
        findings = check_low_io_volumes(session=aws.session, region=aws.region,
                                        config_manager=_thresholds(ebs_iops=10))
    assert len(findings) == 1


# --------------------------------------------------------------------------
# Resources created inside the analysis window are not idle
# --------------------------------------------------------------------------

NEW_RESOURCE_CHECKS = ["aws-ec2-002", "aws-rds-003", "aws-nat-001", "aws-dynamodb-001",
                       "aws-apigateway-001"]


def _run(check_id, monkeypatch=None, created=None, **fake):
    from kosty.core.engine import ScanEngine
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    import tests.contract as contract
    if registry.get_check(check_id) is None:
        PluginLoader().load_directory(os.path.join(ROOT, 'kosty', 'providers', 'aws', 'services'))
    if created is not None:
        monkeypatch.setattr(contract, "OLD", created)
    with contract.no_sleep(), contract.FakeAWS('many', n=2, metric_values=[0.0], **fake) as aws:
        return ScanEngine(max_workers=1).run_service(aws.session, ['us-east-1'], check_id=check_id)


@pytest.mark.parametrize("check_id", NEW_RESOURCE_CHECKS)
def test_resource_created_in_the_window_is_not_idle(check_id, monkeypatch):
    """Bug: an instance launched an hour ago was 'Idle (1% CPU over 7 days)'
    (HIGH, with savings); same for new databases, NAT gateways, tables, APIs.
    Expected: only resources older than the analysis window are judged."""
    assert _run(check_id).findings, "sanity: old idle resources are reported"
    assert _run(check_id, monkeypatch, created=NOW - timedelta(hours=1)).findings == []


def _rds(identifier="db1", klass="db.m5.large", created=OLD, **extra):
    db = {"DBInstanceIdentifier": identifier, "DBInstanceClass": klass, "DBInstanceStatus": "available",
          "Engine": "mysql", "EngineVersion": "8.0.35", "InstanceCreateTime": created,
          "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:{identifier}"}
    db.update(extra)
    return db


@pytest.mark.parametrize("created,flagged", [(OLD, True), (NOW - timedelta(hours=2), False)])
def test_new_rds_instance_is_not_idle(created, flagged):
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [_rds(created=created)]})
    aws.stub("cloudwatch")
    if flagged:
        rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})   # lot 163
        stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "CPUUtilization",
                                                   [{"Name": "DBInstanceIdentifier", "Value": "db1"}])],
                         [[1.0]], 3600, "Average")
        # 3.13.1: idle also needs no connection
        stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "DatabaseConnections",
                                                   [{"Name": "DBInstanceIdentifier", "Value": "db1"}])],
                         [[0.0]], 3600, "Maximum")
    with aws:
        findings = check_idle_instances(session=aws.session, region=aws.region)
    assert bool(findings) is flagged
    if flagged:  # an idle database is priced (it had no figure)
        assert findings[0].monthly_savings > 0


def test_new_load_balancer_is_not_underutilized():
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [{
        "LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/new/1",
        "LoadBalancerName": "new", "Type": "application", "CreatedTime": NOW - timedelta(hours=3)}]})
    aws.stub("cloudwatch")
    with aws:
        assert check_underutilized_lbs(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# EC2 rightsizing
# --------------------------------------------------------------------------

def _ec2_cpu(aws, instances, cpu, measured=None):
    """*measured*: the instance ids whose CPU the check reads (default: all)."""
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": instances}]})
    ids = measured if measured is not None else [i["InstanceId"] for i in instances]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/EC2", "CPUUtilization", [{"Name": "InstanceId", "Value": i}])
                                              for i in ids], [[cpu]] * len(ids), 3600, "Average")


def _inst(instance_id, itype, **extra):
    inst = {"InstanceId": instance_id, "InstanceType": itype, "LaunchTime": OLD}
    inst.update(extra)
    return inst


def test_imdsv1_oversized_honours_ec2_cpu():
    """Bug: ec2-013 hard-coded 20% CPU; ec2-003 reads ec2_cpu."""
    from kosty.providers.aws.services.ec2.check_security import check_imdsv1_oversized
    aws = StubbedAWS()
    _ec2_cpu(aws, [_inst("i-1", "m5.xlarge", MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"})],
             15.0)
    with aws:
        assert check_imdsv1_oversized(session=aws.session, region=aws.region,
                                      config_manager=_thresholds(ec2_cpu=10)) == []


def test_smallest_size_is_not_oversized():
    """Bug: ec2-003 recommended downsizing a t3.nano (no smaller size) and
    claimed 50% savings. Expected: the smallest size of a family is skipped."""
    from kosty.providers.aws.services.ec2.check_oversized_instances import check_oversized_instances
    aws = StubbedAWS()
    _ec2_cpu(aws, [_inst("i-nano", "t3.nano"), _inst("i-m5l", "m5.large"), _inst("i-m5xl", "m5.xlarge"),
                   _inst("i-new", "m5.2xlarge", LaunchTime=NOW - timedelta(hours=1))], 1.0,
             measured=["i-m5xl"])  # smallest sizes and the new instance are not even measured
    with aws:
        findings = check_oversized_instances(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["i-m5xl"]


def test_rds_smallest_class_per_family():
    """Bug: one smallest class per engine (db.t3.micro), so db.t4g.micro was
    'oversized'. Expected: the smallest class of the instance's own family."""
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [_rds(klass="db.t4g.micro")]})
    rds.add_response("describe_orderable_db_instance_options", {"OrderableDBInstanceOptions": [
        {"DBInstanceClass": "db.t3.micro"}, {"DBInstanceClass": "db.t4g.micro"}, {"DBInstanceClass": "db.t4g.small"}]},
        {"Engine": "mysql", "EngineVersion": "8.0.35"})
    aws.stub("cloudwatch")
    with aws:
        assert check_oversized_instances(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# Pricing table
# --------------------------------------------------------------------------

@pytest.mark.parametrize("itype", ["t2.micro", "t2.large", "t4g.large", "m6g.xlarge", "m7g.large", "c7g.large",
                                   "m5a.large", "r7i.large", "c7i.xlarge", "m7a.large", "r6g.large", "c6g.large"])
def test_common_ec2_types_are_priced(itype):
    """Bug: these common types were priced $0 (no sibling in the table)."""
    from kosty.providers.aws.services._pricing import ec2_monthly
    assert ec2_monthly(itype) > 0


@pytest.mark.parametrize("klass", ["db.r7g.large", "db.m7g.large", "db.r6i.large", "db.m6i.large", "db.r6i.4xlarge",
                                   "db.t4g.micro"])
def test_common_rds_classes_are_priced(klass):
    from kosty.providers.aws.services._pricing import rds_monthly
    assert rds_monthly(klass) > 0


# --------------------------------------------------------------------------
# Savings counted once across services
# --------------------------------------------------------------------------

def _finding(check_id, service, resource_id, savings, **details):
    from kosty.core.models import Finding, FindingType, Severity
    return Finding(check_id=check_id, service=service, resource_id=resource_id, region="us-east-1",
                   account_id=ACCOUNT_ID, issue="x", severity=Severity.HIGH, finding_type=FindingType.COST,
                   monthly_savings=savings, details=details)


def test_volume_of_a_stopped_instance_is_counted_once():
    """Bug: ec2-001 prices the attached volumes of a stopped instance and
    ebs-002 adds 20% for the same gp2 volume: $120 for a $100 volume.
    Expected: each volume counted once, in the scan total and the report."""
    from kosty.core.models import ScanResult
    from kosty.core.reporter import CostOptimizationReporter
    stopped = _finding("aws-ec2-001", "EC2", "i-1", 100.0, priced_volumes={"vol-1": 100.0})
    gp2 = _finding("aws-ebs-002", "EBS", "vol-1", 20.0)
    assert ScanResult(findings=[stopped, gp2]).total_savings == 100.0
    reporter = CostOptimizationReporter()
    reporter.add_results("ec2", "audit", [stopped.to_dict()], ACCOUNT_ID)
    reporter.add_results("ebs", "audit", [gp2.to_dict()], ACCOUNT_ID)
    assert "Potential Monthly Savings: $100.00" in reporter.generate_summary_report()


def test_stopped_instance_details_price_each_volume():
    from kosty.providers.aws.services.ec2.check_stopped_instances import check_stopped_instances
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [{
        "InstanceId": "i-1", "InstanceType": "m5.large",
        "StateTransitionReason": "User initiated (2020-01-01 00:00:00 GMT)",
        "BlockDeviceMappings": [{"Ebs": {"VolumeId": "vol-1"}}]}]}]})
    ec2.add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Size": 100, "VolumeType": "gp2"}]},
                     {"VolumeIds": ["vol-1"]})
    with aws:
        findings = check_stopped_instances(session=aws.session, region=aws.region)
    assert findings[0].details["priced_volumes"] == {"vol-1": 10.0}


# --------------------------------------------------------------------------
# Wrong figures and claims
# --------------------------------------------------------------------------

def test_rds_gp2_claims_no_saving():
    """Bug: rds-005 said '20% overpaying vs gp3'; RDS gp2 and gp3 storage cost
    the same. Expected: no savings figure, the real benefit (baseline IOPS)."""
    from kosty.providers.aws.services.rds.check_gp2_storage import check_gp2_storage
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [_rds(StorageType="gp2",
                                                                                AllocatedStorage=100)]})
    with aws:
        finding = check_gp2_storage(session=aws.session, region=aws.region)[0]
    assert not finding.monthly_savings and "20%" not in finding.risk and "IOPS" in finding.risk


def test_lambda_memory_check_says_what_it_measures():
    """Bug: lambda-004 claimed 'over-provisioned memory' from the duration."""
    from kosty.providers.aws.services.lambda_func.check_lambda_advanced import check_over_provisioned_memory
    aws = StubbedAWS()
    aws.stub("lambda").add_response("list_functions", {"Functions": [{
        "FunctionName": "fn", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:fn",
        "MemorySize": 1024, "Timeout": 30}]})
    dims = [{"Name": "FunctionName", "Value": "fn"}]
    # invocation-weighted average: Sum(Duration) / Sum(Invocations) (lot 22)
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/Lambda", "Duration", dims), ("AWS/Lambda", "Invocations", dims)],
                     [[1000.0], [10.0]], 86400, "Sum")
    with aws:
        issue = check_over_provisioned_memory(session=aws.session, region=aws.region)[0].issue
    assert "Over-provisioned" not in issue and "1024MB" in issue and "verify memory" in issue


def test_serverless_endpoint_is_not_idle_cost():
    """Bug: an idle serverless endpoint (no instance, costs nothing idle) was
    CRITICAL 'Idle endpoint (unknown)'. Expected: skipped."""
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_endpoints", {"Endpoints": [{"EndpointName": "ep", "EndpointArn": "arn:aws:sagemaker:us-east-1:1:endpoint/ep",
                                                      "CreationTime": OLD, "LastModifiedTime": OLD,
                                                      "EndpointStatus": "InService"}]}, {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {"EndpointName": "ep", "EndpointArn": "arn:aws:sagemaker:us-east-1:1:endpoint/ep",
                                          "EndpointConfigName": "cfg", "EndpointStatus": "InService",
                                          "CreationTime": OLD, "LastModifiedTime": OLD,
                                          "ProductionVariants": [{"VariantName": "AllTraffic"}]},
                    {"EndpointName": "ep"})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/SageMaker", "Invocations", [
        {"Name": "EndpointName", "Value": "ep"}, {"Name": "VariantName", "Value": "AllTraffic"}])],
        [[]], 86400, "Sum")
    sm.add_response("describe_endpoint_config", {"EndpointConfigName": "cfg", "EndpointConfigArn": "arn:aws:sagemaker:us-east-1:1:endpoint-config/cfg",
                                                 "CreationTime": OLD, "ProductionVariants": [{
                                                     "VariantName": "AllTraffic", "ModelName": "m",
                                                     "ServerlessConfig": {"MemorySizeInMB": 2048,
                                                                          "MaxConcurrency": 5}}]},
                    {"EndpointConfigName": "cfg"})
    with aws:
        assert check_idle_endpoints(session=aws.session, region=aws.region) == []


def test_tpm_quota_window_fits_1440_minutes():
    """Bug: now-24h..now at Period=60 is 1441 periods once CloudWatch rounds
    StartTime down: InvalidParameterCombination, the check never fired."""
    from kosty.providers.aws.services.bedrock import check_tpm_quota
    start, end = check_tpm_quota._usage_window(NOW)
    assert (end - start).total_seconds() <= 1439 * 60
    assert (end - start) >= timedelta(hours=23, minutes=58)


@pytest.mark.parametrize("name,dev", [("prod-device-db", False), ("latest-orders", False), ("orders-dev", True),
                                      ("test_db", True), ("sandbox", True), ("Staging-API", True)])
def test_environment_name_matches_whole_words(name, dev):
    """Bug: 'dev' in 'prod-device-db' / 'test' in 'latest-orders' made prod
    resources dev/test (rds-004, rds-006, backup-002)."""
    from kosty.providers.aws.services._naming import looks_non_production
    assert looks_non_production(name) is dev


def test_large_gp2_saving_includes_gp3_extras():
    """Bug: ebs-002 claimed Size*0.02; a gp2 volume over 1 TB needs gp3 IOPS
    above 3000 (and throughput) to match, which costs extra."""
    from kosty.providers.aws.services._pricing import gp2_to_gp3_monthly_saving
    # 500 GB: $50 - $40 - 125 MiB/s of throughput to match gp2 ($5) (lot 22)
    assert gp2_to_gp3_monthly_saving(500) == 5.0
    assert gp2_to_gp3_monthly_saving(2000) < 40.0


def test_service_managed_secret_is_not_unused():
    """Bug: secrets owned by a service (RDS-managed master passwords) cannot be
    deleted but were reported 'unused, $0.40/mo'."""
    from kosty.providers.aws.services.secretsmanager.check_unused_secrets import check_unused_secrets
    aws = StubbedAWS()
    aws.stub("secretsmanager").add_response("list_secrets", {"SecretList": [
        {"Name": "rds!db-1", "ARN": "arn:aws:secretsmanager:x:1:secret:rds", "OwningService": "rds",
         "CreatedDate": OLD},
        {"Name": "app", "ARN": "arn:aws:secretsmanager:x:1:secret:app", "CreatedDate": OLD}]})
    with aws:
        assert [f.resource_id for f in check_unused_secrets(session=aws.session, region=aws.region)] == ["app"]


def test_multipart_uploads_paginated_and_aged():
    """Bug: in-progress uploads counted and only the first 1000 read."""
    from kosty.providers.aws.services.s3.check_cost import check_incomplete_uploads
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    s3.add_response("list_multipart_uploads", {"Uploads": [{"Key": "new", "UploadId": "1", "Initiated": NOW}],
                                               "IsTruncated": True, "NextKeyMarker": "new",
                                               "NextUploadIdMarker": "1"}, {"Bucket": "b"})
    s3.add_response("list_multipart_uploads", {"Uploads": [{"Key": "old", "UploadId": "2", "Initiated": OLD}],
                                               "IsTruncated": False},
                    {"Bucket": "b", "KeyMarker": "new", "UploadIdMarker": "1"})
    s3.add_response("get_bucket_location", {}, {"Bucket": "b"})
    with aws:
        findings = check_incomplete_uploads(session=aws.session, region=aws.region)
    assert len(findings) == 1 and findings[0].issue.startswith("1 incomplete multipart upload")


def test_public_ipv4_price():
    """Public IPv4 addresses cost $0.005/h since 2024: $3.65/month."""
    from kosty.providers.aws.services._pricing import PUBLIC_IPV4_MONTHLY
    assert PUBLIC_IPV4_MONTHLY == 3.65


def test_eip_on_instance_stopped_a_minute_ago_is_not_reported():
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_on_stopped_instances
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_addresses", {"Addresses": [{"PublicIp": "1.1.1.1", "AllocationId": "a1",
                                                           "InstanceId": "i-1"},
                                                          {"PublicIp": "2.2.2.2", "AllocationId": "a2",
                                                           "InstanceId": "i-2"}]})
    recent = (NOW - timedelta(minutes=1)).strftime("%Y-%m-%d %H:%M:%S GMT")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-1", "State": {"Code": 80, "Name": "stopped"},
         "StateTransitionReason": f"User initiated ({recent})"},
        {"InstanceId": "i-2", "State": {"Code": 80, "Name": "stopped"},
         "StateTransitionReason": "User initiated (2020-01-01 00:00:00 GMT)"}]}]})
    with aws:
        findings = check_eips_on_stopped_instances(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["a2"] and findings[0].monthly_savings == 3.65


def test_lambda_timeout_text_at_900_seconds():
    from kosty.providers.aws.services.lambda_func.check_lambda_advanced import check_long_timeout
    aws = StubbedAWS()
    aws.stub("lambda").add_response("list_functions", {"Functions": [{
        "FunctionName": "fn", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:fn", "Timeout": 900}]})
    with aws:
        assert ">900" not in check_long_timeout(session=aws.session, region=aws.region)[0].issue


def test_inference_profiles_only_where_bedrock_is_used(monkeypatch):
    """Bug: bedrock-008 fired once per scanned region, also where Bedrock is
    never used. Expected: only regions with Bedrock activity."""
    from kosty.providers.aws.services.bedrock import check_no_inference_profiles as module
    monkeypatch.setattr(module, "bedrock_used", lambda session, region: False)
    aws = StubbedAWS()
    aws.stub("bedrock")
    with aws:
        assert module.check_no_inference_profiles(session=aws.session, region=aws.region) == []


def test_backup_managed_and_archived_snapshots():
    """Bug: snapshots managed by AWS Backup (EC2 DeleteSnapshot refuses them;
    the backup plan's retention governs them) were reported, and archive-tier
    snapshots were priced at the standard $0.05/GB instead of $0.0125/GB."""
    from kosty.providers.aws.services.snapshots_svc.check_old_snapshots import check_old_snapshots
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_snapshots", {"Snapshots": [
        {"SnapshotId": "snap-backup", "VolumeId": "vol-1", "VolumeSize": 100, "StartTime": OLD,
         "Tags": [{"Key": "aws:backup:source-resource", "Value": "arn:aws:ec2:us-east-1:1:volume/vol-1"}]},
        {"SnapshotId": "snap-archive", "VolumeId": "vol-2", "VolumeSize": 100, "StartTime": OLD,
         "StorageTier": "archive"}]}, {"OwnerIds": [ACCOUNT_ID]})
    ec2.add_response("describe_images", {"Images": []}, {"Owners": ["self"], "IncludeDisabled": True})
    with aws:
        findings = check_old_snapshots(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.monthly_savings) for f in findings] == [("snap-archive", 1.25)]
