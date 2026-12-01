"""Regression tests (lot 10c): wrong numbers and per-resource robustness.

Offline: botocore Stubber via tests.aws_stubs.StubbedAWS, MagicMock for Logs Insights.
"""

import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import pytest
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)


def test_low_io_iops_is_operations_per_second():
    """Bug: total/(days*24) is operations per *hour*, labelled IOPS (3600x off).
    Expected: (read + write operations) / seconds of the window. (Lot 16: the
    threshold is average IOPS, ebs_iops, default 1 — see test_regress_lot16_cost.)"""
    from kosty.providers.aws.services.ebs.check_low_io_volumes import check_low_io_volumes
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_volumes", {"Volumes": [{"VolumeId": "vol-1", "Size": 100}]},
                                 {"Filters": [{"Name": "status", "Values": ["in-use"]}]})
    ops_per_7_days = 0.5 * 7 * 86400 / 2  # 0.5 IOPS on average, split between reads and writes
    dims = [{"Name": "VolumeId", "Value": "vol-1"}]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/EBS", "VolumeReadOps", dims), ("AWS/EBS", "VolumeWriteOps", dims)],
                     [[ops_per_7_days], [ops_per_7_days]], 3600, "Sum")
    with aws:
        findings = check_low_io_volumes(session=aws.session, region=aws.region)
    assert len(findings) == 1 and "0.5 IOPS average over 7 days" in findings[0].issue


def test_stopped_instance_saving_uses_volume_type_price():
    """Bug: aws-ec2-001 used the flat $0.10/GB, ignoring io1 provisioned IOPS."""
    from kosty.providers.aws.services.ec2.check_stopped_instances import _attached_ebs
    ec2 = MagicMock()
    ec2.can_paginate.return_value = False
    ec2.describe_volumes.return_value = {"Volumes": [{"VolumeId": "v", "Size": 100, "VolumeType": "io1",
                                                      "Iops": 1000}]}
    inst = {"BlockDeviceMappings": [{"Ebs": {"VolumeId": "v"}}]}
    gb, cost, per_volume = _attached_ebs(ec2, inst)
    assert (gb, cost) == (100, pytest.approx(12.5 + 65.0)) and per_volume == {"v": pytest.approx(77.5)}


def _replica(source="primary"):
    return {"DBInstanceIdentifier": "rep", "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:rep",
            "ReadReplicaSourceDBInstanceIdentifier": source}


def test_replica_with_connections_is_used():
    """Bug: summing ReadIOPS (disk I/O rate) made cache-served replicas 'unused'."""
    from kosty.providers.aws.services.rds.check_unused_read_replicas import check_unused_read_replicas
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [_replica()]})
    stub_metric_data(aws.stub("cloudwatch"), [(
        "AWS/RDS", "DatabaseConnections", [{"Name": "DBInstanceIdentifier", "Value": "rep"}])],
        [[12.0]], 86400, "Maximum")
    with aws:
        assert check_unused_read_replicas(session=aws.session, region=aws.region) == []


def test_cross_region_replica_is_not_reported():
    from kosty.providers.aws.services.rds.check_unused_read_replicas import check_unused_read_replicas
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [
        _replica(source="arn:aws:rds:eu-west-1:123456789012:db:primary")]})
    aws.stub("cloudwatch")
    with aws:
        assert check_unused_read_replicas(session=aws.session, region=aws.region) == []


def test_tpm_check_ignores_daily_quotas_and_uses_recommended_statistic():
    """Bug: 'token' matched tokens-per-day quotas and Maximum over 1 h was used
    instead of the per-minute Sum Service Quotas recommends."""
    from kosty.providers.aws.services.bedrock.check_tpm_quota import check_tpm_quota_high_usage
    usage = {"MetricNamespace": "AWS/Usage", "MetricName": "CallCount", "MetricDimensions": {"Service": "Bedrock"},
             "MetricStatisticRecommendation": "Sum"}
    aws = StubbedAWS()
    aws.stub("service-quotas").add_response("list_service_quotas", {"Quotas": [
        {"QuotaName": "On-demand model inference tokens per day for X", "Value": 1000.0, "UsageMetric": usage},
        {"QuotaName": "On-demand model inference tokens per minute for X", "Value": 1000.0, "UsageMetric": usage},
    ]}, {"ServiceCode": "bedrock"})
    aws.stub("cloudwatch").add_response(
        "get_metric_statistics", {"Datapoints": [{"Sum": 950.0, "Timestamp": NOW}]},
        {"Namespace": "AWS/Usage", "MetricName": "CallCount", "Dimensions": [{"Name": "Service", "Value": "Bedrock"}],
         "StartTime": ANY, "EndTime": ANY, "Period": 60, "Statistics": ["Sum"]})
    with aws:
        findings = check_tpm_quota_high_usage(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["On-demand model inference tokens per minute for X"]


def test_alarm_on_one_dimension_does_not_hide_the_others():
    """Bug: alarm matching ignored dimensions; one alarm hid every billed
    dimension combination of the metric."""
    from kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics import check_unused_custom_metrics
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": [{"AlarmName": "a", "Namespace": "App", "MetricName": "Lat",
                                                          "Dimensions": [{"Name": "Host", "Value": "h1"}]}]})
    cw.add_response("list_metrics", {"Metrics": [
        {"Namespace": "App", "MetricName": "Lat", "Dimensions": [{"Name": "Host", "Value": "h1"}]},
        {"Namespace": "App", "MetricName": "Lat", "Dimensions": [{"Name": "Host", "Value": "h2"}]}]})
    with aws:
        findings = check_unused_custom_metrics(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["App/Lat[Host=h2]"]


@pytest.mark.parametrize("statuses,expected", [
    (["Running", "Complete"], [[{"field": "n", "value": "1"}]]),
    (["Failed"], None),
    (["Cancelled"], None),
])
def test_logs_insights_only_complete_queries_yield_rows(statuses, expected):
    """Bug: partial results of a still-Running query were used, Failed/Cancelled
    were treated like Complete, and timed-out queries were never stopped."""
    from kosty.providers.aws.services.bedrock._logs_insights import run_query
    logs = MagicMock()
    logs.start_query.return_value = {"queryId": "q"}
    logs.get_query_results.side_effect = [{"status": s, "results": [[{"field": "n", "value": "1"}]]}
                                          for s in statuses]
    assert run_query(logs, sleep=lambda s: None, logGroupName="g", startTime=0, endTime=1,
                     queryString="x") == expected


def test_logs_insights_timeout_stops_the_query():
    from kosty.providers.aws.services.bedrock._logs_insights import run_query
    logs = MagicMock()
    logs.start_query.return_value = {"queryId": "q"}
    logs.get_query_results.return_value = {"status": "Running", "results": [[1]]}
    assert run_query(logs, timeout=3, sleep=lambda s: None, logGroupName="g") is None
    logs.stop_query.assert_called_once_with(queryId="q")


def test_one_failing_user_does_not_stop_the_mfa_check():
    from kosty.providers.aws.services.iam.check_all_users_mfa import check_all_users_mfa
    aws = StubbedAWS()
    iam = aws.stub("iam")
    users = [{"UserName": n, "UserId": f"AIDA{n.upper()}{'X' * (16 - len(n))}", "Path": "/",
              "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{n}", "CreateDate": OLD} for n in ("first", "second")]
    iam.add_response("list_users", {"Users": users})
    iam.add_client_error("get_login_profile", "Throttling", expected_params={"UserName": "first"})
    iam.add_response("get_login_profile", {"LoginProfile": {"UserName": "second", "CreateDate": OLD}},
                     {"UserName": "second"})
    iam.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": "second"})
    with aws:
        findings = check_all_users_mfa(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["second"]


def test_multi_az_db_cluster_reads_the_cluster_parameter_group():
    """Bug: non-Aurora Multi-AZ DB clusters were read from the instance group."""
    from kosty.providers.aws.services.rds.check_no_ssl_enforcement import check_no_ssl_enforcement
    aws = StubbedAWS()
    rds = aws.stub("rds")
    members = [{"DBInstanceIdentifier": f"m{n}", "DBInstanceArn": f"arn:aws:rds:us-east-1:1:db:m{n}",
                "Engine": "postgres", "DBClusterIdentifier": "maz",
                "DBParameterGroups": [{"DBParameterGroupName": "default.postgres16"}]} for n in (1, 2)]
    rds.add_response("describe_db_instances", {"DBInstances": members})
    rds.add_response("describe_db_clusters", {"DBClusters": [{"DBClusterIdentifier": "maz",
                                                              "DBClusterParameterGroup": "tls-on"}]},
                     {"DBClusterIdentifier": "maz"})
    rds.add_response("describe_db_cluster_parameters", {"Parameters": [
        {"ParameterName": "rds.force_ssl", "ParameterValue": "1"}]}, {"DBClusterParameterGroupName": "tls-on"})
    with aws:  # one describe_db_clusters for both members (cached)
        assert check_no_ssl_enforcement(session=aws.session, region=aws.region) == []


def test_unreadable_account_block_is_not_reported_as_missing():
    """Bug: AccessDenied on s3control was turned into 'Account PublicAccessBlock ✗'."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("s3control").add_client_error("get_public_access_block", "AccessDenied",
                                           expected_params={"AccountId": ACCOUNT_ID})
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "pub", "CreationDate": NOW}]})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                        expected_params={"Bucket": "pub"})
    s3.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": [{"Grantee": {
        "Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]},
        {"Bucket": "pub"})
    aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0}})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "pub"})
    with aws:
        results = PublicExposureService()._check_s3_public(aws.session, aws.region)
    # lot 73: listed as "unknown" (neither missing nor present), so the rating
    # does not depend on what the scan could read
    assert not any("PublicAccessBlock ✗" in p or "PublicAccessBlock ✓" in p for p in results[0]["Protections"])
