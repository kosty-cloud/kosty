"""Regression tests: list/describe calls read every page.

Bug: most checks called ``client.describe_x()`` once, so only the first page
(25 REST APIs, 50 Lambda functions, 100 RDS instances / SNS topics / hosted
zones ...) was audited, silently. Each test serves two pages through botocore
Stubber, with the continuation token pinned in ``expected_params``, and
asserts the resource on page 2 is analysed.
"""

from datetime import datetime, timezone
from unittest.mock import MagicMock

from botocore.stub import ANY

import pytest

from kosty.providers.aws.pagination import iter_items, iter_pages
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stubbed_client

NOW = datetime.now(timezone.utc)


# --------------------------------------------------------------------------
# helper
# --------------------------------------------------------------------------

def test_iter_pages_follows_manual_token():
    client = MagicMock()
    client.can_paginate.return_value = False
    client.op.side_effect = [{"Items": [1], "NextMarker": "m"}, {"Items": [2]}]
    assert list(iter_items(client, "op", "Items", token_out="NextMarker", Scope="X")) == [1, 2]
    assert client.op.call_args_list[1].kwargs == {"Scope": "X", "NextMarker": "m"}


def test_iter_pages_stops_on_repeated_token():
    client = MagicMock()
    client.can_paginate.return_value = False
    client.op.return_value = {"Items": [1], "NextToken": "same"}
    assert len(list(iter_pages(client, "op"))) == 2


def test_iter_pages_uses_botocore_paginator():
    rds, stub = stubbed_client("rds")
    stub.add_response("describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "a"}], "Marker": "m2"}, {})
    stub.add_response("describe_db_instances", {"DBInstances": [{"DBInstanceIdentifier": "b"}]}, {"Marker": "m2"})
    with stub:
        assert [d["DBInstanceIdentifier"] for d in iter_items(rds, "describe_db_instances", "DBInstances")] == ["a", "b"]


# --------------------------------------------------------------------------
# checks
# --------------------------------------------------------------------------

def _db(name, **extra):
    return {"DBInstanceIdentifier": name, "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:{name}",
            "Engine": "postgres", "EngineVersion": "16.3", **extra}


def test_rds_checks_read_past_100_instances():
    from kosty.providers.aws.services.rds.check_publicly_accessible import check_publicly_accessible
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [_db("private", PubliclyAccessible=False)],
                                               "Marker": "m2"}, {})
    rds.add_response("describe_db_instances", {"DBInstances": [_db("public", PubliclyAccessible=True)]},
                     {"Marker": "m2"})
    with aws:
        findings = check_publicly_accessible(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["public"]


def test_apigateway_reads_past_25_rest_apis():
    from kosty.providers.aws.services.apigateway.check_no_authorization import check_no_authorization
    aws = StubbedAWS()
    apigw = aws.stub("apigateway")
    apigw.add_response("get_rest_apis", {"items": [], "position": "p2"}, {})
    apigw.add_response("get_rest_apis", {"items": [{"id": "a2", "name": "second"}]}, {"position": "p2"})
    apigw.add_response("get_resources", {"items": [], "position": "r2"}, {"restApiId": "a2", "embed": ["methods"]})
    apigw.add_response("get_resources", {"items": [{"id": "r9", "path": "/late", "resourceMethods": {
        "GET": {"httpMethod": "GET", "authorizationType": "NONE"}}}]},
        {"restApiId": "a2", "position": "r2", "embed": ["methods"]})
    with aws:
        findings = check_no_authorization(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["second:GET /late"]


def test_sns_reads_past_100_topics():
    from kosty.providers.aws.services.sns.check_no_encryption import check_no_encryption
    aws = StubbedAWS()
    sns = aws.stub("sns")
    arn2 = f"arn:aws:sns:us-east-1:{ACCOUNT_ID}:late"
    sns.add_response("list_topics", {"Topics": [], "NextToken": "t2"}, {})
    sns.add_response("list_topics", {"Topics": [{"TopicArn": arn2}]}, {"NextToken": "t2"})
    sns.add_response("get_topic_attributes", {"Attributes": {}}, {"TopicArn": arn2})
    with aws:
        findings = check_no_encryption(session=aws.session, region=aws.region)
    assert len(findings) == 1


def test_route53_reads_past_100_zones():
    from kosty.providers.aws.services.route53.check_unused_hosted_zones import check_unused_hosted_zones
    aws = StubbedAWS()
    r53 = aws.stub("route53")
    zone = {"Id": "/hostedzone/Z2", "Name": "late.example.", "CallerReference": "c",
            "ResourceRecordSetCount": 2}
    r53.add_response("list_hosted_zones", {"HostedZones": [], "IsTruncated": True, "NextMarker": "z2",
                                           "Marker": "", "MaxItems": "100"}, {})
    r53.add_response("list_hosted_zones", {"HostedZones": [zone], "IsTruncated": False, "Marker": "z2",
                                           "MaxItems": "100"}, {"Marker": "z2"})
    r53.add_response("list_resource_record_sets", {
        "ResourceRecordSets": [{"Name": "late.example.", "Type": "NS"}, {"Name": "late.example.", "Type": "SOA"}],
        "IsTruncated": False, "MaxItems": "10"}, {"HostedZoneId": "/hostedzone/Z2", "MaxItems": "10"})
    with aws:
        findings = check_unused_hosted_zones(session=aws.session, region=aws.region)
    assert len(findings) == 1


def test_dynamodb_reads_past_100_tables():
    from kosty.providers.aws.services.dynamodb.check_idle_tables import check_idle_tables
    aws = StubbedAWS()
    ddb = aws.stub("dynamodb")
    ddb.add_response("list_tables", {"TableNames": [], "LastEvaluatedTableName": "first"}, {})
    ddb.add_response("list_tables", {"TableNames": ["late"]}, {"ExclusiveStartTableName": "first"})
    ddb.add_response("describe_table", {"Table": {"TableName": "late",
                                                  "BillingModeSummary": {"BillingMode": "PAY_PER_REQUEST"}}},
                     {"TableName": "late"})
    aws.stub("cloudwatch")  # on-demand table: no metric call expected
    with aws:
        assert check_idle_tables(session=aws.session, region=aws.region) == []


def test_backup_vaults_read_every_page():
    from kosty.providers.aws.services.backup.check_empty_backup_vaults import check_empty_backup_vaults
    aws = StubbedAWS()
    backup = aws.stub("backup")
    backup.add_response("list_backup_vaults", {"BackupVaultList": [], "NextToken": "v2"}, {})
    backup.add_response("list_backup_vaults", {"BackupVaultList": [
        {"BackupVaultName": "late", "BackupVaultArn": "arn:aws:backup:us-east-1:1:backup-vault:late",
         "NumberOfRecoveryPoints": 0}]}, {"NextToken": "v2"})
    with aws:
        assert len(check_empty_backup_vaults(session=aws.session, region=aws.region)) == 1


def test_ec2_instances_read_every_page():
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [{
        "GroupId": "sg-1", "GroupName": "g", "Description": "d",
        "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                           "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]})
    ec2.add_response("describe_instances", {"Reservations": [], "NextToken": "i2"}, {})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-late", "PublicIpAddress": "1.2.3.4", "SecurityGroups": [{"GroupId": "sg-1"}]}]}]},
        {"NextToken": "i2"})
    with aws:
        assert [f.resource_id for f in check_ssh_open(session=aws.session, region=aws.region)] == ["i-late"]


def test_s3_buckets_read_every_page():
    from kosty.providers.aws.services.s3.check_public_read import check_public_read
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [], "ContinuationToken": "b2"}, {})
    s3.add_response("list_buckets", {"Buckets": [{"Name": "late", "CreationDate": NOW}]},
                    {"ContinuationToken": "b2"})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",   # no bucket BPA
                        expected_params={"Bucket": "late"})
    s3.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": [
        {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
         "Permission": "READ"}]}, {"Bucket": "late"})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "late"})
    aws.no_account_public_access_block()
    with aws:
        assert [f.resource_id for f in check_public_read(session=aws.session, region=aws.region)] == ["late"]


def test_sagemaker_training_jobs_past_first_20():
    """Bug: MaxResults=20 meant only the 20 most recent jobs were inspected."""
    from kosty.providers.aws.services.sagemaker.check_no_spot_training import check_no_spot_training
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    job = lambda name: {"TrainingJobName": name, "TrainingJobArn": f"arn:aws:sagemaker:us-east-1:1:training-job/{name}",
                        "CreationTime": NOW, "TrainingJobStatus": "Completed"}
    params = {"CreationTimeAfter": ANY, "StatusEquals": "Completed", "SortBy": "CreationTime",
              "SortOrder": "Descending"}
    sm.add_response("list_training_jobs", {"TrainingJobSummaries": [], "NextToken": "j2"}, params)
    sm.add_response("list_training_jobs", {"TrainingJobSummaries": [job("late")]}, dict(params, NextToken="j2"))
    sm.add_response("describe_training_job", {
        "TrainingJobName": "late", "TrainingJobArn": job("late")["TrainingJobArn"], "CreationTime": NOW,
        "TrainingJobStatus": "Completed", "SecondaryStatus": "Completed",
        "AlgorithmSpecification": {"TrainingInputMode": "File", "TrainingImage": "img"},
        "ResourceConfig": {"InstanceCount": 1, "VolumeSizeInGB": 10, "InstanceType": "ml.p3.2xlarge"},
        "StoppingCondition": {"MaxRuntimeInSeconds": 86400}, "ModelArtifacts": {"S3ModelArtifacts": "s3://b/k"},
        "RoleArn": "arn:aws:iam::123456789012:role/r", "TrainingTimeInSeconds": 7200,
        "EnableManagedSpotTraining": False}, {"TrainingJobName": "late"})
    with aws:
        findings = check_no_spot_training(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["late"]


def test_opensearch_describe_domains_in_batches_of_five():
    """Bug: all domain names were sent in one DescribeDomains call (max 5), so 6+
    domains failed the whole OpenSearch section for the region."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    names = [f"domain-{n}" for n in range(7)]
    aws = StubbedAWS()
    os_stub = aws.stub("opensearch")
    os_stub.add_response("list_domain_names", {"DomainNames": [{"DomainName": n} for n in names]})

    def status(name):
        return {"DomainId": f"1/{name}", "DomainName": name, "ARN": f"arn:aws:es:us-east-1:1:domain/{name}",
                "ClusterConfig": {}, "VPCOptions": {"VPCId": "vpc-1"}}

    os_stub.add_response("describe_domains", {"DomainStatusList": [status(n) for n in names[:5]]},
                         {"DomainNames": names[:5]})
    os_stub.add_response("describe_domains", {"DomainStatusList": [status(n) for n in names[5:]]},
                         {"DomainNames": names[5:]})
    with aws:
        PublicExposureService()._check_opensearch(aws.session, aws.region)


def test_cloudfront_exposure_runs_on_primary_region_not_only_us_east_1():
    """Bug: CloudFront (global) was only scanned when us-east-1 was among the regions."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS(region="eu-west-1")
    aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0}})
    with aws:
        assert PublicExposureService()._check_cloudfront(aws.session, "eu-west-1", "eu-west-1") == []
