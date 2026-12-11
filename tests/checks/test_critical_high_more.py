"""Positive / negative cases for CRITICAL and HIGH branches no test exercised.

Found by the third audit (coverage of every check able to emit CRITICAL/HIGH):
the most common real case of aws-s3-013 (no account Block Public Access at
all), s3-006, s3-007, s3-003, guardduty-001, cloudtrail-001, rds-002, rds-012,
apigateway-010, and the organization account listing.
"""

import asyncio
import json
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock, patch

import pytest
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)


def _buckets(s3, *names):
    s3.add_response("list_buckets", {"Buckets": [{"Name": n} for n in names]})


# --------------------------------------------------------------------------
# S3
# --------------------------------------------------------------------------

@pytest.mark.parametrize("configured,expected", [(False, ["b"]), (True, [])])
def test_s3_006_bucket_without_encryption(configured, expected):
    from kosty.providers.aws.services.s3.check_no_encryption import check_no_encryption
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    _buckets(s3, "b")
    if configured:
        s3.add_response("get_bucket_encryption", {"ServerSideEncryptionConfiguration": {"Rules": [
            {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"}}]}}, {"Bucket": "b"})
    else:
        s3.add_client_error("get_bucket_encryption", "ServerSideEncryptionConfigurationNotFoundError", "none", 404,
                            expected_params={"Bucket": "b"})
        s3.add_response("get_bucket_location", {}, {"Bucket": "b"})
    with aws:
        findings = check_no_encryption(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == expected
    assert all(f.severity.value == "critical" for f in findings)


@pytest.mark.parametrize("answer,severity", [
    (None, "critical"),  # NoSuchPublicAccessBlockConfiguration: the most common real case
    ({"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False, "RestrictPublicBuckets": True},
     "high"),
    ({"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True},
     None),
])
def test_s3_013_account_block_public_access(answer, severity):
    from kosty.providers.aws.services.s3.check_data_protection import check_no_account_public_access_block
    aws = StubbedAWS()
    control = aws.stub("s3control")
    if answer is None:
        control.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration", "none", 404,
                                 expected_params={"AccountId": ACCOUNT_ID})
    else:
        control.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": answer},
                             {"AccountId": ACCOUNT_ID})
    with aws:
        findings = check_no_account_public_access_block(session=aws.session, region=aws.region)
    assert [f.severity.value for f in findings] == ([severity] if severity else [])


@pytest.mark.parametrize("status,flagged", [("Suspended", True), (None, True), ("Enabled", False)])
def test_s3_007_versioning(status, flagged):
    from kosty.providers.aws.services.s3.check_no_versioning import check_no_versioning
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    _buckets(s3, "b")
    s3.add_response("get_bucket_versioning", {"Status": status} if status else {}, {"Bucket": "b"})
    if flagged:
        s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
    with aws:
        findings = check_no_versioning(session=aws.session, region=aws.region)
    assert bool(findings) is flagged
    if flagged:
        assert findings[0].region == "eu-west-1"


def test_s3_003_lifecycle_missing_on_a_bucket_with_data():
    from kosty.providers.aws.services.s3.check_cost import check_no_lifecycle
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    _buckets(s3, "data", "empty")
    for name, contents in (("data", [{"Key": "k"}]), ("empty", None)):
        s3.add_response("get_bucket_location", {}, {"Bucket": name})
        s3.add_client_error("get_bucket_lifecycle_configuration", "NoSuchLifecycleConfiguration", "none", 404,
                            expected_params={"Bucket": name})
        s3.add_response("list_objects_v2", {"Contents": contents} if contents else {},
                        {"Bucket": name, "MaxKeys": 1})
        if not contents:   # no current object: the check looks for old versions too (none)
            s3.add_response("list_object_versions", {}, {"Bucket": name, "MaxKeys": 1})
    with aws:
        findings = check_no_lifecycle(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.severity.value) for f in findings] == [("data", "high")]


# --------------------------------------------------------------------------
# GuardDuty, CloudTrail
# --------------------------------------------------------------------------

@pytest.mark.parametrize("detectors,status,expected", [
    ([], None, "GuardDuty not enabled in this region"),
    (["d1"], "DISABLED", "GuardDuty detector is disabled"),
    (["d1"], "ENABLED", None),
])
def test_guardduty_001(detectors, status, expected):
    from kosty.providers.aws.services.guardduty.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    gd = aws.stub("guardduty")
    gd.add_response("list_detectors", {"DetectorIds": detectors})
    if status:
        gd.add_response("get_detector", {"ServiceRole": "r", "Status": status}, {"DetectorId": "d1"})
    with aws:
        findings = check_not_enabled(session=aws.session, region=aws.region)
    assert [f.issue for f in findings] == ([expected] if expected else [])


@pytest.mark.parametrize("trails,logging,issue", [
    ([], None, "No CloudTrail trail configured"),
    ([{"Name": "t", "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/t", "IsMultiRegionTrail": True,
       "HomeRegion": "us-east-1"}], False, "CloudTrail trail(s) exist but logging is stopped"),
])
def test_cloudtrail_001_critical_cases(trails, logging, issue):
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    ct = aws.stub("cloudtrail")
    ct.add_response("describe_trails", {"trailList": trails}, {"includeShadowTrails": True})
    if trails:
        ct.add_response("get_trail_status", {"IsLogging": logging}, {"Name": ANY})
    ct.add_response("list_event_data_stores", {"EventDataStores": []}, {})   # no CloudTrail Lake store (lot 179)
    with aws:
        findings = check_not_enabled(session=aws.session, region=aws.region)
    assert [(f.issue, f.severity.value) for f in findings] == [(issue, "critical")]


# --------------------------------------------------------------------------
# RDS
# --------------------------------------------------------------------------

def _db(**extra):
    db = {"DBInstanceIdentifier": "db1", "DBInstanceClass": "db.m5.xlarge", "DBInstanceStatus": "available",
          "Engine": "mysql", "EngineVersion": "8.0.35", "InstanceCreateTime": OLD,
          "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:db1"}
    db.update(extra)
    return db


def test_rds_002_oversized_database():
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [_db()]})
    rds.add_response("describe_orderable_db_instance_options", {"OrderableDBInstanceOptions": [
        {"DBInstanceClass": "db.m5.large"}, {"DBInstanceClass": "db.m5.xlarge"}]},
        {"Engine": "mysql", "EngineVersion": "8.0.35"})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "CPUUtilization",
                                               [{"Name": "DBInstanceIdentifier", "Value": "db1"}])],
                     [[4.0]], 3600, "Average")
    rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})   # lot 163
    with aws:
        findings = check_oversized_instances(session=aws.session, region=aws.region)
    assert len(findings) == 1 and findings[0].severity.value == "high" and findings[0].monthly_savings > 0


@pytest.mark.parametrize("db,flagged", [
    (_db(BackupRetentionPeriod=0), True),
    (_db(BackupRetentionPeriod=0, ReadReplicaSourceDBInstanceIdentifier="primary"), False),
    (_db(BackupRetentionPeriod=7), False),
])
def test_rds_012_backups_disabled(db, flagged):
    from kosty.providers.aws.services.rds.check_disabled_backups import check_disabled_backups
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]})
    with aws:
        assert bool(check_disabled_backups(session=aws.session, region=aws.region)) is flagged


# --------------------------------------------------------------------------
# API Gateway: CloudFront bypass
# --------------------------------------------------------------------------

def _distribution(api_id):
    return {"DistributionList": {"Items": [{"Origins": {"Items": [
        {"Id": "o", "DomainName": f"{api_id}.execute-api.us-east-1.amazonaws.com"}]}}]}}


@pytest.mark.parametrize("policy,issue", [
    (None, "CloudFront bypass — no resource policy restricting direct access"),
    ({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "*"}]},
     "CloudFront bypass — resource policy does not restrict to CloudFront"),
    ({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "*",
                     "Condition": {"StringEquals": {"aws:Referer": "secret"}}}]}, None),
])
def test_apigateway_010_cloudfront_bypass(policy, issue):
    from kosty.providers.aws.services.apigateway.check_cloudfront_bypass import check_cloudfront_bypass
    aws = StubbedAWS()
    cf = MagicMock()
    cf.can_paginate.return_value = False
    cf.list_distributions.return_value = _distribution("a1")
    api = {"id": "a1", "name": "api"}
    if policy is not None:
        api["policy"] = json.dumps(policy).replace('"', '\\"')
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [api]})
    aws._clients["cloudfront"] = cf
    with aws:
        findings = check_cloudfront_bypass(session=aws.session, region=aws.region)
    assert [f.issue for f in findings] == ([issue] if issue else [])


# --------------------------------------------------------------------------
# Organization account listing
# --------------------------------------------------------------------------

def _scanner(**kwargs):
    from kosty.core.engine_scanner import EngineScanner
    with patch.object(EngineScanner, "_load_plugins"):
        return EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), **kwargs)


def test_org_accounts_active_and_every_page():
    """Only ACTIVE accounts, from every page of ListAccounts."""
    org = MagicMock()
    org.get_paginator.return_value.paginate.return_value = [
        {"Accounts": [{"Id": "111111111111", "Status": "ACTIVE"}, {"Id": "222222222222", "Status": "SUSPENDED"}]},
        {"Accounts": [{"Id": "333333333333", "Status": "ACTIVE"}]}]
    session = MagicMock()
    session.client.return_value = org
    assert asyncio.run(_scanner()._list_org_accounts(session)) == ["111111111111", "333333333333"]
    org.get_paginator.assert_called_with("list_accounts")


def test_org_accounts_listed_from_the_admin_account():
    """--org-admin-account-id: ListAccounts runs in the assumed admin session."""
    scanner = _scanner(org_admin_account_id="999999999999")
    admin = MagicMock()
    admin.client.return_value.get_paginator.return_value.paginate.return_value = [
        {"Accounts": [{"Id": "111111111111", "Status": "ACTIVE"}]}]
    assumed = []

    async def assume(session, account_id):
        assumed.append(account_id)
        return admin

    scanner._assume_role = assume
    assert asyncio.run(scanner._list_org_accounts(MagicMock())) == ["111111111111"]
    assert assumed == ["999999999999"]
