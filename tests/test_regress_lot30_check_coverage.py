"""Regression tests for lot 30 (3.12.0): finding paths no test executed (5th audit).

For every check below, inverting or disabling the condition that builds the
Finding left the whole suite green. Each test pins one configuration that
must be flagged and at least one realistic safe configuration that must not.
Every check runs under a contained-error collector that must stay empty, so
an unstubbed call swallowed by handle_check_error cannot fake a "not flagged".
"""

import json
from contextlib import contextmanager
from datetime import datetime, timezone

import pytest
from unittest.mock import patch

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, REGION, StubbedAWS

NOW = datetime.now(timezone.utc)
FILTER = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]}


@contextmanager
def _clean():
    """Fail when the check contained an error (e.g. an API call the test did not stub)."""
    with collect_contained_errors("lot30", REGION) as errors:
        yield errors
    assert errors.messages == []


# --------------------------------------------------------------------------
# KMS
# --------------------------------------------------------------------------

@pytest.mark.parametrize("rotation,expected", [(False, ["alias/app"]), (True, [])])
def test_kms_001_key_without_rotation(rotation, expected):
    """Bug: no test reached the finding. Expected: an enabled symmetric CMK
    without rotation is flagged (under its alias); a rotated key is not."""
    from kosty.providers.aws.services.kms.check_no_key_rotation import check_no_key_rotation
    arn = f"arn:aws:kms:{REGION}:{ACCOUNT_ID}:key/k1"
    aws = StubbedAWS()
    kms = aws.stub("kms")
    kms.add_response("list_keys", {"Keys": [{"KeyId": "k1", "KeyArn": arn}]}, {})
    kms.add_response("describe_key", {"KeyMetadata": {
        "KeyId": "k1", "Arn": arn, "KeyManager": "CUSTOMER", "KeyState": "Enabled",
        "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"}}, {"KeyId": "k1"})
    kms.add_response("get_key_rotation_status", {"KeyRotationEnabled": rotation}, {"KeyId": "k1"})
    if not rotation:
        kms.add_response("list_aliases", {"Aliases": [{"AliasName": "alias/app", "TargetKeyId": "k1"}]},
                         {"KeyId": "k1"})
    with aws, _clean():
        findings = check_no_key_rotation(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == expected
    assert all(f.check_id == "aws-kms-001" and f.arn == arn for f in findings)


# --------------------------------------------------------------------------
# IAM password policy (iam-010, iam-011)
# --------------------------------------------------------------------------

STRONG = {"MinimumPasswordLength": 14, "RequireUppercaseCharacters": True, "RequireLowercaseCharacters": True,
          "RequireNumbers": True, "RequireSymbols": True, "MaxPasswordAge": 90}


def _password_policy(policy):
    aws = StubbedAWS()
    iam = aws.stub("iam")
    if policy is None:
        iam.add_client_error("get_account_password_policy", "NoSuchEntity", "no policy", 404, expected_params={})
    else:
        iam.add_response("get_account_password_policy", {"PasswordPolicy": policy}, {})
    return aws


@pytest.mark.parametrize("policy,expected", [
    (None, ["No password policy configured"]),
    ({"MinimumPasswordLength": 6}, ["Weak password policy: min length < 8, no uppercase, no numbers, no symbols"]),
    ({**STRONG, "MinimumPasswordLength": 7}, ["Weak password policy: min length < 8"]),
    ({**STRONG, "RequireUppercaseCharacters": False}, ["Weak password policy: no uppercase"]),
    ({**STRONG, "RequireNumbers": False}, ["Weak password policy: no numbers"]),
    ({**STRONG, "RequireSymbols": False}, ["Weak password policy: no symbols"]),
    (STRONG, []),
])
def test_iam_010_weak_or_missing_password_policy(policy, expected):
    """Bug: neither the NoSuchEntity branch nor the weak-policy finding ran in
    a test. Expected: no policy or any missing requirement is flagged; a
    strong policy is not."""
    from kosty.providers.aws.services.iam.check_password_policy import check_weak_password_policy
    aws = _password_policy(policy)
    with aws, _clean():
        findings = check_weak_password_policy(session=aws.session, region=aws.region)
    assert [f.issue for f in findings] == expected
    assert all(f.check_id == "aws-iam-010" for f in findings)


@pytest.mark.parametrize("policy,expected", [
    (None, ["No password policy — no rotation enforced"]),
    ({**STRONG, "MaxPasswordAge": 365}, ["Password rotation not enforced (max age: 365)"]),
    ({k: v for k, v in STRONG.items() if k != "MaxPasswordAge"}, ["Password rotation not enforced (max age: none)"]),
    (STRONG, []),
    ({**STRONG, "MaxPasswordAge": 30}, []),
])
def test_iam_011_password_rotation(policy, expected):
    """Bug: no test reached the iam-011 findings. Expected: no policy, no max
    age or a max age above 90 days is flagged; 90 days or less is not."""
    from kosty.providers.aws.services.iam.check_password_policy import check_no_password_rotation
    aws = _password_policy(policy)
    with aws, _clean():
        findings = check_no_password_rotation(session=aws.session, region=aws.region)
    assert [f.issue for f in findings] == expected
    assert all(f.check_id == "aws-iam-011" for f in findings)


# --------------------------------------------------------------------------
# IAM inline policies (iam-013)
# --------------------------------------------------------------------------

def _inline(name):
    return [{"PolicyName": name, "PolicyDocument": '{"Version":"2012-10-17","Statement":[]}'}]


@pytest.mark.parametrize("with_inline,expected", [
    (True, [("bob", 'Inline policy "u-inline" on user'), ("ops", 'Inline policy "g-inline" on group'),
            ("app", 'Inline policy "r-inline" on role')]),
    (False, []),
])
def test_iam_013_inline_policies_snapshot(with_inline, expected):
    """Bug: the snapshot path never produced a finding in a test. Expected:
    inline policies on a user, group and role are flagged (service-linked
    roles skipped); principals with managed policies only are not."""
    from kosty.providers.aws.services.iam.check_inline_policies import check_inline_policies
    arn = f"arn:aws:iam::{ACCOUNT_ID}"
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [{"UserName": "bob", "Arn": f"{arn}:user/bob", "GroupList": ["ops"],
                            "UserPolicyList": _inline("u-inline") if with_inline else []}],
        "GroupDetailList": [{"GroupName": "ops", "Arn": f"{arn}:group/ops",
                             "GroupPolicyList": _inline("g-inline") if with_inline else []}],
        "RoleDetailList": [
            {"RoleName": "app", "Path": "/", "Arn": f"{arn}:role/app",
             "RolePolicyList": _inline("r-inline") if with_inline else []},
            {"RoleName": "AWSServiceRoleForSupport", "Path": "/aws-service-role/support.amazonaws.com/",
             "Arn": f"{arn}:role/aws-service-role/AWSServiceRoleForSupport",
             "RolePolicyList": _inline("slr-inline")}],
        "Policies": [], "IsTruncated": False}, FILTER)
    with aws, _clean():
        findings = check_inline_policies(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.issue) for f in findings] == expected


@pytest.mark.parametrize("with_inline,expected", [
    (True, [("bob", 'Inline policy "u-inline" on user'), ("ops", 'Inline policy "g-inline" on group'),
            ("app", 'Inline policy "r-inline" on role')]),
    (False, []),
])
def test_iam_013_inline_policies_fallback(with_inline, expected):
    """Bug: the per-resource fallback (no GetAccountAuthorizationDetails) was
    never exercised. Expected: same findings as the snapshot path."""
    from kosty.providers.aws.services.iam.check_inline_policies import check_inline_policies
    arn = f"arn:aws:iam::{ACCOUNT_ID}"
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied", expected_params=FILTER)
    iam.add_response("list_users", {"Users": [{"UserName": "bob", "UserId": "AIDAXXXXXXXXXXXXXXXXX", "Path": "/",
                                               "Arn": f"{arn}:user/bob", "CreateDate": NOW}]}, {})
    iam.add_response("list_user_policies", {"PolicyNames": ["u-inline"] if with_inline else []}, {"UserName": "bob"})
    iam.add_response("list_groups", {"Groups": [{"GroupName": "ops", "GroupId": "AGPAXXXXXXXXXXXXXXXXX", "Path": "/",
                                                 "Arn": f"{arn}:group/ops", "CreateDate": NOW}]}, {})
    iam.add_response("list_group_policies", {"PolicyNames": ["g-inline"] if with_inline else []},
                     {"GroupName": "ops"})
    iam.add_response("list_roles", {"Roles": [
        {"RoleName": "app", "RoleId": "AROAXXXXXXXXXXXXXXXXX", "Path": "/", "Arn": f"{arn}:role/app",
         "CreateDate": NOW},
        {"RoleName": "AWSServiceRoleForSupport", "RoleId": "AROAYYYYYYYYYYYYYYYYY",
         "Path": "/aws-service-role/support.amazonaws.com/",
         "Arn": f"{arn}:role/aws-service-role/AWSServiceRoleForSupport", "CreateDate": NOW}]}, {})
    iam.add_response("list_role_policies", {"PolicyNames": ["r-inline"] if with_inline else []}, {"RoleName": "app"})
    with aws, _clean():
        findings = check_inline_policies(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.issue) for f in findings] == expected


# --------------------------------------------------------------------------
# EC2
# --------------------------------------------------------------------------

def _instances(aws, filters, *instances):
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": list(instances)}]},
                                 {"Filters": filters})


@pytest.mark.parametrize("itype,flagged", [("t2.micro", False), ("m4.large", True), ("t3.micro", False),
                                           ("m7g.large", False)])   # T2 is current generation (lot 70)
def test_ec2_004_previous_generation(itype, flagged):
    """Bug: no test reached the ec2-004 finding. Expected: previous-generation
    families (t2, m4 ...) are flagged; current ones are not."""
    from kosty.providers.aws.services.ec2.check_previous_generation import check_previous_generation
    aws = StubbedAWS()
    _instances(aws, [{"Name": "instance-state-name", "Values": ["running", "stopped"]}],
               {"InstanceId": "i-1", "InstanceType": itype})
    with aws, _clean():
        findings = check_previous_generation(session=aws.session, region=aws.region)
    assert [f.issue for f in findings] == ([f"Previous generation ({itype})"] if flagged else [])


@pytest.mark.parametrize("options,flagged", [
    ({"HttpTokens": "optional", "HttpEndpoint": "enabled"}, True),
    ({}, True),                                               # default: IMDSv1 allowed
    ({"HttpTokens": "required", "HttpEndpoint": "enabled"}, False),
    ({"HttpTokens": "optional", "HttpEndpoint": "disabled"}, False),
])
def test_ec2_010_imdsv1(options, flagged):
    """Bug: no test reached the ec2-010 finding. Expected: an instance
    accepting IMDSv1 tokens is flagged; IMDSv2-only or no metadata endpoint
    is not."""
    from kosty.providers.aws.services.ec2.check_security import check_imdsv1
    aws = StubbedAWS()
    inst = {"InstanceId": "i-1", "InstanceType": "t3.micro"}
    if options:
        inst["MetadataOptions"] = options
    _instances(aws, [{"Name": "instance-state-name", "Values": ["pending", "running", "stopping", "stopped"]}], inst)
    with aws, _clean():
        findings = check_imdsv1(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == (["i-1"] if flagged else [])


# --------------------------------------------------------------------------
# S3
# --------------------------------------------------------------------------

def _s3(location="eu-west-1"):
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]}, {})
    return aws, s3


def _location(s3, location="eu-west-1"):
    s3.add_response("get_bucket_location", {"LocationConstraint": location}, {"Bucket": "b1"})


@pytest.mark.parametrize("contents,versions,flagged", [
    (False, {}, True),
    (True, None, False),
    (False, {"Versions": [{"Key": "old", "VersionId": "v1", "IsLatest": False}]}, False),
])
def test_s3_001_empty_bucket(contents, versions, flagged):
    """Bug: no test reached the s3-001 finding. Expected: a bucket with no
    object and no version is flagged (in its own region); a bucket holding
    objects or noncurrent versions is not."""
    from kosty.providers.aws.services.s3.check_cost import check_empty_buckets
    aws, s3 = _s3()
    s3.add_response("list_objects_v2", {"Contents": [{"Key": "k", "Size": 1}]} if contents else {"KeyCount": 0},
                    {"Bucket": "b1", "MaxKeys": 1})
    if versions is not None:
        s3.add_response("list_object_versions", versions, {"Bucket": "b1", "MaxKeys": 1})
    if flagged:
        # no incomplete multipart upload either (lot 178)
        s3.add_response("list_multipart_uploads", {"Bucket": "b1"}, {"Bucket": "b1", "MaxUploads": 1})
        _location(s3)
    with aws, _clean():
        findings = check_empty_buckets(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.region) for f in findings] == ([("b1", "eu-west-1")] if flagged else [])


@pytest.mark.parametrize("logging,flagged", [
    ({}, True),
    ({"LoggingEnabled": {"TargetBucket": "logs", "TargetPrefix": "b1/"}}, False),
])
def test_s3_008_no_access_logging(logging, flagged):
    """Bug: no test reached the s3-008 finding. Expected: a bucket without
    LoggingEnabled is flagged; one logging to a target bucket is not."""
    from kosty.providers.aws.services.s3.check_no_logging import check_no_logging
    aws, s3 = _s3()
    s3.add_response("get_bucket_logging", logging, {"Bucket": "b1"})
    if flagged:
        _location(s3)
    with aws, _clean():
        findings = check_no_logging(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.region) for f in findings] == ([("b1", "eu-west-1")] if flagged else [])


@pytest.mark.parametrize("lock,flagged", [
    (None, True),                                                       # ObjectLockConfigurationNotFoundError
    ({"ObjectLockConfiguration": {}}, True),
    ({"ObjectLockConfiguration": {"ObjectLockEnabled": "Enabled"}}, False),
])
def test_s3_011_no_object_lock(lock, flagged):
    """Bug: no test reached the s3-011 finding. Expected: a bucket without
    Object Lock (no configuration) is flagged; Object Lock enabled is not."""
    from kosty.providers.aws.services.s3.check_data_protection import check_no_object_lock
    aws, s3 = _s3()
    _location(s3)
    if lock is None:
        s3.add_client_error("get_object_lock_configuration", "ObjectLockConfigurationNotFoundError",
                            "none", 404, expected_params={"Bucket": "b1"})
    else:
        s3.add_response("get_object_lock_configuration", lock, {"Bucket": "b1"})
    with aws, _clean():
        findings = check_no_object_lock(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.region) for f in findings] == ([("b1", "eu-west-1")] if flagged else [])


@pytest.mark.parametrize("replicated", [False, True])
def test_s3_012_no_cross_region_replication(replicated):
    """Bug: no test reached the s3-012 finding. Expected: a bucket with no
    replication configuration is flagged; a replicated bucket is not."""
    from kosty.providers.aws.services.s3.check_data_protection import check_no_cross_region_replication
    aws, s3 = _s3()
    _location(s3)
    if replicated:
        s3.add_response("get_bucket_replication", {"ReplicationConfiguration": {
            "Role": f"arn:aws:iam::{ACCOUNT_ID}:role/replication",
            "Rules": [{"Status": "Enabled", "Destination": {"Bucket": "arn:aws:s3:::b1-dr"}}]}}, {"Bucket": "b1"})
    else:
        s3.add_client_error("get_bucket_replication", "ReplicationConfigurationNotFoundError", "none", 404,
                            expected_params={"Bucket": "b1"})
    with aws, _clean():
        findings = check_no_cross_region_replication(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.region) for f in findings] == ([] if replicated else [("b1", "eu-west-1")])


def test_s3_012_replication_without_an_enabled_rule_is_flagged():
    """Bug: any replication configuration hid the finding, even one whose only
    rule is Disabled (nothing is replicated). Expected: flagged."""
    from kosty.providers.aws.services.s3.check_data_protection import check_no_cross_region_replication
    aws, s3 = _s3()
    _location(s3)
    s3.add_response("get_bucket_replication", {"ReplicationConfiguration": {
        "Role": f"arn:aws:iam::{ACCOUNT_ID}:role/replication",
        "Rules": [{"Status": "Disabled", "Destination": {"Bucket": "arn:aws:s3:::b1-dr"}}]}}, {"Bucket": "b1"})
    with aws, _clean():
        findings = check_no_cross_region_replication(session=aws.session, region=aws.region)
    assert [(f.resource_id, f.issue) for f in findings] == [("b1", "Replication configured but no rule is enabled")]


# --------------------------------------------------------------------------
# Security groups
# --------------------------------------------------------------------------

@pytest.mark.parametrize("attached,expected", [(set(), ["sg-web"]), ({"sg-web"}, [])])
def test_sg_003_unattached_security_group(attached, expected):
    """Bug: no test reached the sg-003 finding. Expected: a non-default group
    attached to no ENI is flagged; an attached group (and the default group)
    is not."""
    from kosty.providers.aws.services.sg.check_security_groups import check_unused_security_groups
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [
        {"GroupId": "sg-web", "GroupName": "web"}, {"GroupId": "sg-default", "GroupName": "default"}]}, {})
    ec2.add_response("describe_network_interfaces", {"NetworkInterfaces": [
        {"NetworkInterfaceId": "eni-1", "Groups": [{"GroupId": g, "GroupName": g} for g in sorted(attached)]}]}, {})
    if expected:   # a group looks unused: the resource configurations are read (lot 190), none here
        from tests.test_regress_lot190_cost import _stub_sources
        _stub_sources(aws)
    with aws, _clean():
        findings = check_unused_security_groups(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == expected


def _rule(port):
    return {"IpProtocol": "tcp", "FromPort": port, "ToPort": port, "IpRanges": [{"CidrIp": "10.0.0.0/24"}]}


@pytest.mark.parametrize("ingress,egress,flagged", [(49, 1, True), (60, 0, True), (2, 1, False), (48, 1, False)])
def test_sg_006_complex_security_group(ingress, egress, flagged):
    """Bug: no test reached the sg-006 finding. Expected: 50+ rules (ingress
    plus egress) are flagged; a group with a handful of rules is not."""
    from kosty.providers.aws.services.sg.check_sg_advanced import check_complex_security_groups
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": [{
        "GroupId": "sg-1", "GroupName": "app",
        "IpPermissions": [_rule(1000 + n) for n in range(ingress)],
        "IpPermissionsEgress": [_rule(2000 + n) for n in range(egress)]}]}, {})
    with aws, _clean():
        findings = check_complex_security_groups(session=aws.session, region=aws.region)
    total = ingress + egress
    assert [f.issue for f in findings] == ([f"Complex SG with {total} rules"] if flagged else [])


# --------------------------------------------------------------------------
# CloudTrail, API Gateway
# --------------------------------------------------------------------------

@pytest.mark.parametrize("kms_key,flagged", [
    (None, True), (f"arn:aws:kms:{REGION}:{ACCOUNT_ID}:key/k1", False)])
def test_cloudtrail_003_trail_without_kms(kms_key, flagged):
    """Bug: no test reached the cloudtrail-003 finding. Expected: a trail of
    this home region without KmsKeyId is flagged; a KMS-encrypted trail is not."""
    from kosty.providers.aws.services.cloudtrail.check_no_encryption import check_no_encryption
    trail = {"Name": "main", "HomeRegion": REGION, "S3BucketName": "trail-logs",
             "TrailARN": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT_ID}:trail/main"}
    if kms_key:
        trail["KmsKeyId"] = kms_key
    aws = StubbedAWS()
    aws.stub("cloudtrail").add_response("describe_trails", {"trailList": [trail]}, {"includeShadowTrails": False})
    with aws, _clean():
        findings = check_no_encryption(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == (["main"] if flagged else [])


@pytest.mark.parametrize("validators,flagged", [
    ([], True), ([{"id": "v1", "name": "body", "validateRequestBody": True}], False)])
def test_apigateway_009_missing_request_validation(validators, flagged):
    """Bug: no test reached the apigateway-009 finding. Expected: a REST API
    with no request validator is flagged; one whose method uses a validator is not
    (the methods are read since lot 188)."""
    from kosty.providers.aws.services.apigateway.check_missing_request_validation import \
        check_missing_request_validation
    aws = StubbedAWS()
    apigw = aws.stub("apigateway")
    apigw.add_response("get_rest_apis", {"items": [{"id": "a1", "name": "orders"}]}, {})
    apigw.add_response("get_request_validators", {"items": validators}, {"restApiId": "a1"})
    apigw.add_response("get_resources", {"items": [{"id": "r1", "path": "/orders", "resourceMethods": {
        # a body model: something to validate (lot 188 review: a method without one is not counted)
        "POST": {"requestModels": {"application/json": "Order"}, **({"requestValidatorId": "v1"} if validators else {})}}}]},
        {"restApiId": "a1", "embed": ["methods"]})
    with aws, _clean():
        findings = check_missing_request_validation(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == (["orders"] if flagged else [])


# --------------------------------------------------------------------------
# RDS
# --------------------------------------------------------------------------

def _db(identifier, **extra):
    return {"DBInstanceIdentifier": identifier,
            "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT_ID}:db:{identifier}", **extra}


@pytest.mark.parametrize("db,flagged", [
    (_db("orders-dev", MultiAZ=True), True),
    (_db("orders-prod", MultiAZ=True), False),
    (_db("orders-dev", MultiAZ=False), False),
])
def test_rds_004_multi_az_on_non_production(db, flagged):
    """Bug: no test reached the rds-004 finding. Expected: Multi-AZ on a
    dev/test database is flagged; on production, or single-AZ dev, it is not."""
    from kosty.providers.aws.services.rds.check_multi_az_non_prod import check_multi_az_non_prod
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
    with aws, _clean():
        findings = check_multi_az_non_prod(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ([db["DBInstanceIdentifier"]] if flagged else [])


@pytest.mark.parametrize("db,flagged", [
    (_db("orders-staging", BackupRetentionPeriod=30), True),
    (_db("orders-staging", BackupRetentionPeriod=8), True),
    (_db("orders-staging", BackupRetentionPeriod=7), False),
    (_db("orders-prod", BackupRetentionPeriod=30), False),
])
def test_rds_006_long_backup_retention_on_non_production(db, flagged):
    """Bug: no test reached the rds-006 finding. Expected: retention above 7
    days on a dev/test database is flagged; 7 days, or production, is not."""
    from kosty.providers.aws.services.rds.check_long_backup_retention import check_long_backup_retention
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
    with aws, _clean():
        findings = check_long_backup_retention(session=aws.session, region=aws.region)
    expected = [f"Backup retention {db['BackupRetentionPeriod']} days on dev/test"] if flagged else []
    assert [f.issue for f in findings] == expected


# --------------------------------------------------------------------------
# Backup, Bedrock
# --------------------------------------------------------------------------

@pytest.mark.parametrize("plan_name,dest_region,flagged", [
    ("dev-daily", "eu-west-1", True),
    ("dev-daily", REGION, False),            # copy to a vault of the same region
    ("prod-daily", "eu-west-1", False),      # production: cross-region DR is wanted
])
def test_backup_002_cross_region_copy_on_dev(plan_name, dest_region, flagged):
    """Bug: no test reached the backup-002 finding. Expected: a dev/test plan
    copying to another region is flagged; a same-region copy or a production
    plan is not."""
    from kosty.providers.aws.services.backup.check_cross_region_backup_dev_test import \
        check_cross_region_backup_dev_test
    aws = StubbedAWS()
    backup = aws.stub("backup")
    backup.add_response("list_backup_plans", {"BackupPlansList": [
        {"BackupPlanId": "p1", "BackupPlanName": plan_name}]}, {})
    if plan_name.startswith("dev"):
        backup.add_response("get_backup_plan", {"BackupPlanId": "p1", "BackupPlan": {
            "BackupPlanName": plan_name, "Rules": [{
                "RuleName": "daily", "TargetBackupVaultName": "Default",
                "CopyActions": [{"DestinationBackupVaultArn":
                                 f"arn:aws:backup:{dest_region}:{ACCOUNT_ID}:backup-vault:dr"}]}]}},
            {"BackupPlanId": "p1"})
    with aws, _clean():
        findings = check_cross_region_backup_dev_test(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ([plan_name] if flagged else [])


@pytest.mark.parametrize("models,expected", [
    (["anthropic.claude-sonnet-4-6", "amazon.nova-micro-v1:0", "meta.llama3-70b-instruct-v1:0"],
     ["2 cache-compatible models — verify caching is enabled in your app"]),
    (["meta.llama3-70b-instruct-v1:0", "mistral.mistral-large-2407-v1:0"], []),
])
def test_bedrock_007_prompt_caching_advisory(models, expected):
    """Bug: no test reached the bedrock-007 finding. Expected: the advisory is
    reported when models supporting prompt caching are offered; not otherwise.
    3.13.1 (lot 84): by model family, and only where Bedrock is used."""
    from kosty.providers.aws.services.bedrock import _usage
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import check_no_prompt_caching
    aws = StubbedAWS()
    aws.stub("bedrock").add_response("list_foundation_models", {"modelSummaries": [
        {"modelArn": f"arn:aws:bedrock:{REGION}::foundation-model/{m}", "modelId": m, "providerName": m.split(".")[0],
         "outputModalities": ["TEXT"]} for m in models]}, {})
    with aws, _clean(), patch.object(_usage, "bedrock_used", return_value=True):
        findings = check_no_prompt_caching(session=aws.session, region=aws.region, primary_region=REGION)
    assert [f.issue for f in findings] == expected


# --------------------------------------------------------------------------
# Public exposure: CloudFront, OpenSearch, Redshift, EKS
# --------------------------------------------------------------------------

def _summary(item):
    return (item["severity"], item["Protections"])


def _distribution(enabled, protected):
    return {
        "Id": "E1", "ARN": f"arn:aws:cloudfront::{ACCOUNT_ID}:distribution/E1", "Status": "Deployed",
        "LastModifiedTime": NOW, "DomainName": "d1.cloudfront.net", "Aliases": {"Quantity": 0},
        "Origins": {"Quantity": 1, "Items": [{"Id": "o1", "DomainName": "origin.example.com"}]},
        "DefaultCacheBehavior": {"TargetOriginId": "o1",
                                 "ViewerProtocolPolicy": "redirect-to-https" if protected else "allow-all"},
        "CacheBehaviors": {"Quantity": 0}, "CustomErrorResponses": {"Quantity": 0}, "Comment": "",
        "PriceClass": "PriceClass_All", "Enabled": enabled,
        "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021" if protected else "TLSv1"},
        "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
        "WebACLId": f"arn:aws:wafv2:us-east-1:{ACCOUNT_ID}:global/webacl/w/1" if protected else "",
        "HttpVersion": "http2", "IsIPV6Enabled": True, "Staging": False,
    }


@pytest.mark.parametrize("enabled,protected,expected", [
    (True, False, [("critical", ["WAF ✗", "HTTPS ✗", "TLS 1.2 ✗"])]),   # lot 175: no protection holds: critical
    (True, True, [("info", ["WAF ✓", "HTTPS ✓", "TLS 1.2 ✓"])]),
    (False, False, []),                                   # disabled: serves nothing
])
def test_public_exposure_cloudfront(enabled, protected, expected):
    """Bug: no test reached a CloudFront exposure entry. Expected: an enabled
    distribution is reported, rated by WAF / HTTPS / TLS; a disabled one is not."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
        "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 1,
        "Items": [_distribution(enabled, protected)]}}, {})
    with aws, _clean():
        results = PublicExposureService()._check_cloudfront(aws.session, REGION, REGION)
    assert [_summary(r) for r in results] == expected
    assert all(r["ResourceId"] == "E1" and r["Region"] == "global" for r in results)


def _domain(vpc, protected):
    domain = {
        "DomainId": f"{ACCOUNT_ID}/search", "DomainName": "search",
        "ARN": f"arn:aws:es:{REGION}:{ACCOUNT_ID}:domain/search", "ClusterConfig": {},
        "Endpoint": "search-abc.us-east-1.es.amazonaws.com", "EngineVersion": "OpenSearch_2.11",
        "EncryptionAtRestOptions": {"Enabled": protected},
        "DomainEndpointOptions": {"EnforceHTTPS": protected},
    }
    statement = {"Effect": "Allow", "Principal": {"AWS": "*"}, "Action": "es:*",
                 "Resource": f"arn:aws:es:{REGION}:{ACCOUNT_ID}:domain/search/*"}
    if protected:
        statement["Condition"] = {"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}
    domain["AccessPolicies"] = json.dumps({"Version": "2012-10-17", "Statement": [statement]})
    if vpc:
        domain["VPCOptions"] = {"VPCId": "vpc-1"}
    return domain


@pytest.mark.parametrize("vpc,protected,expected", [
    (False, False, [("critical", ["VPC ✗ (public endpoint)", "Access Policy ✗ (wildcard)",
                                  "Fine-grained access control ✗",   # lot 176
                                  "Encryption ✗", "HTTPS enforced ✗"])]),   # lot 175: no protection holds: critical
    (False, True, [("high", ["VPC ✗ (public endpoint)", "Access Policy ✓", "Fine-grained access control ✗",
                             "Encryption ✓", "HTTPS enforced ✓"])]),
    (True, False, []),                                    # VPC domain: no public endpoint
])
def test_public_exposure_opensearch(vpc, protected, expected):
    """Bug: no test reached an OpenSearch exposure entry. Expected: a domain
    with a public endpoint is reported with its access policy, encryption and
    HTTPS status; a VPC domain is not."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    os_stub = aws.stub("opensearch")
    os_stub.add_response("list_domain_names", {"DomainNames": [{"DomainName": "search"}]}, {})
    os_stub.add_response("describe_domains", {"DomainStatusList": [_domain(vpc, protected)]},
                         {"DomainNames": ["search"]})
    with aws, _clean():
        results = PublicExposureService()._check_opensearch(aws.session, aws.region)
    assert [_summary(r) for r in results] == expected


@pytest.mark.parametrize("public,cidr,encrypted,expected", [
    (True, "0.0.0.0/0", False, [("critical", ["SG open to internet (ports 5439) ✗", "Encrypted ✗"])]),   # lot 175: no protection holds: critical
    (True, "10.0.0.0/16", True, [("info", ["SG restricted ✓", "Encrypted ✓"])]),
    (False, "0.0.0.0/0", False, []),                      # not publicly accessible
])
def test_public_exposure_redshift(public, cidr, encrypted, expected):
    """Bug: no test reached a Redshift exposure entry. Expected: a publicly
    accessible cluster is reported with its SG and encryption status; a
    private cluster is not."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("redshift").add_response("describe_clusters", {"Clusters": [{
        "ClusterIdentifier": "dwh", "NodeType": "ra3.xlplus", "NumberOfNodes": 2,
        "PubliclyAccessible": public, "Encrypted": encrypted,
        "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1", "Status": "active"}]}]}, {})
    if public:
        aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": [{
            "GroupId": "sg-1", "GroupName": "dwh",
            "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 5439, "ToPort": 5439,
                               "IpRanges": [{"CidrIp": cidr}]}]}]}, {"GroupIds": ["sg-1"]})
    else:
        aws.stub("ec2")
    with aws, _clean():
        results = PublicExposureService()._check_redshift(aws.session, aws.region)
    assert [_summary(r) for r in results] == expected
    assert all(r["ResourceId"] == "dwh" for r in results)


@pytest.mark.parametrize("vpc_config,audit,expected", [
    ({"endpointPublicAccess": True, "endpointPrivateAccess": False, "publicAccessCidrs": ["0.0.0.0/0"]}, False,
     [("critical", ["Private endpoint ✗", "Public CIDR 0.0.0.0/0 ✗", "Audit logging ✗"])]),   # lot 175: no protection holds: critical
    ({"endpointPublicAccess": True, "endpointPrivateAccess": True, "publicAccessCidrs": ["203.0.113.0/24"]}, True,
     [("info", ["Private endpoint ✓", "Public CIDR restricted ✓", "Audit logging ✓"])]),
    ({"endpointPublicAccess": False, "endpointPrivateAccess": True}, True, []),   # private endpoint only
])
def test_public_exposure_eks(vpc_config, audit, expected):
    """Bug: no test reached an EKS exposure entry. Expected: a cluster with a
    public API endpoint is reported, rated by private access, allowed CIDRs and
    audit logging; a private-only endpoint is not."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    eks = aws.stub("eks")
    eks.add_response("list_clusters", {"clusters": ["prod"]}, {})
    eks.add_response("describe_cluster", {"cluster": {
        "name": "prod", "version": "1.30", "endpoint": "https://ABC.gr7.us-east-1.eks.amazonaws.com",
        "resourcesVpcConfig": vpc_config,
        "logging": {"clusterLogging": [{"types": ["api", "audit"], "enabled": audit}]}}}, {"name": "prod"})
    with aws, _clean():
        results = PublicExposureService()._check_eks(aws.session, aws.region)
    assert [_summary(r) for r in results] == expected
    assert all(r["ResourceId"] == "prod" for r in results)
