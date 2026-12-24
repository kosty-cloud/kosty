"""Regression tests for lot 76 (3.13.1, 19th audit): security findings."""

import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot20_security_high import _iam_012, _role
from tests.test_regress_lot43_security import _iam_018


# --------------------------------------------------------------------------
# 1. Public exposure: an unreadable security group is not "restricted"
# --------------------------------------------------------------------------

def _rds_exposure(groups_error):
    from kosty.providers.aws.services.public_exposure import service as pe
    db = {"DBInstanceIdentifier": "db", "PubliclyAccessible": True, "StorageEncrypted": True, "Engine": "postgres",
          "DBInstanceClass": "db.t3.micro", "VpcSecurityGroups": [{"VpcSecurityGroupId": "sg-1"}]}
    open_group = {"GroupId": "sg-1", "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 5432, "ToPort": 5432, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}
    session = MagicMock()

    def groups(client, ids, batch=200):
        if groups_error:
            raise ClientError({"Error": {"Code": "UnauthorizedOperation", "Message": "x"}}, "DescribeSecurityGroups")
        return {"sg-1": open_group}
    with patch.object(pe, "iter_items", return_value=iter([db])), \
            patch.object(pe, "get_account_id", return_value=ACCOUNT_ID), \
            patch("kosty.providers.aws.sg_utils.security_groups_by_id", side_effect=groups):
        with collect_contained_errors("t", "us-east-1"):
            return pe.PublicExposureService()._check_rds_public(session, "us-east-1")


def test_unreadable_security_group_is_not_protected():
    """Bug: a DescribeSecurityGroups failure left the group out: an RDS instance
    open on 5432 was "info, Exposed & Protected | OK: Encrypted ✓"."""
    [finding] = _rds_exposure(groups_error=True)
    assert finding["severity"] != "info" and "SG sg-1 unknown" in finding["Issue"]


def test_build_finding_lists_marks_inside_the_text_and_unknowns():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    finding = PublicExposureService()._build_finding(
        ACCOUNT_ID, "us-east-1", "x", "OpenSearch", ["VPC ✗ (public endpoint)", "Encryption ✓", "Thing unknown"])
    assert "Missing: VPC ✗ (public endpoint)" in finding["Issue"] and "Unknown: Thing unknown" in finding["Issue"]


# --------------------------------------------------------------------------
# 2. Public exposure CloudFront: every cache behavior
# --------------------------------------------------------------------------

def test_cloudfront_http_on_a_secondary_behavior_is_not_https():
    """Only DefaultCacheBehavior was read: an allow-all /api/* behavior was "HTTPS ✓"."""
    from kosty.providers.aws.services.public_exposure import service as pe
    dist = {"Id": "E1", "Enabled": True, "WebACLId": "arn:waf", "DomainName": "d.cloudfront.net",
            "DefaultCacheBehavior": {"ViewerProtocolPolicy": "redirect-to-https"},
            "CacheBehaviors": {"Quantity": 1, "Items": [{"PathPattern": "/api/*", "ViewerProtocolPolicy": "allow-all"}]},
            "ViewerCertificate": {"MinimumProtocolVersion": "TLSv1.2_2021"}}
    with patch.object(pe, "iter_pages", return_value=iter([{"DistributionList": {"Items": [dist]}}])), \
            patch.object(pe, "get_account_id", return_value=ACCOUNT_ID):
        with collect_contained_errors("t", "us-east-1"):
            [finding] = pe.PublicExposureService()._check_cloudfront(MagicMock(), "us-east-1", "us-east-1")
    assert "HTTPS ✗" in finding["Issue"]


# --------------------------------------------------------------------------
# 3. iam-018: role* / policy*; another account's IAM resources
# --------------------------------------------------------------------------

def test_role_star_covers_roles_only():
    issues = _iam_018(_role("r", {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:role*"}))
    assert "Role can escalate via AttachRolePolicy" in issues
    assert not any(p in " ".join(issues) for p in ("AttachUserPolicy", "CreateAccessKey", "AddUserToGroup"))


@pytest.mark.parametrize("statements", [
    [{"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::999999999999:*"}],
    [{"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"],
      "Resource": ["arn:aws:iam::999999999999:role/*", "*"][:1]},
     {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"}],
])
def test_another_accounts_iam_resources_do_not_escalate(statements):
    """IAM actions do not cross accounts: iam:* on arn:aws:iam::999999999999:*
    gave 13 CRITICAL paths."""
    assert _iam_018(_role("r", *statements)) == []


def test_assume_role_into_another_accounts_roles_still_counts():
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::999999999999:role/*"}
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", statement))


# --------------------------------------------------------------------------
# 4. iam-009: type* resources; more sensitive reads
# --------------------------------------------------------------------------

@pytest.mark.parametrize("action,resource", [
    ("ssm:GetParameter", "arn:aws:ssm:*:*:parameter*"), ("secretsmanager:GetSecretValue", "arn:aws:secretsmanager:*:*:secret*"),
    ("dynamodb:Scan", "arn:aws:dynamodb:*:*:table*"), ("dynamodb:GetRecords", "*"),
    ("lambda:GetFunctionConfiguration", "*"), ("logs:GetLogRecord", "*"),
])
def test_iam_009_type_star_and_data_reads(action, resource):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    level, predicate = _wildcard_finding({"Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]})
    assert level == "high"


# --------------------------------------------------------------------------
# 5. iam-012: Principal "*" pinned to another account
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition,flagged", [
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999"}}, True),
    ({"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::999999999999:role/x"}}, True),
    ({"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}}, False),
    ({"StringEquals": {"aws:PrincipalAccount": "999999999999", "sts:ExternalId": "k"}}, False),
])
def test_iam_012_wildcard_principal_pinned_to_another_account(condition, flagged):
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Principal": {"AWS": "*"}, "Condition": condition}
    assert bool(_iam_012(statement)) is flagged


# --------------------------------------------------------------------------
# 6. Own-user Deny with a partition pattern; ecs-001 per cluster
# --------------------------------------------------------------------------

def test_own_user_deny_with_a_partition_pattern():
    from tests.test_regress_lot25_iam import _iam_018 as iam_018_users, _user
    self_arn = "arn:aws:iam::*:user/${aws:username}"
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": self_arn}
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": "arn:aws*:iam::*:user/${aws:username}"}
    assert iam_018_users(users=[_user("alice", allow, deny)]) == []


def test_ecs_001_one_missing_cluster_keeps_the_others():
    from kosty.providers.aws.services.ecs import check_privileged_tasks as check
    from kosty.providers.aws.services.ecs import _task_defs
    module = sys.modules[check.check_privileged_tasks.__module__]
    ecs = MagicMock()
    ecs.get_paginator.return_value.paginate.return_value = [{"families": []}]

    def pages(client, op, key, **kw):
        if op == "list_clusters":
            return iter(["gone", "live"])
        if kw.get("cluster") == "gone":
            raise ClientError({"Error": {"Code": "ClusterNotFoundException", "Message": "x"}}, "ListServices")
        return iter(["svc"])
    ecs.describe_services.return_value = {"services": [{"taskDefinition": "web:3"}]}
    ecs.describe_task_definition.return_value = {"taskDefinition": {
        "taskDefinitionArn": "arn:aws:ecs:us-east-1:1:task-definition/web:3", "family": "web", "revision": 3,
        "containerDefinitions": [{"name": "app", "privileged": True}]}}
    session = MagicMock()
    session.client.return_value = ecs
    with patch.object(_task_defs, "iter_items", side_effect=pages), patch.object(module, "get_account_id",
                                                                           return_value=ACCOUNT_ID):
        with collect_contained_errors("t", "us-east-1"):
            findings = module.check_privileged_tasks(session, "us-east-1")
    assert findings
