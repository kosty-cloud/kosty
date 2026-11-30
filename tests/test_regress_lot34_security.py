"""Regression tests for lot 34 (3.13.0): security findings of the 6th audit.

- IAM broadness by resource type: iam:* on role/app-* is not iam:* on users, groups, policies;
- S3 "public" as S3 defines it: aws:SourceIdentity does not restrict, an aws:SourceIp range
  broader than /8 (IPv4) or /32 (IPv6) is public, an S3 SourceArn with * region/account
  is pinned by its bucket name; WRITE_ACP granted to everyone is public write;
- vpc-001 skips VPCs shared with the account (it cannot see or create their flow logs);
- iam-009 sees grants on every resource written as an ARN wildcard;
- bedrock-004: NotAction boundaries, no policy-name heuristic; apigateway-010: Referer
  read by operator; public Aurora cluster snapshots.
"""

import copy
import json
from unittest.mock import MagicMock

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _managed, _role
from tests.test_regress_lot25_iam import _snapshot


def _clean(run):
    with collect_contained_errors("t", "us-east-1") as errors:
        out = run()
    assert errors.messages == []
    return out


# --------------------------------------------------------------------------
# 1. IAM broadness by resource type
# --------------------------------------------------------------------------

def _iam_018(*statements):
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = _snapshot(roles=[copy.deepcopy(_role("app-deployer", *statements))])
    with aws:
        return sorted(f.issue for f in _clean(lambda: check_privilege_escalation(session=aws.session, region=aws.region)))


def test_iam_star_on_some_roles_is_not_iam_star_on_users_groups_policies():
    """Bug: broadness was tracked per service: iam:* on role/app-* gave 13 CRITICAL
    findings, 9 of them for actions on users, groups and policies that role/app-*
    cannot match (CreateAccessKey, LoginProfile, user / group policies, AddUserToGroup,
    policy versions). Expected: only the role paths."""
    issues = _iam_018({"Effect": "Allow", "Action": "iam:*", "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/app-*"})
    # (iam:* does not include sts:AssumeRole)
    assert issues == sorted(["Role can escalate via AttachRolePolicy", "Role can escalate via PutRolePolicy",
                             "Role can escalate via UpdateAssumeRolePolicy"])


@pytest.mark.parametrize("resource,expected", [
    (f"arn:aws:iam::{ACCOUNT_ID}:user/*", {"Role can escalate via CreateAccessKey",
                                            "Role can escalate via CreateLoginProfile",
                                            "Role can escalate via UpdateLoginProfile",
                                            "Role can escalate via AttachUserPolicy",
                                            "Role can escalate via PutUserPolicy"}),
    (f"arn:aws:iam::{ACCOUNT_ID}:group/*", {"Role can escalate via AttachGroupPolicy",
                                             "Role can escalate via PutGroupPolicy",
                                             "Role can escalate via AddUserToGroup"}),
    (f"arn:aws:iam::{ACCOUNT_ID}:policy/*", {"Role can escalate via CreatePolicyVersion",
                                              "Role can escalate via SetDefaultPolicyVersion"}),
])
def test_iam_star_on_one_resource_type(resource, expected):
    assert set(_iam_018({"Effect": "Allow", "Action": "iam:*", "Resource": resource})) == expected


def test_iam_star_on_every_iam_resource_is_still_everything():
    issues = _iam_018({"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:*"})
    assert "Role can escalate via CreateAccessKey" in issues and "Role can escalate via AttachRolePolicy" in issues


# --------------------------------------------------------------------------
# 2. S3 "public" as S3 defines it
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition,restricts", [
    ({"StringEquals": {"aws:SourceIdentity": "alice"}}, False),     # set by the caller when assuming a role
    ({"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}}, False),
    ({"IpAddress": {"aws:SourceIp": "0.0.0.0/2"}}, False),
    ({"IpAddress": {"aws:SourceIp": "64.0.0.0/7"}}, False),         # broader than /8
    ({"IpAddress": {"aws:SourceIp": "2001:db8::/16"}}, False),      # broader than /32
    ({"IpAddress": {"aws:SourceIp": "10.0.0.0/8"}}, True),
    ({"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}, True),
    ({"IpAddress": {"aws:SourceIp": "2001:db8::/48"}}, True),
    ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:*:*:my-bucket"}}, True),   # S3 notification docs form
    ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:*:*:logs-*"}}, False),
    ({"ArnLike": {"s3:DataAccessPointArn": "arn:aws:s3:*:*:accesspoint/*"}}, False),
])
def test_restricts_caller_follows_the_s3_meaning_of_public(condition, restricts):
    """Bug: aws:SourceIdentity (caller-set) counted as a restriction; any SourceIp
    short of the whole internet counted (S3 treats ranges broader than /8 or /32 as
    public); arn:aws:s3:*:*:my-bucket was not pinned by its bucket name."""
    from kosty.providers.aws.policy_utils import restricts_caller
    assert restricts_caller(condition) is restricts


ACL_WRITE_ACP = {"Owner": {"ID": "o"}, "Grants": [
    {"Grantee": {"Type": "CanonicalUser", "ID": "o"}, "Permission": "FULL_CONTROL"},
    {"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "WRITE_ACP"}]}


def test_s3_005_write_acp_to_everyone_is_public_write():
    """Bug: AllUsers WRITE_ACP was ignored, yet whoever holds it can grant
    themselves FULL_CONTROL (AWS: never grant it to All Users)."""
    from kosty.providers.aws.services.s3.check_public_write import check_public_write
    aws = StubbedAWS()
    aws.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                           http_status_code=404, expected_params={"AccountId": ACCOUNT_ID})
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1"}], "Owner": {"ID": "o"}})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration", http_status_code=404,
                        expected_params={"Bucket": "b1"})
    s3.add_response("get_bucket_acl", ACL_WRITE_ACP, {"Bucket": "b1"})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b1"})
    with aws:
        findings = _clean(lambda: check_public_write(session=aws.session, region=aws.region))
    assert [(f.resource_id, f.issue) for f in findings] == [("b1", "Public ACL write access (WRITE_ACP)")]


# --------------------------------------------------------------------------
# 3. vpc-001: shared VPCs
# --------------------------------------------------------------------------

@pytest.mark.parametrize("owner,flagged", [("999999999999", False), (ACCOUNT_ID, True)])
def test_vpc_001_skips_vpcs_shared_with_the_account(owner, flagged):
    """Bug: a participant of a RAM-shared VPC can describe it but cannot see or
    create its flow logs: every participant got a HIGH finding per shared VPC."""
    from kosty.providers.aws.services.vpc.check_no_flow_logs import check_no_flow_logs
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_vpcs", {"Vpcs": [{"VpcId": "vpc-1", "OwnerId": owner, "CidrBlock": "10.0.0.0/16"}]})
    ec2.add_response("describe_flow_logs", {"FlowLogs": []})
    with aws:
        findings = _clean(lambda: check_no_flow_logs(session=aws.session, region=aws.region))
    assert [f.resource_id for f in findings] == (["vpc-1"] if flagged else [])


# --------------------------------------------------------------------------
# 4. iam-009: every resource written as an ARN wildcard
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statement,level", [
    ({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::*/*"}, "high"),
    ({"Effect": "Allow", "Action": ["s3:PutObject", "s3:DeleteObject"], "Resource": "arn:aws:s3:::*"}, "high"),
    ({"Effect": "Allow", "Action": "secretsmanager:GetSecretValue",
      "Resource": "arn:aws:secretsmanager:*:*:secret:*"}, "high"),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::*/*"}, "high"),
    ({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/*"}, "high"),
    ({"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::app-uploads/*"}, None),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::app-uploads/*"}, "medium"),
])
def test_iam_009_every_resource_as_an_arn_wildcard(statement, level):
    """Bug: only Resource "*" counted for specific actions: s3:GetObject on
    arn:aws:s3:::*/* (every object) or GetSecretValue on secret:* were not reported."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Statement": [statement]})[0] == level


# --------------------------------------------------------------------------
# 5. bedrock-004
# --------------------------------------------------------------------------

def _bedrock_004(role, policies=()):
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    aws = _snapshot(roles=[copy.deepcopy(role)], policies=[copy.deepcopy(p) for p in policies])
    with aws:
        return [f.resource_id for f in _clean(lambda: check_shadow_ai(session=aws.session, region=aws.region))]


def test_bedrock_004_notaction_boundary_still_allows_bedrock():
    """Bug: a PowerUserAccess-shaped boundary (Allow NotAction iam:*) "named" no
    Bedrock action, so a role allowed to invoke models within it was not reported."""
    boundary = _managed("pu-boundary", {"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"})
    role = _role("chatbot", {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"},
                 boundary=boundary["Arn"])
    assert _bedrock_004(role, [boundary]) == ["chatbot"]


def test_bedrock_004_a_deny_policy_named_bedrock_is_not_ai_access():
    """Bug: any attached policy whose name contained "bedrock" counted as AI
    access, a DenyBedrockAll guardrail included."""
    deny = _managed("DenyBedrockAll", {"Effect": "Deny", "Action": "bedrock:*", "Resource": "*"})
    role = _role("web", {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::web/*"})
    role["AttachedManagedPolicies"] = [{"PolicyName": "DenyBedrockAll", "PolicyArn": deny["Arn"]}]
    assert _bedrock_004(role, [deny]) == []


# --------------------------------------------------------------------------
# 6. apigateway-010: Referer by operator
# --------------------------------------------------------------------------

OPEN = {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*"}


def _apigw_010(*statements):
    from kosty.providers.aws.services.apigateway.check_cloudfront_bypass import check_cloudfront_bypass
    api = {"id": "a1", "name": "api", "policy": json.dumps({"Statement": list(statements)}).replace('"', '\\"')}
    aws = StubbedAWS()
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [api]})
    cf = MagicMock()
    cf.can_paginate.return_value = False
    cf.list_distributions.return_value = {"DistributionList": {"Items": [{"Origins": {"Items": [
        {"Id": "o", "DomainName": "a1.execute-api.us-east-1.amazonaws.com"}]}}]}}
    aws._clients["cloudfront"] = cf
    with aws:
        return [f.issue for f in _clean(lambda: check_cloudfront_bypass(session=aws.session, region=aws.region))]


@pytest.mark.parametrize("statements,flagged", [
    ([dict(OPEN, Condition={"StringEquals": {"aws:Referer": "s3cr3t"}})], False),
    ([OPEN, {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
             "Condition": {"StringNotEquals": {"aws:Referer": "s3cr3t"}}}], False),
    ([dict(OPEN, Condition={"StringNotEquals": {"aws:Referer": "x"}})], True),
    ([dict(OPEN, Condition={"Null": {"aws:Referer": "false"}})], True),
    ([dict(OPEN, Condition={"StringLike": {"aws:Referer": "*"}})], True),
])
def test_apigateway_010_reads_the_referer_condition_by_operator(statements, flagged):
    """Bug: any mention of aws:Referer protected the statement (StringNotEquals,
    Null), and the deny-unless-Referer form was not recognised."""
    assert bool(_apigw_010(*statements)) is flagged


# --------------------------------------------------------------------------
# 7. Public Aurora cluster snapshots
# --------------------------------------------------------------------------

def test_public_exposure_reports_public_aurora_cluster_snapshots():
    """Bug: only DescribeDBSnapshots was read: a cluster snapshot restorable by
    everyone (restore = all) went unreported."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_snapshots", {"DBSnapshots": []}, {"SnapshotType": "manual"})
    rds.add_response("describe_db_cluster_snapshots", {"DBClusterSnapshots": [
        {"DBClusterSnapshotIdentifier": "aurora-snap", "Engine": "aurora-postgresql"}]}, {"SnapshotType": "manual"})
    rds.add_response("describe_db_cluster_snapshot_attributes", {"DBClusterSnapshotAttributesResult": {
        "DBClusterSnapshotIdentifier": "aurora-snap",
        "DBClusterSnapshotAttributes": [{"AttributeName": "restore", "AttributeValues": ["all"]}]}},
        {"DBClusterSnapshotIdentifier": "aurora-snap"})
    with aws:
        out = _clean(lambda: PublicExposureService()._check_rds_snapshots_public(aws.session, aws.region))
    assert [(r["ResourceId"], r["ResourceType"]) for r in out] == [("aurora-snap", "RDS Cluster Snapshot")]
