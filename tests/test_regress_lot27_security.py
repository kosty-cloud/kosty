"""Regression tests for lot 27 (3.12.0): medium / low security findings of the 5th audit."""

import json
from unittest.mock import MagicMock

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _iam_012, _managed, _role, TRUST, OTHER
from tests.test_regress_lot25_iam import _snapshot, _user


# --------------------------------------------------------------------------
# apigateway-010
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
        return [f.issue for f in check_cloudfront_bypass(session=aws.session, region=aws.region)]


@pytest.mark.parametrize("other", [
    {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*/POST/admin",
     "Condition": {"IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}},
    {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/prod/GET/health",
     "Condition": {"NotIpAddress": {"aws:SourceIp": ["130.176.0.0/16"]}}},
])
def test_apigateway_010_one_restricted_statement_does_not_protect_the_api(other):
    """Bug: any restricting statement (an IP-pinned Allow on /admin, a
    deny-unless on one route) made the whole API count as protected while an
    unconditional Allow * still opened every route."""
    assert _apigw_010(OPEN, other) == ["CloudFront bypass — resource policy does not restrict to CloudFront"]


@pytest.mark.parametrize("statements", [
    [dict(OPEN, Condition={"IpAddress": {"aws:SourceIp": ["130.176.0.0/16"]}})],
    [OPEN, {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
            "Condition": {"NotIpAddress": {"aws:SourceIp": ["130.176.0.0/16"]}}}],
    [dict(OPEN, Condition={"StringEquals": {"aws:Referer": "secret-from-cloudfront"}})],
])
def test_apigateway_010_protected_apis_stay_clean(statements):
    assert _apigw_010(*statements) == []


# --------------------------------------------------------------------------
# iam-008 / iam-018: administrator despite a narrow Deny; boundary; customer "AdministratorAccess"
# --------------------------------------------------------------------------

ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def _iam_008(users, policies=(), mfa=False):
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    aws = _snapshot(users=users, policies=policies)
    iam = aws.stub("iam")
    for user in users:
        iam.add_response("list_mfa_devices", {"MFADevices": []}, {"UserName": user["UserName"]})
    with aws:
        iam.assert_no_pending_responses = lambda: None   # only admins are asked for MFA devices
        return [f.resource_id for f in check_admin_no_mfa(session=aws.session, region=aws.region)]


def test_iam_008_admin_with_a_narrow_deny_is_still_admin():
    """Bug: Allow * on * plus any Deny (organizations:LeaveOrganization) was no
    longer an administrator, while the same user with AdministratorAccess
    attached was reported."""
    deny = {"Effect": "Deny", "Action": "organizations:LeaveOrganization", "Resource": "*"}
    assert _iam_008([_user("alice", ADMIN, deny)]) == ["alice"]


def test_iam_008_poweruser_deny_is_not_admin():
    deny = {"Effect": "Deny", "Action": ["iam:*", "organizations:*"], "Resource": "*"}
    assert _iam_008([_user("pu", ADMIN, deny)]) == []


def _with_attached(user, arn, boundary=None):
    user = dict(user, AttachedManagedPolicies=[{"PolicyName": arn.rsplit("/", 1)[1], "PolicyArn": arn}],
                UserPolicyList=[])
    if boundary:
        user["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary}
    return user


def test_iam_008_administrator_access_within_a_read_only_boundary_is_not_admin():
    """Bug: the AdministratorAccess shortcut ignored the permissions boundary
    (iam-018 on the same principal said: no escalation)."""
    boundary = _managed("s3-read", {"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"})
    user = _with_attached(_user("bob", ADMIN), "arn:aws:iam::aws:policy/AdministratorAccess", boundary["Arn"])
    assert _iam_008([user], [boundary]) == []


def test_iam_008_administrator_access_is_still_admin():
    user = _with_attached(_user("bob", ADMIN), "arn:aws:iam::aws:policy/AdministratorAccess")
    assert _iam_008([user]) == ["bob"]


def test_iam_008_customer_policy_named_administrator_access_is_read_by_its_content():
    """Bug: any policy ARN ending in :policy/AdministratorAccess counted,
    including a customer policy of that name granting read-only access."""
    custom = _managed("AdministratorAccess", {"Effect": "Allow", "Action": "s3:Get*", "Resource": "*"})
    user = _with_attached(_user("carol", ADMIN), custom["Arn"])
    assert _iam_008([user], [custom]) == []


def test_admin_policy_attached_requires_the_aws_managed_policy():
    from kosty.providers.aws.services.iam._permissions import admin_policy_attached
    assert admin_policy_attached([{"PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}])
    assert not admin_policy_attached([{"PolicyArn": f"arn:aws:iam::{ACCOUNT_ID}:policy/AdministratorAccess"}])


# --------------------------------------------------------------------------
# S3 access-point delegation
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition,restricts", [
    ({"StringEquals": {"s3:DataAccessPointAccount": ACCOUNT_ID}}, True),
    ({"ArnLike": {"s3:DataAccessPointArn": f"arn:aws:s3:us-east-1:{ACCOUNT_ID}:accesspoint/*"}}, True),
    ({"StringLike": {"s3:DataAccessPointAccount": "*"}}, False),
    ({"ArnLike": {"s3:DataAccessPointArn": "arn:aws:s3:*:*:accesspoint/*"}}, False),
])
def test_access_point_delegation_keys_restrict_the_caller(condition, restricts):
    """Bug: the access-point delegation policy AWS documents (Principal *,
    s3:DataAccessPointAccount = my account) was reported as a public bucket."""
    from kosty.providers.aws.policy_utils import restricts_caller
    assert restricts_caller(condition) is restricts


# --------------------------------------------------------------------------
# bedrock-004
# --------------------------------------------------------------------------

def _bedrock_004(*statements, deny=None):
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    aws = _snapshot(roles=[_role("chatbot", *statements)])
    with aws:
        return [f.resource_id for f in check_shadow_ai(session=aws.session, region=aws.region)]


MODEL = "arn:aws:bedrock:us-east-1::foundation-model/anthropic.claude-3-haiku-20240307-v1:0"


def test_bedrock_004_least_privilege_role_is_detected():
    """Bug: an InvokeModel on one model ARN (least privilege) was not "AI
    permissions": only grants on broad resources were read."""
    assert _bedrock_004({"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": MODEL}) == ["chatbot"]


def test_bedrock_004_admin_and_denied_roles_are_not_shadow_ai():
    assert _bedrock_004({"Effect": "Allow", "Action": "*", "Resource": "*"}) == []
    assert _bedrock_004({"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": MODEL},
                        {"Effect": "Deny", "Action": "bedrock:*", "Resource": "*"}) == []


# --------------------------------------------------------------------------
# iam-012: only an ExternalId or a pinned organization protects a cross-account trust
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition,flagged", [
    ({"StringEquals": {"aws:PrincipalAccount": OTHER}}, True),       # a no-op: the trusted account itself
    ({"IpAddress": {"aws:SourceIp": "0.0.0.0/1"}}, True),            # half the internet
    ({"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, False),
    ({"StringLike": {"aws:PrincipalOrgPaths": "o-abc123/r-ab12/*"}}, False),
    ({"StringEquals": {"sts:ExternalId": "7f3c-unique"}}, False),
])
def test_iam_012_other_caller_conditions_are_not_a_confused_deputy_protection(condition, flagged):
    """Bug: any caller condition replaced the ExternalId, including
    aws:PrincipalAccount = the trusted account (no effect) or an IP range."""
    statement = dict(TRUST, Principal={"AWS": f"arn:aws:iam::{OTHER}:root"}, Condition=condition)
    assert _iam_012(statement) == ([("high", "Cross-account role without ExternalId")] if flagged else [])


# --------------------------------------------------------------------------
# iam-009: a service wildcard on one resource is not HIGH
# --------------------------------------------------------------------------

def _iam_009(statement):
    from kosty.providers.aws.services.iam.check_wildcard_policies import check_wildcard_policies
    aws = _snapshot(policies=[_managed("app", statement)])
    with aws:
        return [(f.severity.name, f.issue) for f in check_wildcard_policies(session=aws.session, region=aws.region)]


@pytest.mark.parametrize("statement,severity", [
    ({"Effect": "Allow", "Action": "s3:*", "Resource": ["arn:aws:s3:::app-uploads", "arn:aws:s3:::app-uploads/*"]},
     "MEDIUM"),
    ({"Effect": "Allow", "Action": "sqs:*", "Resource": f"arn:aws:sqs:eu-west-1:{ACCOUNT_ID}:jobs"}, "MEDIUM"),
    ({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::app-uploads/*"}, "MEDIUM"),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}, "HIGH"),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::*"}, "HIGH"),
    ({"Effect": "Allow", "Action": "*", "Resource": "*"}, "HIGH"),
])
def test_iam_009_service_wildcard_severity_follows_the_resource(statement, severity):
    """Bug: s3:* on one bucket was HIGH "Privilege escalation risk"."""
    findings = _iam_009(statement)
    assert [s for s, _ in findings] == [severity], findings


# --------------------------------------------------------------------------
# Address families: public exposure (EC2) and eip-003
# --------------------------------------------------------------------------

SG = {"GroupId": "sg-1", "GroupName": "web", "OwnerId": ACCOUNT_ID, "Description": "d", "VpcId": "vpc-1",
      "IpPermissions": [
          {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]},
          {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]}
IPV4_ONLY = {"InstanceId": "i-0abc", "InstanceType": "t3.micro", "PublicIpAddress": "198.51.100.7",
             "State": {"Name": "running"}, "SecurityGroups": [{"GroupId": "sg-1", "GroupName": "web"}],
             "MetadataOptions": {"HttpTokens": "required"}, "NetworkInterfaces": [{"Ipv6Addresses": []}]}


def test_public_exposure_ignores_an_ipv6_rule_on_an_ipv4_only_instance():
    """Bug: 22 open on ::/0 counted against an IPv4-only instance: "SG open
    ports: 22, 443" instead of web-only."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [IPV4_ONLY]}]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": [SG]}, {"GroupIds": ["sg-1"]})
    with aws:
        out = PublicExposureService()._check_ec2_public_ips(aws.session, aws.region)
    assert [r["Protections"] for r in out] and "SG web-only ✓" in out[0]["Protections"], out


def test_eip_003_counts_ipv4_sources_only():
    """An Elastic IP is IPv4: a port open on ::/0 only does not expose it."""
    from kosty.providers.aws.services.eip.check_eips_advanced import check_eips_with_dangerous_sg
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_addresses", {"Addresses": [{"PublicIp": "198.51.100.7", "AllocationId": "eipalloc-1",
                                                           "InstanceId": "i-0abc", "Domain": "vpc"}]})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [IPV4_ONLY]}]},
                     {"InstanceIds": ["i-0abc"]})
    ec2.add_response("describe_security_groups", {"SecurityGroups": [SG]}, {"GroupIds": ["sg-1"]})
    with aws:
        assert check_eips_with_dangerous_sg(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# S3 legacy EU location
# --------------------------------------------------------------------------

def test_s3_legacy_eu_location_is_eu_west_1():
    """Bug: LocationConstraint "EU" (buckets created long ago) was reported as region "EU"."""
    from kosty.providers.aws.services.s3 import _regions
    _regions.clear_cache()
    aws = StubbedAWS()
    aws.stub("s3").add_response("get_bucket_location", {"LocationConstraint": "EU"}, {"Bucket": "old-bucket"})
    with aws:
        answer = _regions.bucket_location(aws.session, aws.client("s3"), {"Name": "old-bucket"})
    assert answer == {"LocationConstraint": "eu-west-1"}
