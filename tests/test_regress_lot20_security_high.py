"""Regression tests for lot 20 (3.11.0): high-severity security findings of the 4th audit.

- caller conditions whose values are wildcards (any account, any org) do not
  restrict a wildcard principal;
- a "Deny unless <caller condition>" statement does restrict it (the policy
  AWS documents for private APIs and CloudFront-only APIs);
- IAM effective permissions honour Deny statements, permissions boundaries
  and the service of the resource a statement applies to;
- iam-012 only accepts a real ExternalId condition.
"""

import json
from urllib.parse import quote
from unittest.mock import MagicMock

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_wildcard_principal import _run_s3_check

OTHER = "999999999999"


# --------------------------------------------------------------------------
# 1. Wildcard condition values
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition,restricts", [
    # any account / any org: not restricting
    ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/*"}}, False),
    ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:*"}}, False),
    ({"ArnLike": {"aws:SourceArn": "arn:aws:cloudfront::*:distribution/*"}}, False),
    ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::*"}}, False),
    ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::logs-*"}}, False),
    ({"StringLike": {"aws:PrincipalOrgID": "o-*"}}, False),
    ({"StringLike": {"aws:SourceVpce": "vpce-*"}}, False),
    ({"StringLike": {"aws:PrincipalAccount": "*1"}}, False),
    ({"StringLike": {"aws:PrincipalOrgPaths": "*/r-ab12/*"}}, False),
    ({"ArnLike": {"aws:PrincipalArn": ["arn:aws:iam::123456789012:role/a", "arn:aws:iam::*:role/b"]}}, False),
    ({"IpAddress": {"aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"]}}, False),
    ({"IpAddress": {"aws:SourceIp": ["::/1", "8000::/1"]}}, False),
    # pinned to an account / org / endpoint: restricting
    ({"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::123456789012:role/*"}}, True),
    ({"ArnLike": {"aws:SourceArn": f"arn:aws:cloudfront::{ACCOUNT_ID}:distribution/E1"}}, True),
    ({"ArnEquals": {"aws:SourceArn": "arn:aws:s3:::my-bucket"}}, True),
    ({"ArnLike": {"aws:SourceArn": "arn:aws:s3:::my-bucket/*"}}, True),   # one bucket (names are global)
    ({"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}, True),
    ({"StringLike": {"aws:PrincipalOrgPaths": "o-abc123/r-ab12/*"}}, True),
    ({"StringEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}, True),
    ({"StringEquals": {"AWS:SourceOwner": ACCOUNT_ID}}, True),  # SNS default topic policy
    ({"IpAddress": {"aws:SourceIp": ["203.0.113.0/24"]}}, True),
])
def test_restricts_caller_rejects_wildcard_values(condition, restricts):
    """Bug: a value was only rejected when it was nothing but wildcards, so
    arn:aws:iam::*:role/*, o-* or vpce-* counted as restricting although they
    match callers in any AWS account. Expected: only values pinned to an
    account, an org or an endpoint restrict."""
    from kosty.providers.aws.policy_utils import restricts_caller
    assert restricts_caller(condition) is restricts


def test_s3_009_reports_a_policy_open_to_any_cloudfront_distribution():
    """Bug: Principal * + ArnLike aws:SourceArn arn:aws:cloudfront::*:distribution/*
    (any distribution of any account can read) was not reported."""
    findings = _run_s3_check({
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data-bucket/*",
        "Condition": {"ArnLike": {"aws:SourceArn": "arn:aws:cloudfront::*:distribution/*"}}})
    assert [f.resource_id for f in findings] == ["data-bucket"]


# --------------------------------------------------------------------------
# 2. "Deny unless" restricts a wildcard Allow
# --------------------------------------------------------------------------

ALLOW_ALL = {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*"}
VPCE_DENY = {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
             "Condition": {"StringNotEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"}}}


@pytest.mark.parametrize("deny,public", [
    (VPCE_DENY, False),                                                          # AWS-documented private API policy
    (dict(VPCE_DENY, Condition={"NotIpAddress": {"aws:SourceIp": ["130.176.0.0/16", "15.158.0.0/16"]}}), False),
    # IfExists on a negated operator also denies callers without the key: still restricting
    # (3.13.1; this case wrongly expected "public" before)
    (dict(VPCE_DENY, Condition={"StringNotEqualsIfExists": {"aws:SourceVpce": "vpce-1a2b3c4d"}}), False),
    (dict(VPCE_DENY, Condition={"StringNotLike": {"aws:SourceVpce": "vpce-*"}}), True),   # any endpoint
    (dict(VPCE_DENY, Condition={"StringNotEquals": {"aws:SourceVpce": "vpce-1a2b3c4d"},
                                "Bool": {"aws:SecureTransport": "false"}}), True),        # only denies HTTP
    (dict(VPCE_DENY, Action="execute-api:ManageConnections"), True),                     # other action
    (dict(VPCE_DENY, Resource="execute-api:/prod/GET/health"), True),                    # one route only
])
def test_deny_unless_condition_restricts_the_policy(deny, public):
    """Bug: only Allow statements were read, so "Allow * + Deny unless from my
    VPC endpoint" (the policy AWS documents) was reported as open to anyone.
    Expected: a Deny on the same actions and resources, conditioned only on
    the caller not matching a pinned value, restricts the Allow."""
    from kosty.providers.aws.policy_utils import public_statements
    assert bool(public_statements({"Statement": [ALLOW_ALL, deny]})) is public


def _apigw_run(check, api, cloudfront=False):
    aws = StubbedAWS()
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [api]})
    if cloudfront:
        cf = MagicMock()
        cf.can_paginate.return_value = False
        cf.list_distributions.return_value = {"DistributionList": {"Items": [{"Origins": {"Items": [
            {"Id": "o", "DomainName": f"{api['id']}.execute-api.us-east-1.amazonaws.com"}]}}]}}
        aws._clients["cloudfront"] = cf
    with aws:
        return check(session=aws.session, region=aws.region)


def _escaped(policy):
    return json.dumps(policy).replace('"', '\\"')


def test_apigateway_006_accepts_the_documented_private_api_policy():
    from kosty.providers.aws.services.apigateway.check_private_api_no_policy import check_private_api_no_policy
    api = {"id": "a1", "name": "private", "endpointConfiguration": {"types": ["PRIVATE"]},
           "policy": _escaped({"Statement": [ALLOW_ALL, VPCE_DENY]})}
    assert _apigw_run(check_private_api_no_policy, api) == []


def test_apigateway_010_accepts_a_deny_outside_cloudfront_ranges():
    from kosty.providers.aws.services.apigateway.check_cloudfront_bypass import check_cloudfront_bypass
    deny = dict(VPCE_DENY, Condition={"NotIpAddress": {"aws:SourceIp": ["130.176.0.0/16", "15.158.0.0/16"]}})
    api = {"id": "a1", "name": "api", "policy": _escaped({"Statement": [ALLOW_ALL, deny]})}
    assert _apigw_run(check_cloudfront_bypass, api, cloudfront=True) == []


# --------------------------------------------------------------------------
# 3. IAM effective permissions: Deny, boundary, resource service
# --------------------------------------------------------------------------

FILTER = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]}


def _doc(*statements):
    return quote(json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))


def _role(name, *statements, boundary=None):
    role = {"RoleName": name, "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{name}", "Path": "/", "Tags": [],
            "AttachedManagedPolicies": [], "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": _doc(*statements)}]}
    if boundary:
        role["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary}
    return role


def _managed(name, *statements):
    arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/{name}"
    return {"PolicyName": name, "Arn": arn, "DefaultVersionId": "v1", "AttachmentCount": 1,
            "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": _doc(*statements)}]}


def _iam_018(roles=(), policies=()):
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [], "GroupDetailList": [], "RoleDetailList": list(roles),
        "Policies": list(policies), "IsTruncated": False}, FILTER)
    with aws:
        return [f.issue for f in check_privilege_escalation(session=aws.session, region=aws.region)]


ADMIN = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def test_iam_018_control_full_admin():
    assert _iam_018([_role("admin", ADMIN)]) == ["Role has full administrator access (every escalation path)"]


def test_iam_018_honours_explicit_deny():
    """Bug: Allow * + Deny iam:*, sts:*, organizations:* (a PowerUser built
    with a Deny) was reported as full administrator. Expected: no escalation
    path, every pattern needs a denied iam / sts action."""
    deny = {"Effect": "Deny", "Action": ["iam:*", "sts:*", "organizations:*"], "Resource": "*"}
    assert _iam_018([_role("poweruser", ADMIN, deny)]) == []


def test_iam_018_honours_the_permissions_boundary():
    """Bug: the PermissionsBoundary of a role was ignored. Expected: a role
    whose boundary only allows S3 cannot escalate, whatever its policies."""
    boundary = _managed("s3-only", {"Effect": "Allow", "Action": "s3:*", "Resource": "*"})
    assert _iam_018([_role("bounded", ADMIN, boundary=boundary["Arn"])], [boundary]) == []


def test_iam_018_boundary_that_allows_iam_keeps_the_path():
    boundary = _managed("iam-ok", {"Effect": "Allow", "Action": ["iam:*", "s3:*"], "Resource": "*"})
    issues = _iam_018([_role("bounded", ADMIN, boundary=boundary["Arn"])], [boundary])
    assert "Role can escalate via CreateAccessKey" in issues
    assert "Role has full administrator access (every escalation path)" not in issues


@pytest.mark.parametrize("statement", [
    {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::data-bucket/*"},
    {"Effect": "Allow", "Action": ["iam:CreateAccessKey"], "Resource": "arn:aws:s3:::logs/*"},
    {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "arn:aws:s3:::x/*"},
])
def test_iam_018_resource_of_another_service_is_not_broad(statement):
    """Bug: any resource containing '*' counted as broad, of any service:
    Action * on one S3 bucket was reported as full administrator access.
    Expected: a resource is broad for an action only if it is '*' or a
    wildcard ARN of that action's service."""
    assert _iam_018([_role("scoped", statement)]) == []


def test_iam_018_wildcard_role_arn_still_broad_for_passrole_and_assume():
    statement = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances", "sts:AssumeRole"],
                 "Resource": ["arn:aws:iam::*:role/*", "arn:aws:ec2:*:*:*"]}
    issues = _iam_018([_role("launcher", statement)])
    assert "Role can escalate via PassRole+EC2" in issues
    assert "Role can escalate via AssumeRoleWildcard" in issues


def test_iam_008_not_admin_on_one_bucket():
    """Bug: a user with Action * on arn:aws:s3:::bob-home/* only was reported
    as "Admin access without MFA"."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [{"UserName": "bob", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "GroupList": [],
                            "AttachedManagedPolicies": [], "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": _doc(
                                {"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bob-home/*"})}]}],
        "GroupDetailList": [], "RoleDetailList": [], "Policies": [], "IsTruncated": False}, FILTER)
    with aws:
        assert check_admin_no_mfa(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# 4. iam-012: wildcard callers and fake ExternalId conditions
# --------------------------------------------------------------------------

def _iam_012(statement):
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import check_cross_account_no_external_id
    aws = StubbedAWS()
    aws.stub("iam").add_response("list_roles", {"Roles": [{
        "Path": "/", "RoleName": "r", "RoleId": "AROAXXXXXXXXXXXXXXXXX", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/r",
        "CreateDate": "2024-01-01T00:00:00Z",
        "AssumeRolePolicyDocument": quote(json.dumps({"Version": "2012-10-17", "Statement": [statement]}))}],
        "IsTruncated": False})
    with aws:
        return [(f.severity.value, f.issue) for f in check_cross_account_no_external_id(
            session=aws.session, region=aws.region)]


TRUST = {"Effect": "Allow", "Action": "sts:AssumeRole"}


@pytest.mark.parametrize("statement,expected", [
    (dict(TRUST, Principal={"AWS": "*"}, Condition={"ArnLike": {"aws:PrincipalArn": "arn:aws:iam::*:role/*"}}),
     [("critical", "Role trust policy allows any AWS principal (Principal: *)")]),
    (dict(TRUST, Principal={"AWS": "*"}, Condition={"IpAddress": {"aws:SourceIp": ["0.0.0.0/1", "128.0.0.0/1"]}}),
     [("critical", "Role trust policy allows any AWS principal (Principal: *)")]),
    (dict(TRUST, Principal={"AWS": f"arn:aws:iam::{OTHER}:root"}, Condition={"StringLike": {"sts:ExternalId": "*"}}),
     [("high", "Cross-account role without ExternalId")]),
    (dict(TRUST, Principal={"AWS": f"arn:aws:iam::{OTHER}:root"}, Condition={"Null": {"sts:ExternalId": "false"}}),
     [("high", "Cross-account role without ExternalId")]),
    (dict(TRUST, Principal={"AWS": f"arn:aws:iam::{OTHER}:root"},
          Condition={"StringNotEquals": {"sts:ExternalId": "abc"}}),
     [("high", "Cross-account role without ExternalId")]),
    # real protections: no finding
    (dict(TRUST, Principal={"AWS": f"arn:aws:iam::{OTHER}:root"},
          Condition={"StringEquals": {"sts:ExternalId": "7f3c-unique"}}), []),
    (dict(TRUST, Principal={"AWS": "*"}, Condition={"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}), []),
])
def test_iam_012_requires_a_real_external_id(statement, expected):
    """Bug: any condition mentioning ExternalId counted (StringLike "*", Null,
    StringNotEquals), and wildcard caller conditions protected a Principal *
    trust. Expected: only a positive operator with a literal ExternalId, or a
    pinned caller condition, protects the role."""
    assert _iam_012(statement) == expected
