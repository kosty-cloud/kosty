"""Regression tests for lot 21 (3.11.0): medium / low security findings of the 4th audit."""

import json
from urllib.parse import quote

import pytest
from botocore.exceptions import ClientError

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

FILTER = {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]}


def _doc(*statements):
    return quote(json.dumps({"Version": "2012-10-17", "Statement": list(statements)}))


# --------------------------------------------------------------------------
# s3-006: permission errors and one failing bucket
# --------------------------------------------------------------------------

def _s3_006(setup):
    from kosty.providers.aws.services.s3 import _regions
    from kosty.providers.aws.services.s3.check_no_encryption import check_no_encryption
    _regions.clear_cache()
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    setup(s3)
    return aws, lambda: check_no_encryption(session=aws.session, region=aws.region)


def test_s3_006_access_denied_is_not_swallowed():
    """Bug: `except ClientError` caught AccessDenied and dropped it silently:
    no finding, no recorded error, exit code 4 lost. Expected: the permission
    error propagates (no engine collector) like in every other check."""
    def setup(s3):
        s3.add_response("list_buckets", {"Buckets": [{"Name": "a"}]})
        s3.add_client_error("get_bucket_encryption", "AccessDenied", "denied", 403, expected_params={"Bucket": "a"})
    aws, run = _s3_006(setup)
    with aws, pytest.raises(ClientError):
        run()


def test_s3_006_access_denied_is_recorded_under_the_engine():
    from kosty.providers.aws.error_utils import collect_contained_errors

    def setup(s3):
        s3.add_response("list_buckets", {"Buckets": [{"Name": "a"}]})
        s3.add_client_error("get_bucket_encryption", "AccessDenied", "denied", 403, expected_params={"Bucket": "a"})
    aws, run = _s3_006(setup)
    with aws, collect_contained_errors("aws-s3-006", "us-east-1") as errors:
        assert run() == []
    assert any("AccessDenied" in str(e) for e in errors.messages)


def test_s3_006_one_bucket_location_error_does_not_stop_the_scan():
    """Bug: bucket_location() ran inside the except clause, so a SlowDown on
    one bucket's GetBucketLocation ended the scan of every later bucket."""
    def setup(s3):
        s3.add_response("list_buckets", {"Buckets": [{"Name": "a"}, {"Name": "b"}]})
        for name in ("a", "b"):
            s3.add_client_error("get_bucket_encryption", "ServerSideEncryptionConfigurationNotFoundError",
                                "none", 404, expected_params={"Bucket": name})
            if name == "a":
                s3.add_client_error("get_bucket_location", "SlowDown", "slow", 503, expected_params={"Bucket": "a"})
            else:
                s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
    aws, run = _s3_006(setup)
    with aws:
        assert [f.resource_id for f in run()] == ["b"]


# --------------------------------------------------------------------------
# iam-014/015: unattached policies
# --------------------------------------------------------------------------

@pytest.mark.parametrize("attachments,flagged", [(0, False), (1, True)])
def test_iam_014_ignores_unattached_policies(attachments, flagged):
    """Bug: a customer-managed policy attached to nobody (it grants nothing)
    was reported CRITICAL. iam-009 already skipped them."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    _authz.clear_cache()
    arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/draft"
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "IsTruncated": False,
        "Policies": [{"PolicyName": "draft", "Arn": arn, "DefaultVersionId": "v1", "AttachmentCount": attachments,
                      "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": _doc(
                          {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"})}]}]}, FILTER)
    with aws:
        assert bool(check_passrole_permissions(session=aws.session, region=aws.region)) is flagged


# --------------------------------------------------------------------------
# Service-linked roles: by path, not by an "aws-" name prefix
# --------------------------------------------------------------------------

@pytest.mark.parametrize("role,service_linked", [
    ({"RoleName": "AWSServiceRoleForECS", "Path": "/aws-service-role/ecs.amazonaws.com/"}, True),
    ({"RoleName": "anything", "Path": "/aws-service-role/x.amazonaws.com/"}, True),
    ({"RoleName": "aws-deploy", "Path": "/"}, False),
    ({"RoleName": "aws-elasticbeanstalk-ec2-role", "Path": "/"}, False),
    ({"RoleName": "AWSServiceRoleForSupport"}, True),          # no Path in the answer: name prefix
])
def test_service_linked_role_detection(role, service_linked):
    from kosty.providers.aws.services.iam._permissions import is_service_linked_role
    assert is_service_linked_role(role) is service_linked


def test_iam_018_reports_a_customer_role_named_aws_something():
    """Bug: every role whose name starts with "aws-" was skipped as a service
    role: a customer role "aws-deploy" with Allow * was never reported."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    _authz.clear_cache()
    role = {"RoleName": "aws-deploy", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/aws-deploy", "Path": "/",
            "AttachedManagedPolicies": [], "RolePolicyList": [{"PolicyName": "p", "PolicyDocument": _doc(
                {"Effect": "Allow", "Action": "*", "Resource": "*"})}]}
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [role], "Policies": [],
        "IsTruncated": False}, FILTER)
    with aws:
        findings = check_privilege_escalation(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["aws-deploy"]


# --------------------------------------------------------------------------
# ec2-005/006/007: only the address families the instance really has
# --------------------------------------------------------------------------

RUNNING = {"Code": 16, "Name": "running"}


def _ssh(ranges_v4, ranges_v6, instance):
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    rule = {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
            "IpRanges": [{"CidrIp": c} for c in ranges_v4], "Ipv6Ranges": [{"CidrIpv6": c} for c in ranges_v6]}
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [{"GroupId": "sg-1", "IpPermissions": [rule]}]})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        dict({"InstanceId": "i-1", "State": RUNNING, "SecurityGroups": [{"GroupId": "sg-1", "GroupName": "g"}]},
             **instance)]}]})
    with aws:
        return [f.issue for f in check_ssh_open(session=aws.session, region=aws.region)]


IPV4_ONLY = {"PublicIpAddress": "1.2.3.4"}
IPV6_ONLY = {"NetworkInterfaces": [{"Ipv6Addresses": [{"Ipv6Address": "2600:1f18::1"}]}]}


@pytest.mark.parametrize("v4,v6,instance,expected", [
    ([], ["::/0"], IPV4_ONLY, []),                                       # no IPv6 on the instance
    (["0.0.0.0/0"], [], IPV6_ONLY, []),                                  # no public IPv4
    (["0.0.0.0/0"], ["::/0"], IPV4_ONLY, ["SSH port 22 open to 0.0.0.0/0"]),
    (["0.0.0.0/0"], ["::/0"], IPV6_ONLY, ["SSH port 22 open to ::/0"]),
    (["0.0.0.0/0"], ["::/0"], dict(IPV4_ONLY, **IPV6_ONLY), ["SSH port 22 open to 0.0.0.0/0 and ::/0"]),
])
def test_open_ports_match_the_instance_address_family(v4, v6, instance, expected):
    """Bug: an instance with only a public IPv4 was reported "SSH open to ::/0"
    (and an IPv6-only one for 0.0.0.0/0): a rule for an address family the
    instance does not have exposes nothing."""
    assert _ssh(v4, v6, instance) == expected


# --------------------------------------------------------------------------
# iam-009: NotResource, accurate wording
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statement,issue", [
    ({"Effect": "Allow", "Action": "s3:PutObject", "NotResource": "arn:aws:s3:::audit/*"},
     "Policy 'p' allows write actions on every resource (NotResource)"),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "arn:aws:s3:::one-bucket/*"},
     "Policy 'p' uses a service-wide action (s3:*) on specific resources"),
    ({"Effect": "Allow", "Action": "s3:*", "Resource": "*"},
     "Policy 'p' uses a service-wide action (s3:*)"),
    ({"Effect": "Allow", "Action": "*", "Resource": "*"}, "Policy 'p' uses Action:*"),
    ({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"},
     "Policy 'p' uses NotAction (every action except those listed)"),
    ({"Effect": "Allow", "Action": "ec2:TerminateInstances", "Resource": "*"},
     "Policy 'p' allows write actions on Resource:*"),
    ({"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"},
     "Policy 'p' allows sensitive reads on Resource:*"),
])
def test_iam_009_wording_and_not_resource(statement, issue):
    """Bug: Allow + NotResource (in effect Resource *) was not reported, and
    every HIGH finding said "uses Action:* or Resource:*", even for s3:* on
    one bucket. Expected: NotResource reported, the text says what was found."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_wildcard_policies import check_wildcard_policies
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [{"UserName": "u", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/u", "GroupList": [],
                            "AttachedManagedPolicies": [],
                            "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": _doc(statement)}]}],
        "GroupDetailList": [], "RoleDetailList": [], "Policies": [], "IsTruncated": False}, FILTER)
    with aws:
        findings = check_wildcard_policies(session=aws.session, region=aws.region)
    expected = "medium" if issue.endswith("on specific resources") else "high"   # 3.12.0
    assert [(f.issue, f.severity.value) for f in findings] == [(issue, expected)]


# --------------------------------------------------------------------------
# lb-004: every policy that accepts TLS 1.0 / 1.1
# --------------------------------------------------------------------------

@pytest.mark.parametrize("policy,deprecated", [
    ("ELBSecurityPolicy-TLS13-1-0-FIPS-2023-04", True),
    ("ELBSecurityPolicy-TLS13-1-1-FIPS-2023-04", True),
    ("ELBSecurityPolicy-TLS13-1-0-PQ-2025-09", True),
    ("ELBSecurityPolicy-TLS-1-1-2017-01", True),
    ("ELBSecurityPolicy-2016-08", True),
    ("ELBSecurityPolicy-TLS13-1-2-2021-06", False),
    ("ELBSecurityPolicy-TLS13-1-3-2021-06", False),
    ("ELBSecurityPolicy-TLS13-1-2-FIPS-2023-04", False),
    ("ELBSecurityPolicy-TLS-1-2-Ext-2018-06", False),
])
def test_lb_004_detects_every_tls_1_0_1_1_policy(policy, deprecated):
    """Bug: a fixed list missed the FIPS / PQ variants that accept TLS 1.0/1.1."""
    from kosty.providers.aws.services.lb.check_lb_advanced import accepts_deprecated_tls
    assert accepts_deprecated_tls(policy) is deprecated


# --------------------------------------------------------------------------
# apigateway-003: private APIs
# --------------------------------------------------------------------------

def test_apigateway_003_skips_private_apis():
    """Bug: methods of PRIVATE REST APIs (reachable only through VPC endpoints
    allowed by the resource policy, apigateway-006) were HIGH
    "Unauthenticated access"."""
    from kosty.providers.aws.services.apigateway.check_no_authorization import check_no_authorization
    aws = StubbedAWS()
    apigw = aws.stub("apigateway")
    apigw.add_response("get_rest_apis", {"items": [
        {"id": "p1", "name": "private", "endpointConfiguration": {"types": ["PRIVATE"]}},
        {"id": "r1", "name": "regional", "endpointConfiguration": {"types": ["REGIONAL"]}}]})
    apigw.add_response("get_resources", {"items": [{"id": "x", "path": "/", "resourceMethods": {
        "GET": {"authorizationType": "NONE"}}}]}, {"restApiId": "r1", "embed": ["methods"]})
    with aws:
        findings = check_no_authorization(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["regional:GET /"]


# --------------------------------------------------------------------------
# public exposure: S3 ACL permissions, IPv6 instances
# --------------------------------------------------------------------------

# WRITE_ACP lets anyone grant themselves FULL_CONTROL: public since 3.13.0
@pytest.mark.parametrize("permission,public", [("READ_ACP", False), ("WRITE_ACP", True), ("READ", True)])
def test_exposure_s3_acl_counts_data_permissions_only(permission, public):
    """Bug: any AllUsers grant made the bucket public, READ_ACP included
    (which only exposes the ACL)."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    aws.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                           expected_params={"AccountId": ACCOUNT_ID})
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b"}]})
    s3.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                        expected_params={"Bucket": "b"})
    s3.add_response("get_bucket_acl", {"Owner": {"ID": "o"}, "Grants": [{"Grantee": {
        "Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": permission}]},
        {"Bucket": "b"})
    if public:
        aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
            "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0}})
        s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b"})
    else:
        s3.add_client_error("get_bucket_policy", "NoSuchBucketPolicy", expected_params={"Bucket": "b"})
    with aws:
        results = PublicExposureService()._check_s3_public(aws.session, aws.region)
    assert bool(results) is public


def test_exposure_ec2_reports_ipv6_only_instances():
    """Bug: only instances with a public IPv4 were considered."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-6", "InstanceType": "t3.micro", "State": RUNNING, "SecurityGroups": [],
         "NetworkInterfaces": [{"Ipv6Addresses": [{"Ipv6Address": "2600:1f18::1"}]}]}]}]},
        {"Filters": [{"Name": "instance-state-name", "Values": ["running"]}]})
    with aws:
        results = PublicExposureService()._check_ec2_public_ips(aws.session, aws.region)
    assert [r["ResourceId"] for r in results] == ["i-6"]
    assert results[0]["Details"]["PublicIP"] == "2600:1f18::1"


# --------------------------------------------------------------------------
# IAM fallback path: paginated listings
# --------------------------------------------------------------------------

def test_iam_fallback_reads_every_page_of_policies():
    """Bug: list_user_policies / list_attached_*_policies / list_groups_for_user
    were read without pagination in the fallback path (no
    GetAccountAuthorizationDetails): policies after the first page were missed."""
    from kosty.providers.aws.services.iam._permissions import _get_actions
    aws = StubbedAWS()
    iam = aws.stub("iam")
    # pages are read lazily: policy "a" is read before page 2 is requested
    iam.add_response("list_user_policies", {"PolicyNames": ["a"], "IsTruncated": True, "Marker": "m"},
                     {"UserName": "u"})
    iam.add_response("get_user_policy", {"UserName": "u", "PolicyName": "a", "PolicyDocument": _doc(
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"})}, {"UserName": "u", "PolicyName": "a"})
    iam.add_response("list_user_policies", {"PolicyNames": ["b"], "IsTruncated": False},
                     {"UserName": "u", "Marker": "m"})
    iam.add_response("get_user_policy", {"UserName": "u", "PolicyName": "b", "PolicyDocument": _doc(
        {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"})}, {"UserName": "u", "PolicyName": "b"})
    iam.add_response("list_attached_user_policies", {"AttachedPolicies": [], "IsTruncated": False}, {"UserName": "u"})
    iam.add_response("list_groups_for_user", {"Groups": [], "IsTruncated": False}, {"UserName": "u"})
    with aws:
        perms = _get_actions(aws.session.client("iam"), "User", "u")
    assert perms.allows("iam:CreateAccessKey")
