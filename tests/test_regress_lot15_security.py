"""Regression tests (lot 15): medium / low security findings of the third audit."""

import json
from urllib.parse import quote

import pytest
from botocore.credentials import Credentials
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

OTHER = "999999999999"


def _doc(*statements):
    return {"Version": "2012-10-17", "Statement": list(statements)}


def _enc(doc):
    return quote(json.dumps(doc))


# --------------------------------------------------------------------------
# iam-009: NotAction and sensitive reads
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statement,level", [
    ({"Effect": "Allow", "NotAction": ["iam:*", "organizations:*"], "Resource": "*"}, "high"),
    ({"Effect": "Allow", "Action": "secretsmanager:GetSecretValue", "Resource": "*"}, "high"),
    ({"Effect": "Allow", "Action": ["s3:Get*"], "Resource": "*"}, "high"),
    ({"Effect": "Allow", "Action": "ssm:GetParametersByPath", "Resource": "*"}, "high"),
    ({"Effect": "Allow", "Action": ["ec2:Describe*", "s3:ListAllMyBuckets"], "Resource": "*"}, "low"),
])
def test_wildcard_level(statement, level):
    """Bug: Allow + NotAction on Resource * (near admin) and secret reads
    (GetSecretValue, s3:GetObject, ssm:GetParameter*) were LOW 'read-only'.
    Expected: HIGH; Describe/List stay LOW."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_level
    assert _wildcard_level(_doc(statement)) == level


# --------------------------------------------------------------------------
# bedrock-004: customer-managed policy documents
# --------------------------------------------------------------------------

def _role(name, attached=(), inline=()):
    return {"RoleName": name, "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{name}", "Tags": [],
            "AttachedManagedPolicies": [{"PolicyName": arn.split('/')[-1], "PolicyArn": arn} for arn in attached],
            "RolePolicyList": [{"PolicyName": n, "PolicyDocument": _enc(d)} for n, d in inline]}


def _managed(name, doc):
    arn = f"arn:aws:iam::{ACCOUNT_ID}:policy/{name}"
    return arn, {"PolicyName": name, "Arn": arn, "DefaultVersionId": "v1", "AttachmentCount": 1,
                 "PolicyVersionList": [{"VersionId": "v1", "IsDefaultVersion": True, "Document": _enc(doc)}]}


def test_shadow_ai_reads_customer_managed_policies():
    """Bug: attached policies were matched by name only ('bedrock' in the
    name), so a role with policy 'app-runtime' granting bedrock:InvokeModel
    was missed. Expected: flagged; an administrator role is not 'shadow AI'."""
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    arn, policy = _managed("app-runtime", _doc({"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}))
    aws = StubbedAWS()
    aws.session.get_credentials.return_value = Credentials("AKIALOT15AI", "s")
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [], "GroupDetailList": [], "IsTruncated": False, "Policies": [policy],
        "RoleDetailList": [_role("app", attached=[arn]),
                           _role("admin", attached=["arn:aws:iam::aws:policy/AdministratorAccess"])]},
        {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    with aws:
        assert [f.resource_id for f in check_shadow_ai(session=aws.session, region=aws.region)] == ["app"]


# --------------------------------------------------------------------------
# cloudtrail-001: multi-region trail that is not logging
# --------------------------------------------------------------------------

def _trail(name, multi):
    return {"Name": name, "TrailARN": f"arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/{name}",
            "IsMultiRegionTrail": multi, "HomeRegion": "us-east-1"}


@pytest.mark.parametrize("multi_logging,expected", [(False, ["No multi-region CloudTrail trail"]), (True, [])])
def test_multi_region_trail_must_be_logging(multi_logging, expected):
    """Bug: a stopped multi-region trail next to a logging single-region one
    counted as multi-region coverage. Expected: HIGH 'No multi-region trail'."""
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    ct = aws.stub("cloudtrail")
    ct.add_response("describe_trails", {"trailList": [_trail("org", True), _trail("local", False)]},
                    {"includeShadowTrails": True})
    ct.add_response("get_trail_status", {"IsLogging": multi_logging}, {"Name": ANY})
    ct.add_response("get_trail_status", {"IsLogging": True}, {"Name": ANY})
    # the first logging trail records read and write management events (default selector)
    first = _trail("org" if multi_logging else "local", multi_logging)["TrailARN"]
    ct.add_response("get_event_selectors", {"TrailARN": first, "EventSelectors": [
        {"ReadWriteType": "All", "IncludeManagementEvents": True}]}, {"TrailName": first})
    with aws:
        assert [f.issue for f in check_not_enabled(session=aws.session, region=aws.region)] == expected


# --------------------------------------------------------------------------
# Lambda: aliases
# --------------------------------------------------------------------------

_FN = {"FunctionName": "fn", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:fn"}
_PUBLIC_INVOKE = json.dumps(_doc({"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
                                  "Resource": "*"}))


def test_public_policy_on_an_alias_is_reported():
    """Bug: GetPolicy without Qualifier only reads the unqualified function, so
    a public policy on alias 'prod' was missed. Expected: reported."""
    from kosty.providers.aws.services.lambda_func.check_functions import check_public_functions
    aws = StubbedAWS()
    lam = aws.stub("lambda")
    lam.add_response("list_functions", {"Functions": [_FN]})
    lam.add_response("list_aliases", {"Aliases": [{"Name": "prod", "AliasArn": _FN["FunctionArn"] + ":prod"}]},
                     {"FunctionName": "fn"})
    # no published version: $LATEST only (read through the unqualified policy)
    lam.add_response("list_versions_by_function", {"Versions": [{"FunctionName": "fn", "Version": "$LATEST"}]},
                     {"FunctionName": "fn"})
    lam.add_client_error("get_policy", "ResourceNotFoundException", "none", 404,
                         expected_params={"FunctionName": "fn"})
    lam.add_response("get_policy", {"Policy": _PUBLIC_INVOKE}, {"FunctionName": "fn", "Qualifier": "prod"})
    with aws:
        findings = check_public_functions(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["fn:prod"]


def test_function_url_on_an_alias_is_exposed():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    aws = StubbedAWS()
    lam = aws.stub("lambda")
    lam.add_response("list_functions", {"Functions": [dict(_FN, Runtime="python3.12")]})
    lam.add_response("list_function_url_configs", {"FunctionUrlConfigs": [{
        "FunctionUrl": "https://abc.lambda-url.us-east-1.on.aws/", "FunctionArn": _FN["FunctionArn"] + ":prod",
        "AuthType": "NONE", "CreationTime": "2024-01-01T00:00:00Z", "LastModifiedTime": "2024-01-01T00:00:00Z"}]},
        {"FunctionName": "fn"})
    # the alias's policy grants the URL to everyone (lot 176: without it the URL answers 403)
    lam.add_response("get_policy", {"Policy": json.dumps(_doc({
        "Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunctionUrl", "Resource": "*"}))},
        {"FunctionName": "fn", "Qualifier": "prod"})
    with aws:
        results = PublicExposureService()._check_lambda_urls(aws.session, aws.region)
    assert [r["ResourceId"] for r in results] == ["fn:prod"]
    assert any("Auth NONE" in p for p in results[0]["Protections"])


# --------------------------------------------------------------------------
# apigateway-006: private API policy
# --------------------------------------------------------------------------

def _private_api(policy=None):
    api = {"id": "a1", "name": "internal", "endpointConfiguration": {"types": ["PRIVATE"]}}
    if policy is not None:
        api["policy"] = json.dumps(policy).replace('"', '\\"')
    return api


@pytest.mark.parametrize("policy,expected", [
    (_doc({"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "*"}), ["HIGH"]),
    (_doc({"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "*",
           "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-1"}}}), []),
    (None, ["LOW"]),
])
def test_private_api_policy(policy, expected):
    """Bug: a private API without policy was 'accessible from any VPC endpoint'
    (it rejects every call), and a policy allowing Principal * with no
    VPC-endpoint condition (reachable from any account's endpoint) was fine.
    Expected: the open policy is HIGH; no policy is LOW (cannot be invoked)."""
    from kosty.providers.aws.services.apigateway.check_private_api_no_policy import check_private_api_no_policy
    aws = StubbedAWS()
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [_private_api(policy)]})
    with aws:
        findings = check_private_api_no_policy(session=aws.session, region=aws.region)
    assert [f.severity.value.upper() for f in findings] == expected


# --------------------------------------------------------------------------
# bedrock-010: cross-account principals
# --------------------------------------------------------------------------

@pytest.mark.parametrize("principal,expected", [
    ({"AWS": f"arn:aws:iam::{OTHER}:root"}, 1), ({"AWS": OTHER}, 1),
    ({"AWS": f"arn:aws:iam::{ACCOUNT_ID}:role/trainer"}, 0), ({"Service": "bedrock.amazonaws.com"}, 0),
    ("*", 1),
])
def test_training_bucket_cross_account(principal, expected):
    """Bug: only Principal * was reported, not another account's principal."""
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import check_cross_account_model_access
    aws = StubbedAWS()
    bedrock = aws.stub("bedrock")
    bedrock.add_response("list_custom_models", {"modelSummaries": [{
        "modelArn": f"arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m", "modelName": "m",
        "creationTime": "2024-01-01T00:00:00Z", "baseModelArn": "arn:aws:bedrock:us-east-1::foundation-model/x",
        "baseModelName": "x"}]})
    bedrock.add_response("get_custom_model", {
        "modelArn": f"arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m", "modelName": "m",
        "baseModelArn": "arn:aws:bedrock:us-east-1::foundation-model/x", "creationTime": "2024-01-01T00:00:00Z",
        "trainingDataConfig": {"s3Uri": "s3://train/data/"}}, {"modelIdentifier": "m"})
    aws.stub("s3").add_response("get_bucket_policy", {"Policy": json.dumps(_doc(
        {"Effect": "Allow", "Principal": principal, "Action": "s3:GetObject", "Resource": "arn:aws:s3:::train/*"}))},
        {"Bucket": "train"})
    aws.bedrock_in_use()
    if principal == "*":
        aws.no_account_public_access_block()   # read only for a public policy
        aws.stub("s3").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                        expected_params={"Bucket": "train"})   # no bucket BPA either
    with aws:
        assert len(check_cross_account_model_access(session=aws.session, region=aws.region)) == expected


# --------------------------------------------------------------------------
# ec2-005/006/007: only reachable instances
# --------------------------------------------------------------------------

_OPEN_SSH = {"GroupId": "sg-1", "IpPermissions": [{"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22,
                                                   "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}


def test_ssh_open_only_on_running_public_instances():
    """Bug: stopped and private-subnet instances were CRITICAL 'SSH open'.
    Expected: only running instances with a public address are reported."""
    from kosty.providers.aws.services.ec2.check_open_ports import check_ssh_open
    sg = [{"GroupId": "sg-1", "GroupName": "g"}]
    running = {"Code": 16, "Name": "running"}
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_security_groups", {"SecurityGroups": [_OPEN_SSH]})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [
        {"InstanceId": "i-public", "State": running, "PublicIpAddress": "1.2.3.4", "SecurityGroups": sg},
        {"InstanceId": "i-private", "State": running, "SecurityGroups": sg},
        {"InstanceId": "i-stopped", "State": {"Code": 80, "Name": "stopped"}, "PublicIpAddress": "1.2.3.5",
         "SecurityGroups": sg}]}]})
    with aws:
        assert [f.resource_id for f in check_ssh_open(session=aws.session, region=aws.region)] == ["i-public"]


# --------------------------------------------------------------------------
# Security groups: split world ranges, sg-005
# --------------------------------------------------------------------------

def test_world_split_in_two_halves_is_the_internet():
    """Bug: only the literal 0.0.0.0/0 was the internet; 0.0.0.0/1 +
    128.0.0.0/1 (or ::/1 + 8000::/1) passed every SG check."""
    from kosty.providers.aws.sg_utils import is_world_open
    assert is_world_open({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/1"}, {"CidrIp": "128.0.0.0/1"}]})
    assert is_world_open({"IpProtocol": "-1", "Ipv6Ranges": [{"CidrIpv6": "::/1"}, {"CidrIpv6": "8000::/1"}]})
    assert not is_world_open({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/1"}]})


def test_sg_005_one_finding_per_group_with_ipv6():
    """Bug: one finding per wide IPv4 rule (duplicates for the same group) and
    IPv6 ranges ignored. Expected: one finding listing every wide range."""
    from kosty.providers.aws.services.sg.check_sg_advanced import check_wide_cidr_rules
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_security_groups", {"SecurityGroups": [{
        "GroupId": "sg-1", "GroupName": "g", "IpPermissions": [
            {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "10.0.0.0/8"}]},
            {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "172.16.0.0/12"}],
             "Ipv6Ranges": [{"CidrIpv6": "2000::/3"}]}]}]})
    with aws:
        findings = check_wide_cidr_rules(session=aws.session, region=aws.region)
    assert len(findings) == 1
    assert all(c in findings[0].issue for c in ("10.0.0.0/8", "172.16.0.0/12", "2000::/3"))


# --------------------------------------------------------------------------
# apigateway-007: authorizers actually used by the routes
# --------------------------------------------------------------------------

def _http_api(apigw, routes, authorizers, paged=False):
    apigw.add_response("get_apis", {"Items": [{"ApiId": "h1", "Name": "http", "ProtocolType": "HTTP",
                                               "RouteSelectionExpression": "$request.method $request.path"}]})
    # authorizers exist (``authorizers``) but only route attachment matters
    if paged:
        apigw.add_response("get_routes", {"Items": [], "NextToken": "t"}, {"ApiId": "h1"})
        apigw.add_response("get_routes", {"Items": routes}, {"ApiId": "h1", "NextToken": "t"})
    else:
        apigw.add_response("get_routes", {"Items": routes}, {"ApiId": "h1"})


@pytest.mark.parametrize("routes,paged,expected", [
    ([{"RouteKey": "GET /", "AuthorizationType": "NONE"}], False, 1),
    ([{"RouteKey": "GET /", "AuthorizationType": "JWT", "AuthorizerId": "au1"}], True, 0),
])
def test_http_api_authorizer_must_be_attached(routes, paged, expected):
    """Bug: a JWT authorizer that exists but is attached to no route counted as
    auth; routes were not paginated. Expected: open routes are reported."""
    from kosty.providers.aws.services.apigateway.check_http_api_no_jwt import check_http_api_no_jwt
    aws = StubbedAWS()
    _http_api(aws.stub("apigatewayv2"), routes, [{"AuthorizerId": "au1", "AuthorizerType": "JWT", "Name": "jwt"}],
              paged)
    with aws:
        assert len(check_http_api_no_jwt(session=aws.session, region=aws.region)) == expected


# --------------------------------------------------------------------------
# ecs-001: revisions in use
# --------------------------------------------------------------------------

def _taskdef(rev, privileged):
    return {"taskDefinition": {"taskDefinitionArn": f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:task-definition/web:{rev}",
                               "family": "web", "revision": rev,
                               "containerDefinitions": [{"name": "app", "privileged": privileged}]}}


def test_privileged_revision_still_used_by_a_service():
    """Bug: only the latest revision of each family was read; a service still
    running a privileged older revision was missed."""
    from kosty.providers.aws.services.ecs.check_privileged_tasks import check_privileged_tasks
    old = f"arn:aws:ecs:us-east-1:{ACCOUNT_ID}:task-definition/web:1"
    aws = StubbedAWS()
    ecs = aws.stub("ecs")
    ecs.add_response("list_task_definition_families", {"families": ["web"]}, {"status": "ACTIVE"})
    ecs.add_response("list_clusters", {"clusterArns": ["arn:aws:ecs:us-east-1:1:cluster/c"]})
    ecs.add_response("list_services", {"serviceArns": ["arn:aws:ecs:us-east-1:1:service/c/s"]},
                     {"cluster": "arn:aws:ecs:us-east-1:1:cluster/c"})
    ecs.add_response("describe_services", {"services": [{"serviceName": "s", "taskDefinition": old}]},
                     {"cluster": "arn:aws:ecs:us-east-1:1:cluster/c", "services": ["arn:aws:ecs:us-east-1:1:service/c/s"]})
    ecs.add_response("describe_task_definition", _taskdef(2, False), {"taskDefinition": "web"})
    ecs.add_response("describe_task_definition", _taskdef(1, True), {"taskDefinition": old})
    with aws:
        findings = check_privileged_tasks(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["web:1:app"]


# --------------------------------------------------------------------------
# iam-014/015: inline policies
# --------------------------------------------------------------------------

def test_passrole_in_an_inline_policy():
    """Bug: iam-014/015 only read customer-managed policies."""
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    aws = StubbedAWS()
    aws.session.get_credentials.return_value = Credentials("AKIALOT15PASS", "s")
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": [{"UserName": "ci", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/ci", "GroupList": [],
                            "AttachedManagedPolicies": [], "UserPolicyList": [{"PolicyName": "deploy", "PolicyDocument":
                            _enc(_doc({"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}))}]}],
        "GroupDetailList": [], "RoleDetailList": [], "Policies": [], "IsTruncated": False},
        {"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    with aws:
        findings = check_passrole_permissions(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["ci"]
    assert "deploy" in findings[0].issue


# --------------------------------------------------------------------------
# Bedrock / SageMaker account-level checks: only where the service is used
# --------------------------------------------------------------------------

def _usage(aws, bedrock_used):
    aws.stub("cloudwatch").add_response("list_metrics", {"Metrics": [
        {"Namespace": "AWS/Bedrock", "MetricName": "Invocations", "Dimensions": []}] if bedrock_used else []},
        {"Namespace": "AWS/Bedrock"})
    if not bedrock_used:
        bedrock = aws.stub("bedrock")
        bedrock.add_response("list_custom_models", {"modelSummaries": []})
        bedrock.add_response("list_provisioned_model_throughputs", {"provisionedModelSummaries": []})


@pytest.mark.parametrize("used,expected", [(True, 1), (False, 0)])
def test_bedrock_logging_only_where_bedrock_is_used(used, expected):
    """Bug: bedrock-001 (HIGH) fired in every scanned region of an account that
    never used Bedrock there. Expected: only regions with Bedrock activity."""
    from kosty.providers.aws.services.bedrock.check_no_logging import check_no_logging
    aws = StubbedAWS()
    aws.session.get_credentials.return_value = Credentials(f"AKIALOT15BR{used}", "s")
    _usage(aws, used)
    if used:
        aws.stub("bedrock").add_response("get_model_invocation_logging_configuration", {})
    with aws:
        assert len(check_no_logging(session=aws.session, region=aws.region)) == expected


def test_vpc_endpoint_names_cover_the_china_partition():
    from kosty.providers.aws.services.bedrock.check_no_vpc_endpoint import check_no_vpc_endpoint
    aws = StubbedAWS(region="cn-north-1")
    aws.session.get_credentials.return_value = Credentials("AKIALOT15CN", "s")
    _usage(aws, True)
    aws.stub("ec2").add_response("describe_vpc_endpoints", {"VpcEndpoints": [{"VpcEndpointId": "vpce-1"}]}, {
        "Filters": [{"Name": "service-name", "Values": ["com.amazonaws.cn-north-1.bedrock-runtime",
                                                       "cn.com.amazonaws.cn-north-1.bedrock-runtime",
                                                       # lot 175: the FIPS endpoint service too
                                                       "com.amazonaws.cn-north-1.bedrock-runtime-fips",
                                                       "cn.com.amazonaws.cn-north-1.bedrock-runtime-fips"]}]})
    with aws:
        assert check_no_vpc_endpoint(session=aws.session, region="cn-north-1") == []
