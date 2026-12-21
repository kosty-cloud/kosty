"""Regression tests for lot 40 (3.13.1): security findings of the 7th audit."""

import copy
import json
from unittest.mock import patch, MagicMock

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _managed, _role
from tests.test_regress_lot25_iam import _snapshot

ANY = "*"


def _clean(run):
    with collect_contained_errors("t", "us-east-1") as errors:
        out = run()
    assert errors.messages == []
    return out


def _iam_018(*statements, boundary=None, policies=()):
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    role = _role("app", *statements, boundary=boundary)
    aws = _snapshot(roles=[copy.deepcopy(role)], policies=[copy.deepcopy(p) for p in policies])
    with aws:
        return sorted(f.issue for f in _clean(lambda: check_privilege_escalation(session=aws.session, region=aws.region)))


WORKLOADS = {"Effect": "Allow", "Action": ["lambda:CreateFunction", "lambda:InvokeFunction", "ec2:RunInstances",
                                           "cloudformation:CreateStack", "ecs:RegisterTaskDefinition", "ecs:RunTask"],
             "Resource": ANY}


# --------------------------------------------------------------------------
# 1. iam:PassedToService
# --------------------------------------------------------------------------

def test_passrole_limited_to_lambda_only_escalates_through_lambda():
    """Bug: AWS's least-privilege PassRole (iam:PassedToService = lambda) gave four
    CRITICAL PassRole+X paths; only PassRole+Lambda is real."""
    passrole = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": ANY,
                "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}
    assert _iam_018(passrole, WORKLOADS) == ["Role can escalate via PassRole+Lambda"]


def test_unrestricted_passrole_keeps_every_path():
    issues = _iam_018({"Effect": "Allow", "Action": "iam:PassRole", "Resource": ANY}, WORKLOADS)
    assert {"Role can escalate via PassRole+EC2", "Role can escalate via PassRole+ECS",
            "Role can escalate via PassRole+CloudFormation", "Role can escalate via PassRole+Lambda"} <= set(issues)


# --------------------------------------------------------------------------
# 2. Deny unless ... IfExists
# --------------------------------------------------------------------------

def test_deny_unless_with_ifexists_restricts_the_api():
    """Bug: a Deny with StringNotEqualsIfExists (it also denies callers without the
    key) was not recognised: apigateway-006 / s3-009 / lambda-002 / exposure reported
    the AWS private-API policy as open."""
    from kosty.providers.aws.policy_utils import public_statements
    allow = {"Effect": "Allow", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*"}
    deny = {"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
            "Condition": {"StringNotEqualsIfExists": {"aws:SourceVpce": "vpce-1a2b3c4d"}}}
    assert public_statements({"Statement": [allow, deny]}) == []


def test_apigateway_010_deny_unless_referer_ifexists():
    from kosty.providers.aws.services.apigateway.check_cloudfront_bypass import _deny_unless_referer
    assert _deny_unless_referer({"Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke",
                                 "Resource": "execute-api:/*",
                                 "Condition": {"StringNotEqualsIfExists": {"aws:Referer": "s3cr3t"}}})


# --------------------------------------------------------------------------
# 3. iam-009 and Deny scope: every resource of a type, written with ':'
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statement,level", [
    ({"Effect": "Allow", "Action": "logs:GetLogEvents", "Resource": "arn:aws:logs:*:*:log-group:*:*"}, "high"),
    ({"Effect": "Allow", "Action": "logs:GetLogEvents",
      "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"}, "high"),
    ({"Effect": "Allow", "Action": "logs:*", "Resource": "arn:aws:logs:*:*:log-group:*:*"}, "high"),
    ({"Effect": "Allow", "Action": "lambda:GetFunction", "Resource": "arn:aws:lambda:*:*:function:*:*"}, "high"),
    ({"Effect": "Allow", "Action": "logs:*", "Resource": f"arn:aws:logs:us-east-1:{ACCOUNT_ID}:log-group:/app:*"},
     "medium"),
])
def test_iam_009_every_log_group_or_function(statement, level):
    """Bug: `log-group:*:*` and `function:*:*` were "specific resources":
    logs:GetLogEvents on every log of the account was not reported."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    assert _wildcard_finding({"Statement": [statement]})[0] == level


def test_deny_on_every_function_removes_the_lambda_paths():
    """Bug: Deny lambda:* on arn:aws:lambda:*:*:function:* (every function) was not
    subtracted: PassRole+Lambda / PassRole+LambdaUpdate were still reported."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:*"], "Resource": ANY}
    deny = {"Effect": "Deny", "Action": "lambda:*", "Resource": "arn:aws:lambda:*:*:function:*"}
    assert not [i for i in _iam_018(allow, deny) if "Lambda" in i]


def test_allow_everything_but_iam_is_not_administrator():
    """Bug: Allow * with NotResource arn:aws:iam::*:* (no IAM resource at all) was
    reported as full administrator."""
    assert _iam_018({"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:iam::*:*"}) == []


# --------------------------------------------------------------------------
# 4. bedrock-004: Deny in the boundary; bedrock-010: Block Public Access
# --------------------------------------------------------------------------

def test_bedrock_004_boundary_deny_blocks_ai():
    """Bug: names() read only the boundary's Allows: Allow * + Deny bedrock:* in the
    boundary still made the role "shadow AI"."""
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    boundary = _managed("no-ai", {"Effect": "Allow", "Action": "*", "Resource": ANY},
                        {"Effect": "Deny", "Action": ["bedrock:*", "sagemaker:*"], "Resource": ANY})
    role = _role("web", {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": ANY}, boundary=boundary["Arn"])
    aws = _snapshot(roles=[role], policies=[boundary])
    with aws:
        assert _clean(lambda: check_shadow_ai(session=aws.session, region=aws.region)) == []


@pytest.mark.parametrize("restricted,flagged", [(True, False), (False, True)])
def test_bedrock_010_honours_block_public_access(restricted, flagged):
    """Bug: bedrock-010 never read Block Public Access: a public training-data bucket
    policy neutralised by RestrictPublicBuckets was reported HIGH."""
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import check_cross_account_model_access
    aws = StubbedAWS()
    br = aws.stub("bedrock")
    br.add_response("list_custom_models", {"modelSummaries": [{
        "modelArn": f"arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m", "modelName": "m",
        "creationTime": "2025-01-01T00:00:00Z", "baseModelArn": "arn:aws:bedrock:us-east-1::foundation-model/x",
        "baseModelName": "x"}]})
    br.add_response("get_custom_model", {"modelArn": f"arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m",
                                         "modelName": "m", "jobArn": f"arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:job/j",
                                         "baseModelArn": "arn:aws:bedrock:us-east-1::foundation-model/x",
                                         "trainingDataConfig": {"s3Uri": "s3://train-data/"},
                                         "outputDataConfig": {"s3Uri": "s3://out/"},
                                         "creationTime": "2025-01-01T00:00:00Z"}, {"modelIdentifier": "m"})
    s3 = aws.stub("s3")
    s3.add_response("get_bucket_policy", {"Policy": json.dumps({"Statement": [
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::train-data/*"}]})},
        {"Bucket": "train-data"})
    aws.stub("s3control").add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                           http_status_code=404, expected_params={"AccountId": ACCOUNT_ID})
    s3.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": False, "IgnorePublicAcls": False, "BlockPublicPolicy": False,
        "RestrictPublicBuckets": restricted}}, {"Bucket": "train-data"})
    from kosty.providers.aws.services.bedrock import _usage
    with aws, patch.object(_usage, "bedrock_used", return_value=True):   # 3.13.1 (lot 88): gated
        findings = _clean(lambda: check_cross_account_model_access(session=aws.session, region=aws.region))
    assert bool(findings) is flagged


# --------------------------------------------------------------------------
# 5. iam-014 fallback reads inline policies; exposure with IMDS disabled
# --------------------------------------------------------------------------

def test_iam_014_fallback_reads_inline_policies():
    """Bug: without GetAccountAuthorizationDetails only customer-managed policies were
    read: a role with an inline PassRole * was missed (the snapshot path reports it)."""
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied",
                         expected_params={"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    iam.add_response("list_users", {"Users": []})
    iam.add_response("list_groups", {"Groups": []})
    iam.add_response("list_roles", {"Roles": [{"RoleName": "ci", "RoleId": "AROAXXXXXXXXXXXXXXXXX", "Path": "/",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/ci",
                                               "CreateDate": "2024-01-01T00:00:00Z"}]})
    iam.add_response("list_role_policies", {"PolicyNames": ["p"]}, {"RoleName": "ci"})
    iam.add_response("get_role_policy", {"RoleName": "ci", "PolicyName": "p", "PolicyDocument": json.dumps(
        {"Statement": [{"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"}]})},
        {"RoleName": "ci", "PolicyName": "p"})
    iam.add_response("list_policies", {"Policies": []}, {"Scope": "Local", "OnlyAttached": True})
    with aws, collect_contained_errors("t", "us-east-1") as errors:
        findings = check_passrole_permissions(session=aws.session, region=aws.region)
    assert [e for e in errors.messages if "AccessDenied" not in e] == []
    assert [f.resource_id for f in findings] == ["ci"]


def test_public_exposure_imds_disabled_is_a_protection():
    """Bug: HttpEndpoint=disabled (no metadata service) was shown as "IMDSv2 ✗"."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    inst = {"InstanceId": "i-1", "InstanceType": "t3.micro", "PublicIpAddress": "198.51.100.7",
            "State": {"Name": "running"}, "SecurityGroups": [],
            "MetadataOptions": {"HttpEndpoint": "disabled", "HttpTokens": "optional"}}
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [inst]}]})
    with aws:
        [result] = PublicExposureService()._check_ec2_public_ips(aws.session, aws.region)
    # no security group admits anything from the internet: "SG restricted ✓" (lot 176)
    assert result["Protections"] == ["SG restricted ✓", "IMDS disabled ✓"]
