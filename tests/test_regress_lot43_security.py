"""Regression tests for lot 43 (3.13.1, iteration 2): security findings of the 8th audit.

Two of them are regressions of lot 40 (Deny scope).
"""

import copy
import json
from unittest.mock import patch, MagicMock

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _managed, _role
from tests.test_regress_lot25_iam import _snapshot

OTHER = "999999999999"


def _clean(run):
    with collect_contained_errors("t", "us-east-1") as errors:
        out = run()
    assert errors.messages == []
    return out


def _iam_018(role, policies=()):
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = _snapshot(roles=[copy.deepcopy(role)], policies=[copy.deepcopy(p) for p in policies])
    with aws:
        return sorted(f.issue for f in _clean(lambda: check_privilege_escalation(session=aws.session, region=aws.region)))


ALLOW_ASSUME = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}
ALLOW_PASS = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
              "Resource": "*"}


# --------------------------------------------------------------------------
# 1. A Deny on another account's resources (HIGH, lot 40 regression)
# --------------------------------------------------------------------------

def test_deny_on_another_accounts_roles_keeps_this_accounts_paths():
    """Bug: any 12-digit account counted as "every role": the usual guardrail
    "Deny AssumeRole / PassRole on the prod account's roles" hid every
    AssumeRole / PassRole path in the scanned account."""
    deny = {"Effect": "Deny", "Action": ["sts:AssumeRole", "iam:PassRole"], "Resource": f"arn:aws:iam::{OTHER}:role/*"}
    issues = _iam_018(_role("dev", ALLOW_ASSUME, ALLOW_PASS, deny))
    assert "Role can escalate via AssumeRoleWildcard" in issues
    assert "Role can escalate via PassRole+Lambda" in issues


def test_deny_on_another_accounts_functions_keeps_the_lambda_path():
    deny = {"Effect": "Deny", "Action": "lambda:*", "Resource": f"arn:aws:lambda:*:{OTHER}:function:*"}
    assert "Role can escalate via PassRole+Lambda" in _iam_018(_role("dev", ALLOW_PASS, deny))


def test_deny_on_this_accounts_roles_still_removes_them():
    """3.13.1 (lot 91): PassRole goes; AssumeRole into OTHER accounts' roles
    (Allow on *) stays: a Deny on this account's roles does not reach them."""
    deny = {"Effect": "Deny", "Action": ["sts:AssumeRole", "iam:PassRole"], "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/*"}
    assert _iam_018(_role("dev", ALLOW_ASSUME, ALLOW_PASS, deny)) == ["Role can escalate via AssumeRoleWildcard"]


@pytest.mark.parametrize("check", ["check_passrole_permissions", "check_wildcard_assume_role"])
def test_iam_014_015_deny_on_another_account(check):
    from kosty.providers.aws.services.iam import check_escalation_policies as module
    deny = {"Effect": "Deny", "Action": ["sts:AssumeRole", "iam:PassRole"], "Resource": f"arn:aws:iam::{OTHER}:role/*"}
    aws = _snapshot(policies=[_managed("p", ALLOW_ASSUME, ALLOW_PASS, deny)])
    with aws:
        assert _clean(lambda: getattr(module, check)(session=aws.session, region=aws.region))


# --------------------------------------------------------------------------
# 2. A Deny on one resource type is not the whole service (lot 40 regression)
# --------------------------------------------------------------------------

def test_deny_on_vpcs_does_not_remove_run_instances():
    """Bug: Deny ec2:* on vpc/* became "deny ec2 everywhere": PassRole+EC2 vanished,
    although RunInstances does not act on VPC resources."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "ec2:*", "Resource": "arn:aws:ec2:*:*:vpc/*"}
    assert _iam_018(_role("r", allow, deny)) == ["Role can escalate via PassRole+EC2"]


def test_deny_on_subnets_removes_run_instances():
    """RunInstances needs a subnet (and an instance, an image ...): denying it on every
    subnet blocks every launch."""
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:*:*:subnet/*"}
    assert _iam_018(_role("r", allow, deny)) == []


def test_deny_on_provisioned_models_keeps_shadow_ai():
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    allow = {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "bedrock:*", "Resource": "arn:aws:bedrock:*:*:provisioned-model/*"}
    aws = _snapshot(roles=[_role("ai", allow, deny)])
    with aws:
        assert [f.resource_id for f in _clean(lambda: check_shadow_ai(session=aws.session, region=aws.region))] == ["ai"]


# --------------------------------------------------------------------------
# 3. iam-003: root credentials deleted (centralized root access)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("summary,flagged", [
    ({"AccountMFAEnabled": 0, "AccountPasswordPresent": 0, "AccountAccessKeysPresent": 0}, False),
    ({"AccountMFAEnabled": 0, "AccountPasswordPresent": 1, "AccountAccessKeysPresent": 0}, True),
    ({"AccountMFAEnabled": 0}, True),     # older answers without the presence keys
    ({"AccountMFAEnabled": 1, "AccountPasswordPresent": 1}, False),
])
def test_iam_003_root_without_credentials_needs_no_mfa(summary, flagged):
    """Bug: a member account whose root credentials were removed (centralized root
    access management, AWS-recommended) was CRITICAL "root has no MFA"."""
    from kosty.providers.aws.services.iam.check_root_mfa import check_root_mfa
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_summary", {"SummaryMap": summary})
    with aws:
        assert bool(_clean(lambda: check_root_mfa(session=aws.session, region=aws.region))) is flagged


# --------------------------------------------------------------------------
# 4. PassRole details
# --------------------------------------------------------------------------

def test_administrator_access_passes_any_role():
    """Bug: the AdministratorAccess shortcut did not mark PassRole unlimited: a
    second PassRole limited to ec2 narrowed every PassRole path to EC2."""
    pass_ec2 = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
                "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}
    deny_keys = {"Effect": "Deny", "Action": "iam:CreateAccessKey", "Resource": "*"}
    role = _role("app", pass_ec2, deny_keys)
    role["AttachedManagedPolicies"] = [{"PolicyName": "AdministratorAccess",
                                        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]
    assert "Role can escalate via PassRole+Lambda" in _iam_018(role)


def test_lambda_update_is_not_gated_by_passed_to_service():
    """Bug (lot 40): UpdateFunctionCode passes no role; PassRole+LambdaUpdate was
    dropped when PassRole was limited to another service."""
    pass_ec2 = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
                "Condition": {"StringEquals": {"iam:PassedToService": "ec2.amazonaws.com"}}}
    work = {"Effect": "Allow", "Action": ["ec2:RunInstances", "lambda:UpdateFunctionCode"], "Resource": "*"}
    assert "Role can escalate via PassRole+LambdaUpdate" in _iam_018(_role("app", pass_ec2, work))


def test_iam_014_text_names_the_services_passrole_is_limited_to():
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    p = _managed("lambda-deployer", {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
                                     "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}})
    aws = _snapshot(policies=[p])
    with aws:
        [finding] = _clean(lambda: check_passrole_permissions(session=aws.session, region=aws.region))
    assert "any service" not in finding.risk and "lambda.amazonaws.com" in finding.risk


# --------------------------------------------------------------------------
# 5. bedrock-010 and apigateway-010
# --------------------------------------------------------------------------

def test_bedrock_010_restrict_public_buckets_blocks_named_accounts_too():
    """Bug: RestrictPublicBuckets on a public policy blocks all cross-account access
    (S3 guide); the external-account statement was still reported HIGH."""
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
        {"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::train-data/*"},
        {"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::222233334444:root"}, "Action": "s3:GetObject",
         "Resource": "arn:aws:s3:::train-data/*"}]})}, {"Bucket": "train-data"})
    aws.stub("s3control").add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}},
        {"AccountId": ACCOUNT_ID})
    s3.add_response("get_public_access_block", {"PublicAccessBlockConfiguration": {}}, {"Bucket": "train-data"})
    from kosty.providers.aws.services.bedrock import _usage
    with aws, patch.object(_usage, "bedrock_used", return_value=True):   # 3.13.1 (lot 88): gated
        assert _clean(lambda: check_cross_account_model_access(session=aws.session, region=aws.region)) == []


def test_apigateway_010_referer_deny_with_another_condition_is_not_a_restriction():
    """Bug: Deny unless Referer AND SourceIp in one /24 only denies that /24; it was read
    as a full deny-unless-Referer."""
    from kosty.providers.aws.services.apigateway.check_cloudfront_bypass import _deny_unless_referer
    assert not _deny_unless_referer({
        "Effect": "Deny", "Principal": "*", "Action": "execute-api:Invoke", "Resource": "execute-api:/*",
        "Condition": {"StringNotEquals": {"aws:Referer": "s3cr3t"}, "IpAddress": {"aws:SourceIp": "198.51.100.0/24"}}})
