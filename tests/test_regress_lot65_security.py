"""Regression tests for lot 65 (3.13.1, 16th audit): security findings."""

import json
import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, strict_clients
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot25_iam import _iam_018, _user
from tests.test_regress_lot43_security import _iam_018 as _iam_018_roles

SELF = "arn:aws:iam::*:user/${aws:username}"
PUT_ESCALATES = ("CRITICAL", "User can escalate via PutUserPolicy")


# --------------------------------------------------------------------------
# 1. Public exposure S3: CloudFront in front never makes a public bucket "protected"
# --------------------------------------------------------------------------

def _s3_exposure(origin):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure import service as pe
    s3, s3control, cf = MagicMock(), MagicMock(), MagicMock()
    s3control.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "AccessDenied", "Message": "x"}}, "GetPublicAccessBlock")
    s3.get_public_access_block.side_effect = ClientError(
        {"Error": {"Code": "NoSuchPublicAccessBlockConfiguration", "Message": "x"}}, "GetPublicAccessBlock")
    s3.get_bucket_acl.return_value = {"Grants": [
        {"Grantee": {"URI": "http://acs.amazonaws.com/groups/global/AllUsers"}, "Permission": "READ"}]}
    cf.get_paginator.return_value.paginate.return_value = [
        {"DistributionList": {"Items": [{"Origins": {"Items": [{"DomainName": origin}]}}]}}]
    clients = {"s3": s3, "s3control": s3control, "cloudfront": cf}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    with patch.object(pe, "iter_items", return_value=iter([{"Name": "logs"}])), \
            patch.object(pe, "get_account_id", return_value=ACCOUNT_ID), \
            patch.object(pe, "bucket_location", return_value={"LocationConstraint": "eu-west-1"}):
        with collect_contained_errors("t", "us-east-1"):
            return pe.PublicExposureService()._check_s3_public(session, "us-east-1")


@pytest.mark.parametrize("origin", ["my-logs-site.example.com", "logs.s3.eu-west-1.amazonaws.com"])
def test_public_bucket_behind_cloudfront_is_not_protected(origin):
    """Bug: a substring match on any origin ("logs" in my-logs-site.example.com)
    counted CloudFront as a protection: a world-readable bucket was "info"."""
    [finding] = _s3_exposure(origin)
    assert finding["severity"] != "info"
    assert "CloudFront ✓" not in finding["Issue"]


# --------------------------------------------------------------------------
# 2. iam-018: a Deny in another partition matches nothing here
# --------------------------------------------------------------------------

def test_deny_in_another_partition_keeps_the_escalation():
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
             "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "arn:aws-us-gov:iam::*:role/*"}
    assert "Role can escalate via PassRole+Lambda" in _iam_018_roles(_role("r", allow, deny))


# --------------------------------------------------------------------------
# 3. iam-018: a Deny on one's own user, in every shape
# --------------------------------------------------------------------------

@pytest.mark.parametrize("allow,deny_resource", [
    ({"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": SELF}, [SELF, "arn:aws:iam::*:role/*"]),
    ({"Effect": "Allow", "Action": ["iam:PutUserPolicy", "s3:GetObject"], "Resource": [SELF, "arn:aws:s3:::b/*"]},
     SELF),
    ({"Effect": "Allow", "NotAction": "s3:*", "Resource": SELF}, SELF),
])
def test_deny_on_own_user_in_every_shape(allow, deny_resource):
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": deny_resource}
    assert PUT_ESCALATES not in _iam_018(users=[_user("alice", allow, deny)])


def test_mixed_grant_keeps_its_other_scope():
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": [SELF, "arn:aws:iam::*:user/*"]}
    deny = {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": SELF}
    assert PUT_ESCALATES in _iam_018(users=[_user("alice", allow, deny)])


# --------------------------------------------------------------------------
# 4. iam-008 fallback: Deny statements apply to an attached AdministratorAccess
# --------------------------------------------------------------------------

def test_iam_008_fallback_honours_a_deny_on_administrator_access():
    """Bug: the fallback's AdministratorAccess-by-name shortcut ignored the
    user's Deny statements ("Deny iam:*" + AdministratorAccess is not admin)."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    _authz.clear_cache()
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_client_error("get_account_authorization_details", "AccessDenied",
                         expected_params={"Filter": ["User", "Role", "Group", "LocalManagedPolicy"]})
    iam.add_response("list_users", {"Users": [_user_row()]})
    iam.add_response("list_user_policies", {"PolicyNames": ["no-iam"]}, {"UserName": "bob"})
    iam.add_response("get_user_policy", {"UserName": "bob", "PolicyName": "no-iam", "PolicyDocument": json.dumps(
        {"Statement": [{"Effect": "Deny", "Action": "iam:*", "Resource": "*"}]})},
        {"UserName": "bob", "PolicyName": "no-iam"})
    iam.add_response("list_attached_user_policies", {"AttachedPolicies": [
        {"PolicyName": "AdministratorAccess", "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]},
        {"UserName": "bob"})
    iam.add_response("list_groups_for_user", {"Groups": []}, {"UserName": "bob"})
    with aws:
        assert check_admin_no_mfa(session=aws.session, region=aws.region) == []


def _user_row():
    from datetime import datetime, timezone
    return {"UserName": "bob", "UserId": "AIDAXXXXXXXXXXXXXXXXX", "Path": "/",
            "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "CreateDate": datetime.now(timezone.utc)}


# --------------------------------------------------------------------------
# 5. Network-perimeter condition keys restrict the caller
# --------------------------------------------------------------------------

@pytest.mark.parametrize("condition", [
    {"StringEquals": {"aws:VpceAccount": ACCOUNT_ID}},
    {"StringEquals": {"aws:VpceOrgID": "o-abc123"}},
    {"ForAnyValue:StringLike": {"aws:VpceOrgPaths": "o-abc123/r-ab12/ou-ab12-11111111/*"}},
    {"ArnEquals": {"aws:SourceVpcArn": f"arn:aws:ec2:us-east-1:{ACCOUNT_ID}:vpc/vpc-1"}},
])
def test_vpc_endpoint_perimeter_keys_follow_s3_meaning_of_public(condition):
    """Lot 69: these keys are not in S3's "meaning of public" list (S3 still calls
    such a policy public): counting them as a restriction (lot 65) could say
    "not public" where AWS says public. Reverted: public, as S3 says."""
    from tests.test_regress_lot59_security_cost import _public
    assert _public(condition)


# --------------------------------------------------------------------------
# 6. sg-006 counts rules as AWS does
# --------------------------------------------------------------------------

def test_sg_006_counts_each_cidr_as_a_rule():
    from kosty.providers.aws.services.sg import check_sg_advanced as module
    group = {"GroupId": "sg-1", "GroupName": "big", "IpPermissionsEgress": [], "IpPermissions": [
        {"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
         "IpRanges": [{"CidrIp": f"10.0.{i}.0/24"} for i in range(60)]}]}
    module = sys.modules[module.check_complex_security_groups.__module__]
    with patch.object(module, "iter_items", return_value=iter([group])), \
            patch.object(module, "get_account_id", return_value=ACCOUNT_ID):
        [finding] = module.check_complex_security_groups(MagicMock(), "us-east-1")
    assert "60 rules" in finding.issue
