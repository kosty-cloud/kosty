"""Regression tests for lot 25 (3.11.1): IAM effective-permission semantics (5th audit, high).

- a Deny limited to some resources (arn:aws:iam::*:role/admin-*) no longer
  removes the action for every resource;
- an ARN whose only wildcard is the account field (arn:aws:iam::*:user/${aws:username},
  arn:aws:iam::*:role/orders-lambda-exec) names one resource, not every one.
"""

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import FILTER, _doc, _managed, _role

ALLOW_PASS = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}


def _snapshot(users=(), roles=(), policies=()):
    from kosty.providers.aws.services.iam import _authz
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub("iam").add_response("get_account_authorization_details", {
        "UserDetailList": list(users), "GroupDetailList": [], "RoleDetailList": list(roles),
        "Policies": list(policies), "IsTruncated": False}, FILTER)
    return aws


def _user(name, *statements):
    return {"UserName": name, "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/{name}", "Path": "/", "GroupList": [],
            "AttachedManagedPolicies": [], "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": _doc(*statements)}]}


def _iam_018(**principals):
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = _snapshot(**principals)
    with aws:
        return [(f.severity.name, f.issue) for f in check_privilege_escalation(session=aws.session, region=aws.region)]


def _iam_014_015(check, *statements):
    from kosty.providers.aws.services.iam import check_escalation_policies as module
    aws = _snapshot(policies=[_managed("p", *statements)])
    with aws:
        return [f.issue for f in getattr(module, check)(session=aws.session, region=aws.region)]


# --------------------------------------------------------------------------
# 1. A Deny on some resources only
# --------------------------------------------------------------------------

DENY_ADMIN_ROLES = {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/admin-*"}


def test_iam_014_partial_deny_keeps_the_wildcard_passrole():
    """Bug: Deny iam:PassRole on role/admin-* removed PassRole for every role,
    so a policy passing every other role was not reported.
    Expected: the policy is still reported (only admin-* roles are protected)."""
    assert _iam_014_015("check_passrole_permissions", ALLOW_PASS, DENY_ADMIN_ROLES) == [
        "iam:PassRole with wildcard resource"]


def test_iam_018_partial_deny_keeps_the_escalation_path():
    issues = [issue for _, issue in _iam_018(roles=[_role("ci", ALLOW_PASS, DENY_ADMIN_ROLES)])]
    assert "Role can escalate via PassRole+EC2" in issues


def test_iam_018_iam_star_with_a_breakglass_deny_is_still_reported():
    """Bug: iam:* on * plus Deny iam:* on role/breakglass-* gave no finding."""
    allow = {"Effect": "Allow", "Action": "iam:*", "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:role/breakglass-*"}
    assert len(_iam_018(roles=[_role("iamadmin", allow, deny)])) >= 5


@pytest.mark.parametrize("deny", [
    {"Effect": "Deny", "Action": "iam:PassRole", "Resource": "*"},
    {"Effect": "Deny", "Action": "iam:PassRole", "Resource": ["arn:aws:iam::*:role/admin-*", "*"]},
    {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:*"},
    {"Effect": "Deny", "Action": "iam:PassRole", "NotResource": f"arn:aws:iam::{ACCOUNT_ID}:role/app-exec"},
])
def test_a_deny_covering_every_resource_still_removes_the_action(deny):
    """Control: a Deny on '*' (or on every resource but one exact ARN) still wins."""
    assert _iam_014_015("check_passrole_permissions", ALLOW_PASS, deny) == []


def test_a_notresource_deny_with_a_wildcard_exception_does_not_remove_the_action():
    deny = {"Effect": "Deny", "Action": "iam:PassRole", "NotResource": "arn:aws:iam::*:role/app-*"}
    assert _iam_014_015("check_passrole_permissions", ALLOW_PASS, deny) == ["iam:PassRole with wildcard resource"]


# --------------------------------------------------------------------------
# 2. '*' in the account field only
# --------------------------------------------------------------------------

SELF_MANAGE = [  # IAM User Guide: "allows MFA-authenticated IAM users to manage their own credentials"
    {"Sid": "AllowManageOwnPasswords", "Effect": "Allow",
     "Action": ["iam:ChangePassword", "iam:GetUser", "iam:CreateLoginProfile", "iam:UpdateLoginProfile"],
     "Resource": "arn:aws:iam::*:user/${aws:username}"},
    {"Sid": "AllowManageOwnAccessKeys", "Effect": "Allow",
     "Action": ["iam:CreateAccessKey", "iam:DeleteAccessKey", "iam:ListAccessKeys", "iam:UpdateAccessKey"],
     "Resource": "arn:aws:iam::*:user/${AWS:UserName}"},
]


def test_iam_018_self_service_credentials_policy_is_not_an_escalation():
    """Bug: the AWS-recommended self-service policy gave three CRITICAL
    "Can create keys / password for another user" findings on every user.
    Expected: ${aws:username} names the user itself; nothing is reported."""
    assert _iam_018(users=[_user("alice", *SELF_MANAGE)]) == []


def test_iam_018_any_user_is_still_reported():
    statement = {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "arn:aws:iam::*:user/*"}
    assert ("CRITICAL", "User can escalate via CreateAccessKey") in _iam_018(users=[_user("bob", statement)])


def test_iam_018_a_wildcard_after_the_variable_is_still_broad():
    statement = {"Effect": "Allow", "Action": "iam:CreateAccessKey",
                 "Resource": "arn:aws:iam::*:user/${aws:username}*"}
    assert ("CRITICAL", "User can escalate via CreateAccessKey") in _iam_018(users=[_user("bob", statement)])


def test_iam_014_one_role_in_any_account_is_not_a_wildcard_passrole():
    """Bug: iam:PassRole on arn:aws:iam::*:role/orders-lambda-exec (one role
    name, account left as *) was reported as "PassRole with wildcard resource"."""
    statement = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::*:role/orders-lambda-exec"}
    assert _iam_014_015("check_passrole_permissions", statement) == []


def test_iam_015_assume_role_in_any_account_stays_broad():
    """sts:AssumeRole does cross accounts: role/x in every account is still reported."""
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::*:role/deploy"}
    assert _iam_014_015("check_wildcard_assume_role", statement) == ["sts:AssumeRole with wildcard resource"]
