"""Regression tests for lot 47 (3.13.1, iteration 3): security findings of the 9th audit."""

import pytest

from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot20_security_high import _managed, _role
from tests.test_regress_lot25_iam import _snapshot
from tests.test_regress_lot43_security import _clean, _iam_018

PASS_EC2 = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances"], "Resource": "*"}
PASS_LAMBDA = {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction", "lambda:InvokeFunction"],
               "Resource": "*"}


# --------------------------------------------------------------------------
# 1. A Deny limited to one region does not block the other regions
# --------------------------------------------------------------------------

@pytest.mark.parametrize("allow,deny,path", [
    (PASS_LAMBDA, {"Effect": "Deny", "Action": "lambda:*", "Resource": "arn:aws:lambda:us-east-1:*:function:*"},
     "PassRole+Lambda"),
    (PASS_EC2, {"Effect": "Deny", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:us-east-1:*:subnet/*"},
     "PassRole+EC2"),
    (PASS_EC2, {"Effect": "Deny", "Action": "ec2:*", "Resource": "arn:aws:ec2:us-east-1:*:*"}, "PassRole+EC2"),
])
def test_region_scoped_deny_keeps_the_escalation_path(allow, deny, path):
    """Bug: _denies_everywhere ignored the ARN's region: a Deny in us-east-1 only
    hid a path open in every other region (lot 43 regression for typed ARNs)."""
    assert f"Role can escalate via {path}" in _iam_018(_role("r", allow, deny))


def test_region_scoped_deny_keeps_bedrock_004():
    from kosty.providers.aws.services.bedrock.check_shadow_ai import check_shadow_ai
    role = _role("ai", {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": "*"},
                 {"Effect": "Deny", "Action": "bedrock:*", "Resource": "arn:aws:bedrock:us-east-1:*:*"})
    aws = _snapshot(roles=[role])
    with aws:
        assert _clean(lambda: check_shadow_ai(session=aws.session, region=aws.region))


def test_wildcard_region_deny_still_applies():
    deny = {"Effect": "Deny", "Action": "lambda:*", "Resource": "arn:aws:lambda:*:*:function:*"}
    assert "Role can escalate via PassRole+Lambda" not in _iam_018(_role("r", PASS_LAMBDA, deny))


# --------------------------------------------------------------------------
# 2. RunInstances does not need a key pair or a launch template
# --------------------------------------------------------------------------

@pytest.mark.parametrize("resource", ["arn:aws:ec2:*:*:key-pair/*", "arn:aws:ec2:*:*:launch-template/*"])
def test_deny_on_optional_runinstances_resource_keeps_passrole_ec2(resource):
    """Bug: key-pair and launch-template were listed as required by RunInstances:
    a "no SSH keys" Deny hid PassRole+EC2 (launching without a key still escalates)."""
    deny = {"Effect": "Deny", "Action": "ec2:RunInstances", "Resource": resource}
    assert "Role can escalate via PassRole+EC2" in _iam_018(_role("r", PASS_EC2, deny))


# --------------------------------------------------------------------------
# 3. iam:PassedToService of the broad PassRole only
# --------------------------------------------------------------------------

def test_single_role_passrole_does_not_lift_the_passed_to_service_limit():
    """Bug: an unconditional PassRole on one named role set passrole_unlimited,
    although the only broad PassRole was limited to lambda: PassRole+EC2 CRITICAL."""
    pts = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
           "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}}
    one = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{ACCOUNT_ID}:role/ec2-app"}
    run = {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "*"}
    assert "Role can escalate via PassRole+EC2" not in _iam_018(_role("r", pts, one, run))


def test_boundary_passed_to_service_limit_applies():
    """Bug: a boundary allowing PassRole only to lambda.amazonaws.com was ignored."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    allow = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances", "lambda:CreateFunction",
                                           "lambda:InvokeFunction"], "Resource": "*"}
    boundary = _managed("boundary",
                        {"Effect": "Allow", "Action": ["ec2:RunInstances", "lambda:*"], "Resource": "*"},
                        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*",
                         "Condition": {"StringEquals": {"iam:PassedToService": "lambda.amazonaws.com"}}})
    aws = _snapshot(roles=[_role("dev", allow, boundary=boundary["Arn"])], policies=[boundary])
    with aws:
        issues = sorted(f.issue for f in _clean(lambda: check_privilege_escalation(session=aws.session,
                                                                                    region=aws.region)))
    assert issues == ["Role can escalate via PassRole+Lambda"]
