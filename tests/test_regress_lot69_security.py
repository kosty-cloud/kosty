"""Regression tests for lot 69 (3.13.1, 17th audit): security findings."""

import copy
import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot20_security_high import _managed
from tests.test_regress_lot25_iam import _iam_018, _snapshot, _user

SELF = "arn:aws:iam::*:user/${aws:username}"
PUT_ESCALATES = ("CRITICAL", "User can escalate via PutUserPolicy")


def _partition(obj, partition):
    obj = copy.deepcopy(obj)
    obj["Arn"] = obj["Arn"].replace("arn:aws:", f"arn:{partition}:")
    return obj


# --------------------------------------------------------------------------
# 1. GovCloud / China Deny statements in boundaries and in iam-014
# --------------------------------------------------------------------------

def test_govcloud_boundary_deny_applies():
    """Bug (lot 65): the boundary had no partition ('aws' assumed): a GovCloud
    boundary Deny on iam:* was skipped, the role was "full administrator"."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    from tests.test_regress_lot20_security_high import _role
    boundary = _partition(_managed("b", {"Effect": "Allow", "Action": "*", "Resource": "*"},
                                   {"Effect": "Deny", "Action": ["iam:*", "sts:*"],
                                    "Resource": "arn:aws-us-gov:iam::*:*"}), "aws-us-gov")
    role = _partition(_role("r", {"Effect": "Allow", "Action": "*", "Resource": "*"}, boundary=boundary["Arn"]),
                      "aws-us-gov")
    aws = _snapshot(roles=[role], policies=[boundary])
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            issues = [f.issue for f in check_privilege_escalation(session=aws.session, region=aws.region)]
    assert "Role has full administrator access (every escalation path)" not in issues


@pytest.mark.parametrize("partition", ["aws-us-gov", "aws-cn"])
def test_iam_014_applies_a_deny_in_the_policy_partition(partition):
    from kosty.providers.aws.services.iam import check_escalation_policies as module
    policy = _partition(_managed("p", {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "*"},
                                 {"Effect": "Deny", "Action": "iam:PassRole",
                                  "Resource": f"arn:{partition}:iam::*:role/*"}), partition)
    aws = _snapshot(policies=[policy])
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            assert module.check_passrole_permissions(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# 2. A NotAction Deny on one's own user; a boundary allowing self only
# --------------------------------------------------------------------------

def test_not_action_deny_on_own_user_applies():
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": SELF}
    deny = {"Effect": "Deny", "NotAction": "iam:ChangePassword", "Resource": SELF}
    assert PUT_ESCALATES not in _iam_018(users=[_user("alice", allow, deny)])


def test_not_action_deny_on_own_user_keeps_its_excluded_actions():
    allow = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": SELF}
    deny = {"Effect": "Deny", "NotAction": "iam:PutUserPolicy", "Resource": SELF}
    assert PUT_ESCALATES in _iam_018(users=[_user("alice", allow, deny)])


def test_boundary_allowing_own_user_only_meets_an_identity_self_deny():
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    boundary = _managed("b", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": SELF})
    user = _user("alice", {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "*"},
                 {"Effect": "Deny", "Action": "iam:PutUserPolicy", "Resource": SELF})
    user["PermissionsBoundary"] = {"PermissionsBoundaryType": "Policy", "PermissionsBoundaryArn": boundary["Arn"]}
    aws = _snapshot(users=[user], policies=[boundary])
    with aws:
        with collect_contained_errors("t", "us-east-1"):
            assert check_privilege_escalation(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# 3. iam-008 fallback: one failed read does not lose AdministratorAccess
# --------------------------------------------------------------------------

def test_iam_008_fallback_keeps_reading_after_one_denied_policy():
    """Bug (lot 65): one AccessDenied on GetUserPolicy aborted every other read:
    the attached AdministratorAccess was never seen."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam import _permissions
    from kosty.providers.aws.services.iam import check_admin_no_mfa as check
    module = sys.modules[check.check_admin_no_mfa.__module__]
    user = {"UserName": "bob", "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob", "Path": "/"}
    pages = {"list_users": [user], "list_user_policies": ["p"], "list_groups_for_user": [],
             "list_attached_user_policies": [{"PolicyName": "AdministratorAccess",
                                              "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess"}]}
    iam = MagicMock()
    iam.get_paginator.return_value.paginate.side_effect = lambda **kw: iter([{"Users": [user], "IsTruncated": False}])
    iam.get_user_policy.side_effect = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "GetUserPolicy")
    iam.list_mfa_devices.return_value = {"MFADevices": []}
    iam.get_user.return_value = {"User": user}   # no boundary (lot 179)
    session = MagicMock()
    session.client.return_value = iam
    with patch.object(_authz, "snapshot", return_value=None), \
            patch.object(module, "get_account_id", return_value=ACCOUNT_ID), \
            patch.object(module, "iter_items", side_effect=lambda c, op, key, **kw: iter(pages[op])), \
            patch.object(_permissions, "iter_items", side_effect=lambda c, op, key, **kw: iter(pages[op])):
        with collect_contained_errors("t", "us-east-1") as errors:
            findings = module.check_admin_no_mfa(session, "us-east-1")
    assert [f.resource_id for f in findings] == ["bob"]
    assert any("AccessDenied" in m for m in errors.messages)


# --------------------------------------------------------------------------
# 4. Public exposure S3: only the bucket's own S3 endpoints; no "CloudFront ✗"
# --------------------------------------------------------------------------

@pytest.mark.parametrize("origin,behind", [
    ("logs.s3.eu-west-1.amazonaws.com", True), ("logs.s3-website-eu-west-1.amazonaws.com", True),
    ("logs.s3.dualstack.us-gov-west-1.amazonaws.com", True), ("logs.s3.cn-north-1.amazonaws.com.cn", True),
    ("logs.s3-backup.s3.amazonaws.com", False), ("example.com", False),
])
def test_s3_exposure_matches_only_the_bucket_own_endpoints(origin, behind):
    from tests.test_regress_lot65_security import _s3_exposure
    [finding] = _s3_exposure(origin)
    assert ("CloudFront" in (finding.get("Details") or {})) is behind   # lot 73: a detail, not a protection
    assert "CloudFront" not in finding["Issue"]
