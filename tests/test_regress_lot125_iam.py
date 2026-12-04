"""Regression tests for lot 125 (3.13.1): audit 31 IAM findings — wildcard
services with an empty region or the own account, own user under a wildcard
account, types written with '?', region-bearing IAM Denies, service-linked
roles by path."""

import pytest

from kosty.providers.aws.services.iam._permissions import (_Permissions, _extract, grants_everything,
                                                          is_service_linked_role)
from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _matches

OWN = "111122223333"


def _esc(*stmts, user=None):
    p = _Permissions()
    p.account, p.partition = OWN, "aws"
    if user:
        p.user_path, p.user_arn = "/", f"arn:aws:iam::{OWN}:user/{user}"
    _extract({"Version": "2012-10-17", "Statement": list(stmts)}, p)
    if grants_everything(p):
        return ["ADMIN"]
    return [n for n, pat in ESCALATION_PATTERNS.items() if _matches(p, pat)]


PASSROLE = {"Effect": "Allow", "Action": "iam:PassRole", "Resource": f"arn:aws:iam::{OWN}:role/*"}
LAUNCH = {"Effect": "Allow", "Action": ["iam:PassRole", "ec2:RunInstances", "lambda:CreateFunction",
                                         "lambda:InvokeFunction", "cloudformation:CreateStack"], "Resource": "*"}


def test_f1_notresource_wildcard_service_empty_region_leaves_regional_services():
    """F1: arn:aws:*::*:* matches region-less ARNs only (IAM, S3): Lambda / EC2
    / CloudFormation ARNs carry a region and stay allowed."""
    ref = _esc(PASSROLE, {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:iam::*:*"})
    got = _esc(PASSROLE, {"Effect": "Allow", "Action": "*", "NotResource": "arn:aws:*::*:*"})
    assert "PassRole+Lambda" in ref and got == ref


def test_f1_deny_wildcard_service_empty_region_leaves_regional_services():
    got = _esc(LAUNCH, {"Effect": "Deny", "NotAction": "iam:*", "Resource": "arn:aws:*::*:*"})
    assert got == ["PassRole+Lambda", "PassRole+EC2", "PassRole+CloudFormation"]


def test_f1_neighbour_wildcard_service_every_region_still_denies():
    assert _esc(LAUNCH, {"Effect": "Deny", "NotAction": "iam:*", "Resource": "arn:aws:*:*:*:*"}) == []


ASSUME = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}


@pytest.mark.parametrize("deny", [
    {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:*:*:{OWN}:*"},
    {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:iam::{OWN}:*"},      # reference: already right
])
def test_f2_deny_on_own_account_arns_keeps_assume_role_elsewhere(deny):
    """F2: arn:aws:*:*:<own>:* cannot match another account's roles."""
    assert "AssumeRoleWildcard" in _esc(ASSUME, deny)


def test_f2_allow_star_deny_own_account_keeps_assume_role():
    got = _esc({"Effect": "Allow", "Action": "*", "Resource": "*"},
               {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:*:*:{OWN}:*"})
    assert got == ["AssumeRoleWildcard"]


def test_f2_notresource_own_account_keeps_assume_role():
    got = _esc({"Effect": "Allow", "Action": "sts:AssumeRole", "NotResource": f"arn:aws:*:*:{OWN}:*"})
    assert "AssumeRoleWildcard" in got


def test_f2_allow_on_own_account_arns_is_admin_but_not_other_accounts():
    """Allow * on arn:aws:*:*:<own>:*: every own resource (administrator)."""
    assert _esc({"Effect": "Allow", "Action": "*", "Resource": f"arn:aws:*:*:{OWN}:*"}) == ["ADMIN"]


@pytest.mark.parametrize("resource", ["arn:aws:iam::*:user/${aws:username}",
                                      "arn:aws:iam::1111*:user/${aws:username}",
                                      "arn:aws:iam::?*:user/alice"])
def test_f4_own_user_under_a_wildcard_account(resource):
    assert _esc({"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": resource}, user="alice") \
        == ["PutUserPolicy"]


def test_f4_neighbour_other_account_user_is_not_self():
    got = _esc({"Effect": "Allow", "Action": "iam:PutUserPolicy",
                "Resource": "arn:aws:iam::999999999999:user/${aws:username}"}, user="alice")
    assert got == []


@pytest.mark.parametrize("resource,expected", [
    ("arn:aws:iam::*:role/b*", "AttachRolePolicy"), ("arn:aws:iam::*:r?le/b*", "AttachRolePolicy"),
    ("arn:aws:iam::*:u?er/b*", "CreateAccessKey"), ("arn:aws:iam::999999999999:*1", "AssumeRoleWildcard")])
def test_f5_types_written_with_wildcards(resource, expected):
    assert expected in _esc({"Effect": "Allow", "Action": ["iam:*", "sts:AssumeRole"], "Resource": resource})


def test_f6_deny_with_a_region_on_iam_arns_matches_nothing():
    allow = {"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::999999999999:role/*"}
    deny = {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:iam:?*:999999999999:role/*"}
    assert _esc(allow, deny) == ["AssumeRoleWildcard"]
    deny_ok = {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:iam::999999999999:role/*"}
    assert _esc(allow, deny_ok) == []


@pytest.mark.parametrize("role,linked", [
    ({"RoleName": "AWSServiceRoleBackdoor", "Path": "/"}, False),
    ({"RoleName": "AWSServiceRoleForECS", "Path": "/aws-service-role/ecs.amazonaws.com/"}, True),
    ({"RoleName": "AWSServiceRoleForSupport"}, True),          # no Path in the answer
    ({"RoleName": "app", "Path": "/aws-service-role/x/"}, True),
])
def test_f7_service_linked_roles_by_path(role, linked):
    assert is_service_linked_role(role) is linked


# --------------------------------------------------------------------------
# Pre-merge review of lot 125: survivors that would miss an escalation
# --------------------------------------------------------------------------

def test_allow_assume_role_on_own_account_arns():
    """rs_nosts: AssumeRole on arn:aws:*:*:<own>:* reaches this account's roles."""
    assert "AssumeRoleWildcard" in _esc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                         "Resource": f"arn:aws:*:*:{OWN}:*"})


def test_deny_on_own_account_regionless_wildcard_keeps_assume_role_elsewhere():
    """de_reg_plain: Deny * on arn:aws:*::<own>:* is this account's IAM only."""
    assert "AssumeRoleWildcard" in _esc(ASSUME, {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:*::{OWN}:*"})


def test_own_user_with_a_wildcard_region_field():
    """nou_reg: arn:aws:iam:**:<own>:user/alice is still alice (IAM ARNs have no region)."""
    assert _esc({"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": f"arn:aws:iam:**:{OWN}:user/alice"},
                user="alice") == ["PutUserPolicy"]


def test_assume_role_on_own_account_arns_then_deny_own_roles():
    got = _esc({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": f"arn:aws:*:*:{OWN}:*"},
               {"Effect": "Deny", "Action": "*", "Resource": f"arn:aws:iam::{OWN}:role/*"})
    assert got == []


def test_deny_on_another_accounts_arns_removes_assume_role_there():
    got = _esc({"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "arn:aws:iam::999999999999:role/*"},
               {"Effect": "Deny", "Action": "*", "Resource": "arn:aws:*:*:999999999999:*"})
    assert got == []


def test_allow_star_notresource_own_account_is_assume_role_only():
    assert _esc({"Effect": "Allow", "Action": "*", "NotResource": f"arn:aws:*:*:{OWN}:*"}) == ["AssumeRoleWildcard"]


def test_assume_role_notresource_own_wildcard_and_all_iam_is_nothing():
    got = _esc({"Effect": "Allow", "Action": "sts:AssumeRole",
                "NotResource": [f"arn:aws:*:*:{OWN}:*", "arn:aws:iam::*:*"]})
    assert got == []


def test_passrole_on_own_account_arns_needs_a_resource_level_partner():
    got = _esc({"Effect": "Allow", "Action": ["iam:PassRole", "datapipeline:CreatePipeline"],
                "Resource": f"arn:aws:*:*:{OWN}:*"})
    assert got == []
