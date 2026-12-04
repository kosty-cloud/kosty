"""Regression tests for lot 114 (3.13.1, 30th audit): Denies the IAM model
dropped (NotResource role patterns, Resource *role*), so administrators and
escalation paths were over-reported. No escalation the AWS evaluation allows
may be lost."""

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018

ADMIN = "Role has full administrator access (every escalation path)"
ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}


@pytest.mark.parametrize("name,kinds", [
    ("*role*", ["role"]), ("*ole/*", ["role"]), ("?ole*", ["role"]), ("role?*", ["role"]), ("r*", ["role"]),
    ("user/*", ["user"]), ("role/*-*", []), ("role/a*", []), ("role/*/*", []), ("*-admin", []),
    ("role?", []), ("*ole?", []), ("*[a-z]*", []), ("*[!x]*", []),
])
def test_covered_kinds(name, kinds):
    from kosty.providers.aws.services.iam._permissions import _covered_iam_kinds
    assert _covered_iam_kinds(name) == kinds


def test_every_type_patterns_unchanged():
    from kosty.providers.aws.services.iam._permissions import _covered_iam_kinds
    assert _covered_iam_kinds("*") is None and _covered_iam_kinds("*/*") is None


@pytest.mark.parametrize("deny_resource", ["arn:aws:iam::*:role/*", "arn:aws:iam::*:r*"])
def test_deny_notresource_roles_denies_user_writes(deny_resource):
    """Deny iam:* NotResource role/*: every IAM action on users / groups /
    policies is denied; the role paths remain."""
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "iam:*", "NotResource": deny_resource}))
    assert ADMIN not in result
    assert any("PutRolePolicy" in r for r in result)
    assert not any("CreateAccessKey" in r or "AttachUserPolicy" in r or "AddUserToGroup" in r for r in result)


def test_deny_notaction_notresource_roles():
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "NotAction": "s3:*", "NotResource": "arn:aws:iam::*:role/*"}))
    assert ADMIN not in result
    assert not any("CreateAccessKey" in r for r in result)


def test_deny_on_every_role_by_a_wildcard_name():
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:*role*"}))
    assert ADMIN not in result
    assert not any("PutRolePolicy" in r or "UpdateAssumeRolePolicy" in r for r in result)
    assert any("CreateAccessKey" in r for r in result)


def test_one_role_excepted_is_a_named_resource():
    """Unchanged (design): writes left on one named role are not a broad path."""
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "iam:*", "NotResource": "arn:aws:iam::*:role/app"}))
    assert result == ["Role can escalate via AssumeRoleWildcard"]


@pytest.mark.parametrize("deny", [
    {"Effect": "Deny", "Action": "iam:*", "NotResource": ["arn:aws:iam::*:role/*", "arn:aws:s3:::b/*"]},
    {"Effect": "Deny", "Action": "iam:*", "Resource": "arn:aws:iam::*:role/svc/*"},           # some roles only
])
def test_partial_denies_keep_the_paths(deny):
    """Neighbours: denies that leave some resources keep every path they leave."""
    result = _iam_018(_role("r", ALL, deny))
    assert any("PutRolePolicy" in r for r in result) or result == [ADMIN]


def test_role_exceptions_keep_assume_role():
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "*", "NotResource": "arn:aws:iam::*:role/*"}))
    assert any("AssumeRole" in r for r in result)


@pytest.mark.parametrize("deny", [
    {"Effect": "Deny", "Action": ["iam:PassRole", "sts:AssumeRole"],
     "NotResource": ["arn:aws:iam::*:user/*", "arn:aws:iam::555555555555:role/*"]},
    {"Effect": "Deny", "NotAction": "ec2:*",
     "NotResource": ["arn:aws:iam::99*:role/*", "arn:aws:iam::*:user/dev/*"]},
])
def test_roles_of_another_account_among_the_exceptions_keep_assume_role(deny):
    """Gate (legacy harness): roles of another account excepted from the Deny
    can still be assumed: AssumeRoleWildcard must stay."""
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", ALL, deny))


@pytest.mark.parametrize("name", ["*[a-z]*", "*[!x]*", "*[o]*"])
def test_brackets_are_literal_in_iam(name):
    """Review: fnmatch reads [..] as a class; IAM does not: such a Deny covers no type."""
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "iam:*", "Resource": f"arn:aws:iam::*:{name}"}))
    assert any("PutRolePolicy" in r for r in result) or result == [ADMIN]


def test_deny_everything_but_users_removes_assume_role():
    result = _iam_018(_role("r", ALL, {"Effect": "Deny", "Action": "*", "NotResource": "arn:aws:iam::*:user/*"}))
    assert not any("AssumeRole" in r for r in result)


def test_service_named_like_the_marker():
    statement = {"Effect": "Allow", "Action": "sts:AssumeRole",
                 "NotResource": ["arn:aws:assume-role:*:*:*", "arn:aws:s3:::*"]}
    assert "Role can escalate via AssumeRoleWildcard" in _iam_018(_role("r", statement))
