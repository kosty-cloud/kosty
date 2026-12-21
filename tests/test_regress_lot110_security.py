"""Regression tests for lot 110 (3.13.1, 29th audit): split administrator on
some IAM resources only, `?` type wildcards, IAM ARNs with a region, rds-015."""

import pytest

from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot43_security import _iam_018
from tests.test_regress_lot93_security import _iam_018_user, _user

ADMIN = "Role has full administrator access (every escalation path)"
POWER = {"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}


@pytest.mark.parametrize("resource", ["arn:aws:iam::*:*-admin", "arn:aws:iam::*:?ole/*", "arn:aws:iam::*:*/alice",
                                      "arn:aws:iam::*:*e*"])
def test_iam_grant_on_some_iam_resources_is_not_administrator(resource):
    """Bug (lot 107): a name that can match some IAM resources counted as every one."""
    assert _iam_018(_role("r", POWER, {"Effect": "Allow", "Action": "iam:*", "Resource": resource})) != [ADMIN]


@pytest.mark.parametrize("statements", [
    [{"Effect": "Allow", "NotAction": "i*", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:*"}],        # exclusion not written iam:
    [{"Effect": "Allow", "NotAction": "iam:?ut*", "Resource": "*"},
     {"Effect": "Allow", "Action": "iam:Put*", "Resource": "*"}],                     # containment by action
    [POWER, {"Effect": "Allow", "Action": ["iam:Attach*", "iam:Put*", "iam:CreateAccessKey", "iam:PassRole",
                                           "iam:UpdateAssumeRolePolicy"], "Resource": "*"}],   # union of grants
    [POWER, {"Effect": "Allow", "NotAction": "s3:*", "Resource": "arn:aws:iam::*:*"}],  # NotAction on IAM ARNs
])
def test_split_administrator_shapes(statements):
    assert _iam_018(_role("r", *statements)) == [ADMIN]


def test_question_mark_type_names_its_types_only():
    """?ole/* reaches roles only: no user / group escalation path."""
    result = _iam_018(_role("r", {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam::*:?ole/*"}))
    assert not any("AddUserToGroup" in r or "PutUserPolicy" in r for r in result)
    assert any("AttachRolePolicy" in r for r in result)


def test_question_mark_on_the_own_user_still_counts():
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:?ser/alice"}
    assert "PutUserPolicy" in _iam_018_user(_user("alice", statement))


def test_iam_arn_with_a_region_matches_nothing():
    assert _iam_018(_role("r", {"Effect": "Allow", "Action": "iam:*", "Resource": "arn:aws:iam:us-east-1:*:*"})) == []


@pytest.mark.parametrize("subs,issue", [
    ([{"Status": "deleting"}], "disabled or cannot deliver"),
    ([{"Status": "no-permission"}], "disabled or cannot deliver"),
    ([{"Enabled": False}], "disabled or cannot deliver"),
])
def test_rds015_undeliverable_subscriptions(subs, issue):
    from tests.test_regress_lot107_security import _rds015, _sub
    [finding] = _rds015([dict(_sub([]), **extra) for extra in subs])
    assert issue in finding.issue


def test_rds015_categories_are_compared_without_case():
    from tests.test_regress_lot107_security import _rds015, _sub
    assert _rds015([_sub(["Maintenance", "Configuration Change", "Failure"])]) == []
