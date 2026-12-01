"""Regression tests for lot 55 (3.13.1, iteration 6): security findings of the 12th audit."""

import pytest

from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot20_security_high import _role
from tests.test_regress_lot25_iam import _iam_018, _user

PUT_SELF = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:user/${aws:username}"}
ESCALATES = ("CRITICAL", "User can escalate via PutUserPolicy")


def _path_user(statement, path="/dev/"):
    user = _user("alice", statement)
    user["Path"] = path
    user["Arn"] = f"arn:aws:iam::{ACCOUNT_ID}:user{path}alice"
    return user


# --------------------------------------------------------------------------
# 1. The "own user" entry: users only, ${aws:username} only, path and account
# --------------------------------------------------------------------------

def test_role_with_a_self_user_resource_cannot_escalate():
    """Bug (lot 53): aws:username does not exist for roles: the statement never
    matches, yet the role was CRITICAL "can escalate via PutUserPolicy"."""
    assert _iam_018(roles=[_role("app", PUT_SELF)]) == []


@pytest.mark.parametrize("resource", ["arn:aws:iam::*:user/${aws:userid}",
                                      "arn:aws:iam::999999999999:user/${aws:username}"])
def test_userid_or_another_account_is_not_the_own_user(resource):
    """aws:userid is the unique id (AIDA...), never a user name; another account's
    user ARN never names the caller."""
    statement = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": resource}
    assert _iam_018(users=[_user("alice", statement)]) == []


def test_user_path_is_part_of_the_own_user_arn():
    """A user at /dev/ is arn:...:user/dev/alice: user/${aws:username} never names it,
    user/dev/${aws:username} does."""
    assert _iam_018(users=[_path_user(PUT_SELF)]) == []
    dev = {"Effect": "Allow", "Action": "iam:PutUserPolicy", "Resource": "arn:aws:iam::*:user/dev/${aws:username}"}
    assert ESCALATES in _iam_018(users=[_path_user(dev)])


def test_deny_everything_but_my_user_keeps_self_escalation():
    """Deny iam:* NotResource user/${aws:username} leaves the user's own user open:
    writing an admin policy for oneself still works."""
    deny = {"Effect": "Deny", "Action": "iam:*", "NotResource": "arn:aws:iam::*:user/${aws:username}"}
    assert ESCALATES in _iam_018(users=[_user("alice", PUT_SELF, deny)])


def test_deny_everything_but_my_user_still_blocks_other_users():
    allow = {"Effect": "Allow", "Action": "iam:CreateAccessKey", "Resource": "*"}
    deny = {"Effect": "Deny", "Action": "iam:*", "NotResource": "arn:aws:iam::*:user/${aws:username}"}
    assert _iam_018(users=[_user("alice", allow, deny)]) == []


# --------------------------------------------------------------------------
# 2. iam-009: telemetry writes with reads (AWS's own agent policies) are LOW
# --------------------------------------------------------------------------

@pytest.mark.parametrize("statement", [
    {"Effect": "Allow", "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents",
                                   "logs:DescribeLogStreams"], "Resource": "arn:aws:logs:*:*:*"},
    {"Effect": "Allow", "Action": ["xray:PutTraceSegments", "xray:PutTelemetryRecords", "xray:GetSamplingRules",
                                   "xray:GetSamplingTargets", "xray:GetSamplingStatisticSummaries"], "Resource": "*"},
    {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*"},
])
def test_agent_policies_are_low(statement):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _LEVELS, _wildcard_finding
    level, _predicate = _wildcard_finding({"Statement": [statement]})
    assert level == "low" and "telemetry" in _LEVELS[level][1]


# --------------------------------------------------------------------------
# 3. "The meaning of public": aws:userid pins, policy variables do not
# --------------------------------------------------------------------------

def _public(condition):
    from kosty.providers.aws.policy_utils import is_public_statement
    return is_public_statement({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject",
                                "Resource": "arn:aws:s3:::b/*", "Condition": condition})


def test_aws_userid_restricts_the_caller():
    assert not _public({"StringEquals": {"aws:userid": "AIDAEXAMPLEID1234567"}})
    assert not _public({"StringLike": {"aws:userid": "AROAEXAMPLEID1234567:*"}})
    assert _public({"StringLike": {"aws:userid": "*"}})


def test_policy_variable_values_pin_nothing():
    assert _public({"StringEquals": {"aws:PrincipalAccount": "${aws:PrincipalAccount}"}})
    assert not _public({"StringEquals": {"aws:PrincipalAccount": ACCOUNT_ID}})
