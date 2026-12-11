"""Regression tests of lot 169 (audit 43, security; tests only).

1. (T1) iam-018: a Deny on `role/APP` does not cover role `app` (IAM ARNs are matched
   case-sensitively, as the Allow on the role's own ARN is: lot 166), so it does not remove the
   role's escalation through its own ARN. A Deny whose case does match still removes it.
"""
import pytest

from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot166_security import SELF_WRITE, _allow, _app, _deny, _iam018

OWN = f'arn:aws:iam::{ACCOUNT_ID}:role/app'


@pytest.mark.parametrize('resource', [
    f'arn:aws:iam::{ACCOUNT_ID}:role/APP',
    f'arn:aws:iam::{ACCOUNT_ID}:role/App',
    'arn:aws:iam::*:role/A*',
    f'arn:aws:iam::{ACCOUNT_ID}:ROLE/app',
])
def test_deny_on_another_case_leaves_the_own_arn_escalation(resource):
    assert _iam018([_app(_allow(SELF_WRITE, OWN), _deny('iam:*', resource))]) == [
        ('app', 'AttachRolePolicy'), ('app', 'PutRolePolicy')]


@pytest.mark.parametrize('resource', [OWN, 'arn:aws:iam::*:role/a*', 'arn:aws:iam::*:role/?pp'])
def test_deny_of_the_same_case_removes_it(resource):
    """Neighbour: the Deny matching the role's ARN (literal or wildcard) still removes the path."""
    assert _iam018([_app(_allow(SELF_WRITE, OWN), _deny('iam:*', resource))]) == []
