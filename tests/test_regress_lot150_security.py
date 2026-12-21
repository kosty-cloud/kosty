"""Regression tests of lot 150 (audit 37, security): iam-012 and aws:userid of a root user
or a federated user.

aws:userid is the account id for the root user and <account>:<name> for a federated user
(GetFederationToken). AssumeRole is called with "IAM user or IAM role" credentials (IAM User
Guide, "Compare AWS STS credentials"), and GetFederationToken credentials "cannot call any
AWS STS operations except GetCallerIdentity ..." (STS API Reference). A trust statement that
only those callers pass lets nobody in: it was HIGH ("Cross-account role without ExternalId")
and, with "<account>:*", CRITICAL ("Any AWS account can assume this role").
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py).
import pytest

from tests.test_regress_lot149_security import (ALLOW_ANY, FOREIGN_ROLE_ID, NOT_EXTERNAL_ID, OTHER, _deny,
                                                _iam012)

ALLOW_OTHER = {'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{OTHER}:root'}, 'Action': 'sts:AssumeRole'}


@pytest.mark.parametrize('condition', [
    {'StringEquals': {'aws:userid': OTHER}},
    {'StringLike': {'aws:userid': f'{OTHER}:*'}},
    {'StringEquals': {'aws:userid': [OTHER, f'{OTHER}:partner']}},
    {'StringLikeIfExists': {'aws:userid': f'{OTHER}:*'}},
    {'StringEquals': {'AWS:UserId': OTHER}},
])
def test_principal_star_pinned_to_a_root_or_federated_user_lets_nobody_in(condition):
    """Bug (audit 37): HIGH / CRITICAL for callers that cannot assume a role."""
    assert _iam012(dict(ALLOW_ANY, Condition=condition)) == []


def test_deny_unless_root_or_federated_user_lets_nobody_in():
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': f'{OTHER}:*'}})) == []


def test_cross_account_principal_limited_to_its_root_user_lets_nobody_in():
    """Principal arn:aws:iam::<other>:root with aws:userid = <other> (its root user only):
    no role or user of that account passes, no confused deputy."""
    assert _iam012(dict(ALLOW_OTHER, Condition={'StringEquals': {'aws:userid': OTHER}})) == []
    assert _iam012(ALLOW_OTHER, _deny({'StringNotEquals': {'aws:userid': f'{OTHER}:x'}})) == []


@pytest.mark.parametrize('statements,expected', [
    # one value a role passes: still another account's role without ExternalId
    ([dict(ALLOW_ANY, Condition={'StringLike': {'aws:userid': [OTHER, f'{FOREIGN_ROLE_ID}:*']}})], ['high']),
    # a negated operator lets every other caller in
    ([dict(ALLOW_ANY, Condition={'StringNotEquals': {'aws:userid': OTHER}})], ['critical']),
    # a pattern beginning with a wildcard can match a role's id (AROA...): nothing pinned
    ([dict(ALLOW_ANY, Condition={'StringLike': {'aws:userid': '?2222222222:*'}})], ['critical']),
    # the cross-account Allow without the userid condition, the Deny only on another key
    ([ALLOW_OTHER, _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}})], ['high']),
    # the root-user way in is closed, the other Deny alternative (ExternalId) is not needed
    ([ALLOW_OTHER, _deny(NOT_EXTERNAL_ID)], []),
])
def test_other_forms_unchanged(statements, expected):
    assert _iam012(*statements) == expected


@pytest.mark.parametrize('condition', [['x'], 'x'])
def test_malformed_condition_still_judged(condition):
    """Review of lot 150: a non-dict Condition (IAM refuses it) raised AttributeError in the
    new rule and the role was skipped; it is judged as before (no caller pinned)."""
    assert _iam012(dict(ALLOW_ANY, Condition=condition)) == ['critical']


def test_only_ascii_digits_are_an_account_id():
    """Review of lot 150: twelve Arabic-Indic digits are no account id (no caller has them):
    not read as a root user (the value pins a caller nobody has: no finding either way)."""
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _no_role_caller
    assert not _no_role_caller([{'StringEquals': {'aws:userid': '\u0662' * 12}}])
    assert _no_role_caller([{'StringEquals': {'aws:userid': '2' * 12}}])
