"""Regression tests of lot 152 (audit 38, security): iam-012.

1. A trust statement allowing only sts:TagSession (or another permissions-only action) lets
   nobody assume the role (IAM User Guide, "Passing session tags in AWS STS", example role
   trust policy for session tags): it was reported HIGH for another account and CRITICAL for
   Principal "*".
2. Lot 150's root / federated-user rule read only StringEquals / StringLike: the same way in
   written with StringEqualsIgnoreCase, ForAnyValue:, or `<account>*` was still reported.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py).
import pytest

from tests.test_regress_lot149_security import (ALLOW_ANY, EXT, FOREIGN_ROLE_ID, OTHER, _deny, _iam012)

OTHER_ROOT = f'arn:aws:iam::{OTHER}:root'
ORG = {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}


def _allow(principal, action, condition=None, key='Action'):
    stmt = {'Effect': 'Allow', 'Principal': principal, key: action}
    if condition:
        stmt['Condition'] = condition
    return stmt


def test_aws_doc_session_tags_example_is_not_a_deputy():
    """Bug (audit 38): the guide's example (AssumeRole with an ExternalId, plus a statement
    allowing only sts:TagSession) was HIGH "Cross-account role without ExternalId"."""
    assert _iam012(_allow({'AWS': OTHER_ROOT}, 'sts:AssumeRole', {'StringEquals': {'sts:ExternalId': EXT}}),
                   _allow({'AWS': OTHER_ROOT}, 'sts:TagSession')) == []


@pytest.mark.parametrize('action', ['sts:TagSession', ['sts:TagSession', 'sts:SetSourceIdentity'],
                                    'sts:SetSourceIdentity', 'sts:Tag*', 'iam:PassRole'])
def test_permissions_only_statement_lets_nobody_in(action):
    assert _iam012(_allow({'AWS': OTHER_ROOT}, action)) == []
    assert _iam012(_allow({'AWS': '*'}, action)) == []
    assert _iam012(_allow('*', action)) == []
    # next to an organization-pinned AssumeRole for "*"
    assert _iam012(_allow({'AWS': '*'}, 'sts:AssumeRole', ORG), _allow({'AWS': '*'}, action)) == []


@pytest.mark.parametrize('stmt,expected', [
    (_allow({'AWS': OTHER_ROOT}, 'sts:AssumeRole'), ['high']),
    (_allow({'AWS': OTHER_ROOT}, 'STS:assumerole'), ['high']),
    (_allow({'AWS': OTHER_ROOT}, 'sts:Assume*'), ['high']),
    (_allow({'AWS': OTHER_ROOT}, '*'), ['high']),
    (_allow({'AWS': OTHER_ROOT}, ['sts:TagSession', 'sts:AssumeRole']), ['high']),
    (_allow({'AWS': OTHER_ROOT}, 'sts:TagSession', key='NotAction'), ['high']),
    ({'Effect': 'Allow', 'Principal': {'AWS': OTHER_ROOT}}, ['high']),            # no action element
    (_allow({'AWS': OTHER_ROOT}, 'sts:AssumeRole', key='NotAction'), []),        # every action but AssumeRole
    (_allow({'AWS': OTHER_ROOT}, 'sts:AssumeRoleWithSAML'), []),                # not an AWS principal's action
    (_allow({'AWS': '*'}, 'sts:AssumeRole'), ['critical']),
    (_allow({'AWS': '*'}, 'sts:AssumeRoleWithSAML'), ['critical']),             # "*": every assume action kept
    (_allow({'AWS': '*'}, 'sts:AssumeRoleWithWebIdentity'), ['critical']),
    (_allow('*', 'sts:assumerole*'), ['critical']),
    (_allow('*', 'sts:TagSession', key='NotAction'), ['critical']),
])
def test_assume_actions_still_judged(stmt, expected):
    assert _iam012(stmt) == expected


@pytest.mark.parametrize('condition', [
    {'StringEqualsIgnoreCase': {'aws:userid': OTHER}},
    {'StringEqualsIgnoreCase': {'aws:userid': f'{OTHER}:partner'}},
    {'ForAnyValue:StringEquals': {'aws:userid': OTHER}},
    {'ForAnyValue:StringLike': {'aws:userid': f'{OTHER}:*'}},
    {'foranyvalue:stringequalsignorecaseifexists': {'aws:userid': OTHER}},
    {'StringLike': {'aws:userid': f'{OTHER}*'}},
    {'StringLike': {'aws:userid': '9*'}},
])
def test_root_or_federated_user_forms_let_nobody_in(condition):
    """Bug (audit 38): HIGH / CRITICAL for these forms; only a root user or federated users
    (aws:userid beginning with a digit) pass them, and neither can call AssumeRole."""
    assert _iam012(dict(ALLOW_ANY, Condition=condition)) == []
    assert _iam012(_allow({'AWS': OTHER_ROOT}, 'sts:AssumeRole', condition)) == []


def test_negated_ignorecase_deny_alternative_lets_nobody_in():
    assert _iam012(ALLOW_ANY, _deny({'StringNotEqualsIgnoreCase': {'aws:userid': OTHER}})) == []


@pytest.mark.parametrize('condition,expected', [
    ({'ForAllValues:StringEquals': {'aws:userid': OTHER}}, ['critical']),       # not read (conservative)
    ({'StringLike': {'aws:userid': '*2222'}}, ['critical']),                    # a role id can match
    # one value a role can pass: judged as before (the wildcard value pins nothing: CRITICAL)
    ({'StringLike': {'aws:userid': [f'{OTHER}*', f'{FOREIGN_ROLE_ID}:*']}}, ['critical']),
    ({'StringEqualsIgnoreCase': {'aws:userid': ''}}, ['critical']),
    ({'ForAnyValue:StringNotEquals': {'aws:userid': OTHER}}, ['critical']),
])
def test_other_forms_unchanged(condition, expected):
    assert _iam012(dict(ALLOW_ANY, Condition=condition)) == expected


def test_empty_userid_list_is_not_a_root_only_way_in():
    """Audit 38 (mutation M48): an empty value list admits nobody in IAM's evaluation either,
    but it is no root / federated-user pin: judged as before (no caller pinned, CRITICAL)."""
    assert _iam012(dict(ALLOW_ANY, Condition={'StringEquals': {'aws:userid': []}})) == ['critical']


@pytest.mark.parametrize('action', ['sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML', 'sts:*',
                                    ['sts:AssumeRole', 'sts:AssumeRoleWithSAML']])
def test_root_rule_only_for_assume_role_statements(action):
    """Review of lot 152: what aws:userid holds while a SAML / web identity request is judged
    is not documented (a token subject can be all digits): a "*" statement allowing those
    actions keeps its finding."""
    assert _iam012(_allow('*', action, {'StringLike': {'aws:userid': '1*'}})) == ['critical']
    assert _iam012(_allow('*', 'sts:AssumeRole', {'StringLike': {'aws:userid': '1*'}})) == []
