"""Regression tests of lot 156 (audit 39, security): iam-012 judges each assume action of a
Principal "*" Allow with the Denies that cover that action.

A Deny statement applies only to requests whose action it covers (IAM User Guide, "Policy
evaluation logic"): a Deny of sts:AssumeRole "unless the organization" does not refuse an
AssumeRoleWithWebIdentity / AssumeRoleWithSAML request. It hid an Allow of web identity / SAML
to "*", which kosty itself reports CRITICAL (lot 152). Reversed, a Deny of
AssumeRoleWithWebIdentity was not read for such an Allow (a conservative CRITICAL).
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py).
import pytest

from tests.test_regress_lot149_security import _deny, _iam012

ORG_DENY = {'StringNotEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}


def _allow(action, condition=None):
    stmt = {'Effect': 'Allow', 'Principal': '*', 'Action': action}
    if condition:
        stmt['Condition'] = condition
    return stmt


def _deny_action(action, condition=ORG_DENY):
    return dict(_deny(condition), Action=action)


@pytest.mark.parametrize('allow', ['sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML',
                                   ['sts:AssumeRole', 'sts:AssumeRoleWithWebIdentity'],
                                   ['sts:AssumeRole', 'sts:AssumeRoleWithSAML']])
def test_assume_role_deny_does_not_close_federated_ways_in(allow):
    """Bug (audit 39): [] — the AssumeRole Deny was read for every assume action."""
    assert _iam012(_allow(allow), _deny_action('sts:AssumeRole')) == ['critical']


@pytest.mark.parametrize('deny', ['sts:AssumeRole*', 'sts:*', '*', ['sts:AssumeRole', 'sts:AssumeRoleWithWebIdentity',
                                                                  'sts:AssumeRoleWithSAML']])
def test_deny_covering_every_allowed_action_still_pins(deny):
    assert _iam012(_allow(['sts:AssumeRole', 'sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML']),
                   _deny_action(deny)) == []


def test_deny_of_the_federated_action_is_read_for_it():
    """Review side (audit 39, LOW): a Deny of AssumeRoleWithWebIdentity unless the organization
    refuses every token; it was not read (CRITICAL)."""
    assert _iam012(_allow('sts:AssumeRoleWithWebIdentity'), _deny_action('sts:AssumeRoleWithWebIdentity')) == []
    assert _iam012(_allow('sts:AssumeRoleWithSAML'), _deny_action('sts:AssumeRoleWithSAML')) == []


def test_assume_role_still_closed_by_its_deny():
    assert _iam012(_allow('sts:AssumeRole'), _deny_action('sts:AssumeRole')) == []
    # one way in pinned, the other not: the open one is reported
    assert _iam012(_allow(['sts:AssumeRole', 'sts:AssumeRoleWithSAML']),
                   _deny_action('sts:AssumeRoleWithSAML')) == ['critical']


def test_root_rule_still_only_for_assume_role():
    """A way in pinned to root / federated users (aws:userid beginning with a digit) is closed
    for sts:AssumeRole only (lot 152 review)."""
    userid = {'StringLike': {'aws:userid': '1*'}}
    assert _iam012(_allow('sts:AssumeRole', userid)) == []
    assert _iam012(_allow(['sts:AssumeRole', 'sts:AssumeRoleWithWebIdentity'], userid)) == ['critical']
    assert _iam012(_allow('sts:AssumeRole'), _deny_action('sts:AssumeRole', {'StringNotLike': {'aws:userid': '1*'}})) == []
    assert _iam012(_allow('sts:AssumeRoleWithSAML'),
                   _deny_action('sts:AssumeRoleWithSAML', {'StringNotLike': {'aws:userid': '1*'}})) == ['critical']


def test_worst_way_in_is_reported():
    """AssumeRole pinned to another account (HIGH) and SAML open (CRITICAL): CRITICAL."""
    other = {'StringNotEquals': {'aws:PrincipalAccount': '999988887777'}}
    assert _iam012(_allow('sts:AssumeRole'), _deny_action('sts:AssumeRole', other)) == ['high']
    assert _iam012(_allow(['sts:AssumeRole', 'sts:AssumeRoleWithSAML']),
                   _deny_action('sts:AssumeRole', other)) == ['critical']


ORG_DENY_AWS_STAR = {'Effect': 'Deny', 'Principal': {'AWS': '*'}, 'Condition': ORG_DENY}


@pytest.mark.parametrize('action', ['sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML'])
def test_aws_star_deny_does_not_close_a_federated_way_in(action):
    """Review of lot 156: whether {"AWS": "*"} matches a web identity / SAML caller is not
    documented (IAM User Guide: "*" and {"AWS": "*"} are equivalent for anonymous users only);
    the 3.13.0 rule reads only a Deny naming "*" there."""
    assert _iam012(_allow(action), dict(ORG_DENY_AWS_STAR, Action=action)) == ['critical']
    assert _iam012(_allow(action), _deny_action(action)) == []          # a Deny naming "*": read


def test_aws_star_deny_still_closes_assume_role():
    # lot 159 review: for an Allow to "*" a Deny on {"AWS": "*"} no longer pins sts:AssumeRole
    # either (conservative); it still does for an Allow to {"AWS": "*"}
    assert _iam012(_allow('sts:AssumeRole'), dict(ORG_DENY_AWS_STAR, Action='sts:AssumeRole')) == ['critical']
    assert _iam012(dict(_allow('sts:AssumeRole'), Principal={'AWS': '*'}),
                   dict(ORG_DENY_AWS_STAR, Action='sts:AssumeRole')) == []
    # sts:* to "*", the Deny on {"AWS": "*"}: the federated ways in stay open (new, conservative)
    assert _iam012(_allow('sts:*'), dict(ORG_DENY_AWS_STAR, Action='sts:*')) == ['critical']


@pytest.mark.parametrize('key,value', [('aws:PrincipalAccount', '123456789012'), ('aws:userid', 'AROAEXAMPLE000000001:x'),
                                       ('AWS:UserId', 'AROAEXAMPLE000000001:*')])
def test_undocumented_keys_pin_no_federated_caller(key, value):
    """Review of lot 156: what aws:userid / aws:PrincipalAccount hold while a web identity /
    SAML request is judged is not documented: they pin no such caller (Allow or Deny)."""
    for action in ('sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML'):
        assert _iam012(_allow(action, {'StringLike': {key: value}})) == ['critical']
        assert _iam012(_allow(action), _deny_action(action, {'StringNotLike': {key: value}})) == ['critical']
    # the organization still pins a federated request, and both keys still pin AssumeRole
    assert _iam012(_allow('sts:AssumeRoleWithSAML', {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123def4',
                                                                      key: value}})) == []
    assert _iam012(_allow('sts:AssumeRole', {'StringLike': {key: value}})) != ['critical']
