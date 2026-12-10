"""Regression tests of lot 159 (audit 40, security): iam-012.

1. Each Allow statement loop ended at the first finding: a role trusting another account
   without ExternalId in statement 1 (HIGH) and anyone in statement 2 (Principal "*", or a
   GitHub OIDC trust pinned on `aud` only: CRITICAL alone) was reported HIGH. Every Allow
   statement is now judged, the worst one reported (one finding per role).
2. For a web identity / SAML request a Deny counted only when it named "*": Allow
   {"AWS": "*"} + Deny {"AWS": "*"} unless the organization was CRITICAL, though both
   statements read {"AWS": "*"} the same way for such a caller.
3. A Deny without condition was not read (policy_utils.deny_unless_alternatives returns None
   for it): Allow "*" + unconditional Deny "*" sts:AssumeRole was CRITICAL. It now closes
   that action's way in, for Principal "*", an AWS account and a web identity provider.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py).
from unittest.mock import patch

import pytest

from kosty.providers.aws.services.iam import check_cross_account_no_external_id as iam012
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot149_security import OTHER, _errors_and_result, _iam012, _role, _run

OTHER_ROOT = f'arn:aws:iam::{OTHER}:root'
ORG_NOT = {'StringNotEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}
GITHUB = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/token.actions.githubusercontent.com'
GITLAB = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/gitlab.com'
EKS = f'arn:aws:iam::{ACCOUNT_ID}:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/ABCDEF0123456789'
FEDERATED = ['sts:AssumeRoleWithSAML', 'sts:AssumeRoleWithWebIdentity']

CROSS = {'Effect': 'Allow', 'Principal': {'AWS': OTHER_ROOT}, 'Action': 'sts:AssumeRole'}
WORLD = {'Effect': 'Allow', 'Principal': '*', 'Action': 'sts:AssumeRole'}
GH_AUD_ONLY = {'Effect': 'Allow', 'Action': 'sts:AssumeRoleWithWebIdentity', 'Principal': {'Federated': GITHUB},
               'Condition': {'StringEquals': {'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com'}}}
EKS_OPEN = {'Effect': 'Allow', 'Action': 'sts:AssumeRoleWithWebIdentity', 'Principal': {'Federated': EKS}}
STAR_OTHER_ACCOUNT = {'Effect': 'Allow', 'Principal': '*', 'Action': 'sts:AssumeRole',
                      'Condition': {'StringEquals': {'aws:PrincipalAccount': OTHER}}}


def _allow(principal, action, condition=None):
    stmt = {'Effect': 'Allow', 'Principal': principal, 'Action': action}
    if condition:
        stmt['Condition'] = condition
    return stmt


def _deny(principal, action, condition=None, **extra):
    stmt = {'Effect': 'Deny', 'Principal': principal, 'Action': action, **extra}
    if condition is not None:
        stmt['Condition'] = condition
    return stmt


def _findings(*statements):
    """iam-012 on one role 'trust': (contained errors, [(severity, issue, risk)])."""
    aws = StubbedAWS()
    aws.stub('iam').add_response('list_roles', {'Roles': [_role('trust', 'AROATRUSTROLE0000001', *statements)],
                                                'IsTruncated': False}, {})
    with aws:
        errors, findings = _errors_and_result(
            lambda: iam012.check_cross_account_no_external_id(session=aws.session, region=aws.region))
    return errors, [(f.severity.value, f.issue, f.risk) for f in findings]


# --- 1. every Allow statement is judged, the worst reported ------------------------------------
@pytest.mark.parametrize('open_stmt', [WORLD, GH_AUD_ONLY, _allow({'AWS': '*'}, 'sts:AssumeRole')])
def test_critical_statement_after_a_high_one(open_stmt):
    """Bug (audit 40): ['high'] — the loop stopped at the cross-account statement."""
    assert _iam012(open_stmt) == ['critical']
    assert _iam012(CROSS, open_stmt) == ['critical']
    assert _iam012(STAR_OTHER_ACCOUNT, open_stmt) == ['critical']
    assert _iam012(open_stmt, CROSS) == ['critical']           # order does not matter
    assert _iam012(EKS_OPEN, open_stmt) == ['critical']        # after a HIGH web identity statement too


def test_worst_statement_gives_the_texts():
    errors, found = _findings(CROSS, GH_AUD_ONLY)
    assert errors == []
    assert found == [('critical', 'Web identity role open to every identity of token.actions.githubusercontent.com '
                                  '(no condition pins sub / job_workflow_ref / repository / repository_id / '
                                  'repository_owner_id / enterprise_id)',
                      'Anyone with an account on this shared provider (any repository, project or app) can assume '
                      'this role')]
    errors, found = _findings(CROSS, WORLD)
    assert found == [('critical', 'Role trust policy allows any AWS principal (Principal: *)',
                      'Any AWS account can assume this role')]


def test_first_of_equal_severities_is_kept():
    # one finding per role; between two HIGH (or two CRITICAL) the first statement's texts
    assert _findings(CROSS, EKS_OPEN)[1] == [('high', 'Cross-account role without ExternalId',
                                              'Confused deputy attack vector')]
    assert _findings(EKS_OPEN, CROSS)[1][0][1].startswith('Web identity role open to every identity of oidc.eks.')
    assert _findings(EKS_OPEN, STAR_OTHER_ACCOUNT)[1][0][1].startswith('Web identity role')
    assert _findings(GH_AUD_ONLY, WORLD)[1][0][1].startswith('Web identity role')
    assert _findings(WORLD, GH_AUD_ONLY)[1][0][1] == 'Role trust policy allows any AWS principal (Principal: *)'
    assert _iam012(CROSS, dict(CROSS, Principal={'AWS': 'arn:aws:iam::222233334444:root'})) == ['high']


def test_nothing_read_after_a_critical_statement():
    """After a CRITICAL statement no later one can be worse: it is not read (no ListUsers call,
    which a role id naming an unknown user would make; the stub refuses it)."""
    user_pinned = _allow({'AWS': '*'}, 'sts:AssumeRole', {'StringEquals': {'aws:userid': 'AIDAUNKNOWNUSER00001'}})
    assert _iam012(WORLD, user_pinned) == ['critical']          # ListUsers not stubbed: not called
    assert _iam012(user_pinned, users=[]) == ['high']            # read alone, it calls ListUsers
    assert _iam012(CROSS, user_pinned, users=[]) == ['high']     # after a HIGH it is read


def test_error_in_a_later_statement_keeps_the_earlier_way_in():
    with patch.object(iam012, '_open_web_identity', side_effect=RuntimeError('boom')):
        errors, found = _run(STAR_OTHER_ACCOUNT, GH_AUD_ONLY)
    assert len(errors) == 1 and found == [('trust', 'high')]


def test_quiet_and_pinned_statements_unchanged():
    assert _iam012(_allow({'AWS': '*'}, 'sts:AssumeRole', {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}),
                   _allow({'Service': 'ec2.amazonaws.com'}, 'sts:AssumeRole')) == []
    assert _iam012(CROSS, _allow({'AWS': OTHER_ROOT}, 'sts:TagSession')) == ['high']


# --- 2. web identity / SAML: a Deny on {"AWS": "*"} for an Allow on {"AWS": "*"} -----------------
@pytest.mark.parametrize('allow_p,deny_p', [({'AWS': '*'}, {'AWS': '*'}), ({'AWS': ['*']}, {'AWS': '*'}),
                                            ({'AWS': '*'}, {'AWS': ['*', OTHER_ROOT]}),
                                            ({'AWS': ['*', OTHER_ROOT]}, {'AWS': ['*']}), ({'AWS': '*'}, '*')])
@pytest.mark.parametrize('action', ['sts:*', 'sts:AssumeRoleWithSAML', 'sts:AssumeRoleWithWebIdentity',
                                    ['sts:AssumeRole', 'sts:AssumeRoleWithSAML']])
def test_same_aws_star_in_allow_and_deny(allow_p, deny_p, action):
    """Bug (audit 40): ['critical'] (no finding before lot 156)."""
    assert _iam012(_allow(allow_p, action), _deny(deny_p, action, ORG_NOT)) == []


@pytest.mark.parametrize('allow_p,deny_p', [
    ('*', {'AWS': '*'}),                                         # conservative, documented in 3.13.1
    ({'AWS': '*', 'Federated': GITHUB}, {'AWS': '*'}),           # the GitHub tokens are not {"AWS": ...}
    ({'AWS': '*'}, {'AWS': OTHER_ROOT}),                         # names one account only
    ({'AWS': '*'}, {'Federated': GITHUB}),
    ({'AWS': '*'}, {'Service': 'ec2.amazonaws.com'}),
])
def test_deny_not_covering_the_federated_callers(allow_p, deny_p):
    assert _iam012(_allow(allow_p, 'sts:AssumeRoleWithWebIdentity'),
                   _deny(deny_p, 'sts:AssumeRoleWithWebIdentity', ORG_NOT)) == ['critical']


def test_aws_star_deny_still_judged_by_its_condition():
    # aws:PrincipalAccount pins no web identity / SAML caller (lot 156): the Deny lets them in
    other = {'StringNotEquals': {'aws:PrincipalAccount': OTHER}}
    assert _iam012(_allow({'AWS': '*'}, 'sts:AssumeRoleWithSAML'),
                   _deny({'AWS': '*'}, 'sts:AssumeRoleWithSAML', other)) == ['critical']
    assert _iam012(_allow({'AWS': '*'}, 'sts:AssumeRole'), _deny({'AWS': '*'}, 'sts:AssumeRole', other)) == ['high']


# --- 3. a Deny without condition --------------------------------------------------------------
def test_unconditional_deny_of_the_federated_actions():
    """Bug (audit 40): ['critical'] (no finding before lot 156)."""
    assert _iam012(_allow('*', 'sts:AssumeRole*'), _deny('*', FEDERATED),
                   _deny('*', 'sts:AssumeRole', ORG_NOT)) == []


@pytest.mark.parametrize('allow_p', ['*', {'AWS': '*'}])
def test_unconditional_deny_closes_assume_role(allow_p):
    extra = {}
    """Bug (audit 40): ['critical']."""
    assert _iam012(_allow(allow_p, 'sts:AssumeRole'), _deny('*', 'sts:AssumeRole', **extra)) == []
    # a Deny on {"AWS": "*"} closes an Allow to {"AWS": "*"} only (review of lot 159)
    assert _iam012(_allow(allow_p, 'sts:AssumeRole'), _deny({'AWS': '*'}, 'sts:AssumeRole', **extra)) == \
        ([] if allow_p == {'AWS': '*'} else ['critical'])
    assert _iam012(_allow(allow_p, 'sts:*'), _deny('*', 'sts:*', **extra)) == []
    # the actions it does not cover stay open
    assert _iam012(_allow(allow_p, 'sts:*'), _deny('*', 'sts:AssumeRole', **extra)) == ['critical']
    assert _iam012(_allow(allow_p, ['sts:AssumeRole', 'sts:AssumeRoleWithSAML']),
                   _deny('*', 'sts:AssumeRoleWithWebIdentity', **extra)) == ['critical']


def test_unconditional_deny_neighbours():
    allow = _allow('*', 'sts:AssumeRoleWithSAML')
    assert _iam012(allow, _deny('*', 'sts:AssumeRoleWithSAML')) == []
    assert _iam012(allow, _deny('*', 'sts:TagSession')) == ['critical']
    no_action = {'Effect': 'Deny', 'Principal': '*'}                # no Action / NotAction: not read
    assert _iam012(allow, no_action) == ['critical']
    not_action = {'Effect': 'Deny', 'Principal': '*', 'NotAction': 'sts:AssumeRole'}
    assert _iam012(allow, not_action) == []
    # Allow "*", Deny {"AWS": "*"}: conservative for the federated actions, as with a condition
    assert _iam012(allow, _deny({'AWS': '*'}, 'sts:AssumeRoleWithSAML')) == ['critical']
    assert _iam012(_allow({'AWS': '*'}, 'sts:AssumeRoleWithSAML'), _deny({'AWS': '*'}, 'sts:AssumeRoleWithSAML')) == []
    # a Deny of one role does not close "*"; a condition kosty cannot read is still not read
    assert _iam012(_allow('*', 'sts:AssumeRole'), _deny({'AWS': f'arn:aws:iam::{OTHER}:role/x'}, 'sts:AssumeRole')) \
        == ['critical']
    assert _iam012(_allow('*', 'sts:AssumeRole'),
                   _deny('*', 'sts:AssumeRole', {'Bool': {'aws:SecureTransport': 'false'}})) == ['critical']
    # an empty, null or malformed Condition is no Deny without condition: not read (lots 144 / 146)
    for condition in ({}, None, []):
        deny = dict(_deny('*', 'sts:AssumeRole'), Condition=condition)
        assert _iam012(_allow('*', 'sts:AssumeRole'), deny) == ['critical']
        assert _iam012(CROSS, deny) == ['high']
        assert _iam012(GH_AUD_ONLY, dict(deny, Action='sts:AssumeRoleWithWebIdentity')) == ['critical']


@pytest.mark.parametrize('deny_p', ['*', {'AWS': '*'}, {'AWS': OTHER}, {'AWS': OTHER_ROOT}, {'AWS': [OTHER_ROOT, 'x']}])
def test_unconditional_deny_of_the_trusted_account(deny_p):
    assert _iam012(CROSS) == ['high']
    assert _iam012(CROSS, _deny(deny_p, 'sts:AssumeRole')) == []
    assert _iam012(CROSS, _deny(deny_p, 'sts:AssumeRoleWithSAML')) == ['high']      # not AssumeRole


def test_unconditional_deny_of_another_principal_leaves_the_account():
    assert _iam012(CROSS, _deny({'AWS': f'arn:aws:iam::{OTHER}:role/x'}, 'sts:AssumeRole')) == ['high']
    assert _iam012(CROSS, _deny({'AWS': 'arn:aws:iam::222233334444:root'}, 'sts:AssumeRole')) == ['high']


@pytest.mark.parametrize('deny_p', ['*', {'Federated': GITHUB}, {'Federated': [GITLAB, GITHUB]}])
def test_unconditional_deny_of_the_provider(deny_p):
    extra = {}
    assert _iam012(GH_AUD_ONLY, _deny(deny_p, 'sts:AssumeRoleWithWebIdentity', **extra)) == []
    assert _iam012(GH_AUD_ONLY, _deny(deny_p, 'sts:*', **extra)) == []
    assert _iam012(GH_AUD_ONLY, _deny(deny_p, 'sts:AssumeRole', **extra)) == ['critical']


def test_unconditional_deny_of_another_provider_or_without_action():
    assert _iam012(GH_AUD_ONLY, _deny({'Federated': GITLAB}, 'sts:AssumeRoleWithWebIdentity')) == ['critical']
    assert _iam012(GH_AUD_ONLY, _deny({'AWS': '*'}, 'sts:AssumeRoleWithWebIdentity')) == ['critical']
    assert _iam012(GH_AUD_ONLY, {'Effect': 'Deny', 'Principal': {'Federated': GITHUB}}) == ['critical']
    assert _iam012(GH_AUD_ONLY, _deny({'Federated': GITHUB}, 'sts:AssumeRoleWithWebIdentity',
                                      {'Bool': {'aws:SecureTransport': 'false'}})) == ['critical']
    # two providers, one denied: the other stays open
    both = dict(GH_AUD_ONLY, Principal={'Federated': [GITHUB, GITLAB]})
    assert _iam012(both, _deny({'Federated': GITHUB}, 'sts:AssumeRoleWithWebIdentity')) == ['critical']
    assert _iam012(both, _deny('*', 'sts:AssumeRoleWithWebIdentity')) == []


# --- review of lot 159 ------------------------------------------------------------------------
def test_worst_provider_of_a_federated_list():
    """Review (LOW): the first open provider of the list was reported: [EKS, GitHub] open was
    HIGH with the EKS text, though the GitHub way in alone is CRITICAL."""
    for providers in ([EKS, GITHUB], [GITHUB, EKS]):
        errors, found = _findings(dict(EKS_OPEN, Principal={'Federated': providers}))
        assert errors == [] and [f[:2] for f in found] == [
            ('critical', 'Web identity role open to every identity of token.actions.githubusercontent.com '
                         '(no condition pins sub / job_workflow_ref / repository / repository_id / '
                         'repository_owner_id / enterprise_id)')]
    # two shared providers: the first; a closed one does not count
    assert 'gitlab.com' in _findings(dict(EKS_OPEN, Principal={'Federated': [GITLAB, GITHUB]}))[1][0][1]
    assert _iam012(dict(EKS_OPEN, Principal={'Federated': [EKS, GITHUB]}),
                   _deny({'Federated': GITHUB}, 'sts:AssumeRoleWithWebIdentity')) == ['high']
    assert _iam012(dict(EKS_OPEN, Principal={'Federated': [EKS, GITHUB]}),
                   _deny('*', 'sts:AssumeRoleWithWebIdentity')) == []


@pytest.mark.parametrize('deny', [
    _deny({'AWS': '*'}, 'sts:AssumeRole'),
    _deny({'AWS': ['*']}, 'sts:AssumeRole'),
    _deny({'AWS': '*'}, 'sts:AssumeRole', ORG_NOT),
    _deny({'AWS': '*'}, 'sts:*', ORG_NOT),
])
def test_aws_star_deny_does_not_pin_an_allow_to_star(deny):
    """Review (LOW, conservative): AWS documents "*" and {"AWS": "*"} as equivalent "for
    anonymous users" only; for an Allow to "*" a Deny on {"AWS": "*"} is judged both ways, the
    worst kept: here not reading it leaves the role open. Was [] since an earlier 3.13.1 fix
    (3.13.0 read no Deny: CRITICAL)."""
    assert _iam012(_allow('*', 'sts:AssumeRole'), deny) == ['critical']
    assert _iam012(_allow({'AWS': '*'}, 'sts:AssumeRole'), deny) == []
    assert _iam012(_allow({'AWS': ['*']}, 'sts:AssumeRole'), deny) == []
    assert _iam012(_allow('*', 'sts:AssumeRole'), dict(deny, Principal='*')) == []


def test_error_in_one_statement_does_not_stop_the_others():
    """Review (nit): an error in a statement ended the role: a later CRITICAL one was lost."""
    with patch.object(iam012, '_open_web_identity', side_effect=RuntimeError('boom')):
        errors, found = _run(GH_AUD_ONLY, WORLD)
    assert len(errors) == 1 and found == [('trust', 'critical')]
    with patch.object(iam012, '_open_web_identity', side_effect=RuntimeError('boom')):
        errors, found = _run(GH_AUD_ONLY, EKS_OPEN, CROSS)
    assert errors and found == [('trust', 'high')]


@pytest.mark.parametrize('extra', [{'condition': ORG_NOT}, {'CONDITION': ORG_NOT}, {'condition': {}},
                                   {'Resource': f'arn:aws:iam::{ACCOUNT_ID}:role/other'},
                                   {'NotResource': f'arn:aws:iam::{ACCOUNT_ID}:role/trust'},
                                   {'resource': '*'}])
def test_deny_with_odd_keys_is_not_read_as_unconditional(extra):
    """Review (nit): a Deny with a "condition" key in another case, or with Resource /
    NotResource (IAM refuses them in a trust policy), was read as a Deny without condition."""
    assert _iam012(_allow('*', 'sts:AssumeRole'), dict(_deny('*', 'sts:AssumeRole'), **extra)) == ['critical']
    assert _iam012(CROSS, dict(_deny('*', 'sts:AssumeRole'), **extra)) == ['high']
    assert _iam012(GH_AUD_ONLY, dict(_deny('*', 'sts:AssumeRoleWithWebIdentity'), **extra)) == ['critical']
    # the same Deny without that key closes them
    assert _iam012(_allow('*', 'sts:AssumeRole'), _deny('*', 'sts:AssumeRole')) == []


# --- review 2 of lot 159: a Deny on {"AWS": "*"} for an Allow to "*", judged both ways --------
IP = {'IpAddress': {'aws:SourceIp': '203.0.113.0/24'}}
TO_OTHER = [{'StringNotEquals': {'aws:PrincipalAccount': OTHER}},
            {'ArnNotEquals': {'aws:PrincipalArn': f'arn:aws:iam::{OTHER}:role/x'}}]


@pytest.mark.parametrize('deny_condition', TO_OTHER)
@pytest.mark.parametrize('deny_p', [{'AWS': '*'}, {'AWS': ['*']}, '*'])
@pytest.mark.parametrize('allow_p', ['*', {'AWS': '*'}])
def test_deny_pinning_another_account_raises_a_source_ip_pin(deny_condition, deny_p, allow_p):
    """Review 2 (MEDIUM): Allow "*" pinned by aws:SourceIp (no finding alone) + Deny {"AWS": "*"}
    unless another account: if the Deny matches the callers, only that account's principals
    (from that IP) get in, without ExternalId: HIGH (cadf4b0 and 0a44d69: HIGH; f2fbed5: [])."""
    allow = _allow(allow_p, 'sts:AssumeRole', IP)
    assert _iam012(allow) == []
    assert _iam012(allow, _deny(deny_p, 'sts:AssumeRole', deny_condition)) == ['high']
    # with an ExternalId the pin is no deputy
    assert _iam012(_allow(allow_p, 'sts:AssumeRole', dict(IP, StringEquals={'sts:ExternalId': 'x1'})),
                   _deny(deny_p, 'sts:AssumeRole', deny_condition)) == []


@pytest.mark.parametrize('deny_p', [{'AWS': '*'}, '*'])
def test_web_identity_deny_pinning_another_account_raises_a_source_ip_pin(deny_p):
    """Review 2: the web identity analogue (aws:PrincipalAccount pins nothing there, lot 156;
    lot 162: aws:PrincipalArn, absent from an unsigned request, names no other account: the
    Deny lets no such caller past, or does not match it and the SourceIp pin remains)."""
    allow = _allow('*', 'sts:AssumeRoleWithWebIdentity', IP)
    assert _iam012(allow) == []
    assert _iam012(allow, _deny(deny_p, 'sts:AssumeRoleWithWebIdentity', TO_OTHER[1])) == []
    assert _iam012(allow, _deny(deny_p, 'sts:AssumeRoleWithWebIdentity', TO_OTHER[0])) == []


def test_both_readings_keep_the_worst():
    # the reading where {"AWS": "*"} does not match "*"'s callers still decides an open role
    org = _deny({'AWS': '*'}, 'sts:AssumeRole', ORG_NOT)
    assert _iam012(_allow('*', 'sts:AssumeRole'), org) == ['critical']
    assert _iam012(_allow('*', 'sts:AssumeRole', IP), org) == []           # pinned either way
    # without condition: the reading where it does not match leaves the SourceIp pin only
    assert _iam012(_allow('*', 'sts:AssumeRole', IP), _deny({'AWS': '*'}, 'sts:AssumeRole')) == []
    assert _iam012(_allow('*', 'sts:AssumeRole', {'StringEquals': {'aws:PrincipalAccount': OTHER}}),
                   _deny({'AWS': '*'}, 'sts:AssumeRole')) == ['high']


@pytest.mark.parametrize('allow_p', ['*', {'AWS': '*'}])
def test_deny_on_one_account_is_read_for_no_reading(allow_p):
    # a Deny naming one account covers neither "*" nor {"AWS": "*"}'s callers, in either
    # reading: its pin to that account does not raise a SourceIp-pinned Allow
    deny = _deny({'AWS': OTHER_ROOT}, 'sts:AssumeRole', TO_OTHER[0])
    assert _iam012(_allow(allow_p, 'sts:AssumeRole', IP), deny) == []
    assert _iam012(_allow(allow_p, 'sts:AssumeRole'), deny) == ['critical']
