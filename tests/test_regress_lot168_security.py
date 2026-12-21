"""Regression tests of lot 168 (audit 43, security): iam-018 and permissions boundaries.

1. A permissions boundary was intersected with the identity policies action by action, not
   resource by resource: a grant on oneself only (iam:PutRolePolicy on the role's own ARN,
   iam:CreatePolicyVersion on a policy attached to it, iam:PutUserPolicy on
   user/${aws:username}) passed whenever the boundary allowed the same action on OTHER
   resources (role/team-*, policy/team-*, user/x*, the boundary policy itself), though the
   request on oneself is outside the boundary (lot 166 regression for roles and policies).
   "The effective permissions for an entity are the permissions granted by both the
   identity-based policies and its permissions boundary" (IAM User Guide, "Permissions
   boundaries for IAM entities"): both must allow the action on the same resource.
2. Writing an admin policy onto oneself (Put/AttachRolePolicy, Put/AttachUserPolicy on
   oneself, Create/SetDefaultPolicyVersion on an attached policy) under a boundary was a
   CRITICAL path even when the boundary caps the result to what the principal has already:
   "A permissions boundary does not provide permissions on its own". It is a path now only
   when the boundary admits more (another path, administrator access, lifting itself).
3. Put*PermissionsBoundary allowed only with a positive iam:PermissionsBoundary condition (the
   delegated-admin guardrail: user Zhang's DelegatedUserBoundary in the IAM User Guide) sets
   only the named policies: "Can replace its own permissions boundary" was reported whatever
   they hold. It is a path now when a named policy admits what the current boundary blocks;
   a named policy kosty cannot read is not reported.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
from unittest.mock import patch

import pytest

from tests.aws_stubs import ACCOUNT_ID
from tests.test_regress_lot20_security_high import _doc, _managed
from tests.test_regress_lot166_security import (ADMIN_STMT, OWN, POLICY, _allow, _app, _attached, _bounded, _deny,
                                                _iam018, _risks, _versions)

POLICY_TEAM = f'arn:aws:iam::{ACCOUNT_ID}:policy/team-*'
ROLE_TEAM = f'arn:aws:iam::{ACCOUNT_ID}:role/team-*'
# a boundary statement admitting a path the principals below lack: PassRole + Lambda
MORE = _allow(['iam:PassRole', 'lambda:*'], '*')
UARN = f'arn:aws:iam::{ACCOUNT_ID}:user/alice'
SELF_USER = 'arn:aws:iam::*:user/${aws:username}'


def _user(*statements, boundary=None, name='alice', attached=()):
    user = {'UserName': name, 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:user/{name}', 'Path': '/', 'GroupList': [],
            'AttachedManagedPolicies': [{'PolicyName': p['PolicyName'], 'PolicyArn': p['Arn']} for p in attached],
            'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': _doc(*statements)}]}
    if boundary:
        user['PermissionsBoundary'] = {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': boundary}
    return user


# --- 1. the boundary meets the identity on the same resource -----------------------------------
def test_boundary_on_other_resources_does_not_let_a_grant_on_oneself_through():
    """Bug (audit 43): CRITICAL "Can write an admin version of a policy attached to itself" and
    "Can write an admin inline policy on itself" (f77b6df, before lot 166: none)."""
    mine = _managed('ops-perms', _allow(['s3:*', 'lambda:*', 'iam:PassRole'], '*'))
    b = _managed('b-team', _allow(['s3:*', 'lambda:*'], '*'),
                 _allow(['iam:CreatePolicyVersion', 'iam:PutRolePolicy'], [POLICY_TEAM, ROLE_TEAM]))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', mine['Arn']), _allow('iam:PutRolePolicy', OWN),
                          boundary=b['Arn']), mine)
    assert _iam018([role], policies=[mine, b]) == []


@pytest.mark.parametrize('boundary_resource,reported', [
    (OWN, True),                                     # the same own ARN
    ('*', True),                                     # every resource: oneself included
    ('arn:aws:iam::*:role/a*', True),                # a pattern covering it
    (ROLE_TEAM, False),                              # other roles only
    (f'arn:aws:iam::{ACCOUNT_ID}:role/application', False),
])
def test_put_role_policy_on_oneself_needs_the_boundary_on_its_own_arn(boundary_resource, reported):
    """The boundary admits PassRole + Lambda too, so a write onto itself gains (fix 2):
    only where the boundary meets the identity grant matters here."""
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], MORE, _allow('iam:PutRolePolicy', boundary_resource))
    assert _iam018([role], policies=[b]) == ([('app', 'PutRolePolicy')] if reported else [])


@pytest.mark.parametrize('boundary_resource,reported', [
    (POLICY, True), ('*', True), (f'arn:aws:iam::{ACCOUNT_ID}:policy/app-*', True),
    ('arn:aws:iam::*:policy/*', True), (POLICY_TEAM, False),
    (f'arn:aws:iam::{ACCOUNT_ID}:policy/b-own', False),   # its boundary policy, not the attached one
])
def test_create_policy_version_on_an_attached_policy_needs_the_boundary_on_that_policy(boundary_resource, reported):
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role, b = _bounded([_allow('iam:CreatePolicyVersion', POLICY)], MORE,
                       _allow('iam:CreatePolicyVersion', boundary_resource))
    role = _attached(role, mine)
    assert _iam018([role], policies=[mine, b]) == ([('app', 'CreatePolicyVersion')] if reported else [])


def test_identity_on_the_attached_policy_boundary_on_the_boundary_policy_are_disjoint():
    """Bug (audit 43): "Can rewrite its own permissions boundary" — the identity allows
    CreatePolicyVersion on its attached policy only, the boundary on itself only."""
    mine = _managed('app-perms', _allow(['iam:PassRole', 'lambda:*'], '*'))
    b_arn = f'arn:aws:iam::{ACCOUNT_ID}:policy/b-own'
    role, b = _bounded([_allow('iam:CreatePolicyVersion', POLICY)], _allow(['iam:CreatePolicyVersion', 's3:*'], b_arn))
    assert _iam018([_attached(role, mine)], policies=[mine, b]) == []
    # the other way round: identity on the boundary policy, boundary on the attached one
    role, b = _bounded([_allow('iam:CreatePolicyVersion', b_arn)], _allow('iam:CreatePolicyVersion', POLICY),
                       _allow('s3:*', '*'))
    assert _iam018([_attached(role, mine)], policies=[mine, b]) == []
    # both on the boundary policy: rewriting it lifts the boundary (lot 166, kept)
    role, b = _bounded([_allow('iam:CreatePolicyVersion', b_arn)], _allow(['iam:CreatePolicyVersion', 's3:*'], b_arn))
    assert _risks([_attached(role, mine)], [mine, b]) == [
        ('app', 'CreatePolicyVersion', 'Can rewrite its own permissions boundary')]


@pytest.mark.parametrize('boundary_resource,reported', [
    (SELF_USER, True), (UARN, True), ('*', True), ('arn:aws:iam::*:user/a*', True),
    ('arn:aws:iam::*:user/${aws:username}*', True),     # its name put for the variable: covers it
    ('arn:aws:iam::*:user/*${aws:username}', True),
    ('arn:aws:iam::*:user/x*', False), ('arn:aws:iam::*:user/dev/${aws:username}', False),
    ('arn:aws:iam::*:user/${aws:userid}*', False),     # the unique id, never a name
])
def test_put_user_policy_on_oneself_needs_the_boundary_on_its_own_user(boundary_resource, reported):
    """The user analog (before lot 166 already): PutUserPolicy on user/${aws:username}, the
    boundary allowing it on user/x* only, was reported."""
    b = _managed('b-user', MORE, _allow('iam:PutUserPolicy', boundary_resource))
    user = _user(_allow('iam:PutUserPolicy', SELF_USER), boundary=b['Arn'])
    assert _iam018(users=[user], policies=[b]) == ([('alice', 'PutUserPolicy')] if reported else [])


def test_broad_grants_on_both_sides_still_meet_on_other_resources():
    """Not over-corrected: identity on every role, boundary on role/team-*: the team roles."""
    role, b = _bounded([_allow('iam:PutRolePolicy', '*')], _allow('iam:PutRolePolicy', ROLE_TEAM))
    assert _risks([role], [b]) == [('app', 'PutRolePolicy', 'Can create inline admin on assumable role')]
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*'], '*')], _allow(['iam:PassRole', 'lambda:*'], '*'))
    assert _iam018([role], policies=[b]) == [('app', 'PassRole+Lambda'), ('app', 'PassRole+LambdaUpdate')]


def test_a_deny_in_the_boundary_on_its_own_scope_still_closes_it():
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], MORE, _allow('iam:PutRolePolicy', '*'),
                       _deny('iam:PutRolePolicy', OWN))
    assert _iam018([role], policies=[b]) == []
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role, b = _bounded([_allow('iam:CreatePolicyVersion', POLICY)], MORE, _allow('iam:CreatePolicyVersion', '*'),
                       _deny('iam:CreatePolicyVersion', POLICY))
    assert _iam018([_attached(role, mine)], policies=[mine, b]) == []


def test_a_broad_grant_reaches_an_attached_policy_under_a_deny_everywhere_else():
    """A pattern covering an attached policy (`*`) reaches it like its ARN written out: under a
    Deny on everything but that policy, CreatePolicyVersion on it remains (was: none)."""
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    for resource in ('*', 'arn:aws:iam::*:policy/*', f'arn:aws:iam::{ACCOUNT_ID}:policy/app-*'):
        role = _attached(_app(_allow('iam:CreatePolicyVersion', resource),
                              {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': POLICY}), mine)
        assert _risks([role], [mine]) == [
            ('app', 'CreatePolicyVersion', 'Can write an admin version of a policy attached to itself')]
    # an Allow ... NotResource leaving the policy in reaches it too; one excepting it does not
    for excepted, reported in ((f'arn:aws:iam::{ACCOUNT_ID}:policy/other', True), (POLICY, False),
                               ('arn:aws:iam::*:policy/app-*', False),
                               ('arn:aws:IAM::*:policy/*', False)):   # the service read as `iam`, as elsewhere
        role = _attached(_app({'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion', 'NotResource': excepted},
                              {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': POLICY}), mine)
        assert _iam018([role], policies=[mine]) == ([('app', 'CreatePolicyVersion')] if reported else [])


# --- 2. a write onto oneself capped by the boundary --------------------------------------------
def test_write_onto_oneself_capped_by_the_boundary_is_no_path():
    """Bug (audit 43): CRITICAL "Can write an admin inline policy on itself": identity
    PutRolePolicy on every role, boundary allowing it on the role's own ARN only."""
    role, b = _bounded([_allow('iam:PutRolePolicy', '*')], _allow('iam:PutRolePolicy', OWN))
    assert _iam018([role], policies=[b]) == []
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    b = _managed('b-own', _allow(['iam:CreatePolicyVersion', 's3:GetObject'], POLICY))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', POLICY), boundary=b['Arn']), mine)
    assert _iam018([role], policies=[mine, b]) == []
    # everything the boundary admits the principal has already
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*'], '*'), _allow(['iam:PutRolePolicy', 'iam:AttachRolePolicy'], OWN)],
                       MORE, _allow(['iam:PutRolePolicy', 'iam:AttachRolePolicy'], OWN))
    assert _iam018([role], policies=[b]) == [('app', 'PassRole+Lambda'), ('app', 'PassRole+LambdaUpdate')]


def test_write_onto_oneself_is_a_path_when_the_boundary_admits_more():
    """Not over-corrected: the boundary admits a path it lacks (PassRole + Lambda), lifting
    itself, or everything (administrator)."""
    role, b = _bounded([_allow('iam:PutRolePolicy', '*')], MORE, _allow('iam:PutRolePolicy', OWN))
    assert _risks([role], [b]) == [('app', 'PutRolePolicy', 'Can write an admin inline policy on itself')]
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], _allow('iam:PutRolePolicy', OWN),
                       _allow('iam:DeleteRolePermissionsBoundary', OWN))
    assert _iam018([role], policies=[b]) == [('app', 'PutRolePolicy')]   # then removes the boundary
    b_arn = f'arn:aws:iam::{ACCOUNT_ID}:policy/b-own'
    role, b = _bounded([_allow('iam:AttachRolePolicy', OWN)], _allow('iam:AttachRolePolicy', OWN),
                       _allow('iam:CreatePolicyVersion', b_arn))
    assert _iam018([role], policies=[b]) == [('app', 'AttachRolePolicy')]   # then rewrites the boundary
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role, b = _bounded([_allow('iam:CreatePolicyVersion', POLICY)], ADMIN_STMT)
    assert _risks([_attached(role, mine)], [mine, b]) == [
        ('app', 'CreatePolicyVersion', 'Can write an admin version of a policy attached to itself')]
    role, b = _bounded([_allow('iam:SetDefaultPolicyVersion', POLICY)], MORE, _allow('iam:SetDefaultPolicyVersion', '*'))
    assert _iam018([_attached(role, _versions(mine, 2))], policies=[_versions(mine, 2), b]) == [
        ('app', 'SetDefaultPolicyVersion')]


def test_user_write_onto_oneself_under_a_boundary():
    b = _managed('b-user', _allow(['iam:PutUserPolicy', 'iam:AttachUserPolicy'], SELF_USER))
    user = _user(_allow(['iam:PutUserPolicy', 'iam:AttachUserPolicy'], SELF_USER), boundary=b['Arn'])
    assert _iam018(users=[user], policies=[b]) == []
    b = _managed('b-user', MORE, _allow(['iam:PutUserPolicy', 'iam:AttachUserPolicy'], SELF_USER))
    assert _risks([], [b], users=[_user(_allow(['iam:PutUserPolicy', 'iam:AttachUserPolicy'], SELF_USER),
                                        boundary=b['Arn'])]) == [
        ('alice', 'AttachUserPolicy', 'Can attach AdministratorAccess to self'),
        ('alice', 'PutUserPolicy', 'Can create inline admin policy on self')]
    # no boundary: unchanged
    assert _iam018(users=[_user(_allow('iam:PutUserPolicy', SELF_USER))]) == [('alice', 'PutUserPolicy')]


def test_an_identity_deny_survives_an_attach_not_a_rewrite():
    """Attaching a policy cannot remove a Deny of the identity policies; PutRolePolicy may
    overwrite the inline policy holding it (kosty does not track which policy holds it)."""
    deny = _deny('lambda:*', '*')
    role, b = _bounded([_allow('iam:AttachRolePolicy', OWN), deny], MORE, _allow('iam:AttachRolePolicy', OWN))
    assert _iam018([role], policies=[b]) == []
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN), deny], MORE, _allow('iam:PutRolePolicy', OWN))
    assert _iam018([role], policies=[b]) == [('app', 'PutRolePolicy')]


def test_write_onto_oneself_without_a_boundary_is_unchanged():
    assert _iam018([_app(_allow(['iam:PutRolePolicy', 'iam:AttachRolePolicy'], OWN))]) == [
        ('app', 'AttachRolePolicy'), ('app', 'PutRolePolicy')]
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    assert _iam018([_attached(_app(_allow('iam:CreatePolicyVersion', POLICY)), mine)], policies=[mine]) == [
        ('app', 'CreatePolicyVersion')]


def test_a_write_onto_oneself_then_lifting_the_boundary_is_a_path():
    """Once administrator by its identity policies, a principal whose boundary lets it remove
    the boundary (or replace it, rewrite it) has everything: a path even when it may already
    remove it now (then the lift is the same step as before)."""
    role, b = _bounded([_allow(['iam:PutRolePolicy', 'iam:DeleteRolePermissionsBoundary'], '*')],
                       _allow(['iam:PutRolePolicy', 'iam:DeleteRolePermissionsBoundary'], OWN))
    assert _risks([role], [b]) == [('app', 'PutRolePolicy', 'Can write an admin inline policy on itself')]
    # identity allowing only the write: the boundary admits the lift after it
    b = _managed('b-user', _allow(['iam:PutUserPolicy', 'iam:PutUserPermissionsBoundary'], SELF_USER))
    user = _user(_allow('iam:PutUserPolicy', SELF_USER), boundary=b['Arn'])
    assert _iam018(users=[user], policies=[b]) == [('alice', 'PutUserPolicy')]


# --- 3. Put*PermissionsBoundary limited to named policies ----------------------------------------
XCB = f'arn:aws:iam::{ACCOUNT_ID}:policy/XCompanyBoundaries'
DUB = f'arn:aws:iam::{ACCOUNT_ID}:policy/DelegatedUserBoundary'
GONE = f'arn:aws:iam::{ACCOUNT_ID}:policy/Gone'


def _zhang_boundary(operator='StringEquals', values=XCB):
    """DelegatedUserBoundary of the IAM User Guide ("Permissions boundaries for IAM entities")."""
    return _managed('DelegatedUserBoundary',
                    {'Sid': 'CreateOrChangeOnlyWithBoundary', 'Effect': 'Allow',
                     'Action': ['iam:AttachUserPolicy', 'iam:CreateUser', 'iam:DeleteUserPolicy', 'iam:DetachUserPolicy',
                                'iam:PutUserPermissionsBoundary', 'iam:PutUserPolicy'],
                     'Resource': '*', 'Condition': {operator: {'iam:PermissionsBoundary': values}}},
                    {'Sid': 'CloudWatchAndOtherIAMTasks', 'Effect': 'Allow',
                     'Action': ['cloudwatch:*', 'iam:CreateAccessKey', 'iam:GetUser', 'iam:ListUsers'],
                     'NotResource': f'arn:aws:iam::{ACCOUNT_ID}:user/Maria'},
                    {'Sid': 'NoBoundaryPolicyEdit', 'Effect': 'Deny',
                     'Action': ['iam:CreatePolicyVersion', 'iam:DeletePolicy', 'iam:DeletePolicyVersion',
                                'iam:SetDefaultPolicyVersion'], 'Resource': [XCB, DUB]},
                    {'Sid': 'NoBoundaryUserDelete', 'Effect': 'Deny', 'Action': 'iam:DeleteUserPermissionsBoundary',
                     'Resource': '*'})


def _zhang(boundary):
    return _user(_allow('iam:*', '*'), _allow('cloudwatch:GetDashboard', '*'), boundary=boundary['Arn'], name='Zhang')


def _boundary_findings(users=(), roles=(), policies=()):
    return [(r, n) for r, n in _iam018(roles, users=users, policies=policies) if 'PermissionsBoundary' in n]


def test_aws_delegated_admin_example_sets_only_the_named_boundary():
    """Bug (audit 43): CRITICAL "Can replace its own permissions boundary" for Zhang, who may
    set only XCompanyBoundaries (not in the snapshot here: not read, not reported)."""
    b = _zhang_boundary()
    found = _iam018(users=[_zhang(b)], policies=[b])
    assert ('Zhang', 'PutUserPermissionsBoundary') not in found
    # pre-existing, kept: a conditional Allow counts for the other actions (lot 168 notes)
    assert ('Zhang', 'AttachUserPolicy') in found and ('Zhang', 'PutUserPolicy') in found


@pytest.mark.parametrize('named,reported', [
    ([ADMIN_STMT], True),                                       # the named policy admits everything
    ([_allow(['iam:PassRole', 'lambda:*', 'cloudwatch:*'], '*')], True),   # a path the current one blocks
    ([_allow(['cloudwatch:*'], '*')], False),                     # nothing more
])
def test_named_boundary_is_a_path_when_it_admits_what_the_current_one_blocks(named, reported):
    b, x = _zhang_boundary(), _managed('XCompanyBoundaries', *named)
    user = _user(_allow(['iam:PassRole', 'iam:PutUserPermissionsBoundary', 'lambda:*', 'cloudwatch:*'], '*'),
                 boundary=b['Arn'], name='Zhang')
    assert _boundary_findings(users=[user], policies=[b, x]) == ([('Zhang', 'PutUserPermissionsBoundary')]
                                                                 if reported else [])


@pytest.mark.parametrize('operator,values,reported', [
    # guards naming a policy kosty cannot read (not in the snapshot): not reported
    ('StringEquals', GONE, False), ('StringEqualsIfExists', GONE, False), ('ArnEquals', [GONE], False),
    ('ArnLike', GONE, False), ('ArnLikeIfExists', GONE, False), ('StringLike', [GONE], False),
    ('StringEquals', DUB, False),                                # its current boundary: nothing new
    ('StringEquals', XCB, True),                                 # XCompanyBoundaries allows everything here
    ('StringLike', [XCB, GONE], True),
    # not read as a guard (counted as an unconditional Allow, as before): reported
    ('StringLike', 'arn:aws:iam::*:policy/XCompany*', True), ('StringNotEquals', GONE, True),
    ('ForAnyValue:StringEquals', GONE, True), ('StringEqualsIgnoreCase', GONE, True),
])
def test_guard_operators(operator, values, reported):
    b, x = _zhang_boundary(operator, values), _managed('XCompanyBoundaries', ADMIN_STMT)
    assert _boundary_findings(users=[_zhang(b)], policies=[b, x]) == ([('Zhang', 'PutUserPermissionsBoundary')]
                                                                      if reported else [])


def test_another_condition_key_is_no_guard():
    """Only iam:PermissionsBoundary names the boundaries: an MFA condition (literal value) on
    the Put counts as before (a conditional Allow counts)."""
    x = _managed('XCompanyBoundaries', ADMIN_STMT)
    b = _managed('DelegatedUserBoundary', _allow('cloudwatch:*', '*'),
                 {'Effect': 'Allow', 'Action': 'iam:PutUserPermissionsBoundary', 'Resource': '*',
                  'Condition': {'StringEquals': {'aws:RequestedRegion': 'eu-west-1'}}})
    assert _boundary_findings(users=[_zhang(b)], policies=[b, x]) == [('Zhang', 'PutUserPermissionsBoundary')]


def test_two_operators_on_the_key_allow_only_the_names_they_share():
    stmt = {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': OWN,
            'Condition': {'StringEquals': {'iam:PermissionsBoundary': [XCB, DUB]},
                          'ArnEquals': {'iam:PermissionsBoundary': DUB}}}
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), stmt)
    x = _managed('XCompanyBoundaries', ADMIN_STMT)
    assert _boundary_findings(roles=[role], policies=[b, x, _managed('DelegatedUserBoundary', ADMIN_STMT)]) == [
        ('app', 'PutRolePermissionsBoundary')]
    stmt['Condition']['ArnEquals']['iam:PermissionsBoundary'] = f'arn:aws:iam::{ACCOUNT_ID}:policy/b-own'
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), stmt)
    assert _boundary_findings(roles=[role], policies=[b, x]) == []   # nothing shared


def test_guard_in_the_identity_policy_and_an_aws_managed_named_policy():
    """The guard may sit in the identity policy; a named AWS-managed AdministratorAccess is
    known without a call (any other AWS-managed one is read like the boundary)."""
    admin = 'arn:aws:iam::aws:policy/AdministratorAccess'
    guarded = {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': OWN,
               'Condition': {'StringEquals': {'iam:PermissionsBoundary': admin}}}
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*'], '*'), guarded], _allow('s3:*', '*'),
                       _allow('iam:PutRolePermissionsBoundary', '*'))
    assert _boundary_findings(roles=[role], policies=[b]) == [('app', 'PutRolePermissionsBoundary')]
    guarded['Condition']['StringEquals']['iam:PermissionsBoundary'] = 'arn:aws:iam::aws:policy/ReadOnlyAccess'
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*'], '*'), guarded], _allow('s3:*', '*'),
                       _allow('iam:PutRolePermissionsBoundary', '*'))
    from kosty.providers.aws.services.iam import _authz
    with patch.object(_authz, 'aws_managed_document',
                      return_value={'Version': '2012-10-17', 'Statement': [_allow(['s3:Get*', 'iam:Get*'], '*')]}):
        assert _boundary_findings(roles=[role], policies=[b]) == []
    # an unguarded grant on both sides: any boundary, as before
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*', 'iam:PutRolePermissionsBoundary'], '*')],
                       _allow('s3:*', '*'), _allow('iam:PutRolePermissionsBoundary', OWN))
    assert _boundary_findings(roles=[role], policies=[b]) == [('app', 'PutRolePermissionsBoundary')]


def test_guarded_grant_on_another_principal_only_is_no_path_and_a_delete_is_not_guarded():
    x = _managed('XCompanyBoundaries', ADMIN_STMT)
    stmt = {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': ROLE_TEAM,
            'Condition': {'StringEquals': {'iam:PermissionsBoundary': XCB}}}
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), stmt)
    assert _boundary_findings(roles=[role], policies=[b, x]) == []
    # the guard reads only on Put*PermissionsBoundary: a guarded delete counts (a conditional Allow)
    stmt = dict(stmt, Action='iam:DeleteRolePermissionsBoundary', Resource=OWN)
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), stmt)
    assert _boundary_findings(roles=[role], policies=[b, x]) == [('app', 'DeleteRolePermissionsBoundary')]


def test_a_guarded_statement_still_counts_for_administrator_access():
    """The guard marks the grant only for Put*PermissionsBoundary: a guarded Allow * (or
    NotResource form) is still read as the base of full administrator access."""
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract, grants_everything
    guard = {'StringEquals': {'iam:PermissionsBoundary': XCB}}
    for stmts in ([{'Effect': 'Allow', 'Action': '*', 'Resource': '*', 'Condition': guard}],
                  [{'Effect': 'Allow', 'Action': '*', 'NotResource': 'arn:aws:s3:::*', 'Condition': guard}],
                  # every resource but IAM's (guarded), IAM from another statement
                  [{'Effect': 'Allow', 'Action': '*', 'NotResource': 'arn:aws:iam::*:*', 'Condition': guard},
                   _allow('iam:*', '*')]):
        perms = _Permissions()
        perms.account, perms.role_arn = ACCOUNT_ID, OWN
        _extract({'Version': '2012-10-17', 'Statement': stmts}, perms)
        assert grants_everything(perms)
        assert perms.allows('iam:AttachRolePolicy')
        assert perms.allows('iam:PutRolePermissionsBoundary') == (len(stmts) == 2)   # (iam:* unguarded)


def test_guards_on_both_sides_must_name_the_same_policy():
    """The identity may set only X, the boundary only Y: no request passes both."""
    y = f'arn:aws:iam::{ACCOUNT_ID}:policy/YBoundaries'
    def put(name):
        return {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': OWN,
                'Condition': {'StringEquals': {'iam:PermissionsBoundary': name}}}
    policies = [_managed('XCompanyBoundaries', ADMIN_STMT), _managed('YBoundaries', ADMIN_STMT)]
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*'], '*'), put(XCB)], _allow('s3:*', '*'), put(y))
    assert _boundary_findings(roles=[role], policies=[b, *policies]) == []
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*'], '*'), put(y)], _allow('s3:*', '*'), put(y))
    assert _boundary_findings(roles=[role], policies=[b, *policies]) == [('app', 'PutRolePermissionsBoundary')]


def test_guarded_not_action_grant_on_oneself_through_not_resource():
    """An Allow NotAction ... NotResource leaving the role in reaches it with its guard."""
    identity = [_allow(['iam:PassRole', 'lambda:*', 'iam:PutRolePermissionsBoundary'], '*')]
    stmt = {'Effect': 'Allow', 'NotAction': ['lambda:*', 'iam:PassRole'], 'NotResource': 'arn:aws:iam::*:group/*',
            'Condition': {'StringEquals': {'iam:PermissionsBoundary': GONE}}}
    role, b = _bounded(identity, _allow('s3:*', '*'), stmt)
    assert _boundary_findings(roles=[role], policies=[b]) == []
    stmt['Condition']['StringEquals']['iam:PermissionsBoundary'] = XCB
    role, b = _bounded(identity, _allow('s3:*', '*'), stmt)
    assert _boundary_findings(roles=[role], policies=[b, _managed('XCompanyBoundaries', ADMIN_STMT)]) == [
        ('app', 'PutRolePermissionsBoundary')]


def test_write_onto_oneself_then_a_named_boundary():
    """After the write, a guarded Put to a named policy is a lift only when that policy admits more."""
    def put(name):
        return {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': OWN,
                'Condition': {'StringEquals': {'iam:PermissionsBoundary': name}}}
    for named, reported in ((ADMIN_STMT, True), (_allow('s3:*', '*'), False)):
        role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], _allow('iam:PutRolePolicy', OWN), put(XCB))
        found = _iam018([role], policies=[b, _managed('XCompanyBoundaries', named)])
        assert found == ([('app', 'PutRolePolicy')] if reported else [])


def test_write_onto_oneself_gains_the_broad_form_of_the_same_path():
    """Identity PutRolePolicy on its own ARN, boundary on every role: once administrator it may
    write admin policies on the other roles too."""
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], _allow('iam:PutRolePolicy', '*'))
    assert _risks([role], [b]) == [('app', 'PutRolePolicy', 'Can write an admin inline policy on itself')]


def test_the_admin_identity_passes_roles_to_any_service():
    """Its PassRole limited by iam:PassedToService to EC2 no longer holds once it is administrator."""
    passrole = {'Effect': 'Allow', 'Action': 'iam:PassRole', 'Resource': '*',
                'Condition': {'StringEquals': {'iam:PassedToService': 'ec2.amazonaws.com'}}}
    lam = _allow(['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'], '*')   # PassRole+Lambda only
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN), passrole], _allow('iam:PutRolePolicy', OWN), lam)
    assert _iam018([role], policies=[b]) == [('app', 'PutRolePolicy')]


def test_administrator_access_attached_reaches_an_attached_policy():
    """AWS-managed AdministratorAccess (read without a call) covers the attached policies too:
    under a Deny on everything but one of them, CreatePolicyVersion on it remains."""
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app({'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': POLICY}), mine)
    role['AttachedManagedPolicies'].append({'PolicyName': 'AdministratorAccess',
                                            'PolicyArn': 'arn:aws:iam::aws:policy/AdministratorAccess'})
    assert ('app', 'CreatePolicyVersion') in _iam018([role], policies=[mine])


# --- review: a policy of one's own that another principal holds too -----------------------------
def _role_holding(name, *policies, boundary=None):
    role = _app(_allow('s3:GetObject', '*'), name=name, boundary=boundary)
    return _attached(role, *policies)


def test_a_policy_attached_to_another_principal_too_is_no_write_onto_oneself_only():
    """Review: app may write a version of `shared`, attached to it and to the unbounded role r it
    may assume: r becomes administrator (3.13.0 / before this lot: CRITICAL; this lot: none)."""
    shared = _managed('shared', _allow('s3:GetObject', '*'))
    r = _role_holding('r', shared)
    role, b = _bounded([_allow('iam:CreatePolicyVersion', shared['Arn']), _allow('sts:AssumeRole', r['Arn'])],
                       _allow('iam:CreatePolicyVersion', shared['Arn']), _allow('sts:AssumeRole', r['Arn']))
    role = _attached(role, shared)
    assert _risks([role, r], [shared, b]) == [
        ('app', 'CreatePolicyVersion', 'Can write an admin version of a policy attached to itself')]
    # attached to app only: the write is capped by app's boundary, no path
    assert _iam018([role], policies=[shared, b]) == []
    # AttachmentCount says another principal holds it (not in this listing): shared
    assert _iam018([role], policies=[dict(shared, AttachmentCount=2), b]) == [('app', 'CreatePolicyVersion')]


def test_a_policy_attached_through_a_group_applies_to_every_member():
    shared = _managed('team', _allow('s3:GetObject', '*'))
    group = {'GroupName': 'devs', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:group/devs', 'Path': '/', 'GroupPolicyList': [],
             'AttachedManagedPolicies': [{'PolicyName': 'team', 'PolicyArn': shared['Arn']}]}
    b = _managed('b-user', _allow('iam:CreatePolicyVersion', shared['Arn']))
    user = _user(_allow('iam:CreatePolicyVersion', shared['Arn']), boundary=b['Arn'])
    user['GroupList'] = ['devs']
    assert _iam018(users=[user], groups=[group], policies=[shared, b]) == [('alice', 'CreatePolicyVersion')]
    # attached to the user directly and to nobody else: capped
    user = _user(_allow('iam:CreatePolicyVersion', shared['Arn']), boundary=b['Arn'], attached=[shared])
    assert _iam018(users=[user], policies=[shared, b]) == []


def test_a_boundary_policy_another_principal_holds_too():
    """Rewriting one's boundary policy also rewrites it for the other principals holding it
    (attached as a permission policy, or their boundary): a path even when lifting one's own
    boundary gains nothing."""
    b_arn = f'arn:aws:iam::{ACCOUNT_ID}:policy/b-own'
    role, b = _bounded([_allow(['s3:*', 'iam:CreatePolicyVersion'], b_arn), _allow('s3:*', '*')],
                       _allow('s3:*', '*'), _allow('iam:CreatePolicyVersion', b_arn))
    assert _iam018([role], policies=[b]) == []                       # its own only: no gain
    other = _role_holding('r', b)
    assert [f for f in _risks([role, other], [b]) if f[0] == 'app'] == [
        ('app', 'CreatePolicyVersion', 'Can rewrite its own permissions boundary')]
    bounded_other = _app(_allow('s3:GetObject', '*'), name='r', boundary=b_arn)
    assert ('app', 'CreatePolicyVersion') in _iam018([role, bounded_other], policies=[b])
    assert _iam018([role], policies=[dict(b, PermissionsBoundaryUsageCount=2)]) == [('app', 'CreatePolicyVersion')]


def test_holders_unknown_count_every_own_policy_as_shared():
    """A snapshot that does not list its principals cannot tell: no write is judged onto oneself only."""
    from kosty.providers.aws.services.iam._permissions import _shared_policies

    class Bare:
        policies = {}

    detail = {'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/app'}
    assert _shared_policies(Bare(), detail, {POLICY: False}, {'arn:b': False}) == {POLICY, 'arn:b'}


def test_after_a_write_onto_oneself_a_shared_policy_it_may_then_rewrite_is_a_gain():
    shared = _managed('shared', _allow('s3:GetObject', '*'))
    r = _role_holding('r', shared)
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], _allow('iam:PutRolePolicy', OWN),
                       _allow('iam:CreatePolicyVersion', shared['Arn']))
    role = _attached(role, shared)
    assert [f for f in _iam018([role, r], policies=[shared, b]) if f[0] == 'app'] == [('app', 'PutRolePolicy')]
    assert _iam018([role], policies=[shared, b]) == []   # attached to app only: still capped


def test_a_policy_also_attached_to_a_group_one_is_not_in_and_set_default_version():
    shared = _versions(_managed('team', _allow('s3:GetObject', '*')), 2)
    others = {'GroupName': 'ops', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:group/ops', 'Path': '/', 'GroupPolicyList': [],
              'AttachedManagedPolicies': [{'PolicyName': 'team', 'PolicyArn': shared['Arn']}]}
    b = _managed('b-user', _allow('iam:SetDefaultPolicyVersion', shared['Arn']))
    user = _user(_allow('iam:SetDefaultPolicyVersion', shared['Arn']), boundary=b['Arn'], attached=[shared])
    assert _iam018(users=[user], policies=[shared, b]) == []
    assert _iam018(users=[user], groups=[others], policies=[shared, b]) == [('alice', 'SetDefaultPolicyVersion')]
