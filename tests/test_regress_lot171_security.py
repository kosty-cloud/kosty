"""Regression tests of lot 171 (audit 44, security): iam-018 and permissions boundaries.

1. Put*PermissionsBoundary allowed only with an iam:PermissionsBoundary condition naming some
   policies (lot 168) was judged on the named policy's CURRENT document. A principal that may
   also rewrite that policy (iam:CreatePolicyVersion on it, or SetDefaultPolicyVersion when
   another version admits more), or create it when it does not exist (iam:CreatePolicy on its
   ARN), makes it an administrator policy and sets it: the AWS delegated-admin example adds
   the NoBoundaryPolicyEdit Deny for exactly this (IAM User Guide, "Permissions boundaries for
   IAM entities"). An earlier 3.13.1 fix reported every such Put (any policy), lot 168 dropped
   them; v3.13.0 had no boundary pattern at all.
2. Lifting or replacing the boundary was judged without the grants on the boundary policy,
   even when that policy is shared (another principal's boundary or identity policy): a write
   on a shared policy is a path (lot 168), so a lift that unlocks it is a gain.
3. The boundary met the identity policies per resource TYPE for other principals' resources:
   identity on user/dev/*, boundary on user/team/* (no user in common) reported CreateAccessKey;
   an AssumeRole into account 999 under a boundary denying 999's roles reported
   AssumeRoleWildcard. A grant is dropped now when the two resource patterns cannot match the
   same ARN (or the other side's Deny removes that account), only then.
4. An AWS-managed boundary whose read failed (AccessDenied on GetPolicy) became an empty
   boundary that allows nothing and hid every path; it is ignored now (as documented), the
   error still recorded.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import copy

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import FILTER, _doc, _managed
from tests.test_regress_lot166_security import ADMIN_STMT, OWN, _allow, _app, _bounded, _deny, _iam018, _risks
from tests.test_regress_lot168_security import SELF_USER, _boundary_findings, _user

Y = f'arn:aws:iam::{ACCOUNT_ID}:policy/TeamBoundary'
POLICIES = f'arn:aws:iam::{ACCOUNT_ID}:policy/*'
S3 = _allow(['s3:*', 'cloudwatch:*'], '*')


def _guarded_put(action='iam:PutUserPermissionsBoundary', resource=SELF_USER, named=Y):
    return {'Effect': 'Allow', 'Action': action, 'Resource': resource,
            'Condition': {'StringEquals': {'iam:PermissionsBoundary': named}}}


def _dev(*boundary, identity=(ADMIN_STMT,), policies=()):
    """User dev (identity iam:* by default) whose boundary DevBoundary holds *boundary*."""
    b = _managed('DevBoundary', *boundary)
    b['PermissionsBoundaryUsageCount'] = 1
    user = _user(*identity, boundary=b['Arn'], name='dev')
    return _boundary_findings(users=[user], policies=[b, *policies])


def _team(*statements, versions=()):
    """Policy TeamBoundary (no holder), *versions*: documents of its other versions."""
    y = _managed('TeamBoundary', *statements)
    y['AttachmentCount'] = 0
    first = y['PolicyVersionList'][0]
    y['PolicyVersionList'] += [dict(first, VersionId=f'v{n}', IsDefaultVersion=False, Document=_doc(*doc))
                               for n, doc in enumerate(versions, 2)]
    return y


PUT = [('dev', 'PutUserPermissionsBoundary')]


# --- 1. a named boundary it may rewrite, re-default or create --------------------------------------
def test_named_boundary_it_may_rewrite_is_a_path():
    """Bug (audit 44, lot 168 regression): [] although dev may write an admin version of
    TeamBoundary, then set it as its boundary (3.13.0: reported)."""
    assert _dev(_guarded_put(), _allow('iam:CreatePolicyVersion', Y), S3, policies=[_team(S3)]) == PUT


@pytest.mark.parametrize('extra,identity,reported', [
    # the AWS example's NoBoundaryPolicyEdit: a Deny on the named policy's versions
    ([_deny(['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'], Y)], (ADMIN_STMT,), False),
    ([_deny('iam:*', POLICIES)], (ADMIN_STMT,), False),
    ([], (ADMIN_STMT, _deny('iam:CreatePolicyVersion', Y)), False),   # the identity's Deny
    ([], (_allow(['iam:PutUserPermissionsBoundary', 'iam:Attach*', 'iam:Put*', 'iam:PassRole', 'lambda:*'], '*'),),
     False),                                                          # the identity does not allow the rewrite
    ([], (_allow(['iam:PutUserPermissionsBoundary', 'iam:CreatePolicyVersion', 'iam:PassRole', 'lambda:*'], '*'),),
     True),                                                           # it does (and the boundary): a path
    # denied everywhere but on the named policy (and oneself): the rewrite stays open
    ([], (ADMIN_STMT, {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': [Y, 'arn:aws:iam::*:user/dev']}), True),
    ([], (ADMIN_STMT, {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': ['arn:aws:iam::*:user/dev']}), False),
])
def test_rewrite_needs_both_sides_and_no_deny(extra, identity, reported):
    found = _dev(_guarded_put(), _allow('iam:CreatePolicyVersion', Y), S3, *extra, identity=identity,
                 policies=[_team(S3)])
    assert found == (PUT if reported else [])


@pytest.mark.parametrize('resource,reported', [
    (Y, True), (POLICIES, True), ('*', True), (f'arn:aws:iam::{ACCOUNT_ID}:policy/Team*', True),
    (f'arn:aws:iam::{ACCOUNT_ID}:policy/Other*', False),   # the boundary allows the rewrite on other policies
    (f'arn:aws:iam::{ACCOUNT_ID}:policy/DevBoundary', False),
])
def test_rewrite_allowed_on_the_named_policy_itself(resource, reported):
    found = _dev(_guarded_put(), _allow('iam:CreatePolicyVersion', resource), S3, policies=[_team(S3)])
    assert found == (PUT if reported else [])


@pytest.mark.parametrize('other_version,reported', [
    ([ADMIN_STMT], True),            # an administrator version it may make the default
    ([_allow(['iam:PassRole', 'lambda:*'], '*')], True),   # a version admitting a path the current one blocks
    ([S3], False),                   # nothing more than the current boundary
    (None, False),                   # no other version: SetDefaultPolicyVersion changes nothing
])
def test_named_boundary_it_may_re_default(other_version, reported):
    y = _team(S3, versions=[other_version] if other_version else [])
    found = _dev(_guarded_put(), _allow('iam:SetDefaultPolicyVersion', Y), S3, policies=[y])
    assert found == (PUT if reported else [])
    # SetDefaultPolicyVersion allowed on other policies only: the current document decides
    found = _dev(_guarded_put(), _allow('iam:SetDefaultPolicyVersion', f'arn:aws:iam::{ACCOUNT_ID}:policy/Other'), S3,
                 policies=[y])
    assert found == []


def test_a_guard_naming_its_current_boundary_is_no_put_path():
    """Setting the boundary it has changes nothing: rewriting it is the path (CreatePolicyVersion
    on its own boundary policy, reported as such), not the Put."""
    dev = f'arn:aws:iam::{ACCOUNT_ID}:policy/DevBoundary'
    b = _managed('DevBoundary', _guarded_put(named=dev), _allow('iam:CreatePolicyVersion', dev), S3)
    b['PermissionsBoundaryUsageCount'] = 1
    found = _iam018(users=[_user(ADMIN_STMT, boundary=dev, name='dev')], policies=[b])
    assert ('dev', 'CreatePolicyVersion') in found and ('dev', 'PutUserPermissionsBoundary') not in found


def test_named_boundary_it_may_create():
    """Bug (audit 44): TeamBoundary does not exist; the boundary allows iam:CreatePolicy on
    policy/*: dev creates an admin TeamBoundary and sets it ([] in lot 168)."""
    assert _dev(_guarded_put(), _allow('iam:CreatePolicy', POLICIES), S3) == PUT


@pytest.mark.parametrize('named,create_on,reported', [
    (Y, f'arn:aws:iam::{ACCOUNT_ID}:policy/Other*', False),   # CreatePolicy on other names only
    (Y, '*', True),
    ('arn:aws:iam::999999999999:policy/TeamBoundary', '*', False),   # another account: not created here
    ('arn:aws-cn:iam::123456789012:policy/TeamBoundary', '*', False),  # another partition
    (f'arn:aws:iam::{ACCOUNT_ID}:role/TeamBoundary', '*', False),      # no policy: nothing to create
])
def test_create_only_where_it_creates_the_named_policy(named, create_on, reported):
    found = _dev(_guarded_put(named=named), _allow('iam:CreatePolicy', create_on), S3)
    assert found == (PUT if reported else [])


def test_an_aws_managed_named_policy_is_neither_created_nor_rewritten():
    from unittest.mock import patch
    from kosty.providers.aws.services.iam import _authz
    named = 'arn:aws:iam::aws:policy/ReadOnlyAccess'
    with patch.object(_authz, 'aws_managed_document', return_value={'Version': '2012-10-17', 'Statement': [S3]}):
        assert _dev(_guarded_put(named=named), _allow(['iam:CreatePolicy', 'iam:CreatePolicyVersion'], '*'), S3) == []


def test_create_needs_the_named_policy_to_be_absent():
    """TeamBoundary exists (s3 only): CreatePolicy fails on it, the current document decides."""
    assert _dev(_guarded_put(), _allow('iam:CreatePolicy', POLICIES), S3, policies=[_team(S3)]) == []
    # and the identity Deny on CreatePolicy closes the create path
    assert _dev(_guarded_put(), _allow('iam:CreatePolicy', POLICIES), S3,
                identity=(ADMIN_STMT, _deny('iam:CreatePolicy', '*'))) == []


def test_aws_delegated_admin_example_is_still_no_path():
    """Zhang (IAM User Guide): no CreatePolicy, and the Deny NoBoundaryPolicyEdit on
    XCompanyBoundaries: the named policy is neither created nor rewritten."""
    import json
    from urllib.parse import unquote
    from tests.test_regress_lot168_security import XCB, _zhang, _zhang_boundary
    b = _zhang_boundary()
    x = _managed('XCompanyBoundaries', S3)
    assert _boundary_findings(users=[_zhang(b)], policies=[b, x]) == []
    assert _boundary_findings(users=[_zhang(b)], policies=[b]) == []   # absent, not creatable
    # a boundary allowing the rewrite of XCompanyBoundaries: the Deny is what closes it
    stmts = json.loads(unquote(b['PolicyVersionList'][0]['Document']))['Statement']
    rewrite = _allow(['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'], XCB)
    with_deny = _managed('DelegatedUserBoundary', *stmts, rewrite)
    assert _boundary_findings(users=[_zhang(with_deny)], policies=[with_deny, x]) == []
    without = _managed('DelegatedUserBoundary', *[s for s in stmts if s.get('Sid') != 'NoBoundaryPolicyEdit'],
                       rewrite)
    assert _boundary_findings(users=[_zhang(without)], policies=[without, x]) == [
        ('Zhang', 'PutUserPermissionsBoundary')]


def test_write_onto_oneself_then_rewrite_the_named_boundary():
    """A role that may write an admin policy onto itself, its boundary allowing that write,
    the guarded Put and a rewrite of the named policy: after the write it rewrites the named
    policy and sets it (lot 168 judged the named policy's current document: no gain)."""
    put = _guarded_put('iam:PutRolePermissionsBoundary', OWN)
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], _allow('iam:PutRolePolicy', OWN), put,
                       _allow('iam:CreatePolicyVersion', Y))
    assert _iam018([role], policies=[b, _team(_allow('s3:*', '*'))]) == [('app', 'PutRolePolicy')]
    # the boundary does not allow the rewrite: capped, no gain
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN)], _allow('iam:PutRolePolicy', OWN), put)
    assert _iam018([role], policies=[b, _team(_allow('s3:*', '*'))]) == []
    # a written inline policy may be the one holding the identity Deny on the named policy
    role, b = _bounded([_allow('iam:PutRolePolicy', OWN), _deny('iam:CreatePolicyVersion', Y)],
                       _allow('iam:PutRolePolicy', OWN), put, _allow('iam:CreatePolicyVersion', Y))
    assert _iam018([role], policies=[b, _team(_allow('s3:*', '*'))]) == [('app', 'PutRolePolicy')]
    # an attach keeps the identity Deny on the named policy: no rewrite after it
    put_attach = _guarded_put('iam:PutRolePermissionsBoundary', OWN)
    role, b = _bounded([_allow('iam:AttachRolePolicy', OWN), _deny('iam:CreatePolicyVersion', Y)],
                       _allow('iam:AttachRolePolicy', OWN), put_attach, _allow('iam:CreatePolicyVersion', Y))
    assert _iam018([role], policies=[b, _team(_allow('s3:*', '*'))]) == []


def test_named_boundary_create_and_rewrite_reported_with_the_role_put_too():
    put = _guarded_put('iam:PutRolePermissionsBoundary', OWN)
    role, b = _bounded([ADMIN_STMT], put, _allow('iam:CreatePolicy', '*'), _allow('s3:*', '*'))
    assert _boundary_findings(roles=[role], policies=[b]) == [('app', 'PutRolePermissionsBoundary')]


# --- 2. lifting the boundary unlocks a write on a shared boundary policy ---------------------------
B = f'arn:aws:iam::{ACCOUNT_ID}:policy/B'


def _shared_b(*boundary, shared=True):
    """alice's boundary B, attached to role ops too when *shared*."""
    b = _managed('B', *boundary)
    b['PermissionsBoundaryUsageCount'] = 1
    ops = _app(_allow('s3:GetObject', '*'), name='ops')
    if shared:
        ops['AttachedManagedPolicies'] = [{'PolicyName': 'B', 'PolicyArn': B}]
    return b, ops


def test_deleting_the_boundary_unlocks_a_write_on_a_shared_boundary_policy():
    """Bug (audit 44): alice may delete her boundary B, then rewrite B (her identity allows
    it, B does not), which role ops holds as an identity policy: [] before."""
    b, ops = _shared_b(_allow(['s3:*', 'iam:DeleteUserPermissionsBoundary'], '*'))
    alice = _user(_allow('iam:CreatePolicyVersion', B), _allow('iam:DeleteUserPermissionsBoundary', SELF_USER),
                  boundary=B)
    assert _iam018([ops], users=[alice], policies=[b]) == [('alice', 'DeleteUserPermissionsBoundary')]
    # B held by alice alone: once lifted, rewriting B changes no one's permissions
    b, ops = _shared_b(_allow(['s3:*', 'iam:DeleteUserPermissionsBoundary'], '*'), shared=False)
    assert _iam018([ops], users=[alice], policies=[b]) == []
    # the boundary allows the write on B already: the write itself is the path (as before)
    b, ops = _shared_b(_allow(['s3:*', 'iam:DeleteUserPermissionsBoundary'], '*'), _allow('iam:CreatePolicyVersion', B))
    assert _iam018([ops], users=[alice], policies=[b]) == [('alice', 'CreatePolicyVersion'), ('ops', 'CreatePolicyVersion')]


def test_replacing_the_boundary_unlocks_a_write_on_a_shared_boundary_policy():
    x = f'arn:aws:iam::{ACCOUNT_ID}:policy/XBoundary'
    b, ops = _shared_b(_guarded_put(named=x), _allow('s3:*', '*'))
    xpol = _managed('XBoundary', _allow(['s3:*', 'iam:CreatePolicyVersion'], '*'))
    xpol['AttachmentCount'] = 0
    alice = _user(_allow(['iam:CreatePolicyVersion', 'iam:PutUserPermissionsBoundary'], B),
                  _allow('iam:PutUserPermissionsBoundary', SELF_USER), boundary=B)
    assert _boundary_findings(roles=[ops], users=[alice], policies=[b, xpol]) == [
        ('alice', 'PutUserPermissionsBoundary')]
    b, ops = _shared_b(_guarded_put(named=x), _allow('s3:*', '*'), shared=False)
    assert _boundary_findings(roles=[ops], users=[alice], policies=[b, xpol]) == []


def test_write_onto_oneself_then_a_named_boundary_unlocking_a_shared_boundary_policy():
    """app writes an admin policy onto itself (capped by B, which role ops holds too), sets X as
    its boundary, X allows rewriting B: B reaches ops."""
    x = f'arn:aws:iam::{ACCOUNT_ID}:policy/XBoundary'
    b, ops = _shared_b(_allow('iam:PutRolePolicy', OWN), _guarded_put('iam:PutRolePermissionsBoundary', OWN, x))
    role = _app(_allow('iam:PutRolePolicy', OWN), boundary=B)
    for xdoc, reported in ((_allow('iam:CreatePolicyVersion', B), True), (_allow('s3:*', '*'), False)):
        xpol = _managed('XBoundary', xdoc)
        xpol['AttachmentCount'] = 0
        found = [f for f in _iam018([role, ops], policies=[b, xpol]) if f[0] == 'app']
        assert found == ([('app', 'PutRolePolicy')] if reported else [])


def test_a_shared_boundary_policy_kept_also_reports_its_rewrite_risk():
    """The write on the shared B (allowed on both sides) keeps its lot 168 risk text."""
    b, ops = _shared_b(_allow(['s3:*', 'iam:CreatePolicyVersion'], '*'))
    alice = _user(_allow('iam:CreatePolicyVersion', B), boundary=B)
    assert [r for r in _risks([ops], [b], users=[alice]) if r[0] == 'alice'] == [
        ('alice', 'CreatePolicyVersion', 'Can rewrite its own permissions boundary')]


def test_a_shared_boundary_policy_held_now_still_lets_a_wider_replacement_count():
    """Both readings count (lot 168 without the writes on the boundary policy, lot 171 with
    the shared ones): alice may rewrite the shared B now, and X (administrator) lets her
    rewrite every policy; read only with the write on B held, the replacement would gain no
    new pattern and the Put reported in 3.13.0 and lot 168 would be lost."""
    x = f'arn:aws:iam::{ACCOUNT_ID}:policy/XBoundary'
    b, ops = _shared_b(_allow('*', B), _guarded_put(named=x))
    xpol = _managed('XBoundary', ADMIN_STMT)
    alice = _user(_allow('iam:CreatePolicyVersion', POLICIES), _allow('iam:PutUserPermissionsBoundary', SELF_USER),
                  boundary=B)
    found = [f for f in _iam018([ops], users=[alice], policies=[b, xpol]) if f[0] == 'alice']
    assert found == [('alice', 'CreatePolicyVersion'), ('alice', 'PutUserPermissionsBoundary')]
    # X admitting only what B does: no gain in either reading
    xpol = _managed('XBoundary', _allow('*', B))
    found = [f for f in _iam018([ops], users=[alice], policies=[b, xpol]) if f[0] == 'alice']
    assert found == [('alice', 'CreatePolicyVersion')]


# --- 3. identity and boundary grants on disjoint resources ----------------------------------------
DEV = [f'arn:aws:iam::{ACCOUNT_ID}:user/dev/*', f'arn:aws:iam::{ACCOUNT_ID}:role/dev-*']
TEAM = [f'arn:aws:iam::{ACCOUNT_ID}:user/team/*', f'arn:aws:iam::{ACCOUNT_ID}:role/team-*']
ACTS = ['iam:CreateAccessKey', 'iam:AttachRolePolicy']


def _two_sided(identity, boundary):
    b = _managed('B', *boundary)
    b['PermissionsBoundaryUsageCount'] = 1
    return _iam018(users=[_user(*identity, boundary=B)], policies=[b])


def test_disjoint_identity_and_boundary_resources_meet_nowhere():
    """Bug (audit 44): CreateAccessKey and AttachRolePolicy CRITICAL, effective permissions empty."""
    assert _two_sided([_allow(ACTS, DEV)], [_allow(ACTS, TEAM)]) == []


@pytest.mark.parametrize('boundary_resource', [
    f'arn:aws:iam::{ACCOUNT_ID}:user/*', f'arn:aws:iam::*:user/d*', f'arn:aws:iam::{ACCOUNT_ID}:user/dev/a*',
    f'arn:aws:iam::{ACCOUNT_ID}:user/*/x', 'arn:aws:iam::*:*', '*', f'arn:aws:iam::{ACCOUNT_ID}:user/de?/*',
    f'arn:aws:iam::{ACCOUNT_ID}:user/${{aws:userid}}*', 'arn:aws:IAM::*:user/dev/*',
])
def test_overlapping_resources_still_meet(boundary_resource):
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0])], [_allow('iam:CreateAccessKey', boundary_resource)]) == [
        ('alice', 'CreateAccessKey')]


def test_the_users_own_name_is_put_for_aws_username():
    """alice's boundary on user/${aws:username}* is user/alice*: no user under /dev/."""
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0])],
                      [_allow('iam:CreateAccessKey', f'arn:aws:iam::{ACCOUNT_ID}:user/${{aws:username}}*')]) == []
    assert _two_sided([_allow('iam:CreateAccessKey', f'arn:aws:iam::{ACCOUNT_ID}:user/al*')],
                      [_allow('iam:CreateAccessKey', f'arn:aws:iam::{ACCOUNT_ID}:user/${{aws:username}}*')]) == [
        ('alice', 'CreateAccessKey')]


def test_not_resource_and_several_statements_are_kept():
    """Every resource but some: no proof of disjointness. One overlapping pair is enough."""
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0])],
                      [{'Effect': 'Allow', 'Action': 'iam:CreateAccessKey', 'NotResource': DEV[0]}]) == [
        ('alice', 'CreateAccessKey')]
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0]), _allow('iam:CreateAccessKey', TEAM[0])],
                      [_allow('iam:CreateAccessKey', TEAM)]) == [('alice', 'CreateAccessKey')]
    # a NotAction statement leaving the action out does not make its resources meet
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0]),
                       {'Effect': 'Allow', 'NotAction': 'iam:CreateAccessKey', 'Resource': '*'}],
                      [_allow('iam:CreateAccessKey', TEAM[0])]) == []
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0])],
                      [{'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': TEAM[0]},
                       {'Effect': 'Allow', 'NotAction': 'iam:CreateAccessKey', 'Resource': '*'}]) == []
    # statements for other actions do not make the action's resources meet
    assert _two_sided([_allow('iam:CreateAccessKey', DEV[0]), _allow('s3:*', '*')],
                      [_allow('iam:CreateAccessKey', TEAM[0]), _allow('s3:*', '*')]) == []


def test_assume_role_into_another_account_only_under_a_boundary_elsewhere():
    other = 'arn:aws:iam::999999999999:role/*'
    # the boundary denies 999's roles: nothing left
    assert _two_sided([_allow('sts:AssumeRole', other)], [ADMIN_STMT, _deny('sts:AssumeRole', other)]) == []
    # the identity denies them, the boundary allows only them
    assert _two_sided([_allow('sts:AssumeRole', '*'), _deny('sts:AssumeRole', other)],
                      [_allow('sts:AssumeRole', other)]) == []
    # the boundary allows this account's roles only
    assert _two_sided([_allow('sts:AssumeRole', other)],
                      [_allow('sts:AssumeRole', f'arn:aws:iam::{ACCOUNT_ID}:role/*')]) == []
    # the NotAction form of the grant too
    assert _two_sided([{'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': other}],
                      [ADMIN_STMT, _deny('sts:AssumeRole', other)]) == []
    # kept: no Deny there, or a Deny on another account
    assert _two_sided([_allow('sts:AssumeRole', other)], [ADMIN_STMT]) == [('alice', 'AssumeRoleWildcard')]
    assert _two_sided([_allow('sts:AssumeRole', other)],
                      [ADMIN_STMT, _deny('sts:AssumeRole', 'arn:aws:iam::888888888888:role/*')]) == [
        ('alice', 'AssumeRoleWildcard')]


def test_disjoint_scopes_with_a_lift_still_judged():
    """The boundary on team-* only, the identity on dev/*: lifting the boundary is the gain."""
    found = _two_sided([_allow(ACTS, DEV), _allow('iam:DeleteUserPermissionsBoundary', SELF_USER)],
                       [_allow(ACTS, TEAM), _allow('iam:DeleteUserPermissionsBoundary', SELF_USER)])
    assert found == [('alice', 'DeleteUserPermissionsBoundary')]


def test_glob_intersection():
    from kosty.providers.aws.services.iam._permissions import _patterns_meet
    for a, b, meet in [('a*', '*b', True), ('ab', 'a?', True), ('a?c', 'ab*', True), ('abc', 'abd', False),
                       ('a*c', 'b*', False), ('*', '', True), ('?', '', False), ('a[b', 'a[*', True),
                       ('a[b', 'ab', False), ('x*y*z', '*q*', True), ('user/dev/*', 'user/team/*', False),
                       ('**', 'abc', True), ('a', 'a', True), ('a', 'A', False), ('?*', '', False),
                       ('?', '?', True), ('*?', '?*', True), ('?', 'a', True), ('a?c', '??d', False),
                       ('*a', '*b', False), ('*a*', '*b', True), ('a*b*c', '*cb*', True), ('a*b', '*c', False)]:
        assert _patterns_meet(a, b) == meet, (a, b)
        assert _patterns_meet(b, a) == meet, (b, a)


# --- 4. an unreadable AWS-managed boundary is ignored ----------------------------------------------
POWER = 'arn:aws:iam::aws:policy/PowerUserAccess'


def _with_aws_boundary(read):
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    _authz.clear_cache()
    user = _user(_allow(['sts:AssumeRole', 'iam:PassRole', 'lambda:*'], '*'), boundary=POWER, name='u')
    aws = StubbedAWS()
    iam = aws.stub('iam')
    iam.add_response('get_account_authorization_details', {
        'UserDetailList': [copy.deepcopy(user)], 'GroupDetailList': [], 'RoleDetailList': [], 'Policies': [],
        'IsTruncated': False}, FILTER)
    read(iam)
    with aws:
        with collect_contained_errors('lot171', 'global') as errors:
            findings = check_privilege_escalation(session=aws.session, region='global')
    return sorted((f.resource_id, f.issue.rsplit(' ', 1)[-1]) for f in findings), errors.messages


def test_unreadable_aws_managed_boundary_is_ignored_and_recorded():
    """Bug (audit 44): the failed read left an empty boundary allowing nothing: []."""
    def denied(iam):
        iam.add_client_error('get_policy', 'AccessDenied', 'no', 403, expected_params={'PolicyArn': POWER})
    findings, errors = _with_aws_boundary(denied)
    assert findings == [('u', 'AssumeRoleWildcard'), ('u', 'PassRole+Lambda'), ('u', 'PassRole+LambdaUpdate')]
    assert len(errors) == 1 and 'AccessDenied' in errors[0]


def test_readable_aws_managed_boundary_still_applies():
    def readable(iam):
        iam.add_response('get_policy', {'Policy': {'DefaultVersionId': 'v1'}}, {'PolicyArn': POWER})
        iam.add_response('get_policy_version', {'PolicyVersion': {'Document': _doc(
            {'Effect': 'Allow', 'NotAction': ['iam:*', 'organizations:*', 'account:*'], 'Resource': '*'})}},
            {'PolicyArn': POWER, 'VersionId': 'v1'})
    findings, errors = _with_aws_boundary(readable)
    assert findings == [('u', 'AssumeRoleWildcard')] and errors == []


def test_unreadable_boundary_helper_returns_none():
    """_boundary: None for every read failure (AWS-managed read error, no client, a
    customer-managed policy missing from the snapshot); the AdministratorAccess shortcut reads."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam._authz import AuthzSnapshot
    from kosty.providers.aws.services.iam._permissions import _boundary

    class Failing:
        def get_policy(self, PolicyArn):
            raise RuntimeError('boom')
    snap = AuthzSnapshot([{'UserDetailList': [], 'RoleDetailList': [], 'GroupDetailList': [], 'Policies': []}])
    _authz.clear_cache()
    with collect_contained_errors('lot171', 'global') as errors:
        assert _boundary(snap, POWER, Failing()) is None
        assert _boundary(snap, POWER, None) is None
        assert _boundary(snap, f'arn:aws:iam::{ACCOUNT_ID}:policy/missing', Failing()) is None
        assert _boundary(snap, 'arn:aws:iam::aws:policy/AdministratorAccess', Failing()) is not None
    assert len(errors.messages) == 1 and 'boom' in errors.messages[0]
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract_attached
    with collect_contained_errors('lot171', 'global') as errors:
        assert _extract_attached(Failing(), f'arn:aws:iam::{ACCOUNT_ID}:policy/mine', _Permissions()) is False
    assert len(errors.messages) == 1


# --- review: iam-008 and bedrock-004 read the same boundaries -------------------------------------
def test_unreadable_aws_managed_boundary_hides_no_admin_nor_ai_grant():
    """iam-008 and bedrock-004 use permissions_from_snapshot too: under a ReadOnlyAccess
    boundary whose read fails, an Allow * user is administrator and a role allowed
    bedrock:InvokeModel has an AI grant (both False in 3.13.0 and before this fix)."""
    from botocore.exceptions import ClientError
    from kosty.providers.aws.services.bedrock.check_shadow_ai import _ai_grant
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam._authz import AuthzSnapshot
    from kosty.providers.aws.services.iam._permissions import grants_everything, permissions_from_snapshot
    read_only = 'arn:aws:iam::aws:policy/ReadOnlyAccess'

    class Denying:
        def get_policy(self, PolicyArn):
            raise ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'no'}}, 'GetPolicy')

    class Reading:
        def get_policy(self, PolicyArn):
            return {'Policy': {'DefaultVersionId': 'v1'}}

        def get_policy_version(self, PolicyArn, VersionId):
            return {'PolicyVersion': {'Document': {'Version': '2012-10-17', 'Statement': [
                _allow(['iam:Get*', 'iam:List*', 's3:Get*'], '*')]}}}
    doc = lambda *s: {'Version': '2012-10-17', 'Statement': list(s)}   # noqa: E731
    bound = {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': read_only}
    user = {'UserName': 'u', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:user/u', 'Path': '/', 'GroupList': [],
            'UserPolicyList': [{'PolicyName': 'i', 'PolicyDocument': doc(ADMIN_STMT)}], 'AttachedManagedPolicies': [],
            'PermissionsBoundary': bound}
    role = {'RoleName': 'r', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/r', 'Path': '/', 'AttachedManagedPolicies': [],
            'RolePolicyList': [{'PolicyName': 'i', 'PolicyDocument': doc(_allow('bedrock:InvokeModel', '*'))}],
            'PermissionsBoundary': bound}
    snap = AuthzSnapshot([{'UserDetailList': [user], 'RoleDetailList': [role], 'GroupDetailList': [], 'Policies': []}])
    for iam, unread in ((Denying(), True), (Reading(), False)):
        _authz.clear_cache()
        with collect_contained_errors('lot171', 'global') as errors:
            admin = grants_everything(permissions_from_snapshot(snap, 'User', snap.users[0], iam))
            ai = bool(_ai_grant(permissions_from_snapshot(snap, 'Role', snap.roles[0], iam)))
        assert (admin, ai) == (unread, unread)
        assert bool(errors.messages) == unread and all('AccessDenied' in m for m in errors.messages)


# --- review: the resource intersection stays cheap ------------------------------------------------
def test_many_resource_patterns_on_both_sides_stay_fast():
    """Review: 150 user and 150 role patterns on each side, none meeting, took 42 s (every
    allows() crossed every pair again); cached per statement list and action, it takes a
    fraction of a second. Loose bound, and the verdict: no path."""
    import time
    from kosty.providers.aws.services.iam import _permissions as P
    from kosty.providers.aws.services.iam._authz import AuthzSnapshot
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _matches
    for cached in (P._patterns_meet, getattr(P, '_sets_meet', None)):
        getattr(cached, 'cache_clear', lambda: None)()
    getattr(P, '_RESOURCE_PATTERNS', {}).clear()
    n, acts = 150, ['iam:*', 'sts:AssumeRole', 'lambda:*', 'ec2:*', 'glue:*', 'cloudformation:*']
    side = lambda tag: [f'arn:aws:iam::{ACCOUNT_ID}:user/{tag}-{i}/*' for i in range(n)] + [   # noqa: E731
        f'arn:aws:iam::{ACCOUNT_ID}:role/{tag}-{i}-*' for i in range(n)]
    doc = lambda *s: {'Version': '2012-10-17', 'Statement': list(s)}   # noqa: E731
    bnd = doc(_allow(acts, side('team')))
    pol = {'PolicyName': 'B', 'Arn': B, 'DefaultVersionId': 'v1', 'PermissionsBoundaryUsageCount': 1,
           'PolicyVersionList': [{'VersionId': 'v1', 'IsDefaultVersion': True, 'Document': bnd}]}
    user = {'UserName': 'alice', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:user/alice', 'Path': '/', 'GroupList': [],
            'AttachedManagedPolicies': [], 'UserPolicyList': [{'PolicyName': 'i', 'PolicyDocument': doc(_allow(acts, side('dev')))}],
            'PermissionsBoundary': {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': B}}
    snap = AuthzSnapshot([{'UserDetailList': [user], 'RoleDetailList': [], 'GroupDetailList': [], 'Policies': [pol]}])
    start = time.perf_counter()
    perms = P.permissions_from_snapshot(snap, 'User', snap.users[0], None)
    assert [name for name, p in ESCALATION_PATTERNS.items() if _matches(perms, p)] == []
    assert time.perf_counter() - start < 10
    # each pair of patterns was crossed once, whatever the number of actions asked
    assert hasattr(P._patterns_meet, 'cache_info') and P._patterns_meet.cache_info().misses <= (2 * n) ** 2


def test_literal_ends_prefilter_is_sound_and_catches_plain_clashes():
    """The cheap test before the automaton: it only says "no common string" when there is
    none (exhaustive over short patterns), and says it for the plain cases."""
    import itertools
    import re
    from kosty.providers.aws.services.iam._permissions import _literal_ends_clash

    def regex(p):
        return re.compile(''.join('.*' if c == '*' else '.' if c == '?' else re.escape(c) for c in p) + r'\Z', re.S)
    patterns = [''.join(t) for n in range(4) for t in itertools.product('ab*?', repeat=n)]
    strings = [''.join(t) for n in range(7) for t in itertools.product('abc', repeat=n)]
    matched = {p: {s for s in strings if regex(p).match(s)} for p in patterns}
    for a, b in itertools.product(patterns, repeat=2):
        if _literal_ends_clash(a, b):
            assert not matched[a] & matched[b], (a, b)
    for a, b in [('user/dev/*', 'user/team/*'),   # heads differ
                 ('abc', 'abd'),                  # both literal, different
                 ('ab', 'abc*'), ('abc*', 'ab'),  # a literal shorter than the other's head
                 ('*dev', '*team'),               # tails differ
                 ('x*dev', 'x*v')]:               # (consistent tails: no clash)
        assert _literal_ends_clash(a, b) == ((a, b) != ('x*dev', 'x*v')), (a, b)
    assert not _literal_ends_clash('a*', 'ab*') and not _literal_ends_clash('', '*') and not _literal_ends_clash('ab', 'ab')
