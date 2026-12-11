"""Regression tests of lot 166 (audit 42, security).

1. rds-009 skipped Neptune since lot 162 (a Neptune instance's StorageEncrypted is "Not
   supported: The encryption for DB instances is managed by the DB cluster", Neptune API
   reference), but never read the cluster's: an unencrypted Neptune cluster got no finding
   (3.13.0: CRITICAL "Storage not encrypted" per instance, read on the instance). It is now
   judged on its DB cluster (DescribeDBClusters StorageEncrypted, one listing per region, only
   with a Neptune instance), one finding per cluster under the cluster ARN, as rds-006 reports a
   cluster. RDS / Aurora ("Indicates whether the DB instance is encrypted", RDS API reference)
   and DocumentDB ("Specifies whether or not the instance is encrypted") keep the instance value.
2. iam-018: a role allowed iam:PutRolePolicy / AttachRolePolicy on its own literal ARN can grant
   itself administrator access (its permission policies apply to its sessions); the literal ARN
   counted as "one specific resource" and was ignored. Same root cause: iam:CreatePolicyVersion
   on a customer-managed policy attached to the principal (directly or through a group) writes
   a new default version that applies to it; SetDefaultPolicyVersion on one with another version.
3. secretsmanager-002 reported secrets managed by another service (OwningService: events,
   appflow ...) whose rotation the user cannot configure ("To update the secret, you must use
   EventBridge rather than Secrets Manager"). They are skipped, except those of the services
   offering managed rotation (rds, redshift, cognito-idp, ecs-sc), whose schedule the user sets.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import copy
import fnmatch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _doc, _managed, _role
from tests.test_regress_lot25_iam import _snapshot

RDS = 'kosty.providers.aws.services.rds.check_unencrypted_storage'
OTHER = '999999999999'


# --- 1. rds-009: Neptune judged on its DB cluster ---------------------------------------------
def _db(identifier, engine='mysql', **extra):
    arn = f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:{identifier}'
    return dict({'DBInstanceIdentifier': identifier, 'Engine': engine, 'DBInstanceClass': 'db.r6g.large',
                 'DBInstanceArn': arn, 'DBInstanceStatus': 'available'}, **extra)


def _cluster(identifier, encrypted, engine='neptune', arn=True):
    cluster = {'DBClusterIdentifier': identifier, 'Engine': engine, 'StorageEncrypted': encrypted}
    if arn:
        cluster['DBClusterArn'] = f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:{identifier}'
    return cluster


class _Config:
    """config_manager double: exclude.tags {'skip': 'yes'}, exclude.arns patterns."""
    def __init__(self, arns=()):
        self.arns = arns

    def should_exclude_by_tags(self, tags):
        return any(t.get('Key') == 'skip' and t.get('Value') == 'yes' for t in tags)

    def should_exclude_arn(self, arn):
        return any(fnmatch.fnmatchcase(arn, p) for p in self.arns)


def _rds009(dbs, clusters=None, error=None, **kwargs):
    """rds-009 over *dbs*; *clusters*: the DescribeDBClusters listing (None: no call expected)."""
    from kosty.providers.aws.services.rds.check_unencrypted_storage import check_unencrypted_storage
    aws = StubbedAWS()
    rds = aws.stub('rds')
    rds.add_response('describe_db_instances', {'DBInstances': dbs}, {})
    if error:
        rds.add_client_error('describe_db_clusters', error, 'boom', 500, expected_params={})
    elif clusters is not None:
        rds.add_response('describe_db_clusters', {'DBClusters': clusters}, {})
    with aws:
        with collect_contained_errors('lot166', 'us-east-1') as errors:
            findings = check_unencrypted_storage(session=aws.session, region='us-east-1', **kwargs)
    return list(errors.messages), [(f.resource_id, f.arn, f.severity.value, f.issue) for f in findings]


def _cluster_finding(identifier):
    return (identifier, f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:{identifier}', 'critical', 'Storage not encrypted')


def test_unencrypted_neptune_cluster_is_reported_once_under_its_arn():
    """Bug (audit 42): [] since lot 162; 3.13.0 reported each instance (CRITICAL)."""
    dbs = [_db('graph-1', 'neptune', DBClusterIdentifier='graph', StorageEncrypted=True),
           _db('graph-2', 'neptune', DBClusterIdentifier='graph'),
           _db('safe-1', 'neptune', DBClusterIdentifier='safe', StorageEncrypted=False)]
    errors, findings = _rds009(dbs, [_cluster('graph', False), _cluster('safe', True)])
    assert errors == []
    # the cluster's value counts, never the instance's ("Not supported")
    assert findings == [_cluster_finding('graph')]


def test_neptune_cluster_without_arn_in_the_listing_gets_one_built_from_its_member():
    errors, findings = _rds009([_db('graph-1', 'neptune', DBClusterIdentifier='graph')],
                               [_cluster('graph', False, arn=False)])
    assert errors == [] and findings == [_cluster_finding('graph')]


def test_neptune_cluster_absent_from_the_listing_or_without_value_is_not_judged():
    dbs = [_db('graph-1', 'neptune', DBClusterIdentifier='graph'), _db('gone-1', 'neptune', DBClusterIdentifier='gone')]
    errors, findings = _rds009(dbs, [{'DBClusterIdentifier': 'graph', 'Engine': 'neptune'},
                                     _cluster('other', False, engine='aurora-mysql')])
    assert errors == [] and findings == []


def test_rds_aurora_and_documentdb_keep_the_instance_value_without_a_cluster_listing():
    """No Neptune instance: no DescribeDBClusters call (the stub refuses an unexpected one)."""
    dbs = [_db('app', StorageEncrypted=False), _db('aurora-1', 'aurora-mysql', DBClusterIdentifier='au',
                                                     StorageEncrypted=False),
           _db('docs-1', 'docdb', DBClusterIdentifier='docs', StorageEncrypted=False),
           _db('docs-2', 'docdb', DBClusterIdentifier='docs', StorageEncrypted=True),
           _db('graph-loose', 'neptune', StorageEncrypted=False)]   # no cluster: not judged
    errors, findings = _rds009(dbs)
    assert errors == []
    assert [f[0] for f in findings] == ['app', 'aurora-1', 'docs-1']
    assert all(':db:' in f[1] for f in findings)


def test_cluster_listing_error_is_recorded_and_other_findings_are_kept():
    dbs = [_db('app', StorageEncrypted=False), _db('graph-1', 'neptune', DBClusterIdentifier='graph')]
    errors, findings = _rds009(dbs, error='Throttling')
    assert len(errors) == 1 and 'boom' in errors[0]
    assert [f[0] for f in findings] == ['app']


def test_neptune_members_excluded_by_tags_or_arn_are_skipped_as_rds006_does():
    skip = {'TagList': [{'Key': 'skip', 'Value': 'yes'}]}
    dbs = [_db('graph-1', 'neptune', DBClusterIdentifier='graph', **skip),
           _db('graph-2', 'neptune', DBClusterIdentifier='graph'),
           _db('quiet-1', 'neptune', DBClusterIdentifier='quiet', **skip),
           _db('arch-1', 'neptune', DBClusterIdentifier='arch')]
    listing = [_cluster('graph', False), _cluster('quiet', False), _cluster('arch', False)]
    errors, findings = _rds009(dbs, listing, config_manager=_Config(arns=('*:db:arch-*',)))
    # graph keeps a member; quiet's only member is excluded by tags, arch's by ARN
    assert errors == [] and findings == [_cluster_finding('graph')]


def test_every_neptune_member_excluded_makes_no_cluster_call():
    skip = {'TagList': [{'Key': 'skip', 'Value': 'yes'}]}
    errors, findings = _rds009([_db('graph-1', 'neptune', DBClusterIdentifier='graph', **skip)],
                               config_manager=_Config())
    assert errors == [] and findings == []


# --- 2. iam-018: one's own role / attached policies --------------------------------------------
def _iam018(roles=(), users=(), policies=(), groups=()):
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    from tests.test_regress_lot20_security_high import FILTER
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub('iam').add_response('get_account_authorization_details', {
        'UserDetailList': [copy.deepcopy(u) for u in users], 'GroupDetailList': [copy.deepcopy(g) for g in groups],
        'RoleDetailList': [copy.deepcopy(r) for r in roles], 'Policies': [copy.deepcopy(p) for p in policies],
        'IsTruncated': False}, FILTER)
    with aws:
        with collect_contained_errors('lot166', 'global') as errors:
            findings = check_privilege_escalation(session=aws.session, region='global')
    assert errors.messages == []
    return sorted((f.resource_id, f.issue.rsplit(' ', 1)[-1]) for f in findings)


def _allow(actions, resource):
    return {'Effect': 'Allow', 'Action': actions, 'Resource': resource}


def _deny(actions, resource):
    return {'Effect': 'Deny', 'Action': actions, 'Resource': resource}


SELF_WRITE = ['iam:PutRolePolicy', 'iam:AttachRolePolicy']


def _app(*statements, path='/', name='app', boundary=None):
    role = _role(name, *statements, boundary=boundary)
    role['Path'] = path
    role['Arn'] = f'arn:aws:iam::{ACCOUNT_ID}:role{path}{name}'
    return role


def test_a_path_open_only_on_oneself_says_so():
    """The pattern texts name other principals' resources ("any policy", "assumable role"):
    a path open only on the principal itself says so; one open more broadly keeps them."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    from tests.test_regress_lot20_security_high import FILTER
    mine = _versions(_managed('app-perms', _allow('s3:GetObject', '*')), 2)
    own = f'arn:aws:iam::{ACCOUNT_ID}:role/app'
    narrow = _attached(_app(_allow(SELF_WRITE + ['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'],
                                   [own, POLICY])), mine)
    broad = _attached(_app(_allow(SELF_WRITE + ['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'],
                                  [own, POLICY, 'arn:aws:iam::*:role/*', 'arn:aws:iam::*:policy/*']), name='wide'), mine)
    broad['Arn'] = f'arn:aws:iam::{ACCOUNT_ID}:role/wide'
    not_action = _attached(_app({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': POLICY}, name='na'), mine)
    not_action['Arn'] = f'arn:aws:iam::{ACCOUNT_ID}:role/na'
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub('iam').add_response('get_account_authorization_details', {
        'UserDetailList': [], 'GroupDetailList': [], 'RoleDetailList': [narrow, broad, not_action], 'Policies': [mine],
        'IsTruncated': False}, FILTER)
    with aws:
        risks = {(f.resource_id, f.issue.rsplit(' ', 1)[-1]): f.risk
                 for f in check_privilege_escalation(session=aws.session, region='global')}
    assert risks == {
        ('app', 'PutRolePolicy'): 'Can write an admin inline policy on itself',
        ('app', 'AttachRolePolicy'): 'Can attach an admin policy to itself',
        ('app', 'CreatePolicyVersion'): 'Can write an admin version of a policy attached to itself',
        ('app', 'SetDefaultPolicyVersion'): 'Can make another version of a policy attached to itself the default',
        ('wide', 'PutRolePolicy'): 'Can create inline admin on assumable role',
        ('wide', 'AttachRolePolicy'): 'Can attach admin to an assumable role',
        ('wide', 'CreatePolicyVersion'): 'Can rewrite any policy to grant admin',
        ('wide', 'SetDefaultPolicyVersion'): 'Can activate a more permissive version',
        ('na', 'CreatePolicyVersion'): 'Can write an admin version of a policy attached to itself',
        ('na', 'SetDefaultPolicyVersion'): 'Can make another version of a policy attached to itself the default'}


def test_role_allowed_to_write_its_own_policies_can_escalate():
    """Bug (audit 42): [] — PutRolePolicy / AttachRolePolicy on the role's own ARN."""
    assert _iam018([_app(_allow(SELF_WRITE, f'arn:aws:iam::{ACCOUNT_ID}:role/app'))]) == [
        ('app', 'AttachRolePolicy'), ('app', 'PutRolePolicy')]


@pytest.mark.parametrize('resource,reported', [
    (f'arn:aws:iam::{ACCOUNT_ID}:role/svc/app', True),     # the role's ARN, path included
    ('arn:aws:iam::*:role/svc/app', True),                  # any account: its own too
    ('arn:aws*:iam::*:role/svc/app', True),
    (f'arn:aws:iam::{ACCOUNT_ID}:role/app', False),        # path left out: another role's ARN
    (f'arn:aws:iam::{ACCOUNT_ID}:role/svc/App', False),    # case-sensitive in an ARN (IAM identifiers)
    (f'arn:aws:iam::{ACCOUNT_ID}:role/svc/other', False),  # another role
    (f'arn:aws:iam::{OTHER}:role/svc/app', False),         # another account's role
    (f'arn:aws-cn:iam::{ACCOUNT_ID}:role/svc/app', False),  # another partition
    (f'arn:aws:iam:us-east-1:{ACCOUNT_ID}:role/svc/app', False),   # IAM ARNs have no region
    (f'arn:aws:iam::{ACCOUNT_ID}:user/svc/app', False),    # a user of that name
    (f'arn:aws:iam::{ACCOUNT_ID}:role/svc/${{aws:username}}', False),
])
def test_role_own_arn_forms(resource, reported):
    found = _iam018([_app(_allow(SELF_WRITE, resource), path='/svc/')])
    assert found == ([('app', 'AttachRolePolicy'), ('app', 'PutRolePolicy')] if reported else [])


def test_role_own_arn_other_actions_and_boundaries_are_not_paths():
    """Only writing / attaching policies escalates: UpdateAssumeRolePolicy or PassRole on
    oneself gives nothing new; the boundary actions are no pattern of their own."""
    own = f'arn:aws:iam::{ACCOUNT_ID}:role/app'
    assert _iam018([_app(_allow(['iam:UpdateAssumeRolePolicy', 'iam:PassRole', 'iam:CreateAccessKey',
                                 'iam:DeleteRolePermissionsBoundary'], own))]) == []


def test_role_own_arn_scope_does_not_leak_to_other_principals_or_types():
    """A user allowed the role actions on a role named like itself, or on its own user, gets nothing;
    a role allowed the user actions on its own ARN neither."""
    user = {'UserName': 'app', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:user/app', 'Path': '/', 'GroupList': [],
            'AttachedManagedPolicies': [], 'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': _doc(
                _allow(SELF_WRITE, [f'arn:aws:iam::{ACCOUNT_ID}:role/app', f'arn:aws:iam::{ACCOUNT_ID}:user/app']))}]}
    role = _app(_allow(['iam:PutUserPolicy', 'iam:AttachUserPolicy'], f'arn:aws:iam::{ACCOUNT_ID}:role/app'))
    assert _iam018([role], users=[user]) == []


@pytest.mark.parametrize('deny,left', [
    (_deny('iam:PutRolePolicy', f'arn:aws:iam::{ACCOUNT_ID}:role/app'), ['AttachRolePolicy']),
    (_deny('iam:*', 'arn:aws:iam::*:role/a*'), []),                 # a pattern matching it
    (_deny('iam:*', f'arn:aws:iam::{ACCOUNT_ID}:role/other'), ['AttachRolePolicy', 'PutRolePolicy']),
    ({'Effect': 'Deny', 'NotAction': 'iam:AttachRolePolicy', 'Resource': f'arn:aws:iam::{ACCOUNT_ID}:role/app'},
     ['AttachRolePolicy']),
    (dict(_deny('iam:*', f'arn:aws:iam::{ACCOUNT_ID}:role/app'), Condition={'Bool': {'aws:MultiFactorAuthPresent': 'false'}}),
     ['AttachRolePolicy', 'PutRolePolicy']),                       # conditional: not counted
])
def test_deny_on_the_roles_own_arn(deny, left):
    own = _allow(SELF_WRITE, f'arn:aws:iam::{ACCOUNT_ID}:role/app')
    assert _iam018([_app(own, deny)]) == [('app', name) for name in left]


# a boundary statement admitting a path the roles below lack (lot 168: a write onto oneself
# under a boundary is a path only when the boundary admits more than it has now)
MORE = _allow(['iam:PassRole', 'lambda:*'], '*')


def test_permissions_boundary_and_the_roles_own_arn():
    own = f'arn:aws:iam::{ACCOUNT_ID}:role/app'
    allowing = _managed('b-own', _allow('iam:PutRolePolicy', own), MORE)
    narrow = _managed('b-s3', _allow('s3:*', '*'))
    deny_own = _managed('b-deny', _allow('iam:PutRolePolicy', own), _deny('iam:PutRolePolicy', own), MORE)
    identity = _allow(SELF_WRITE, own)
    roles = [_app(identity, name='app', boundary=allowing['Arn']),
             _app(identity, name='app', boundary=narrow['Arn']),
             _app(identity, name='app', boundary=deny_own['Arn'])]
    for role in roles:
        role['Arn'] = own
    assert _iam018([roles[0]], policies=[allowing]) == [('app', 'PutRolePolicy')]
    assert _iam018([roles[1]], policies=[narrow]) == []
    assert _iam018([roles[2]], policies=[deny_own]) == []
    # an identity Deny on its own ARN, the boundary allowing it there only
    denied = _app(identity, _deny('iam:PutRolePolicy', own), boundary=allowing['Arn'])
    assert _iam018([denied], policies=[allowing]) == []


def _attached(role, *policies):
    role['AttachedManagedPolicies'] = [{'PolicyName': p['PolicyName'], 'PolicyArn': p['Arn']} for p in policies]
    return role


def _versions(policy, count):
    policy = copy.deepcopy(policy)
    first = policy['PolicyVersionList'][0]
    policy['PolicyVersionList'] = [first] + [dict(first, VersionId=f'v{n}', IsDefaultVersion=False)
                                             for n in range(2, count + 1)]
    return policy


POLICY = f'arn:aws:iam::{ACCOUNT_ID}:policy/app-perms'


def test_create_policy_version_on_an_attached_policy_is_a_path():
    """Bug (audit 42): [] — a new default version of a policy attached to oneself applies to oneself."""
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app(_allow(['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'], POLICY)), mine)
    assert _iam018([role], policies=[mine]) == [('app', 'CreatePolicyVersion')]
    # with another version, SetDefaultPolicyVersion can activate it
    assert _iam018([role], policies=[_versions(mine, 2)]) == [('app', 'CreatePolicyVersion'),
                                                              ('app', 'SetDefaultPolicyVersion')]


def test_the_grant_may_sit_in_the_attached_policy_itself_or_reach_a_user_through_a_group():
    mine = _managed('app-perms', _allow('iam:CreatePolicyVersion', POLICY))
    assert _iam018([_attached(_app(_allow('s3:GetObject', '*')), mine)], policies=[mine]) == [
        ('app', 'CreatePolicyVersion')]
    group = {'GroupName': 'devs', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:group/devs', 'Path': '/', 'GroupPolicyList': [],
             'AttachedManagedPolicies': [{'PolicyName': 'app-perms', 'PolicyArn': POLICY}]}
    user = {'UserName': 'alice', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:user/alice', 'Path': '/', 'GroupList': ['devs'],
            'AttachedManagedPolicies': [], 'UserPolicyList': []}
    assert _iam018(users=[user], groups=[group], policies=[mine]) == [('alice', 'CreatePolicyVersion')]


@pytest.mark.parametrize('resource', [
    f'arn:aws:iam::{ACCOUNT_ID}:policy/other',              # a policy not attached to it
    f'arn:aws:iam::{ACCOUNT_ID}:policy/App-perms',          # case-sensitive
    f'arn:aws:iam::{OTHER}:policy/app-perms',               # another account's
    'arn:aws:iam::aws:policy/ReadOnlyAccess',               # AWS-managed (attached, not versionable)
])
def test_create_policy_version_on_a_policy_not_attached_is_no_path(resource):
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', resource)), mine)
    role['AttachedManagedPolicies'].append({'PolicyName': 'ReadOnlyAccess',
                                            'PolicyArn': 'arn:aws:iam::aws:policy/ReadOnlyAccess'})
    from unittest.mock import patch
    from kosty.providers.aws.services.iam import _authz
    with patch.object(_authz, 'aws_managed_document', return_value={'Version': '2012-10-17', 'Statement': []}):
        assert _iam018([role], policies=[mine]) == []


@pytest.mark.parametrize('deny,left', [
    (_deny('iam:CreatePolicyVersion', POLICY), []),
    (_deny('iam:*', f'arn:aws:iam::{ACCOUNT_ID}:policy/app-*'), []),
    (_deny('iam:*', f'arn:aws:iam::{ACCOUNT_ID}:policy/other'), ['CreatePolicyVersion']),
    (_deny('iam:SetDefaultPolicyVersion', POLICY), ['CreatePolicyVersion']),
    ({'Effect': 'Deny', 'NotAction': 'iam:Get*', 'Resource': POLICY}, []),
])
def test_deny_on_an_attached_policy(deny, left):
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', POLICY), deny), mine)
    assert _iam018([role], policies=[mine]) == [('app', name) for name in left]


def test_allow_not_action_on_an_attached_policy_and_a_deny_on_set_default_only():
    mine = _versions(_managed('app-perms', _allow('s3:GetObject', '*')), 3)
    role = _attached(_app({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': POLICY}), mine)
    assert _iam018([role], policies=[mine]) == [('app', 'CreatePolicyVersion'), ('app', 'SetDefaultPolicyVersion')]
    role = _attached(_app(_allow('iam:*PolicyVersion', POLICY), _deny('iam:SetDefaultPolicyVersion', POLICY)), mine)
    assert _iam018([role], policies=[mine]) == [('app', 'CreatePolicyVersion')]
    role = _attached(_app({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': POLICY},
                          _deny('iam:CreatePolicyVersion', POLICY)), mine)
    assert _iam018([role], policies=[mine]) == [('app', 'SetDefaultPolicyVersion')]


def test_aws_managed_boundary_naming_an_attached_policy():
    from unittest.mock import patch
    from kosty.providers.aws.services.iam import _authz
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', POLICY),
                          boundary='arn:aws:iam::aws:policy/SomeBoundary'), mine)
    document = {'Version': '2012-10-17', 'Statement': [_allow('iam:CreatePolicyVersion', 'arn:aws:iam::*:policy/app-perms'),
                                                       MORE]}
    with patch.object(_authz, 'aws_managed_document', return_value=document):
        assert _iam018([role], policies=[mine]) == [('app', 'CreatePolicyVersion')]


def test_deny_on_one_attached_policy_keeps_the_grant_on_another():
    first, second = _managed('app-perms', _allow('s3:GetObject', '*')), _managed('app-more', _allow('s3:GetObject', '*'))
    second_arn = f'arn:aws:iam::{ACCOUNT_ID}:policy/app-more'
    role = _attached(_app(_allow('iam:CreatePolicyVersion', [POLICY, second_arn]),
                          _deny('iam:CreatePolicyVersion', POLICY)), first, second)
    assert _iam018([role], policies=[first, second]) == [('app', 'CreatePolicyVersion')]


def test_boundary_and_an_attached_policy():
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    allowing = _managed('b-own', _allow('iam:CreatePolicyVersion', POLICY), MORE)
    elsewhere = _managed('b-other', _allow('iam:CreatePolicyVersion', f'arn:aws:iam::{ACCOUNT_ID}:policy/other'), MORE)
    for boundary, expected in ((allowing, [('app', 'CreatePolicyVersion')]), (elsewhere, [])):
        role = _attached(_app(_allow('iam:CreatePolicyVersion', POLICY), boundary=boundary['Arn']), mine)
        assert _iam018([role], policies=[mine, boundary]) == expected
    # the boundary allows it on that policy only, an identity Deny there closes it (the
    # identity grant on every policy is outside the boundary)
    role = _attached(_app(_allow('iam:CreatePolicyVersion', [POLICY, f'arn:aws:iam::{ACCOUNT_ID}:policy/*']),
                          _deny('iam:CreatePolicyVersion', POLICY), boundary=allowing['Arn']), mine)
    assert _iam018([role], policies=[mine, allowing]) == []
    # a boundary Deny on the policy closes the identity grant too
    deny_boundary = _managed('b-deny', _allow('*', '*'), _deny('iam:CreatePolicyVersion', POLICY))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', POLICY), boundary=deny_boundary['Arn']), mine)
    assert _iam018([role], policies=[mine, deny_boundary]) == []


def test_fallback_path_reads_the_role_and_its_attached_policies():
    """Without GetAccountAuthorizationDetails (_get_actions): the same reading, versions unknown."""
    from kosty.providers.aws.services.iam._permissions import _get_actions
    aws = StubbedAWS()
    iam = aws.stub('iam')
    arn = f'arn:aws:iam::{ACCOUNT_ID}:role/svc/app'
    iam.add_response('list_role_policies', {'PolicyNames': ['p'], 'IsTruncated': False}, {'RoleName': 'app'})
    iam.add_response('get_role_policy', {'RoleName': 'app', 'PolicyName': 'p', 'PolicyDocument': _doc(
        _allow(['iam:PutRolePolicy', 'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'], [arn, POLICY]))},
        {'RoleName': 'app', 'PolicyName': 'p'})
    iam.add_response('list_attached_role_policies', {'AttachedPolicies': [
        {'PolicyName': 'app-perms', 'PolicyArn': POLICY}], 'IsTruncated': False}, {'RoleName': 'app'})
    iam.add_response('get_policy', {'Policy': {'PolicyName': 'app-perms', 'Arn': POLICY, 'DefaultVersionId': 'v1'}},
                     {'PolicyArn': POLICY})
    iam.add_response('get_policy_version', {'PolicyVersion': {'VersionId': 'v1', 'IsDefaultVersion': True,
                                                              'Document': _doc(_allow('s3:GetObject', '*'))}},
                     {'PolicyArn': POLICY, 'VersionId': 'v1'})
    with aws:
        with collect_contained_errors('lot166', 'global') as errors:
            perms = _get_actions(aws.session.client('iam'), 'Role', 'app', arn)
    assert errors.messages == []
    assert perms.allows('iam:PutRolePolicy') and perms.allows('iam:CreatePolicyVersion')
    assert not perms.allows('iam:SetDefaultPolicyVersion')   # versions unknown on this path
    assert not perms.allows('iam:AttachRolePolicy')


def test_fallback_path_skips_aws_managed_attachments_and_reads_boundary_actions_on_oneself():
    from unittest.mock import patch
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam._permissions import _get_actions
    managed = 'arn:aws:iam::aws:policy/ReadOnlyAccess'
    arn = f'arn:aws:iam::{ACCOUNT_ID}:role/app'
    aws = StubbedAWS()
    iam = aws.stub('iam')
    iam.add_response('list_role_policies', {'PolicyNames': ['p'], 'IsTruncated': False}, {'RoleName': 'app'})
    iam.add_response('get_role_policy', {'RoleName': 'app', 'PolicyName': 'p', 'PolicyDocument': _doc(
        _allow('iam:CreatePolicyVersion', managed),
        _allow(['iam:DeleteRolePermissionsBoundary', 'iam:PutRolePermissionsBoundary'], arn))},
        {'RoleName': 'app', 'PolicyName': 'p'})
    iam.add_response('list_attached_role_policies', {'AttachedPolicies': [
        {'PolicyName': 'ReadOnlyAccess', 'PolicyArn': managed}], 'IsTruncated': False}, {'RoleName': 'app'})
    with patch.object(_authz, 'aws_managed_document', return_value={'Version': '2012-10-17', 'Statement': []}):
        with aws:
            perms = _get_actions(aws.session.client('iam'), 'Role', 'app', arn)
    assert not perms.allows('iam:CreatePolicyVersion')   # AWS-managed: no version of the user's
    # removing or replacing its own boundary: allowed on oneself (no pattern of their own)
    assert perms.allows('iam:DeleteRolePermissionsBoundary') and perms.allows('iam:PutRolePermissionsBoundary')


# --- 3. secretsmanager-002: service-managed secrets ---------------------------------------------
def _sm002(*secrets):
    from kosty.providers.aws.services.secretsmanager.check_no_rotation import check_no_rotation
    aws = StubbedAWS()
    listing = [dict({'Name': name, 'ARN': f'arn:aws:secretsmanager:us-east-1:{ACCOUNT_ID}:secret:{name}-AbCdEf'}, **extra)
               for name, extra in secrets]
    aws.stub('secretsmanager').add_response('list_secrets', {'SecretList': listing}, {})
    with aws:
        with collect_contained_errors('lot166', 'us-east-1') as errors:
            findings = check_no_rotation(session=aws.session, region='us-east-1')
    assert errors.messages == []
    return [f.resource_id for f in findings]


def test_secrets_of_services_without_managed_rotation_are_skipped():
    """Bug (audit 42): MEDIUM "Secret rotation not enabled" on an EventBridge connection's secret."""
    assert _sm002(('events!connection/api/abcd', {'OwningService': 'events'}),
                  ('appflow!flow-1', {'OwningService': 'appflow'}),
                  ('mine', {})) == ['mine']


def test_secrets_with_managed_rotation_are_still_judged():
    """RDS / Aurora / DocumentDB, Redshift, Cognito, ECS Service Connect rotate their secrets
    themselves, on a schedule the user sets (RotateSecret): reported when rotation is off."""
    off = [(f'{owner}!x', {'OwningService': owner, 'RotationEnabled': False})
           for owner in ('rds', 'redshift', 'cognito-idp', 'ecs-sc')]
    assert _sm002(*off) == ['rds!x', 'redshift!x', 'cognito-idp!x', 'ecs-sc!x']
    assert _sm002(('rds!db-1', {'OwningService': 'rds', 'RotationEnabled': True})) == []


# --- review of lot 166 ------------------------------------------------------------------------
def _risks(roles, policies=(), users=(), groups=()):
    """iam-018 findings as (resource, pattern, risk)."""
    from kosty.providers.aws.services.iam import _authz
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    from tests.test_regress_lot20_security_high import FILTER
    _authz.clear_cache()
    aws = StubbedAWS()
    aws.stub('iam').add_response('get_account_authorization_details', {
        'UserDetailList': [copy.deepcopy(u) for u in users], 'GroupDetailList': list(groups),
        'RoleDetailList': [copy.deepcopy(r) for r in roles], 'Policies': [copy.deepcopy(p) for p in policies],
        'IsTruncated': False}, FILTER)
    with aws:
        with collect_contained_errors('lot166', 'global') as errors:
            findings = check_privilege_escalation(session=aws.session, region='global')
    assert errors.messages == []
    return sorted((f.resource_id, f.issue.rsplit(' ', 1)[-1], f.risk) for f in findings)


OWN = f'arn:aws:iam::{ACCOUNT_ID}:role/app'
ADMIN_STMT = _allow('*', '*')


@pytest.mark.parametrize('deny,left', [
    ({'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': OWN}, ['AttachRolePolicy', 'PutRolePolicy']),
    ({'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': [OWN, f'arn:aws:s3:::b']}, ['AttachRolePolicy', 'PutRolePolicy']),
    ({'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': 'arn:aws:iam::*:role/a*'}, ['AttachRolePolicy', 'PutRolePolicy']),
    ({'Effect': 'Deny', 'NotAction': 's3:*', 'NotResource': OWN}, ['AttachRolePolicy', 'PutRolePolicy']),
    ({'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': f'arn:aws:iam::{ACCOUNT_ID}:role/other'}, []),
])
def test_deny_not_resource_naming_the_roles_own_arn_leaves_it(deny, left):
    """Review: a Deny everywhere but on the role's own ARN removed the own-role grant ([])."""
    assert _iam018([_app(_allow(SELF_WRITE, OWN), deny)]) == [('app', name) for name in left]
    # another Deny covering the own ARN too still closes it
    assert _iam018([_app(_allow(SELF_WRITE, OWN), deny, _deny('iam:*', '*'))]) == []


def test_deny_not_resource_on_oneself_leaves_only_the_own_scope_of_broad_grants():
    """A broad grant under a Deny everywhere but oneself only reaches oneself (`*` and
    role/* cover the role's own ARN); one that does not cover it is denied everywhere."""
    for resource in ('*', 'arn:aws:iam::*:role/*', ['arn:aws:iam::*:role/other', OWN]):
        role = _app(_allow(['iam:PutRolePolicy', 'iam:CreateAccessKey'], resource),
                    {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': OWN})
        assert _risks([role]) == [('app', 'PutRolePolicy', 'Can write an admin inline policy on itself')]
    role = _app(_allow(['iam:PutRolePolicy', 'iam:CreateAccessKey'], 'arn:aws:iam::*:role/b*'),
                {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': OWN})
    assert _iam018([role]) == []


@pytest.mark.parametrize('excepted,reported', [(POLICY, True), ('arn:aws:iam::*:policy/app-*', True),
                                              (f'arn:aws:iam::{ACCOUNT_ID}:policy/other', False)])
def test_deny_not_resource_naming_an_attached_policy_leaves_it(excepted, reported):
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app(_allow('iam:CreatePolicyVersion', POLICY),
                          {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': excepted}), mine)
    assert _iam018([role], policies=[mine]) == ([('app', 'CreatePolicyVersion')] if reported else [])


def _bounded(identity, *boundary, name='b-own', versions=1):
    b = _managed(name, *boundary)
    if versions > 1:
        b = _versions(b, versions)
    return _app(*identity, boundary=b['Arn']), b


@pytest.mark.parametrize('action', ['iam:DeleteRolePermissionsBoundary', 'iam:PutRolePermissionsBoundary'])
def test_removing_ones_own_boundary_is_a_path_when_the_identity_grants_more(action):
    """Review: Delete / PutRolePermissionsBoundary on oneself were in no pattern ([])."""
    pattern = action.split(':')[1]
    risk = 'Can delete its own permissions boundary' if 'Delete' in action else 'Can replace its own permissions boundary'
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), _allow(action, OWN))
    assert _risks([role], [b]) == [('app', pattern, risk)]
    # identity granting a path the boundary blocks (PassRole + Lambda): a gain too
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*', 's3:*', action], '*')], _allow('s3:*', '*'), _allow(action, OWN))
    assert _iam018([role], policies=[b]) == [('app', pattern)]
    # the identity grants nothing more than the boundary: no gain
    role, b = _bounded([_allow(['s3:*', action], '*')], _allow('s3:*', '*'), _allow(action, OWN))
    assert _iam018([role], policies=[b]) == []
    # no boundary: nothing to remove
    role = _app(_allow(['s3:*', action], '*'))
    assert _iam018([role]) == []


def test_removing_the_boundary_needs_the_boundary_to_allow_it_and_the_right_type():
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'))   # boundary does not allow the delete
    assert _iam018([role], policies=[b]) == []
    # allowed on other roles only (role/b*): not on its own ARN, in Action or NotAction form
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'),
                       _allow('iam:DeleteRolePermissionsBoundary', 'arn:aws:iam::*:role/b*'))
    assert _iam018([role], policies=[b]) == []
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'),
                       {'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': 'arn:aws:iam::*:role/b*'})
    assert not [n for _r, n in _iam018([role], policies=[b]) if 'Boundary' in n]   # (role/b* paths are)
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), {'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': OWN})
    assert [n for _r, n in _iam018([role], policies=[b]) if 'Boundary' in n] == [
        'DeleteRolePermissionsBoundary', 'PutRolePermissionsBoundary']
    # a boundary allowing everything: removing it gains nothing (the PassRole path is there already)
    role, b = _bounded([_allow(['iam:PassRole', 'lambda:*', 'iam:DeleteRolePermissionsBoundary'], '*')], ADMIN_STMT)
    assert _iam018([role], policies=[b]) == [('app', 'PassRole+Lambda'), ('app', 'PassRole+LambdaUpdate')]
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), _allow('iam:DeleteUserPermissionsBoundary', '*'))
    assert _iam018([role], policies=[b]) == []   # a user action: no role path
    uarn = f'arn:aws:iam::{ACCOUNT_ID}:user/alice'
    b = _managed('b-user', _allow('s3:*', '*'), _allow('iam:DeleteUserPermissionsBoundary', uarn))
    user = {'UserName': 'alice', 'Arn': uarn, 'Path': '/', 'GroupList': [], 'AttachedManagedPolicies': [],
            'PermissionsBoundary': {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': b['Arn']},
            'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': _doc(ADMIN_STMT)}]}
    assert _risks(policies=[b], roles=[], users=[user]) == [
        ('alice', 'DeleteUserPermissionsBoundary', 'Can delete its own permissions boundary')]


def test_rewriting_ones_own_boundary_policy_is_a_path_when_the_identity_grants_more():
    """Review: CreatePolicyVersion on one's own customer-managed boundary was not counted."""
    b_arn = f'arn:aws:iam::{ACCOUNT_ID}:policy/b-own'
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), _allow('iam:CreatePolicyVersion', b_arn))
    assert _risks([role], [b]) == [('app', 'CreatePolicyVersion', 'Can rewrite its own permissions boundary')]
    # SetDefaultPolicyVersion: only with another version
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), _allow('iam:SetDefaultPolicyVersion', b_arn))
    assert _iam018([role], policies=[b]) == []
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'), _allow('iam:SetDefaultPolicyVersion', b_arn), versions=2)
    assert _risks([role], [b]) == [('app', 'SetDefaultPolicyVersion',
                                    'Can make another version of its own permissions boundary the default')]
    # no gain: the identity grants nothing more than the boundary (CreatePolicyVersion on
    # every policy would be one: a path of its own once the boundary is lifted)
    role, b = _bounded([_allow('s3:*', '*'), _allow('iam:CreatePolicyVersion', b_arn)], _allow('s3:*', '*'),
                       _allow('iam:CreatePolicyVersion', b_arn))
    assert _iam018([role], policies=[b]) == []
    role, b = _bounded([_allow(['s3:*', 'iam:CreatePolicyVersion'], '*')], _allow('s3:*', '*'),
                       _allow('iam:CreatePolicyVersion', b_arn))
    assert _iam018([role], policies=[b]) == [('app', 'CreatePolicyVersion')]
    # the identity's grant on its own boundary alone (boundary allows all): no gain either
    role, b = _bounded([_allow('iam:CreatePolicyVersion', b_arn)], ADMIN_STMT)
    assert _iam018([role], policies=[b]) == []
    # a Deny on the boundary policy closes it; another policy is not the boundary
    role, b = _bounded([ADMIN_STMT, _deny('iam:CreatePolicyVersion', b_arn)], _allow('s3:*', '*'),
                       _allow('iam:CreatePolicyVersion', b_arn))
    assert _iam018([role], policies=[b]) == []
    role, b = _bounded([ADMIN_STMT], _allow('s3:*', '*'),
                       _allow('iam:CreatePolicyVersion', f'arn:aws:iam::{ACCOUNT_ID}:policy/other'))
    assert _iam018([role], policies=[b]) == []


def test_an_aws_managed_boundary_is_no_policy_of_ones_own():
    from unittest.mock import patch
    from kosty.providers.aws.services.iam import _authz
    managed = 'arn:aws:iam::aws:policy/PowerUserAccess'
    role = _app(ADMIN_STMT, boundary=managed)
    document = {'Version': '2012-10-17', 'Statement': [_allow('s3:*', '*'), _allow('iam:CreatePolicyVersion', managed)]}
    with patch.object(_authz, 'aws_managed_document', return_value=document):
        assert _iam018([role]) == []


def test_risk_text_when_the_boundary_limits_a_broad_grant_to_oneself():
    """Review: identity PutRolePolicy on *, boundary allowing it on the role's own ARN only
    (and admitting PassRole + Lambda, lot 168: else capped, no path)."""
    role, b = _bounded([_allow('iam:PutRolePolicy', '*')], _allow('iam:PutRolePolicy', OWN), MORE)
    assert _risks([role], [b]) == [('app', 'PutRolePolicy', 'Can write an admin inline policy on itself')]


@pytest.mark.parametrize('excepted,reported', [
    ('arn:aws:iam::*:user/*/alice', False),            # needs a path: not alice at /
    ('arn:aws:iam::*:user/alice', True),
    ('arn:aws:iam::*:user/${aws:username}', True),
    ('arn:aws:iam::*:user/${aws:userid}', False),      # the unique id, never a name
    ('arn:aws:s3:::bucket', False),
])
def test_boundary_deny_not_resource_reaching_ones_own_user(excepted, reported):
    """Review: a boundary Deny everywhere but `user/*/alice` still covers alice at path `/`:
    removing the boundary is denied there (kosty read such exceptions as "some users")."""
    uarn = f'arn:aws:iam::{ACCOUNT_ID}:user/alice'
    b = _managed('b-user', ADMIN_STMT, {'Effect': 'Deny', 'Action': '*', 'NotResource': excepted})
    user = {'UserName': 'alice', 'Arn': uarn, 'Path': '/', 'GroupList': [], 'AttachedManagedPolicies': [],
            'PermissionsBoundary': {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': b['Arn']},
            'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': _doc(_allow(['iam:*User*', 's3:*'], '*'))}]}
    found = [name for _resource, name in _iam018(users=[user], policies=[b])]
    assert ('DeleteUserPermissionsBoundary' in found) == reported


@pytest.mark.parametrize('not_resource,reported', [
    (['arn:aws:iam::*:role*', 'arn:aws:ec2:*:*:*'], False),    # its exceptions leave out one's own user
    (['arn:aws:iam::*:user/*/alice', 'arn:aws:s3:::b'], False),
    (['arn:aws:iam::*:user/al*', 'arn:aws:ec2:*:*:*'], True),  # they cover it: still allowed there
    (['arn:aws:IAM::*:user/*', 'arn:aws:ec2:*:*:*'], True),    # the service read as `iam`, as elsewhere
])
def test_deny_not_resource_leaving_out_ones_own_user_removes_the_own_user_grant(not_resource, reported):
    """Review: a Deny ... NotResource whose exceptions mix a role pattern and another service's
    ARNs was not counted (kosty cannot say which roles stay allowed), so it removed nothing,
    not even on one's own user, which no exception covers: PutUserPolicy on
    `user/${aws:username}` was reported."""
    uarn = f'arn:aws:iam::{ACCOUNT_ID}:user/alice'
    user = {'UserName': 'alice', 'Arn': uarn, 'Path': '/', 'GroupList': [], 'AttachedManagedPolicies': [],
            'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': _doc(
                _allow('iam:PutUserPolicy', 'arn:aws:iam::*:user/${aws:username}'),
                {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': not_resource})}]}
    assert _iam018(users=[user]) == ([('alice', 'PutUserPolicy')] if reported else [])


def test_two_denies_each_sparing_another_own_scope_close_both():
    """A Deny everywhere but the role's own ARN and one everywhere but its attached policy:
    each covers what the other spares (the exemptions intersect)."""
    mine = _managed('app-perms', _allow('s3:GetObject', '*'))
    role = _attached(_app(_allow(SELF_WRITE, OWN), _allow('iam:CreatePolicyVersion', POLICY)), mine)
    assert _iam018([role], policies=[mine]) == [('app', 'AttachRolePolicy'), ('app', 'CreatePolicyVersion'),
                                                ('app', 'PutRolePolicy')]
    role = _attached(_app(_allow(SELF_WRITE, OWN), _allow('iam:CreatePolicyVersion', POLICY),
                          {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': OWN},
                          {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': POLICY}), mine)
    assert _iam018([role], policies=[mine]) == []


@pytest.mark.parametrize('boundary,gain', [
    # every path already open within the boundary (not administrator): nothing to gain
    ([_allow(['iam:*', 'sts:*', 'lambda:*', 'ec2:*', 'ecs:*', 'cloudformation:*', 'datapipeline:*', 'glue:*'], '*')],
     False),
    # everything but sts resources (review 2: was a gain, "not administrator")
    ([{'Effect': 'Allow', 'Action': '*', 'NotResource': 'arn:aws:sts'}], False),
    # one path blocked (no Glue): a gain
    ([_allow(['iam:*', 'sts:*', 'lambda:*', 'ec2:*', 'ecs:*', 'cloudformation:*', 'datapipeline:*'], '*')], True),
])
def test_lifting_a_boundary_gains_only_a_path_it_blocks(boundary, gain):
    """Review 2: the gain is an escalation path the boundary blocks, not "administrator or not"."""
    role, b = _bounded([ADMIN_STMT], *boundary)
    found = [name for _resource, name in _iam018([role], policies=[b])]
    assert ('DeleteRolePermissionsBoundary' in found) == gain
    assert 'PutRolePolicy' in found or found == ['path)']   # (the sts case reads as full administrator)


ADMIN_ACCESS = {'PolicyName': 'AdministratorAccess', 'PolicyArn': 'arn:aws:iam::aws:policy/AdministratorAccess'}


def _alice(*statements, boundary=None, groups=()):
    uarn = f'arn:aws:iam::{ACCOUNT_ID}:user/alice'
    user = {'UserName': 'alice', 'Arn': uarn, 'Path': '/', 'GroupList': list(groups), 'AttachedManagedPolicies': [],
            'UserPolicyList': [{'PolicyName': 'p', 'PolicyDocument': _doc(*statements)}]}
    if boundary:
        user['PermissionsBoundary'] = {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': boundary}
    return user


def test_administrator_access_attached_reaches_oneself():
    """Review 2: AWS-managed AdministratorAccess is read without a call (Allow * on *) and
    carried no own scope: the boundary patterns and a Deny NotResource on oneself dropped it."""
    b = _managed('b', _allow('s3:*', '*'), _allow('iam:DeleteRolePermissionsBoundary', OWN))
    role = _app(_allow('s3:GetObject', '*'), boundary=b['Arn'])
    role['AttachedManagedPolicies'] = [ADMIN_ACCESS]
    assert _iam018([role], policies=[b]) == [('app', 'DeleteRolePermissionsBoundary')]
    role = _app(_allow('s3:GetObject', '*'), {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': OWN})
    role['AttachedManagedPolicies'] = [ADMIN_ACCESS]
    assert _iam018([role]) == [('app', 'AssumeRoleWildcard'), ('app', 'AttachRolePolicy'), ('app', 'PutRolePolicy')]
    b = _managed('bu', _allow('s3:*', '*'), _allow('iam:DeleteUserPermissionsBoundary', 'arn:aws:iam::*:user/${aws:username}'))
    user = _alice(_allow('s3:GetObject', '*'), boundary=b['Arn'])
    user['AttachedManagedPolicies'] = [ADMIN_ACCESS]
    assert _iam018(users=[user], policies=[b]) == [('alice', 'DeleteUserPermissionsBoundary')]
    group = {'GroupName': 'admins', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:group/admins', 'Path': '/', 'GroupPolicyList': [],
             'AttachedManagedPolicies': [ADMIN_ACCESS]}
    user = _alice(_allow('s3:GetObject', '*'), boundary=b['Arn'], groups=['admins'])
    assert _iam018(users=[user], groups=[group], policies=[b]) == [('alice', 'DeleteUserPermissionsBoundary')]


@pytest.mark.parametrize('excepted,reported', [('arn:aws:iam::*:group/*', True), ('arn:aws:iam::*:user/al*', False),
                                              ('arn:aws:iam::*:user/${aws:username}', False)])
def test_allow_not_resource_leaving_oneself_in_reaches_oneself(excepted, reported):
    """Review 2: `Allow * NotResource group/*` covers one's own user; one excepting it does not."""
    b = _managed('bu', _allow('s3:*', '*'), _allow('iam:DeleteUserPermissionsBoundary', '*'))
    user = _alice({'Effect': 'Allow', 'Action': '*', 'NotResource': excepted}, boundary=b['Arn'])
    found = [name for _resource, name in _iam018(users=[user], policies=[b])]
    assert ('DeleteUserPermissionsBoundary' in found) == reported


@pytest.mark.parametrize('excepted,reported', [('arn:aws:iam::*:group/*', True), ('arn:aws:iam::*:role/a*', False),
                                              (OWN, False), ('arn:aws:IAM::*:role/*', False)])
def test_allow_not_action_not_resource_leaving_the_role_in_under_a_deny_on_others(excepted, reported):
    """The NotAction form, under a Deny everywhere but the role's own ARN: only oneself is left."""
    role = _app({'Effect': 'Allow', 'NotAction': 's3:*', 'NotResource': excepted},
                {'Effect': 'Deny', 'Action': ['iam:*', 'sts:*'], 'NotResource': OWN})
    assert _iam018([role]) == ([('app', 'AttachRolePolicy'), ('app', 'PutRolePolicy')] if reported else [])
