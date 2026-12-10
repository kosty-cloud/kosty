"""Regression tests of lot 162 (audit 41, security).

1. Lot 90 made every RDS check skip the Neptune and DocumentDB instances DescribeDBInstances
   returns: a public Neptune instance (Neptune User Guide, "Neptune Public Endpoints") was no
   longer reported by rds-008 (CRITICAL in 3.13.0) nor rds-011. Each check now skips them only
   where the setting it reads does not apply to them, or its price / metric differs:
   rds-008 judges Neptune (DocumentDB: PubliclyAccessible "Not supported ... always false"),
   rds-011 both (their security groups control access as an RDS instance's do), rds-009
   DocumentDB (Neptune: StorageEncrypted "Not supported" on the instance), rds-007 DocumentDB
   (Neptune: Performance Insights "Not supported by Neptune"), rds-006 both (retention, 1 to 35
   days, is a cluster setting as on Aurora), rds-014 the writer of a Neptune cluster on engine
   1.3.0.0 or later outside a global database (DocumentDB: "Does not apply").
2. iam-012: a Deny on {"AWS": "*"} counted only for an Allow whose principal had AWS as its only
   key: Allow {"AWS": "*", "Service": "ec2.amazonaws.com"} + the same-form Deny unless the
   organization was CRITICAL "allows any AWS principal". The Deny now covers the AWS part of
   the Allow whatever its other keys; the Federated part is judged by the web identity rules,
   the Service part is not rated. Only an Allow to the string "*" keeps the both-ways reading.
3. iam-012: aws:PrincipalArn named "another account" in a web identity / SAML request, which is
   unsigned and so carries no aws:PrincipalArn ("included in the request context for all signed
   requests"): Allow "*" pinned by aws:SourceIp + Deny {"AWS": "*"} unless another account's
   role was HIGH. sts:AssumeRole keeps its HIGH.
Review of lot 162: the web identity rules did not read aws:PrincipalArn / aws:PrincipalOrgID /
aws:PrincipalOrgPaths either (an Allow requiring them lets no token in, a Deny "*" unless them
refuses every token); rds-014's Neptune risk text; rds-006 reads a DB cluster's retention.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot149_security import OTHER, _iam012
from tests.test_regress_lot159_security import EKS, GITHUB, ORG_NOT, _allow, _deny, _findings

RDS = 'kosty.providers.aws.services.rds'


def _db(identifier, engine='mysql', **extra):
    arn = f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:{identifier}'
    return dict({'DBInstanceIdentifier': identifier, 'Engine': engine, 'DBInstanceClass': 'db.r6g.large',
                 'DBInstanceArn': arn, 'DBInstanceStatus': 'available'}, **extra)


def _check(module, function, dbs, region='us-east-1', setup=None):
    """Run RDS check *function* of *module* over *dbs*: (contained errors, findings)."""
    import importlib
    mod = importlib.import_module(f'{RDS}.{module}')
    aws = StubbedAWS(region=region)
    rds = aws.stub('rds')
    rds.add_response('describe_db_instances', {'DBInstances': dbs}, {})
    if setup:
        setup(aws, rds)
    with aws:
        with collect_contained_errors('lot162', region) as errors:
            findings = getattr(mod, function)(session=aws.session, region=region)
    return list(errors.messages), findings


def _ids(module, function, dbs, **kwargs):
    errors, findings = _check(module, function, dbs, **kwargs)
    assert errors == []
    return [f.resource_id for f in findings]


# --- 1. rds-008 / rds-011: a public Neptune instance -------------------------------------------
def test_public_neptune_instance_is_reported():
    """Bug (audit 41): [] — rds-008 skipped every Neptune instance (CRITICAL in 3.13.0)."""
    errors, findings = _check('check_publicly_accessible', 'check_publicly_accessible', [
        _db('graph-1', 'neptune', PubliclyAccessible=True), _db('graph-2', 'neptune', PubliclyAccessible=False),
        _db('docs-1', 'docdb', PubliclyAccessible=True), _db('app', PubliclyAccessible=True)])
    assert errors == []
    assert [(f.resource_id, f.severity.value, f.issue) for f in findings] == [
        ('graph-1', 'critical', 'Publicly accessible (neptune)'), ('app', 'critical', 'Publicly accessible (mysql)')]


def _groups(cidr):
    def setup(aws, rds):
        aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [{
            'GroupId': 'sg-1', 'IpPermissions': [{'IpProtocol': 'tcp', 'FromPort': 8182, 'ToPort': 8182,
                                                  'IpRanges': [{'CidrIp': cidr}]}]}]}, {'GroupIds': ['sg-1']})
    return setup


@pytest.mark.parametrize('cidr,flagged', [('0.0.0.0/0', True), ('10.0.0.0/16', True), ('10.1.2.0/24', False)])
def test_wide_security_group_of_neptune_and_documentdb(cidr, flagged):
    """Bug (audit 41): rds-011 skipped Neptune and DocumentDB instances, whose security groups
    control access as an RDS instance's do (it reports private RDS instances too)."""
    sg = {'VpcSecurityGroups': [{'VpcSecurityGroupId': 'sg-1'}]}
    dbs = [_db('graph-1', 'neptune', **sg), _db('docs-1', 'docdb', **sg), _db('app', **sg)]
    assert _ids('check_wide_cidr_sg', 'check_wide_cidr_sg', dbs, setup=_groups(cidr)) == \
        (['graph-1', 'docs-1', 'app'] if flagged else [])


# --- 1. the other checks, one by one ----------------------------------------------------------
def test_unencrypted_documentdb_instance():
    """Bug (audit 41): DocumentDB documents StorageEncrypted on its instances; Neptune: "Not
    supported: The encryption for DB instances is managed by the DB cluster" (still skipped)."""
    dbs = [_db('docs-1', 'docdb', StorageEncrypted=False), _db('docs-2', 'docdb', StorageEncrypted=True),
           _db('graph-1', 'neptune'), _db('graph-2', 'neptune', StorageEncrypted=False),
           _db('app', StorageEncrypted=False)]
    assert _ids('check_unencrypted_storage', 'check_unencrypted_storage', dbs) == ['docs-1', 'app']


@pytest.mark.parametrize('region,docdb', [('us-east-1', True), ('eu-west-3', True), ('us-gov-west-1', False),
                                          ('us-gov-east-1', False)])
def test_documentdb_performance_insights(region, docdb):
    """Bug (audit 41): DocumentDB instance-based clusters support Performance Insights, except
    in the GovCloud Regions; Neptune does not ("Not supported by Neptune")."""
    off = {'PerformanceInsightsEnabled': False}
    dbs = [_db('docs-1', 'docdb', **off), _db('docs-2', 'docdb', PerformanceInsightsEnabled=True),
           _db('graph-1', 'neptune', **off), _db('app', **off)]
    assert _ids('check_no_performance_insights', 'check_no_performance_insights', dbs, region=region) == \
        (['docs-1', 'app'] if docdb else ['app'])


def _retention_listing(*clusters, error=None):
    """rds-006's DescribeDBClusters listing: (cluster id, BackupRetentionPeriod or None)."""
    def setup(aws, rds):
        if error:
            rds.add_client_error('describe_db_clusters', error, 'boom', 500, expected_params={})
        else:
            rds.add_response('describe_db_clusters', {'DBClusters': [
                dict({'DBClusterIdentifier': c}, **({} if days is None else {'BackupRetentionPeriod': days}))
                for c, days in clusters]}, {})
    return setup


def test_long_retention_of_neptune_and_documentdb_clusters():
    """Bug (audit 41): retention is a cluster setting on Neptune / DocumentDB (1 to 35 days),
    as on Aurora: one finding per non-production cluster, under the cluster's ARN."""
    dbs = [_db('graph-dev-1', 'neptune', DBClusterIdentifier='graph-dev', BackupRetentionPeriod=14),
           _db('graph-dev-2', 'neptune', DBClusterIdentifier='graph-dev', BackupRetentionPeriod=14),
           _db('graph-prod-1', 'neptune', DBClusterIdentifier='graph-prod', BackupRetentionPeriod=14),
           _db('docs-test-1', 'docdb', DBClusterIdentifier='docs-test', BackupRetentionPeriod=10),
           _db('docs-dev-1', 'docdb', DBClusterIdentifier='docs-dev', BackupRetentionPeriod=7),
           _db('app-dev', BackupRetentionPeriod=14)]
    errors, findings = _check('check_long_backup_retention', 'check_long_backup_retention', dbs,
                              setup=_retention_listing())   # (review: the clusters' values, none listed here)
    assert errors == []
    assert [(f.resource_id, f.arn) for f in findings] == [
        ('graph-dev', f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:graph-dev'),
        ('docs-test', f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:docs-test'),
        ('app-dev', f'arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:app-dev')]


def _cluster(identifier, writer, reader=None, **extra):
    members = [{'DBInstanceIdentifier': writer, 'IsClusterWriter': True}]
    if reader:
        members.append({'DBInstanceIdentifier': reader, 'IsClusterWriter': False})
    return dict({'DBClusterIdentifier': identifier, 'Engine': 'neptune', 'DBClusterMembers': members}, **extra)


def _clusters(*answers):
    """DescribeDBClusters answers, in order: (cluster id, DBCluster or an error code)."""
    def setup(aws, rds):
        for identifier, answer in answers:
            if isinstance(answer, str):
                rds.add_client_error('describe_db_clusters', answer, 'boom', 500,
                                     expected_params={'DBClusterIdentifier': identifier})
            else:
                rds.add_response('describe_db_clusters', {'DBClusters': [answer]},
                                 {'DBClusterIdentifier': identifier})
    return setup


def _neptune(identifier, cluster='graph', version='1.4.6.0', amvu=False):
    return _db(identifier, 'neptune', EngineVersion=version, AutoMinorVersionUpgrade=amvu,
               **({'DBClusterIdentifier': cluster} if cluster else {}))


def test_neptune_writer_without_auto_minor_upgrade():
    """Bug (audit 41): rds-014 skipped Neptune. Neptune reads AutoMinorVersionUpgrade on the
    writer instance, from engine release 1.3.0.0, outside a global database (Neptune User
    Guide, "Managing engine updates to your Neptune DB cluster")."""
    dbs = [_neptune('graph-w'), _neptune('graph-r'), _db('app', AutoMinorVersionUpgrade=False)]
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs,
                setup=_clusters(('graph', _cluster('graph', 'graph-w', 'graph-r')))) == ['graph-w', 'app']


@pytest.mark.parametrize('version,judged', [('1.3.0.0', True), ('1.4.6.0', True), ('1.10.0.0', True),
                                            ('2.0.0.0', True), ('1.2.1.0', False), ('1.2.1.0.R7', False),
                                            ('1.0.1.0.200463.0', False), ('', False), ('neptune', False),
                                            ('v1.4.6.0', False), ('1', False), ('1.3', True), ('1.13x.0', False)])
def test_neptune_engine_release(version, judged):
    """"AutoMinorVersionUpgrade is only effective for minor version upgrades above engine
    release 1.3.0.0": an older cluster is not reported."""
    # an older release: the cluster is not read (the stub refuses an unqueued call)
    answers = [('graph', _cluster('graph', 'graph-w'))] if judged else []
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', [_neptune('graph-w', version=version)],
                setup=_clusters(*answers)) == (['graph-w'] if judged else [])


def test_neptune_writer_found_among_the_members():
    """The writer is the member with IsClusterWriter, wherever it is listed; the engine is
    compared in any case."""
    dbs = [_neptune('graph-r'), _neptune('graph-w'), dict(_neptune('graph-r2'), Engine='Neptune')]
    cluster = _cluster('graph', 'graph-w', 'graph-r')
    cluster['DBClusterMembers'].reverse()
    cluster['DBClusterMembers'].append({'DBInstanceIdentifier': 'graph-r2', 'IsClusterWriter': False})
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs,
                setup=_clusters(('graph', cluster))) == ['graph-w']


def test_neptune_global_database_is_skipped():
    """"Automatic minor version upgrades don't apply to Neptune clusters that are part of a
    global database"."""
    dbs = [_neptune('graph-w'), _neptune('other-w', cluster='other')]
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs, setup=_clusters(
        ('graph', _cluster('graph', 'graph-w', GlobalClusterIdentifier='global-graph')),
        ('other', _cluster('other', 'other-w')))) == ['other-w']


def test_neptune_clusters_read_only_when_needed():
    """No DescribeDBClusters call without a Neptune instance whose setting is off (the stub
    refuses an unqueued call); one per cluster, read once."""
    dbs = [_neptune('graph-w', amvu=True), _db('docs-1', 'docdb', AutoMinorVersionUpgrade=False),
           _db('app', AutoMinorVersionUpgrade=False), _db('app-2', AutoMinorVersionUpgrade=True)]
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs) == ['app']
    dbs = [_neptune('graph-w'), _neptune('graph-r'), _neptune('old-w', cluster='old', version='1.2.0.0')]
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs,
                setup=_clusters(('graph', _cluster('graph', 'graph-w', 'graph-r')))) == ['graph-w']


def test_neptune_cluster_error_is_recorded():
    """A cluster that cannot be read is recorded; its instances are not reported, the other
    clusters' and the RDS instances still are."""
    dbs = [_neptune('graph-w'), _neptune('other-w', cluster='other'), _db('app', AutoMinorVersionUpgrade=False)]
    errors, findings = _check('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs, setup=_clusters(
        ('graph', 'InternalFailure'), ('other', _cluster('other', 'other-w'))))
    assert len(errors) == 1 and 'InternalFailure' in errors[0]
    assert [f.resource_id for f in findings] == ['other-w', 'app']


def test_neptune_instance_without_cluster_is_skipped():
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', [_neptune('graph-w', cluster=None)]) == []


@pytest.mark.parametrize('module,function,extra', [
    ('check_disabled_backups', 'check_disabled_backups', {}),                       # 1 to 35 days, cannot be 0
    ('check_default_username', 'check_default_username', {'MasterUsername': 'admin'}),   # a cluster setting
    ('check_gp2_storage', 'check_gp2_storage', {'StorageType': 'gp2', 'AllocatedStorage': 100}),
    ('check_outdated_engine', 'check_outdated_engine', {'EngineVersion': '1.0.1.0'}),
    ('check_multi_az_non_prod', 'check_multi_az_non_prod', {'MultiAZ': True}),     # RDS price of a standby
])
def test_checks_that_still_skip_them(module, function, extra):
    """Where the setting does not apply, or the price / metric is RDS's, both stay skipped."""
    dbs = [_db('graph-dev', 'neptune', **extra), _db('docs-dev', 'docdb', **extra)]
    assert _ids(module, function, dbs) == []


def test_rds_only_judged_engines():
    from kosty.providers.aws.services.rds._engines import rds_only
    dbs = [{'Engine': 'neptune'}, {'Engine': 'DocDB'}, {'Engine': 'mysql'}, {}]
    assert list(rds_only(dbs)) == [{'Engine': 'mysql'}, {}]
    assert list(rds_only(dbs, judged=('neptune',))) == [{'Engine': 'neptune'}, {'Engine': 'mysql'}, {}]
    assert list(rds_only(dbs, judged=('docdb',))) == [{'Engine': 'DocDB'}, {'Engine': 'mysql'}, {}]
    assert list(rds_only(dbs, judged=('neptune', 'docdb'))) == dbs


# --- 2. iam-012: a Deny on {"AWS": "*"} covers the AWS part of the Allow ---------------------
EC2 = {'Service': 'ec2.amazonaws.com'}
SAML = f'arn:aws:iam::{ACCOUNT_ID}:saml-provider/okta'
GH_SUB = {'StringLike': {'token.actions.githubusercontent.com:sub': 'repo:octo-org/app:*'}}
BOTH = ['sts:AssumeRole', 'sts:AssumeRoleWithWebIdentity']


@pytest.mark.parametrize('allow_p', [{'AWS': '*', **EC2}, {'AWS': ['*'], **EC2},
                                     {'AWS': ['*', f'arn:aws:iam::{OTHER}:root'], **EC2},
                                     {'AWS': '*', 'Federated': SAML}])
@pytest.mark.parametrize('deny_p', [{'AWS': '*'}, {'AWS': ['*']}, {'AWS': ['*', f'arn:aws:iam::{OTHER}:root']}, '*'])
@pytest.mark.parametrize('condition', [ORG_NOT, None])
def test_aws_star_deny_covers_the_aws_part(allow_p, deny_p, condition):
    """Bug (audit 41): ['critical'] — the Allow had another key than AWS: the Deny was judged
    both ways and not reading it kept the role open. A Service-only trust is never reported,
    nor a SAML provider (the account's own IdP)."""
    assert _iam012(_allow(allow_p, 'sts:AssumeRole'), _deny(deny_p, 'sts:AssumeRole', condition)) == []


def test_aws_part_still_judged():
    allow = _allow({'AWS': '*', **EC2}, 'sts:AssumeRole')
    assert _iam012(allow) == ['critical']
    assert _iam012(allow, _deny({'AWS': f'arn:aws:iam::{OTHER}:root'}, 'sts:AssumeRole', ORG_NOT)) == ['critical']
    assert _iam012(allow, _deny(EC2, 'sts:AssumeRole', ORG_NOT)) == ['critical']
    assert _iam012(allow, _deny({'AWS': '*'}, 'sts:AssumeRoleWithSAML', ORG_NOT)) == ['critical']   # other action
    # the Deny's own condition still decides: pinned to another account, HIGH
    assert _iam012(allow, _deny({'AWS': '*'}, 'sts:AssumeRole',
                                {'StringNotEquals': {'aws:PrincipalAccount': OTHER}})) == ['high']
    assert _iam012(_allow(EC2, 'sts:AssumeRole')) == []
    # an Allow to the string "*" keeps the both-ways reading (lot 159)
    assert _iam012(_allow('*', 'sts:AssumeRole'), _deny({'AWS': '*'}, 'sts:AssumeRole', ORG_NOT)) == ['critical']


def test_federated_part_judged_by_the_web_identity_rules():
    """The GitHub way in of Allow {"AWS": "*", "Federated": GitHub} is still reported, by its own
    rules, once the AWS part is closed by a Deny on {"AWS": "*"} (it was CRITICAL "allows any
    AWS principal"); pinned to one repository it lets nobody unpinned in."""
    allow = _allow({'AWS': '*', 'Federated': GITHUB}, BOTH)
    errors, found = _findings(allow, _deny({'AWS': '*'}, BOTH, ORG_NOT))
    assert errors == [] and [f[:2] for f in found] == [
        ('critical', 'Web identity role open to every identity of token.actions.githubusercontent.com '
                     '(no condition pins sub / job_workflow_ref / repository / repository_id / '
                     'repository_owner_id / enterprise_id)')]
    assert _iam012(_allow({'AWS': '*', 'Federated': GITHUB}, BOTH, GH_SUB), _deny({'AWS': '*'}, BOTH, ORG_NOT)) == []
    # a tenant provider: HIGH
    assert _iam012(_allow({'AWS': '*', 'Federated': EKS}, BOTH), _deny({'AWS': '*'}, BOTH, ORG_NOT)) == ['high']
    # a Deny closing the provider too closes everything
    assert _iam012(allow, _deny('*', BOTH)) == []
    assert _iam012(allow, _deny({'AWS': '*'}, BOTH), _deny({'Federated': GITHUB}, BOTH)) == []
    # the AWS part left open stays "any AWS principal" (the first, worst way in)
    errors, found = _findings(allow, _deny({'Federated': GITHUB}, BOTH))
    assert [f[:2] for f in found] == [('critical', 'Role trust policy allows any AWS principal (Principal: *)')]


def test_worst_of_the_aws_and_federated_parts():
    allow_aws_other = {'StringNotEquals': {'aws:PrincipalAccount': OTHER}}
    # AWS part HIGH (AssumeRole pinned to another account, web identity to the organization)
    denies = (_deny({'AWS': '*'}, 'sts:AssumeRole', allow_aws_other),
              _deny({'AWS': '*'}, 'sts:AssumeRoleWithWebIdentity', ORG_NOT))
    assert _iam012(_allow({'AWS': '*', 'Federated': SAML}, BOTH), *denies) == ['high']
    # ... and GitHub open: CRITICAL web identity
    errors, found = _findings(_allow({'AWS': '*', 'Federated': GITHUB}, BOTH), *denies)
    assert errors == [] and [f[0] for f in found] == ['critical'] and found[0][1].startswith('Web identity role open')
    # ... and EKS (tenant) HIGH: the AWS part's texts, first
    errors, found = _findings(_allow({'AWS': '*', 'Federated': EKS}, BOTH), *denies)
    assert errors == [] and found == [('high', 'Cross-account role without ExternalId',
                                       'Confused deputy attack vector')]
    # AWS part closed, EKS open: the EKS texts
    errors, found = _findings(_allow({'AWS': '*', 'Federated': EKS}, BOTH), _deny({'AWS': '*'}, BOTH, ORG_NOT))
    assert errors == [] and found[0][1].startswith('Web identity role open to every identity of oidc.eks.')
    # the statement does not allow web identity: the provider lets nobody in
    assert _iam012(_allow({'AWS': '*', 'Federated': GITHUB}, 'sts:AssumeRole'),
                   _deny({'AWS': '*'}, 'sts:AssumeRole', ORG_NOT)) == []


# --- 3. iam-012: aws:PrincipalArn names no account in an unsigned request ---------------------
IP = {'IpAddress': {'aws:SourceIp': '203.0.113.0/24'}}
OTHER_ROLE = f'arn:aws:iam::{OTHER}:role/x'
NOT_OTHER_ROLE = {'ArnNotEquals': {'aws:PrincipalArn': OTHER_ROLE}}
FEDERATED_ACTIONS = ['sts:AssumeRoleWithWebIdentity', 'sts:AssumeRoleWithSAML']


@pytest.mark.parametrize('action', FEDERATED_ACTIONS)
@pytest.mark.parametrize('deny_p', [{'AWS': '*'}, '*'])
@pytest.mark.parametrize('allow_p', ['*', {'AWS': '*'}])
def test_principal_arn_deny_in_an_unsigned_request(allow_p, deny_p, action):
    """Bug (audit 41): ['high'] — aws:PrincipalArn "is included in the request context for all
    signed requests"; an AssumeRoleWithWebIdentity / SAML request is not signed, so the "Deny
    unless another account's role" lets no such caller past (or, read as not matching it,
    the SourceIp pin remains): no other account's role comes in that way."""
    assert _iam012(_allow(allow_p, action, IP), _deny(deny_p, action, NOT_OTHER_ROLE)) == []
    # without the SourceIp pin either: the Deny still pins (it is not ignored)
    if allow_p == {'AWS': '*'}:
        assert _iam012(_allow(allow_p, action), _deny(deny_p, action, NOT_OTHER_ROLE)) == []


@pytest.mark.parametrize('action', FEDERATED_ACTIONS)
def test_principal_arn_allow_in_an_unsigned_request(action):
    # an Allow requiring another account's role lets no unsigned caller in
    assert _iam012(_allow('*', action, {'ArnEquals': {'aws:PrincipalArn': OTHER_ROLE}})) == []
    assert _iam012(_allow('*', action, {'ArnLike': {'aws:PrincipalArn': f'arn:aws:iam::{OTHER}:role/*'}})) == []


def test_principal_arn_still_names_the_account_of_assume_role():
    """sts:AssumeRole is signed: aws:PrincipalArn is there, its account counts (HIGH kept)."""
    assert _iam012(_allow('*', 'sts:AssumeRole', IP), _deny('*', 'sts:AssumeRole', NOT_OTHER_ROLE)) == ['high']
    assert _iam012(_allow('*', 'sts:AssumeRole', {'ArnEquals': {'aws:PrincipalArn': OTHER_ROLE}})) == ['high']
    both = ['sts:AssumeRole', 'sts:AssumeRoleWithWebIdentity']
    assert _iam012(_allow('*', both, IP), _deny('*', both, NOT_OTHER_ROLE)) == ['high']
    # the role's own account: no deputy
    own_role = {'ArnEquals': {'aws:PrincipalArn': f'arn:aws:iam::{ACCOUNT_ID}:role/x'}}
    assert _iam012(_allow('*', 'sts:AssumeRole', own_role)) == []


def test_condition_accounts_of_signed_and_unsigned_requests():
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import _condition_accounts
    condition = {'ArnEquals': {'aws:PrincipalArn': OTHER_ROLE}, 'StringEquals': {'aws:PrincipalAccount': OTHER}}
    assert _condition_accounts(condition) == [OTHER, OTHER]
    assert _condition_accounts(condition, signed=False) == [OTHER]   # aws:PrincipalAccount: stripped by the caller



# --- review of lot 162 --------------------------------------------------------------------
GH_WI = 'sts:AssumeRoleWithWebIdentity'
ORG_EQ = {'StringEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}
OTHER_ARN_EQ = {'ArnEquals': {'aws:PrincipalArn': OTHER_ROLE}}


@pytest.mark.parametrize('principal,action,condition,denies,expected', [
    # R: the Allow requires aws:PrincipalOrgID, which no token carries
    ({'AWS': '*', 'Federated': GITHUB}, BOTH, ORG_EQ, (), []),
    ({'Federated': GITHUB}, GH_WI, ORG_EQ, (), []),
    # M3 / M2: Deny "*" unless the organization refuses every token
    ({'AWS': '*', 'Federated': GITHUB}, BOTH, None, (('*', BOTH, ORG_NOT),), []),
    ({'Federated': GITHUB}, GH_WI, None, (('*', GH_WI, ORG_NOT),), []),
    ({'Federated': GITHUB}, GH_WI, None, (({'Federated': GITHUB}, GH_WI, ORG_NOT),), []),
    # M4: unless aws:PrincipalArn (absent too)
    ({'Federated': GITHUB}, GH_WI, None,
     (('*', GH_WI, {'ArnNotLike': {'aws:PrincipalArn': f'arn:aws:iam::{ACCOUNT_ID}:role/*'}}),), []),
    # A / A2: the AWS part keeps its HIGH (AssumeRole is signed), the GitHub part lets no token in
    ({'AWS': '*', 'Federated': GITHUB}, BOTH, OTHER_ARN_EQ, (), ['high']),
    ({'Federated': GITHUB}, GH_WI, OTHER_ARN_EQ, (), []),
    ({'Federated': GITHUB}, GH_WI, {'StringEquals': {'aws:PrincipalOrgPaths': 'o-abc123def4/r-ab12/ou-ab12-11111111/'}},
     (), []),
    ({'Federated': GITHUB}, GH_WI, {'ForAnyValue:StringLike': {'aws:PrincipalOrgPaths': 'o-abc123def4/*'}}, (), []),
    ({'Federated': GITHUB}, GH_WI, {'StringEquals': {'aws:SourceAccount': OTHER, 'aws:PrincipalOrgID': 'o-1'}}, (), []),
    ({'Federated': GITHUB}, GH_WI, None, (('*', GH_WI, {'StringNotEqualsIfExists': {'aws:PrincipalOrgID': 'o-1'}}),), []),
    ({'Federated': GITHUB}, GH_WI, None,
     (('*', GH_WI, {'StringNotEqualsIgnoreCase': {'aws:PrincipalOrgPaths': 'o-1/*'},
                    'ArnNotEquals': {'aws:PrincipalArn': OTHER_ROLE}}),), []),
])
def test_keys_absent_from_a_token_request(principal, action, condition, denies, expected):
    """Review of lot 162 (MEDIUM): ['critical'] — a condition on aws:PrincipalArn /
    aws:PrincipalOrgID / aws:PrincipalOrgPaths, which an unsigned AssumeRoleWithWebIdentity
    request does not carry (false when required, true when negated), was not read for the
    provider: the GitHub way in stayed "open"."""
    statements = [_allow(principal, action, condition)] + [_deny(*d) for d in denies]
    assert _iam012(*statements) == expected


@pytest.mark.parametrize('condition', [
    {'StringEqualsIfExists': {'aws:PrincipalOrgID': 'o-abc123def4'}},          # true without the key
    {'ForAllValues:StringEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}},     # true without values
    {'StringNotEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}},               # true without the key
    {'StringEquals': {'aws:PrincipalAccount': OTHER}},                         # present in every request
    {'StringEquals': {'token.actions.githubusercontent.com:aud': 'sts.amazonaws.com'}},   # pins no repository
    {'Null': {'aws:PrincipalOrgID': 'false'}},                                 # not read
])
def test_allow_conditions_that_are_no_pin(condition):
    assert _iam012(_allow({'Federated': GITHUB}, GH_WI, condition)) == ['critical']


@pytest.mark.parametrize('deny', [
    _deny({'AWS': '*'}, GH_WI, ORG_NOT),                                        # does not name the provider
    _deny({'Federated': EKS}, GH_WI, ORG_NOT),                                  # another provider
    _deny('*', 'sts:AssumeRole', ORG_NOT),                                      # another action
    {'Effect': 'Deny', 'Principal': '*', 'NotAction': GH_WI, 'Condition': ORG_NOT},
    _deny('*', GH_WI, {'ForAnyValue:StringNotEquals': {'aws:PrincipalOrgID': 'o-1'}}),   # not read
    _deny('*', GH_WI, {'StringNotEquals': {'aws:PrincipalOrgID': 'o-1', 'aws:PrincipalAccount': OTHER}}),
    _deny('*', GH_WI, dict(ORG_NOT, StringNotLike={'token.actions.githubusercontent.com:sub': 'repo:octo/*'})),
    _deny('*', GH_WI, {'StringNotEquals': {}}),
    _deny('*', GH_WI, {}),
    _deny('*', GH_WI, {'Null': {'aws:PrincipalOrgID': 'true'}}),
    _deny('*', GH_WI, {'Bool': {'aws:PrincipalIsAWSService': 'false'}}),
    _deny('*', GH_WI, ORG_NOT, Resource='*'),
    {'Effect': 'Deny', 'Principal': '*', 'Action': GH_WI, 'condition': ORG_NOT},
    {'Effect': 'Deny', 'Principal': '*', 'Action': GH_WI, 'Condition': ORG_NOT, 'condition': {}},
])
def test_denies_that_do_not_refuse_every_token(deny):
    assert _iam012(_allow({'Federated': GITHUB}, GH_WI), deny) == ['critical']


def test_aws_part_unchanged_by_the_absent_keys():
    # the AWS part of a mixed Allow is judged as before (signed AssumeRole requests carry the keys)
    assert _iam012(_allow({'AWS': '*', 'Federated': GITHUB}, 'sts:AssumeRole', OTHER_ARN_EQ)) == ['high']
    assert _iam012(_allow({'AWS': '*', 'Federated': GITHUB}, 'sts:AssumeRole'), _deny('*', 'sts:AssumeRole', ORG_NOT)) \
        == []
    # B: a Deny on {"AWS": "*"} still does not close the provider (lot 159)
    assert _iam012(_allow({'AWS': '*', 'Federated': GITHUB}, GH_WI), _deny({'AWS': '*'}, GH_WI, ORG_NOT)) == ['critical']


def test_neptune_risk_text():
    """Review of lot 162 (LOW): Neptune installs patch releases whatever the setting."""
    dbs = [_neptune('graph-w'), _db('app', AutoMinorVersionUpgrade=False)]
    errors, findings = _check('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs,
                              setup=_clusters(('graph', _cluster('graph', 'graph-w'))))
    assert errors == [] and [(f.resource_id, f.risk) for f in findings] == [
        ('graph-w', 'New minor engine versions are not applied automatically (patch releases still are)'),
        ('app', 'Missing security patches')]


def test_retention_read_on_the_cluster():
    """Review of lot 162: a cluster's retention is its own ("managed by the DB cluster"), read
    once per region; an instance without a listed value keeps its own."""
    dbs = [_db('graph-dev-1', 'neptune', DBClusterIdentifier='graph-dev', BackupRetentionPeriod=1),
           _db('aurora-dev-1', 'aurora-mysql', DBClusterIdentifier='aurora-dev', BackupRetentionPeriod=30),
           _db('docs-dev-1', 'docdb', DBClusterIdentifier='docs-dev', BackupRetentionPeriod=14),
           _db('maz-dev-1', 'postgres', DBClusterIdentifier='maz-dev', BackupRetentionPeriod=10),
           _db('app-dev', BackupRetentionPeriod=14)]
    errors, findings = _check('check_long_backup_retention', 'check_long_backup_retention', dbs, setup=_retention_listing(
        ('graph-dev', 21), ('aurora-dev', 3), ('maz-dev', None)))
    assert errors == []
    assert [(f.resource_id, f.issue) for f in findings] == [
        ('graph-dev', 'Backup retention 21 days on dev/test'), ('docs-dev', 'Backup retention 14 days on dev/test'),
        ('maz-dev', 'Backup retention 10 days on dev/test'), ('app-dev', 'Backup retention 14 days on dev/test')]


def test_retention_listing_error_keeps_the_instance_values():
    dbs = [_db('graph-dev-1', 'neptune', DBClusterIdentifier='graph-dev', BackupRetentionPeriod=14)]
    errors, findings = _check('check_long_backup_retention', 'check_long_backup_retention', dbs,
                              setup=_retention_listing(error='InternalFailure'))
    assert len(errors) == 1 and 'InternalFailure' in errors[0]
    assert [f.issue for f in findings] == ['Backup retention 14 days on dev/test']
    # no cluster member: no listing (the stub refuses an unqueued call)
    assert _ids('check_long_backup_retention', 'check_long_backup_retention',
                [_db('app-dev', BackupRetentionPeriod=14)]) == ['app-dev']
