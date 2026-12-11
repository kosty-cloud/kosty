"""Regression tests of lot 179 (audit 47, security).

1. iam-008 and iam-018 without GetAccountAuthorizationDetails (the per-principal fallback)
   ignored the permissions boundary: ListUsers / ListRoles do not return it and neither check
   asked GetUser / GetRole. AdministratorAccess within a read-only boundary was HIGH "Admin
   access without MFA" and CRITICAL "full administrator access (every escalation path)" (lot 176
   fixed iam-001 alone). The boundary is read (only when it can change the verdict) and applied
   as on the snapshot path.
2. iam-009 rated LOW "read-only" Get actions that return a password, token or credentials
   (elasticmapreduce:GetClusterSessionCredentials, redshift:GetIdentityCenterAuthToken,
   gamelift:GetComputeAuthToken ...) or stored data (ebs:GetSnapshotBlock ...).
3. cloudtrail-001 said "only the 90-day Event history remains" without reading the CloudTrail
   Lake event data stores, which keep management events up to 3,653 days.
4. Public exposure gave "SG restricted ✓" to a security group admitting half of the internet
   (0.0.0.0/1: an sg-005 "wide CIDR"): such a public CIDR counts as open to the internet.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py) or served by a local fake client.
import json
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ADMIN = {'Effect': 'Allow', 'Action': '*', 'Resource': '*'}
READ_ONLY = {'Effect': 'Allow', 'Action': 's3:Get*', 'Resource': '*'}
BOUNDARY = f'arn:aws:iam::{ACCOUNT_ID}:policy/ReadOnly'
AWS_ADMIN = 'arn:aws:iam::aws:policy/AdministratorAccess'


def _run(aws, call):
    with aws:
        with collect_contained_errors('lot179', 'global') as errors:
            result = call()
    return result, list(errors.messages)


def _doc(*statements):
    return json.dumps({'Version': '2012-10-17', 'Statement': list(statements)})


# --- 1. the permissions boundary on the IAM fallback path ----------------------------------------
def _entity(ptype, name, boundary=None):
    entity = {'Path': '/', f'{ptype}Name': name, f'{ptype}Id': ('AIDA' if ptype == 'User' else 'AROA')
              + name.upper().replace('-', 'X').ljust(17, 'X'), 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:{ptype.lower()}/{name}',
              'CreateDate': datetime(2020, 1, 1, tzinfo=timezone.utc)}
    if boundary:
        entity['PermissionsBoundary'] = {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': boundary}
    return entity


def _policy_reads(iam, ptype, name, statements=(), attached=()):
    """_get_actions' calls for a principal: one inline policy, attached policies, no group."""
    kind, key = ptype.lower(), f'{ptype}Name'
    iam.add_response(f'list_{kind}_policies', {'PolicyNames': ['p'] if statements else []}, {key: name})
    if statements:
        iam.add_response(f'get_{kind}_policy', {key: name, 'PolicyName': 'p', 'PolicyDocument': _doc(*statements)},
                         {key: name, 'PolicyName': 'p'})
    iam.add_response(f'list_attached_{kind}_policies', {'AttachedPolicies': [
        {'PolicyName': a.rsplit('/', 1)[-1], 'PolicyArn': a} for a in attached]}, {key: name})
    if ptype == 'User':
        iam.add_response('list_groups_for_user', {'Groups': []}, {key: name})


def _boundary_reads(iam, ptype, name, boundary, statements=(READ_ONLY,), entity_error=None, policy_error=None):
    """GetUser / GetRole (with *boundary*), then the boundary policy's document."""
    key = f'{ptype}Name'
    if entity_error:
        iam.add_client_error(f'get_{ptype.lower()}', entity_error, expected_params={key: name})
        return
    iam.add_response(f'get_{ptype.lower()}', {ptype: _entity(ptype, name, boundary)}, {key: name})
    if boundary is None or boundary == AWS_ADMIN:
        return   # AdministratorAccess: its well-known document, no call
    if policy_error:
        iam.add_client_error('get_policy', policy_error, expected_params={'PolicyArn': boundary})
        return
    iam.add_response('get_policy', {'Policy': {'PolicyName': boundary.rsplit('/', 1)[-1], 'Arn': boundary,
                                               'DefaultVersionId': 'v1'}}, {'PolicyArn': boundary})
    iam.add_response('get_policy_version', {'PolicyVersion': {'VersionId': 'v1', 'IsDefaultVersion': True,
                                                              'Document': _doc(*statements)}},
                     {'PolicyArn': boundary, 'VersionId': 'v1'})


# Stubbed, not moto: moto's GetUser (and the user entries of its GetAccountAuthorizationDetails)
# do not return a user's PermissionsBoundary, which AWS returns (IAM API Reference, "User").
def _iam_008(boundary, expected_admin, **reads):
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    aws = StubbedAWS().no_iam_authorization_details()
    iam = aws.stub('iam')
    iam.add_response('list_users', {'Users': [_entity('User', 'alice')]})
    _policy_reads(iam, 'User', 'alice', attached=[AWS_ADMIN])
    _boundary_reads(iam, 'User', 'alice', boundary, **reads)
    if expected_admin:
        iam.add_response('list_mfa_devices', {'MFADevices': []}, {'UserName': 'alice'})
    findings, errors = _run(aws, lambda: check_admin_no_mfa(session=aws.session, region='global'))
    return [(f.resource_id, f.severity.value, f.issue) for f in findings], errors


NO_MFA = [('alice', 'high', 'Admin access without MFA')]


@pytest.mark.parametrize('boundary,reads,expected,error', [
    (BOUNDARY, {}, [], None),          # observed (bf925f5): HIGH "Admin access without MFA"
    (None, {}, NO_MFA, None),
    (AWS_ADMIN, {}, NO_MFA, None),     # a boundary allowing everything caps nothing
    (BOUNDARY, {'statements': (ADMIN,)}, NO_MFA, None),
    (BOUNDARY, {'policy_error': 'AccessDenied'}, NO_MFA, 'AccessDenied'),   # unreadable: ignored, recorded
    (BOUNDARY, {'entity_error': 'AccessDenied'}, NO_MFA, 'AccessDenied'),   # GetUser refused: idem
])
def test_iam_008_fallback_honours_the_permissions_boundary(boundary, reads, expected, error):
    findings, errors = _iam_008(boundary, bool(expected), **reads)
    assert findings == expected
    assert (error in ' '.join(errors)) if error else errors == []


def test_iam_008_fallback_reads_no_boundary_for_a_user_who_is_not_admin():
    """GetUser only for an admin (the stubs are strict: an unexpected GetUser fails)."""
    from kosty.providers.aws.services.iam.check_admin_no_mfa import check_admin_no_mfa
    aws = StubbedAWS().no_iam_authorization_details()
    iam = aws.stub('iam')
    iam.add_response('list_users', {'Users': [_entity('User', 'bob')]})
    _policy_reads(iam, 'User', 'bob', [{'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'}])
    findings, errors = _run(aws, lambda: check_admin_no_mfa(session=aws.session, region='global'))
    assert findings == [] and errors == []


IAM_ALL = {'Effect': 'Allow', 'Action': 'iam:*', 'Resource': '*'}
PUT_ROLE_POLICY = {'Effect': 'Allow', 'Action': 'iam:PutRolePolicy', 'Resource': '*'}
S3 = {'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'}


def _iam_018(principals):
    """iam-018 on the fallback path; *principals*: (ptype, name, statements, attached, boundary
    reads or None when GetUser / GetRole must not be asked)."""
    from kosty.providers.aws.services.iam.check_privilege_escalation import check_privilege_escalation
    aws = StubbedAWS().no_iam_authorization_details()
    iam = aws.stub('iam')
    iam.add_response('list_users', {'Users': [_entity('User', p[1]) for p in principals if p[0] == 'User']})
    iam.add_response('list_roles', {'Roles': [_entity('Role', p[1]) for p in principals if p[0] == 'Role']})
    for ptype, name, statements, attached, reads in [p for p in principals if p[0] == 'User'] + \
            [p for p in principals if p[0] == 'Role']:
        _policy_reads(iam, ptype, name, statements, attached)
        if reads is not None:
            _boundary_reads(iam, ptype, name, **reads)
    findings, errors = _run(aws, lambda: check_privilege_escalation(session=aws.session, region='global'))
    return sorted((f.resource_id, f.issue, f.risk) for f in findings), errors


def test_iam_018_fallback_honours_the_permissions_boundary():
    """Observed (bf925f5): bounded-user / bounded-admin CRITICAL "full administrator access (every
    escalation path)", bounded-writer CRITICAL "can escalate via PutRolePolicy"."""
    findings, errors = _iam_018([
        ('User', 'bounded-user', (), [AWS_ADMIN], {'boundary': BOUNDARY}),
        ('Role', 'bounded-admin', [ADMIN], (), {'boundary': BOUNDARY}),
        ('Role', 'bounded-writer', [PUT_ROLE_POLICY], (), {'boundary': BOUNDARY}),
        ('Role', 'reader', [S3], (), None),   # no finding without a boundary: GetRole not asked
        ('Role', 'writer', [PUT_ROLE_POLICY], (), {'boundary': None}),
        ('Role', 'admin-in-admin', [ADMIN], (), {'boundary': AWS_ADMIN}),
        # an AWS-managed boundary is no policy of its own: a grant on its ARN stays one resource
        ('Role', 'aws-bounded-writer', [S3, {'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion',
                                             'Resource': AWS_ADMIN}], (), {'boundary': AWS_ADMIN}),
    ])
    assert errors == []
    assert findings == [
        ('admin-in-admin', 'Role has full administrator access (every escalation path)',
         'Already administrator: can grant itself or anyone any permission'),
        ('writer', 'Role can escalate via PutRolePolicy', 'Can create inline admin on assumable role')]


def test_iam_018_fallback_boundary_unreadable_is_ignored_and_recorded():
    for reads in ({'boundary': BOUNDARY, 'policy_error': 'AccessDenied'}, {'boundary': None, 'entity_error': 'AccessDenied'}):
        findings, errors = _iam_018([('Role', 'admin', [ADMIN], (), reads)])
        assert [f[1] for f in findings] == ['Role has full administrator access (every escalation path)']
        assert 'AccessDenied' in ' '.join(errors), reads


def test_iam_018_fallback_paths_only_a_boundary_opens():
    """Deleting its own boundary is a path only under one (the snapshot path reported it, the
    fallback never: no boundary); a grant on its boundary policy by ARN counts once that policy
    is known as its boundary (GetRole asked though no finding without it)."""
    lift = {'Effect': 'Allow', 'Action': ['s3:*', 'iam:DeleteRolePermissionsBoundary'], 'Resource': '*'}
    rewrite = {'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion', 'Resource': BOUNDARY}
    findings, errors = _iam_018([
        ('Role', 'lifter', [IAM_ALL], (), {'boundary': BOUNDARY, 'statements': (lift,)}),
        ('Role', 'rewriter', [S3, rewrite], (), {'boundary': BOUNDARY, 'statements': (S3, IAM_ALL)}),
    ])
    assert errors == []
    assert findings == [
        ('lifter', 'Role can escalate via DeleteRolePermissionsBoundary', 'Can delete its own permissions boundary'),
        ('rewriter', 'Role can escalate via CreatePolicyVersion', 'Can rewrite its own permissions boundary')]


# Fallback and snapshot paths agree: the snapshot below lists no holders (so, like the
# fallback, every own policy counts as shared) and one version per policy (the fallback reads none).
class _Snap:
    def __init__(self, docs):
        self.docs = docs

    def user_groups(self, detail):
        return []

    def policy_document(self, arn):
        return self.docs.get(arn)


class _FakeIAM:
    """The fallback path's reads of one principal, from the same documents."""

    def __init__(self, detail, docs, inline_key):
        self.detail, self.docs, self.inline = detail, docs, detail[inline_key]
        self.asked = []

    def can_paginate(self, operation):
        return False

    def list_role_policies(self, **kwargs):
        return {'PolicyNames': [p['PolicyName'] for p in self.inline]}
    list_user_policies = list_role_policies

    def get_role_policy(self, PolicyName, **kwargs):
        return {'PolicyDocument': next(p['PolicyDocument'] for p in self.inline if p['PolicyName'] == PolicyName)}
    get_user_policy = get_role_policy

    def list_attached_role_policies(self, **kwargs):
        return {'AttachedPolicies': self.detail['AttachedManagedPolicies']}
    list_attached_user_policies = list_attached_role_policies

    def list_groups_for_user(self, **kwargs):
        return {'Groups': []}

    def get_role(self, **kwargs):
        self.asked.append('GetRole')
        return {'Role': self.detail}

    def get_user(self, **kwargs):
        self.asked.append('GetUser')
        return {'User': self.detail}

    def get_policy(self, PolicyArn):
        if PolicyArn not in self.docs:
            raise ClientError({'Error': {'Code': 'NoSuchEntity', 'Message': 'none'}}, 'GetPolicy')
        return {'Policy': {'Arn': PolicyArn, 'DefaultVersionId': 'v1'}}

    def get_policy_version(self, PolicyArn, VersionId):
        return {'PolicyVersion': {'Document': self.docs[PolicyArn]}}


def _verdict(perms):
    from kosty.providers.aws.services.iam import _permissions as P
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _matches
    if not perms:
        return []
    if P.grants_everything(perms):
        return ['ADMIN']
    return sorted(name for name, pattern in ESCALATION_PATTERNS.items() if _matches(perms, pattern))


def _both_paths(ptype, statements, boundary=None, managed=(), docs=None):
    from kosty.providers.aws.services.iam import _permissions as P
    from kosty.providers.aws.services.iam.check_privilege_escalation import _boundary_may_matter
    name = 'me'
    arn = f'arn:aws:iam::{ACCOUNT_ID}:{ptype.lower()}/{name}'
    inline_key = 'UserPolicyList' if ptype == 'User' else 'RolePolicyList'
    docs = dict(docs or {})
    detail = {'Arn': arn, 'Path': '/', f'{ptype}Name': name, inline_key: [{'PolicyName': 'p', 'PolicyDocument': _doc(*statements)}],
              'AttachedManagedPolicies': []}
    for index, document in enumerate(managed):
        policy = f'arn:aws:iam::{ACCOUNT_ID}:policy/m{index}'
        docs[policy] = _doc(*document)
        detail['AttachedManagedPolicies'].append({'PolicyName': f'm{index}', 'PolicyArn': policy})
    if boundary is not None:
        docs.setdefault(BOUNDARY, _doc(*boundary))
        detail['PermissionsBoundary'] = {'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': BOUNDARY}
    snapshot = _verdict(P.permissions_from_snapshot(_Snap(docs), ptype, detail, None))
    fake = _FakeIAM(detail, docs, inline_key)
    with collect_contained_errors('lot179', 'global') as errors:
        perms = P._get_actions(fake, ptype, name, arn)
        if _boundary_may_matter(perms):
            P.apply_boundary(fake, perms, P.boundary_arn_of(fake, ptype, name))
        fallback = _verdict(perms)
    assert list(errors.messages) == []
    return snapshot, fallback, fake.asked


GUARDED_PUT = {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': '*',
               'Condition': {'StringEquals': {'iam:PermissionsBoundary': f'arn:aws:iam::{ACCOUNT_ID}:policy/Open'}}}
PARITY = [
    # (ptype, identity statements, boundary statements, attached managed documents, extra policies)
    ('Role', [ADMIN], [READ_ONLY], (), None),
    ('User', [ADMIN], [READ_ONLY], (), None),
    ('Role', [ADMIN], [ADMIN], (), None),
    ('Role', [IAM_ALL], [S3, {'Effect': 'Allow', 'Action': 'iam:DeleteRolePermissionsBoundary', 'Resource': '*'}], (), None),
    ('User', [IAM_ALL], [S3, {'Effect': 'Allow', 'Action': 'iam:PutUserPermissionsBoundary', 'Resource': '*'}], (), None),
    ('Role', [S3, {'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion', 'Resource': BOUNDARY}], [S3, IAM_ALL], (), None),
    ('Role', [PUT_ROLE_POLICY], [READ_ONLY], (), None),
    ('Role', [PUT_ROLE_POLICY], [IAM_ALL], (), None),
    ('Role', [{'Effect': 'Allow', 'Action': 'iam:PutRolePolicy', 'Resource': f'arn:aws:iam::{ACCOUNT_ID}:role/me'}],
     [IAM_ALL], (), None),
    # writes to its attached policy under a boundary: holders unknown, the policy counts as shared
    ('Role', [], [IAM_ALL], ([{'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion',
                               'Resource': f'arn:aws:iam::{ACCOUNT_ID}:policy/m0'}],), None),
    # its boundary denying what its policies grant on its boundary policy
    ('Role', [{'Effect': 'Allow', 'Action': 'iam:*', 'Resource': BOUNDARY}],
     [IAM_ALL, {'Effect': 'Deny', 'Action': 'iam:CreatePolicyVersion', 'Resource': BOUNDARY}], (), None),
    # Put*PermissionsBoundary allowed for one named policy only: read as a candidate
    ('Role', [PUT_ROLE_POLICY, GUARDED_PUT], [S3, {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary',
                                                   'Resource': '*'}], (),
     {f'arn:aws:iam::{ACCOUNT_ID}:policy/Open': _doc(ADMIN)}),
    ('Role', [PUT_ROLE_POLICY, GUARDED_PUT], [S3, {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary',
                                                   'Resource': '*'}], (),
     {f'arn:aws:iam::{ACCOUNT_ID}:policy/Open': _doc(S3)}),
    ('Role', [PUT_ROLE_POLICY, GUARDED_PUT], [S3, {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary',
                                                   'Resource': '*'}], (), None),   # the named policy: none
    ('Role', [{'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': '*'}], [READ_ONLY], (), None),
    # the iam:PermissionsBoundary condition in the boundary itself names the candidate
    ('Role', [PUT_ROLE_POLICY, {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary', 'Resource': '*'}],
     [S3, GUARDED_PUT], (), {f'arn:aws:iam::{ACCOUNT_ID}:policy/Open': _doc(ADMIN)}),
    # a write on its attached policy that the boundary allows, alone: that policy may be another
    # principal's too (holders unknown: shared), so writing it is a path
    ('Role', [], [{'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion', 'Resource': f'arn:aws:iam::{ACCOUNT_ID}:policy/m0'}],
     ([{'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion', 'Resource': f'arn:aws:iam::{ACCOUNT_ID}:policy/m0'}],),
     None),
]


@pytest.mark.parametrize('ptype,statements,boundary,managed,docs', PARITY)
def test_iam_018_fallback_agrees_with_the_snapshot_path(ptype, statements, boundary, managed, docs):
    snapshot, fallback, _asked = _both_paths(ptype, statements, boundary, managed, docs)
    assert fallback == snapshot


def test_fallback_boundary_fields():
    """apply_boundary sets what permissions_from_snapshot sets (holders unknown: shared)."""
    from kosty.providers.aws.services.iam import _permissions as P
    detail = {'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/me', 'RoleName': 'me', 'RolePolicyList': [], 'AttachedManagedPolicies': [
        {'PolicyName': 'm0', 'PolicyArn': f'arn:aws:iam::{ACCOUNT_ID}:policy/m0'}]}
    fake = _FakeIAM(detail, {f'arn:aws:iam::{ACCOUNT_ID}:policy/m0': _doc(S3), BOUNDARY: _doc(S3)}, 'RolePolicyList')
    with collect_contained_errors('lot179', 'global') as errors:
        perms = P._get_actions(fake, 'Role', 'me', detail['Arn'])
        P.apply_boundary(fake, perms, BOUNDARY)
    assert list(errors.messages) == []
    assert (perms.boundary_arn, perms.own_boundary, perms.shared_policies) == (
        BOUNDARY, {BOUNDARY: False}, {BOUNDARY, f'arn:aws:iam::{ACCOUNT_ID}:policy/m0'})
    assert perms.boundary is not None and perms.boundary.own_boundary == {BOUNDARY: False}
    untouched = P._get_actions(fake, 'Role', 'me', detail['Arn'])
    P.apply_boundary(fake, untouched, None)
    assert (untouched.boundary, untouched.boundary_arn, untouched.shared_policies) == (None, None, set())


def test_parity_cases_are_not_trivial():
    """The parity cases cover both verdicts and paths only a boundary opens."""
    verdicts = [_both_paths(*case)[0] for case in PARITY]
    assert [] in verdicts and ['ADMIN'] in verdicts
    assert {'DeleteRolePermissionsBoundary', 'PutUserPermissionsBoundary', 'PutRolePermissionsBoundary',
            'CreatePolicyVersion', 'PutRolePolicy'} <= {name for v in verdicts for name in v}


@pytest.mark.parametrize('statements,asked', [
    ([S3], []),                                                         # nothing a boundary changes
    ([{'Effect': 'Allow', 'Action': 'iam:Get*', 'Resource': '*'}], []),
    ([PUT_ROLE_POLICY], ['GetRole']),                                   # a finding
    ([S3, {'Effect': 'Allow', 'Action': 'iam:CreatePolicy*', 'Resource': BOUNDARY}], ['GetRole']),
    ([S3, {'Effect': 'Allow', 'Action': 'iam:SetDefaultPolicyVersion', 'Resource': BOUNDARY}], ['GetRole']),
    ([S3, {'Effect': 'Allow', 'Action': 'iam:DeleteRolePermissionsBoundary',
           'Resource': f'arn:aws:iam::{ACCOUNT_ID}:role/me'}], ['GetRole']),
    ([S3, {'Effect': 'Allow', 'Action': 'iam:PutRolePermissionsBoundary',
           'Resource': f'arn:aws:iam::{ACCOUNT_ID}:role/me'}], ['GetRole']),
    ([{'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': f'arn:aws:s3:::b'}], ['GetRole']),   # NotAction: any
])
def test_iam_018_fallback_asks_for_the_boundary_only_when_it_may_matter(statements, asked):
    assert _both_paths('Role', statements, [IAM_ALL])[2] == asked


# --- 2. iam-009: Get actions returning secrets or stored data ----------------------------------
NEW_SENSITIVE = [
    'elasticmapreduce:GetClusterSessionCredentials', 'elasticmapreduce:GetSessionEndpoint',
    'emr-serverless:GetSessionEndpoint', 'athena:GetSessionEndpoint', 'glue:GetSessionEndpoint',
    'redshift:GetIdentityCenterAuthToken', 'redshift-serverless:GetIdentityCenterAuthToken',
    'gamelift:GetComputeAuthToken',
    'codepipeline:GetJobDetails', 'codepipeline:GetThirdPartyJobDetails', 'datazone:GetEnvironmentCredentials',
    'datazone:GetConnection', 'cognito-identity:GetOpenIdTokenForDeveloperIdentity',
    'pca-connector-scep:GetChallengePassword', 'bedrock-agentcore:GetResourceApiKey',
    'bedrock-agentcore:GetResourceOauth2Token', 'finspace:GetKxConnectionString',
    'acm:GetAcmeExternalAccountBindingCredentials', 'kinesisvideo:GetIceServerConfig',
    'amplify:GetApp', 'amplify:GetBranch', 'glue:GetJob', 'glue:GetJobs', 'glue:BatchGetJobs', 'iot:GetTopicRule',
    'iot:GetTopicRuleDestination', 'ebs:GetSnapshotBlock', 'glacier:GetJobOutput', 'mediastore:GetObject',
    'kinesisvideo:GetMedia', 'kinesisvideo:GetClip', 'kinesisvideo:GetMediaForFragmentList',
    'kinesisvideo:GetHLSStreamingSessionURL', 'kinesisvideo:GetDASHStreamingSessionURL', 'omics:GetReadSet',
    'omics:GetReference', 'medical-imaging:GetImageFrame', 'medical-imaging:GetImageSetMetadata',
    'workmailmessageflow:GetRawMessageContent', 'athena:GetQueryResultsStream',
    'athena:GetQueryResultStream', 'appconfig:GetLatestConfiguration', 'appconfig:GetConfiguration',
    'appconfig:GetHostedConfigurationVersion', 'iot:GetThingShadow',
    'ebs:Get*', 'kinesisvideo:GetM*', 'omics:Get*',
]


def _iam_009(action):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    return _wildcard_finding({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action,
                                                                      'Resource': '*'}]})


@pytest.mark.parametrize('action', NEW_SENSITIVE)
def test_iam_009_secret_and_data_returning_reads(action):
    """Observed (bf925f5): LOW "grants read-only actions on Resource:*" (r_iam009.py)."""
    assert _iam_009(action) == ('high', 'allows sensitive reads on Resource:*')


@pytest.mark.parametrize('action', [
    # the caller's own credentials, a generated value, metadata, public keys: still read-only
    'sts:GetSessionToken', 'sts:GetFederationToken', 'ecr:GetAuthorizationToken', 'codeartifact:GetAuthorizationToken',
    'secretsmanager:GetRandomPassword', 'secretsmanager:BatchGetSecretValue', 'kms:GetPublicKey',
    'lightsail:GetBucketAccessKeys', 'amplify:ListApps', 'glue:GetTables', 'ebs:ListSnapshotBlocks',
    'kinesisvideo:GetDataEndpoint', 'omics:GetReadSetMetadata', 'appconfig:GetApplication', 'iot:GetPolicy',
    # (lot 182: codepipeline:GetPipeline returns PLAINTEXT environment variables: sensitive now)
    'athena:GetQueryExecution', 'codepipeline:GetPipelineState', 'datazone:GetDomain', 'lakeformation:GetDataLakeSettings',
    # reviews of lot 179: credentials / data limited by the caller's own Lake Formation / S3 Access Grants grants
    'lakeformation:GetDataAccess', 's3:GetDataAccess', 'lakeformation:GetTemporaryGlueTableCredentials',
    'lakeformation:GetTemporaryGluePartitionCredentials', 'lakeformation:GetWorkUnitResults', 'lakeformation:Get*',
])
def test_iam_009_metadata_reads_stay_low(action):
    assert _iam_009(action) == ('low', 'grants read-only actions on Resource:*')


def test_iam_009_lake_formation_data_analyst_stays_low():
    """AWS's suggested Lake Formation data analyst policy (Lake Formation Developer Guide, "Lake
    Formation personas and IAM permissions reference") allows lakeformation:GetDataAccess on "*"."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    analyst = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': [
        'lakeformation:GetDataAccess', 'glue:GetTable', 'glue:GetTables', 'glue:SearchTables', 'glue:GetDatabase',
        'glue:GetDatabases', 'glue:GetPartitions', 'lakeformation:GetResourceLFTags', 'lakeformation:ListLFTags',
        'lakeformation:GetLFTag', 'lakeformation:SearchTablesByLFTags', 'lakeformation:SearchDatabasesByLFTags'],
        'Resource': '*'}]}
    assert _wildcard_finding(analyst) == ('low', 'grants read-only actions on Resource:*')


# --- 3. cloudtrail-001: CloudTrail Lake event data stores ----------------------------------------
TRAIL_ARN = f'arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/t'


def _store(name, status='ENABLED', read=None, category='Management', narrow=None, region='us-east-1', multi=True):
    """A GetEventDataStore answer; *narrow*: one more field selector."""
    fields = [{'Field': 'eventCategory', 'Equals': [category]}]
    if read is not None:
        fields.append({'Field': 'readOnly', 'Equals': [read]})
    if narrow:
        fields.append(narrow)
    return {'EventDataStoreArn': f'arn:aws:cloudtrail:{region}:{ACCOUNT_ID}:eventdatastore/{name}', 'Name': name,
            'Status': status, 'MultiRegionEnabled': multi, 'OrganizationEnabled': False, 'RetentionPeriod': 2557,
            'AdvancedEventSelectors': [{'Name': 'm', 'FieldSelectors': fields}]}


def _listed(stores):
    """ListEventDataStores as AWS answers now: ARN and name only (botocore's model: Status,
    AdvancedEventSelectors ... "no longer returned by ListEventDataStores")."""
    return [{'EventDataStoreArn': store['EventDataStoreArn'], 'Name': store['Name']} for store in stores]


def _cloudtrail(stores, stopped=False, error=None, pages=None, unreadable=(), deleted=()):
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    ct = aws.stub('cloudtrail')
    trails = [{'Name': 't', 'TrailARN': TRAIL_ARN, 'HomeRegion': 'us-east-1', 'IsMultiRegionTrail': True}] if stopped else []
    ct.add_response('describe_trails', {'trailList': trails}, {'includeShadowTrails': True})
    if stopped:
        ct.add_response('get_trail_status', {'IsLogging': False}, {'Name': TRAIL_ARN})

    def gets(batch):
        for store in batch:
            params = {'EventDataStore': store['EventDataStoreArn']}
            if store['Name'] in unreadable:
                ct.add_client_error('get_event_data_store', 'AccessDeniedException', expected_params=params)
            elif store['Name'] in deleted:
                ct.add_client_error('get_event_data_store', 'EventDataStoreNotFoundException', expected_params=params)
            else:
                ct.add_response('get_event_data_store', store, params)
    if error:
        ct.add_client_error('list_event_data_stores', error, expected_params={})
    elif pages:
        ct.add_response('list_event_data_stores', {'EventDataStores': _listed(stores), 'NextToken': 'next'}, {})
        gets(stores)
        ct.add_response('list_event_data_stores', {'EventDataStores': _listed(pages)}, {'NextToken': 'next'})
        gets(pages)
    else:
        ct.add_response('list_event_data_stores', {'EventDataStores': _listed(stores)}, {})
        gets(stores)
    with aws:
        with collect_contained_errors('lot179', aws.region) as errors:
            findings = check_not_enabled(session=aws.session, region=aws.region)
    (finding,) = findings
    return finding.issue, finding.severity.value, finding.risk, list(errors.messages)


LAKE_FULL = ('No trail delivers API activity to S3 or CloudWatch Logs (CloudTrail.1 wants a multi-region trail);'
             ' CloudTrail Lake event data store(s) {} record the read and write management events')
# lot 182: both name an organization event data store, which member accounts do not see
NONE = ('No trail or CloudTrail Lake event data store of this region records management events: unless a'
        ' multi-region event data store of another region or an organization event data store (member accounts'
        ' do not see it) does, only the 90-day Event history of management events remains (no data events,'
        ' nothing kept beyond 90 days or delivered to S3 / CloudWatch Logs)')
UNKNOWN = ('No trail records API activity and the CloudTrail Lake event data stores could not be read:'
           ' unless one of them or an organization event data store (member accounts do not see it) records'
           ' management events, only the 90-day Event history of them remains (no data events, nothing kept'
           ' beyond 90 days or delivered to S3 / CloudWatch Logs)')


def _part(*stores):
    return ('No trail records API activity; CloudTrail Lake event data store(s) ' + ', '.join(stores)
            + ' record part of the management events (CloudTrail.1: read and write)')


LOGIN = {'Field': 'eventName', 'Equals': ['ConsoleLogin']}


@pytest.mark.parametrize('stopped', [False, True])
@pytest.mark.parametrize('stores,severity,risk', [
    # observed (bf925f5): CRITICAL "No trail records API activity: only the 90-day Event history ..." (r_ct.py)
    ([_store('lake')], 'medium', LAKE_FULL.format('lake')),
    ([_store('reads', read='true'), _store('writes', read='false')], 'medium', LAKE_FULL.format('reads, writes')),   # each part
    ([_store('data', category='Data'), _store('lake')], 'medium', LAKE_FULL.format('lake')),   # only those recording them
    ([_store('lake', read='true')], 'high', _part('lake (all read events)')),
    ([_store('lake', read='false')], 'high', _part('lake (all write events)')),
    # review of lot 179: selectors narrowed by another field or operator record part of the events
    ([_store('logins', narrow=LOGIN)], 'high', _part('logins (selected events only)')),
    ([_store('bob', narrow={'Field': 'userIdentity.arn', 'Equals': [f'arn:aws:iam::{ACCOUNT_ID}:user/bob']})],
     'high', _part('bob (selected events only)')),
    ([_store('iam', read='false', narrow={'Field': 'eventSource', 'Equals': ['iam.amazonaws.com']})],
     'high', _part('iam (selected events only)')),
    ([_store('console', narrow={'Field': 'sessionCredentialFromConsole', 'Equals': ['true']})],
     'high', _part('console (selected events only)')),
    ([dict(_store('not-read'), AdvancedEventSelectors=[{'FieldSelectors': [
        {'Field': 'eventCategory', 'Equals': ['Management']}, {'Field': 'readOnly', 'NotEquals': ['true']}]}])],
     'high', _part('not-read (selected events only)')),
    ([_store('reads', read='true'), _store('logins', narrow=LOGIN)], 'high',
     _part('reads (all read events)', 'logins (selected events only)')),
    ([], 'critical', NONE),
    ([_store('stopped', status='STOPPED_INGESTION'), _store('new', status='CREATED'),
      _store('going', status='PENDING_DELETION')], 'critical', NONE),
    ([_store('data', category='Data'), _store('config', category='ConfigurationItem')], 'critical', NONE),
    ([dict(_store('bare'), AdvancedEventSelectors=[])], 'critical', NONE),
    # review 2 of lot 179: a store counts for the region it is in, or every region when multi-region
    ([_store('here', multi=False)], 'medium', LAKE_FULL.format('here')),
    ([_store('there', region='eu-west-1', multi=False)], 'critical', NONE),
    ([_store('there', region='eu-west-1', multi=False, read='true'), _store('all', region='eu-west-1', read='false')],
     'high', _part('all (all write events)')),
    ([{k: v for k, v in _store('unsaid', region='eu-west-1').items() if k != 'MultiRegionEnabled'}], 'critical', NONE),
])
def test_cloudtrail_001_reads_cloudtrail_lake(stores, severity, risk, stopped):
    issue, level, text, errors = _cloudtrail(stores, stopped)
    assert (level, text, errors) == (severity, risk, [])
    assert issue == ('CloudTrail trail(s) exist but logging is stopped' if stopped else 'No CloudTrail trail configured')


def test_cloudtrail_001_lake_pages_are_all_read():
    assert _cloudtrail([_store('stopped', status='STOPPED_INGESTION')], pages=[_store('lake')])[1:3] == (
        'medium', LAKE_FULL.format('lake'))


def test_cloudtrail_001_lake_unreadable_is_unknown():
    issue, level, text, errors = _cloudtrail([], error='AccessDeniedException')
    assert (level, text) == ('critical', UNKNOWN) and 'AccessDenied' in ' '.join(errors)


@pytest.mark.parametrize('stores,unreadable,severity,risk', [
    # review of lot 179: a store GetEventDataStore cannot read is unknown, never "none"
    ([_store('lake')], ('lake',), 'critical', UNKNOWN),
    ([_store('lake'), _store('other')], ('other',), 'medium', LAKE_FULL.format('lake')),   # the others record them all
    ([_store('reads', read='true'), _store('other')], ('other',), 'critical', UNKNOWN),
])
def test_cloudtrail_001_lake_store_unreadable(stores, unreadable, severity, risk):
    issue, level, text, errors = _cloudtrail(stores, unreadable=unreadable)
    assert (level, text) == (severity, risk) and 'AccessDenied' in ' '.join(errors)


@pytest.mark.parametrize('stores,severity,risk', [
    # review 2 of lot 179: observed (3a8fa62) CRITICAL "could not be read", no error recorded
    ([_store('gone')], 'critical', NONE),
    ([_store('gone'), _store('lake')], 'medium', LAKE_FULL.format('lake')),
    ([_store('gone'), _store('reads', read='true')], 'high', _part('reads (all read events)')),
])
def test_cloudtrail_001_lake_store_deleted_meanwhile_is_skipped(stores, severity, risk):
    issue, level, text, errors = _cloudtrail(stores, deleted=('gone',))
    assert (level, text, errors) == (severity, risk, [])


def test_cloudtrail_001_logging_trail_reads_no_lake():
    """A logging trail with read and write events: no finding, no ListEventDataStores (strict stubs)."""
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    ct = aws.stub('cloudtrail')
    ct.add_response('describe_trails', {'trailList': [{'Name': 't', 'TrailARN': TRAIL_ARN, 'HomeRegion': 'us-east-1',
                                                       'IsMultiRegionTrail': True}]}, {'includeShadowTrails': True})
    ct.add_response('get_trail_status', {'IsLogging': True}, {'Name': TRAIL_ARN})
    ct.add_response('get_event_selectors', {'EventSelectors': [{'ReadWriteType': 'All', 'IncludeManagementEvents': True}]},
                    {'TrailName': TRAIL_ARN})
    findings, errors = _run(aws, lambda: check_not_enabled(session=aws.session, region=aws.region))
    assert findings == [] and errors == []


# --- 4. public exposure: a wide public CIDR is no restriction ------------------------------------
def _sg(*rules):
    return {'GroupId': 'sg-a', 'GroupName': 'sg-a', 'Description': 'd', 'OwnerId': ACCOUNT_ID,
            'IpPermissions': list(rules)}


def _cidr_rule(port, *cidrs, protocol='tcp'):
    rule = {'IpProtocol': protocol, 'IpRanges': [{'CidrIp': c} for c in cidrs if ':' not in c],
            'Ipv6Ranges': [{'CidrIpv6': c} for c in cidrs if ':' in c]}
    if protocol != '-1':
        rule.update(FromPort=port, ToPort=port)
    return rule


@pytest.mark.parametrize('rules,entry', [
    # observed (bf925f5): "SG sg-a restricted ✓" for every wide public CIDR
    ([_cidr_rule(3306, '0.0.0.0/1')], 'SG sg-a open to wide public CIDR 0.0.0.0/1 (ports 3306) ✗'),
    ([_cidr_rule(3306, '64.0.0.0/2')], 'SG sg-a open to wide public CIDR 64.0.0.0/2 (ports 3306) ✗'),
    ([_cidr_rule(3306, '203.0.0.0/16')], 'SG sg-a open to wide public CIDR 203.0.0.0/16 (ports 3306) ✗'),   # sg-005: /16
    ([_cidr_rule(3306, '2001:db8::/32')], 'SG sg-a open to wide public CIDR 2001:db8::/32 (ports 3306) ✗'),
    ([_cidr_rule(0, '0.0.0.0/1', protocol='-1')], 'SG sg-a open to wide public CIDR 0.0.0.0/1 (ports all) ✗'),
    ([_cidr_rule(22, '0.0.0.0/0'), _cidr_rule(3306, '0.0.0.0/1')],
     'SG sg-a open to internet and wide public CIDR 0.0.0.0/1 (ports 22, 3306) ✗'),
    # narrower than sg-005's threshold, or no internet address: restricted as before
    ([_cidr_rule(3306, '203.0.0.0/17')], 'SG sg-a restricted ✓'),
    ([_cidr_rule(3306, '2001:db8::/49')], 'SG sg-a restricted ✓'),
    ([_cidr_rule(3306, '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16',
                 'fc00::/7', 'fe80::/10')], 'SG sg-a restricted ✓'),
    ([_cidr_rule(0, '0.0.0.0/1', protocol='icmp')], 'SG sg-a restricted ✓'),     # no port
    ([_cidr_rule(3306, '0.0.0.0/8')], 'SG sg-a restricted ✓'),                    # "this network": no client
    ([_cidr_rule(3306, '1.0.0.0/16', '203.0.0.0/16')],                            # every wide CIDR named
     'SG sg-a open to wide public CIDR 1.0.0.0/16, 203.0.0.0/16 (ports 3306) ✗'),
    ([_cidr_rule(22, '0.0.0.0/0')], 'SG sg-a open to internet (ports 22) ✗'),    # unchanged
    ([_cidr_rule(22, '0.0.0.0/1', '128.0.0.0/1')], 'SG sg-a open to internet (ports 22) ✗'),   # halves: the internet
    ([_cidr_rule(22, '0.0.0.0/0'), _cidr_rule(22, '0.0.0.0/1')], 'SG sg-a open to internet (ports 22) ✗'),
])
def test_rds_redshift_wide_public_cidr_is_open(rules, entry):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    assert PublicExposureService._sg_protection('sg-a', _sg(*rules)) == entry


def test_wide_cidr_threshold_is_sg_005s():
    """sg-005 and the rating read one threshold (sg_utils.wide_cidrs)."""
    from kosty.providers.aws.sg_utils import wide_cidrs
    rule = _cidr_rule(22, '0.0.0.0/0', '0.0.0.0/1', '1.0.0.0/16', '1.0.0.0/17', 'bad', '1.2.3.4/x',
                      '::/0', '2001:db8::/48', '2001:db8::/49')
    assert wide_cidrs(rule) == [('0.0.0.0/1', '0.0.0.0/0'), ('1.0.0.0/16', '0.0.0.0/0'), ('2001:db8::/48', '::/0')]
    from kosty.providers.aws.services.sg.check_sg_advanced import check_wide_cidr_rules
    aws = StubbedAWS()
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [
        _sg(rule, _cidr_rule(80, '0.0.0.0/1', '10.0.0.0/8'))]})
    findings, errors = _run(aws, lambda: check_wide_cidr_rules(session=aws.session, region=aws.region))
    assert [f.issue for f in findings] == ['Wide CIDR rule(s): 0.0.0.0/1, 1.0.0.0/16, 2001:db8::/48, 10.0.0.0/8']
    assert errors == []


def _ec2_entry(*rules, ipv6=False):
    from tests.test_regress_lot176_security import _ec2, _instance
    instance = _instance('required', groups=('sg-a',))
    if ipv6:
        instance['Ipv6Address'] = '2001:db8::1'
    return _ec2(instance, _sg(*rules))


@pytest.mark.parametrize('rules,ipv6,entry,level', [
    # observed (bf925f5): "SG restricted ✓", INFO "Exposed & Protected"
    ([_cidr_rule(22, '0.0.0.0/1')], False, 'SG open ports: 22 (wide public CIDR 0.0.0.0/1) ✗', 'high'),
    ([_cidr_rule(443, '0.0.0.0/1')], False, 'SG web-only (wide public CIDR 0.0.0.0/1) ✓', 'info'),
    ([_cidr_rule(22, '0.0.0.0/0'), _cidr_rule(0, '128.0.0.0/1', protocol='-1')], False,
     'SG open ports: all (wide public CIDR 128.0.0.0/1) ✗', 'high'),
    ([_cidr_rule(22, '2001:db8::/32')], True, 'SG open ports: 22 (wide public CIDR 2001:db8::/32) ✗', 'high'),
    ([_cidr_rule(22, '2001:db8::/32')], False, 'SG restricted ✓', 'info'),    # no IPv6 address: not reached
    ([_cidr_rule(22, '10.0.0.0/8')], False, 'SG restricted ✓', 'info'),
    ([_cidr_rule(22, '0.0.0.0/0')], False, 'SG open ports: 22 ✗', 'high'),     # unchanged
])
def test_ec2_wide_public_cidr_is_open(rules, ipv6, entry, level):
    result = _ec2_entry(*rules, ipv6=ipv6)
    assert result['Protections'][0] == entry and result['severity'] == level


@pytest.mark.parametrize('rules,ports,entry', [
    # observed (bf925f5): "SG restricted ✓" (rated) for a listener reached by half the internet (r_half.py)
    ([_cidr_rule(443, '0.0.0.0/1')], [(443, 'HTTPS')], 'SG open to internet on listener ports 443 (public by design)'),
    ([_cidr_rule(0, '0.0.0.0/1', protocol='-1')], [(443, 'HTTPS')],
     'SG open to internet on listener ports 443 (public by design)'),
    ([_cidr_rule(53, '0.0.0.0/1', protocol='udp')], [(53, 'UDP')],
     'SG open to internet on listener ports 53 (public by design)'),
    ([_cidr_rule(53, '0.0.0.0/1', protocol='udp')], [(53, 'TCP')], 'SG restricted ✓'),    # other transport
    ([_cidr_rule(22, '0.0.0.0/1')], [(443, 'HTTPS')], 'SG restricted ✓'),          # no listener's port
    ([_cidr_rule(443, '10.0.0.0/8')], [(443, 'HTTPS')], 'SG restricted ✓'),
    ([_cidr_rule(443, '0.0.0.0/1')], None, 'SG unknown (listeners unreadable)'),
    ([_cidr_rule(443, '2001:db8::/32')], [(443, 'HTTPS')], 'SG restricted ✓'),      # IPv4-only load balancer
])
def test_lb_wide_public_cidr_is_open(rules, ports, entry):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService, WORLD_IPV4
    assert PublicExposureService._lb_sg_protection('load balancer', ['sg-a'], {'sg-a': _sg(*rules)}, ports,
                                                   {WORLD_IPV4}) == entry


@pytest.mark.parametrize('ranges,merged', [
    ([(22, 22), (0, 65535)], [(0, 65535)]),            # one inside another
    ([(80, 80), (81, 90), (100, 100)], [(80, 90), (100, 100)]),
    ([(0, 21), (22, 22), (23, 65535)], [(0, 65535)]),
    ([(5, 9), (1, 3)], [(1, 3), (5, 9)]),
])
def test_merge_ranges(ranges, merged):
    from kosty.providers.aws.sg_utils import merge_ranges
    assert merge_ranges(ranges) == merged


# --- 5-8. docs: public exposure coverage and rating -----------------------------------------------
def _doc_text(*parts):
    import os
    import re
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), *parts)
    with open(path, encoding='utf-8') as handle:
        return re.sub(r'\s+', ' ', handle.read())


def test_readme_names_what_public_exposure_lists():
    """Observed (bf925f5): "Map everything publicly exposed … ECR … and snapshots" (only ECR
    Public repositories are listed; private ECR policies and public AMIs are not read)."""
    readme = _doc_text('README.md')
    assert 'Map everything publicly exposed' not in readme
    assert ('ECR Public repositories, SNS, SQS, and public RDS / Aurora / EBS snapshots (private ECR repository'
            ' policies and public AMIs are not checked)') in readme
    assert 'private ECR repositories (their repository policy) and public AMIs are not checked' in _doc_text(
        'docs', 'SERVICES.md')


def test_rated_and_not_rated_entries_agree():
    """Observed (bf925f5): the README's rated list lacked VPC attachment, its not-rated list EKS's
    private endpoint and absent / unreadable load balancer groups; CLI_REFERENCE.md said TLS and
    encryption were evaluated; a lot 175 note said "every entry" for "every rated entry"."""
    readme, services = _doc_text('README.md'), _doc_text('docs', 'SERVICES.md')
    for words in ('VPC attachment', "EKS's private endpoint", 'absent (NLB) or unreadable', 'IMDSv2',
                  'wide CIDR'):
        assert words in readme and words in services, words
    cli = _doc_text('docs', 'CLI_REFERENCE.md')
    assert '(WAF, SG, TLS, auth, encryption)' not in cli
    assert 'encryption, HTTPS / TLS and the other hygiene entries are shown, not rated' in cli
    notes = _doc_text('docs', 'RELEASE_NOTES.md')
    assert 'a resource whose every entry is ✗ or unknown' not in notes
    assert 'a resource whose every rated entry is ✗ or unknown is CRITICAL' in notes


def test_lambda_url_none_with_unreadable_policy_is_documented():
    """Observed (bf925f5): the notes and SERVICES.md said a NONE URL is reported "only when" its
    policy grants it to everyone; an unreadable policy keeps it (CRITICAL)."""
    assert ('`NONE` and a resource-based policy granting `lambda:InvokeFunctionUrl` to everyone (else every call'
            ' answers 403) or that cannot be read') in _doc_text('docs', 'SERVICES.md')
    assert ('grants `lambda:InvokeFunctionUrl` to everyone, or cannot be read ("Auth NONE ✗", "Resource policy'
            ' unknown (unreadable)"), CRITICAL then') in _doc_text('docs', 'RELEASE_NOTES.md')


WIDENED = ['acm:Get*', 'amplify:Get*', 'appconfig:Get*', 'bedrock-agentcore:Get*', 'codepipeline:Get*',
           'cognito-identity:Get*', 'datazone:Get*', 'ebs:Get*', 'elasticmapreduce:Get*', 'emr-serverless:Get*',
           'finspace:Get*', 'glacier:Get*', 'iot:Get*', 'kinesisvideo:Get*', 'mediastore:Get*',
           'medical-imaging:Get*', 'omics:Get*', 'pca-connector-scep:Get*', 'workmailmessageflow:Get*',
           'glue:BatchGet*']


@pytest.mark.parametrize('action', WIDENED)
def test_iam_009_wildcards_the_upgrade_note_names(action):
    """Review of lot 179: the upgrade note names the wildcards on every resource that become
    HIGH (3.13.0: LOW), and they are HIGH."""
    assert _iam_009(action) == ('high', 'allows sensitive reads on Resource:*')
    notes = _doc_text('docs', 'RELEASE_NOTES.md').split('### Upgrade notes', 1)[1].split('\n### ', 1)[0]
    assert f'`{action}`' in notes


def test_cloudtrail_lake_docs():
    """Review of lot 179: GetEventDataStore in the documented policy; narrowed selectors and AWS
    closing CloudTrail Lake to new customers documented."""
    services = _doc_text('docs', 'SERVICES.md')
    assert ('AWS closes CloudTrail Lake to new customers from May 31, 2026 (CloudTrail API Reference,'
            ' ListEventDataStores)') in services
    assert 'a selector narrowed by `eventName`, `eventSource`, `eventType`' in services
    assert ('one deleted between the list and its read is skipped. A store counts for the scanned region when it is'
            ' multi-region (`MultiRegionEnabled`) or its ARN names that region') in services
    assert '"cloudtrail:GetEventDataStore",' in _doc_text('docs', 'DOCUMENTATION.md')
