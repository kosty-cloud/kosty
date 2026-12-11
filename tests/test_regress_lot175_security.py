"""Regression tests of lot 175 (audit 45, security).

1. iam-018: a guarded Put*PermissionsBoundary naming policy/dev-boundary was not reported
   when the principal may rewrite (CreatePolicyVersion) or create (CreatePolicy) that policy
   through a policy/${aws:username}-boundary pattern: every pattern holding a policy variable
   was skipped. ${aws:username} is the user's name (absent for a role: such a pattern matches
   nothing); another variable reads as any value where that keeps a path (an Allow, a Deny's
   NotResource exception), as no value where it would remove one (a Deny). IAM User Guide,
   "IAM policy elements: Variables and tags".
2. StringLike on aws:SourceArn / s3:DataAccessPointArn with a wildcard before the account
   field was read as pinned to that account: StringLike's '*' crosses ':', and a CloudWatch
   alarm name may hold ':' (PutMetricAlarm: "only UTF-8 characters"), so
   arn:aws:cloudwatch:*:<own>:* matches an alarm of any account. Only ArnLike compares the six
   fields one by one (IAM User Guide, "Condition operators").
3. rds-014 reported RDS Custom instances, which must have AutoMinorVersionUpgrade false.
4. bedrock-005 / sagemaker-005 ignored the FIPS endpoint services (bedrock-runtime-fips,
   sagemaker.api-fips).
5. ${*} / ${?} / ${$} are the literal characters, not wildcards.
6. A named boundary absent from the account but whose friendly name another policy has
   (another path, any case) cannot be created: names are unique per account.
7. bedrock-005 / sagemaker-005 counted a failed, rejected or deleted endpoint as present.
8. Public exposure counted a ✗ (or unknown) entry as a protection: a world-readable bucket
   was never "Exposed & Unprotected".
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import json
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import _managed
from tests.test_regress_lot166_security import ADMIN_STMT, OWN, SELF_WRITE, _allow, _app, _bounded, _deny, _iam018
from tests.test_regress_lot168_security import _user
from tests.test_regress_lot171_security import POLICIES, PUT, S3, _dev, _guarded_put, _team

POLICY = f'arn:aws:iam::{ACCOUNT_ID}:policy/'
NAMED = POLICY + 'dev-boundary'
BY_NAME = POLICY + '${aws:username}-boundary'


def _named(*statements, path='/', name='dev-boundary'):
    """A customer-managed policy *name* under *path*, held by no one."""
    p = _managed(name, *statements)
    p['Arn'], p['Path'], p['AttachmentCount'] = f'{POLICY}{path[1:]}{name}', path, 0
    return p


# --- 1. the named boundary writable through a ${aws:username} pattern ------------------------------
@pytest.mark.parametrize('action,policies', [
    ('iam:CreatePolicyVersion', 'exists'),   # an admin version of dev-boundary, then set it
    ('iam:CreatePolicy', 'absent'),          # create dev-boundary as an admin policy, then set it
])
def test_named_boundary_writable_through_the_username_variable(action, policies):
    """Bug (audit 45): [] — the pattern policy/${aws:username}-boundary covered no policy
    (the same grant written policy/dev-boundary or policy/dev-* was reported)."""
    found = _dev(_guarded_put(named=NAMED), _allow(action, BY_NAME), S3,
                 policies=[_named(S3)] if policies == 'exists' else [])
    assert found == PUT


@pytest.mark.parametrize('resource,reported', [
    (POLICY + '${aws:username}-*', True),
    (POLICY + '${AWS:UserName}-boundary', True),           # variable names are case-insensitive
    (POLICY + '${aws:username}-other', False),             # another policy of its own
    (POLICY + 'alice-${aws:username}', False),             # alice-dev, not dev-boundary
    (POLICY + '${aws:userid}-boundary', False),            # AIDA...-boundary: not dev-boundary
    (POLICY + '${aws:PrincipalTag/team}-boundary', True),  # the tag may hold "dev": any value
    (POLICY + '${aws:PrincipalTag/team}', True),
])
def test_variables_in_the_rewrite_pattern(resource, reported):
    found = _dev(_guarded_put(named=NAMED), _allow('iam:CreatePolicyVersion', resource), S3, policies=[_named(S3)])
    assert found == (PUT if reported else [])


@pytest.mark.parametrize('deny,reported', [
    (_deny('iam:CreatePolicyVersion', BY_NAME), False),                       # the user's own: denied
    (_deny('iam:CreatePolicyVersion', POLICY + '${aws:PrincipalTag/team}-boundary'), True),   # may not apply
    (_deny('iam:CreatePolicyVersion', POLICY + '${aws:username}-other'), True),
])
def test_deny_on_the_named_policy_through_a_variable(deny, reported):
    """A Deny naming the policy through ${aws:username} removes the rewrite (3.13.1 skipped it:
    a path reported although denied); one through an unknown variable is not counted."""
    found = _dev(_guarded_put(named=NAMED), _allow('iam:CreatePolicyVersion', POLICIES), S3, deny,
                 policies=[_named(S3)])
    assert found == (PUT if reported else [])


@pytest.mark.parametrize('excepted,reported', [
    ([BY_NAME, 'arn:aws:iam::*:user/dev'], True),                             # its own: not denied there
    ([POLICY + '${aws:PrincipalTag/team}', 'arn:aws:iam::*:user/dev'], True),  # may be dev-boundary
    ([POLICY + '${aws:username}-other', 'arn:aws:iam::*:user/dev'], False),
])
def test_deny_not_resource_excepting_the_named_policy_through_a_variable(excepted, reported):
    """Bug (audit 45): Deny iam:* everywhere but policy/${aws:username}-boundary (and oneself)
    removed the rewrite of dev-boundary too: [] (a lost path)."""
    deny = {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': excepted}
    found = _dev(_guarded_put(named=NAMED), _allow('iam:CreatePolicyVersion', NAMED), S3,
                 identity=(ADMIN_STMT, deny), policies=[_named(S3)])
    assert found == (PUT if reported else [])


@pytest.mark.parametrize('excepted,reported', [
    (BY_NAME, False),                                   # every policy but dev-boundary
    (POLICY + '${aws:PrincipalTag/team}', True),        # an unknown exception excepts nothing
    (POLICY + '${aws:username}-other', True),
])
def test_allow_not_resource_excepting_the_named_policy_through_a_variable(excepted, reported):
    """An Allow on every resource but policy/${aws:username}-boundary does not allow its
    rewrite (3.13.1: the exception was skipped, a path reported)."""
    rewrite = {'Effect': 'Allow', 'Action': 'iam:CreatePolicyVersion', 'NotResource': excepted}
    found = _dev(_guarded_put(named=NAMED), rewrite, S3, policies=[_named(S3)])
    assert found == (PUT if reported else [])


@pytest.mark.parametrize('resource,reported', [
    (POLICY + '${aws:username}-boundary', False),   # no aws:username for a role: matches nothing
    (POLICY + '${aws:PrincipalTag/team}-boundary', True),
    (POLICY + 'app-boundary', True),
])
def test_role_rewriting_the_named_boundary_through_a_variable(resource, reported):
    named = POLICY + 'app-boundary'
    put = _guarded_put('iam:PutRolePermissionsBoundary', OWN, named=named)
    role, b = _bounded([ADMIN_STMT], put, _allow('iam:CreatePolicyVersion', resource), S3)
    found = [f for f in _iam018([role], policies=[b, _named(S3, name='app-boundary')]) if 'Boundary' in f[1]]
    assert found == ([('app', 'PutRolePermissionsBoundary')] if reported else [])


# --- 1 (other places that skipped a variable): oneself as the resource ------------------------------
@pytest.mark.parametrize('resource,left', [
    ('arn:aws:iam::*:user/${aws:PrincipalTag/name}', ['PutUserPolicy']),   # may name dev
    ('arn:aws:iam::*:user/${aws:userid}', []),                             # AIDA...: not its name
    ('arn:aws:iam::*:user/${AWS:UserId}', []),                             # key names: any case
    ('arn:aws:iam::*:user/${aws:username}', ['PutUserPolicy']),
])
def test_user_self_write_through_a_variable(resource, left):
    """Bug (audit 45): [] for user/${aws:PrincipalTag/name}: a tag the user may set to its own
    name; the reading that keeps the path counts it."""
    assert _iam018(users=[_user(_allow('iam:PutUserPolicy', resource), name='dev')]) == [
        ('dev', n) for n in left]


@pytest.mark.parametrize('resource,left', [
    ('arn:aws:iam::*:role/${aws:PrincipalTag/name}', ['AttachRolePolicy', 'PutRolePolicy']),
    ('arn:aws:iam::*:role/${aws:username}', []),     # no aws:username for a role
    ('arn:aws:iam::*:role/${aws:userid}', []),       # role-id:session: no role name holds ':'
])
def test_role_self_write_through_a_variable(resource, left):
    assert _iam018([_app(_allow(SELF_WRITE, resource))]) == [('app', n) for n in left]


@pytest.mark.parametrize('excepted,left', [
    ('arn:aws:iam::*:user/${aws:PrincipalTag/name}', ['PutUserPolicy']),   # may except dev
    ('arn:aws:iam::*:user/${aws:username}', ['PutUserPolicy']),
    ('arn:aws:iam::*:user/${aws:userid}', []),
    ('arn:aws:iam::*:user/other', []),
])
def test_deny_not_resource_excepting_oneself_through_a_variable(excepted, left):
    """Bug (audit 45): a Deny everywhere but user/${aws:PrincipalTag/name} removed the user's
    own write ([]); its exception may be the user."""
    deny = {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': excepted}
    found = _iam018(users=[_user(_allow('iam:PutUserPolicy', 'arn:aws:iam::*:user/${aws:username}'), deny,
                                 name='dev')])
    assert found == [('dev', n) for n in left]


@pytest.mark.parametrize('excepted,left', [
    ('arn:aws:iam::*:role/${aws:PrincipalTag/name}', ['AttachRolePolicy', 'PutRolePolicy']),
    ('arn:aws:iam::*:role/${aws:username}', []),     # matches no role: denied everywhere
    (OWN, ['AttachRolePolicy', 'PutRolePolicy']),
])
def test_role_deny_not_resource_excepting_itself_through_a_variable(excepted, left):
    deny = {'Effect': 'Deny', 'Action': 'iam:*', 'NotResource': excepted}
    assert _iam018([_app(_allow(SELF_WRITE, OWN), deny)]) == [('app', n) for n in left]


def test_resolved_unit():
    from kosty.providers.aws.services.iam._permissions import _Permissions, _resolved
    user, role, nobody = _Permissions(), _Permissions(), _Permissions()
    user.user_arn = f'arn:aws:iam::{ACCOUNT_ID}:user/team/dev'
    role.role_arn = OWN
    assert _resolved('p/${aws:username}-${aws:username}', user, None) == 'p/dev-dev'
    assert _resolved('p/${aws:username}', role, '*') is None
    assert _resolved('p/${aws:username}', nobody, '*') == 'p/*'      # principal unknown: any value
    assert _resolved('p/${aws:username}', nobody, None) is None
    assert _resolved('p/${aws:PrincipalTag/t, \'x\'}-a', user, '*') == 'p/*-a'
    assert _resolved('p/${aws:PrincipalTag/t}', user, None) is None
    assert _resolved('p/plain', role, None) == 'p/plain'


# --- 2. StringLike on ARN keys: the account field may move ----------------------------------------
def _doc(operator, key, value, effect='Allow'):
    return {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 'sns:Publish',
                           'Resource': f'arn:aws:sns:us-east-1:{ACCOUNT_ID}:alerts',
                           'Condition': {operator: {key: value}}}]}


@pytest.mark.parametrize('value', [
    f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*',          # the CloudWatch / SNS confused-deputy form
    f'arn:aws:cloudwatch:us-east-?:{ACCOUNT_ID}:alarm:*',
    f'arn:*:sns:us-east-1:{ACCOUNT_ID}:*',           # the partition crosses ':' too
    f'arn:aws:s*:us-east-1:{ACCOUNT_ID}:*',
    f'arn:aws:*:*:{ACCOUNT_ID}:*',
    f'arn:aws:events:*:{ACCOUNT_ID}:rule/*',
])
def test_stringlike_source_arn_with_a_wildcard_before_the_account_pins_nothing(value):
    """Bug (audit 45): [] — read as pinned to the account; another account's alarm named
    x:<account>:y matches (fnmatch below, StringLike's semantics)."""
    import fnmatch
    from kosty.providers.aws.policy_utils import public_statements
    if 'cloudwatch:*' in value:
        assert fnmatch.fnmatchcase(f'arn:aws:cloudwatch:us-east-1:999999999999:alarm:x:{ACCOUNT_ID}:y', value)
    assert public_statements(_doc('StringLike', 'aws:SourceArn', value))
    assert public_statements(_doc('ForAnyValue:StringLike', 'aws:SourceArn', value))
    assert not public_statements(_doc('ArnLike', 'aws:SourceArn', value))   # field by field: pinned


@pytest.mark.parametrize('key,value', [
    ('aws:SourceArn', f'arn:aws:sns:*:{ACCOUNT_ID}:*'),                      # topic names: no ':'
    ('aws:SourceArn', f'arn:aws:sqs:us-east-?:{ACCOUNT_ID}:*'),
    ('aws:SourceArn', f'arn:aws:cloudwatch:us-east-1:{ACCOUNT_ID}:*'),       # nothing before moves it
    ('s3:DataAccessPointArn', f'arn:aws:s3:*:{ACCOUNT_ID}:accesspoint/*'),   # access point names: no ':'
    ('aws:SourceArn', 'arn:aws:s3:*:*:my-bucket'),                           # a bucket name is global
    ('aws:SourceArn', f'arn:aws-cn:sns:*:{ACCOUNT_ID}:*'),                   # any literal partition
    ('aws:SourceArn', f'arn:aws-us-gov:sqs:us-gov-*:{ACCOUNT_ID}:*'),
])
def test_stringlike_arn_values_that_still_pin(key, value):
    from kosty.providers.aws.policy_utils import public_statements
    assert public_statements(_doc('StringLike', key, value)) == []


def test_wildcards_in_the_scheme_or_partition_move_the_account_field_too():
    """'?' crosses ':' as '*' does: a run of them in the partition, or a wildcard scheme,
    reaches into another ARN's resource part even before a colon-free service."""
    import fnmatch
    from kosty.providers.aws.policy_utils import public_statements
    head = 'aws:cloudwatch:us-east-1:999999999999:alarm:x'
    alarm = f'arn:{head}:sns:us-east-1:{ACCOUNT_ID}:y'
    for value in (f'arn:{"?" * len(head)}:sns:us-east-1:{ACCOUNT_ID}:*', f'*:aws:sns:us-east-1:{ACCOUNT_ID}:*'):
        assert fnmatch.fnmatchcase(alarm, value) or value.startswith('*')
        assert public_statements(_doc('StringLike', 'aws:SourceArn', value)), value


def test_deny_unless_with_stringnotlike_source_arn():
    """A Deny unless StringNotLike aws:SourceArn arn:aws:cloudwatch:*:<own>:* lets another
    account's alarm through: it pins nothing (ArnNotLike does)."""
    from kosty.providers.aws.policy_utils import has_deny_unless, public_statements
    allow = {'Effect': 'Allow', 'Principal': '*', 'Action': 'sns:Publish', 'Resource': '*'}
    for operator, pinned in (('StringNotLike', False), ('ArnNotLike', True)):
        deny = {'Effect': 'Deny', 'Principal': '*', 'Action': 'sns:Publish', 'Resource': '*',
                'Condition': {operator: {'aws:SourceArn': f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*'}}}
        doc = {'Statement': [allow, deny]}
        assert has_deny_unless(doc) is pinned
        assert bool(public_statements(doc)) is not pinned


def _sns_exposure(value):
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    topic = f'arn:aws:sns:us-east-1:{ACCOUNT_ID}:alerts'
    aws = StubbedAWS()
    sns = aws.stub('sns')
    sns.add_response('list_topics', {'Topics': [{'TopicArn': topic}]})
    sns.add_response('get_topic_attributes', {'Attributes': {'Policy': json.dumps(
        _doc('StringLike', 'aws:SourceArn', value))}}, {'TopicArn': topic})
    with aws:
        with collect_contained_errors('public_exposure', 'us-east-1') as errors:
            results = PublicExposureService()._check_sns_public(aws.session, 'us-east-1')
    assert errors.messages == []
    return [(r['ResourceId'], r['severity']) for r in results]


def test_sns_exposure_with_a_stringlike_source_arn():
    assert _sns_exposure(f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*') == [('alerts', 'critical')]
    assert _sns_exposure(f'arn:aws:cloudwatch:us-east-1:{ACCOUNT_ID}:*') == []


def _s3_009(condition):
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    policy = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:PutObject',
                             'Resource': 'arn:aws:s3:::data/*', 'Condition': condition}]}
    aws = StubbedAWS().no_account_public_access_block()
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data', 'BucketRegion': 'us-east-1'}]})
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(policy)}, {'Bucket': 'data'})
    public = any(op == 'stringlike' and 'cloudwatch:*' in str(v) for op, v in
                 ((k.lower(), v) for k, v in condition.items()))
    if public:
        s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                            expected_params={'Bucket': 'data'})
    with aws:
        with collect_contained_errors('aws-s3-009', 'us-east-1') as errors:
            findings = check_wildcard_policy(session=aws.session, region='us-east-1')
    assert errors.messages == []
    return [f.resource_id for f in findings]


def test_s3_009_with_a_stringlike_source_arn():
    assert _s3_009({'StringLike': {'aws:SourceArn': f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*'}}) == ['data']
    assert _s3_009({'ArnLike': {'aws:SourceArn': f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*'}}) == []


def test_lambda_002_with_a_stringlike_source_arn():
    from tests.test_regress_lot115_security import _lambda
    stmt = {'Effect': 'Allow', 'Principal': '*', 'Action': 'lambda:InvokeFunction',
            'Resource': 'arn:aws:lambda:us-east-1:111122223333:function:fn',
            'Condition': {'StringLike': {'AWS:SourceArn': 'arn:aws:cloudwatch:*:111122223333:*'}}}
    assert _lambda(stmt) == ['Publicly accessible function']
    stmt['Condition'] = {'ArnLike': {'AWS:SourceArn': 'arn:aws:cloudwatch:*:111122223333:*'}}
    assert _lambda(stmt) == []


def _bedrock_010(condition):
    from kosty.providers.aws.services.bedrock.check_cross_account_model_access import check_cross_account_model_access
    policy = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject',
                             'Resource': 'arn:aws:s3:::data/*', 'Condition': condition}]}
    aws = StubbedAWS().bedrock_in_use()
    br = aws.stub('bedrock')
    br.add_response('list_custom_models', {'modelSummaries': [{
        'modelArn': f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m', 'modelName': 'm',
        'creationTime': '2025-01-01T00:00:00Z', 'baseModelArn': 'arn:aws:bedrock:us-east-1::foundation-model/x',
        'baseModelName': 'x'}]})
    br.add_response('get_custom_model', {'modelArn': f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m',
                                         'modelName': 'm', 'jobArn': f'arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:job/j',
                                         'baseModelArn': 'arn:aws:bedrock:us-east-1::foundation-model/x',
                                         'trainingDataConfig': {'s3Uri': 's3://data/train/'},
                                         'outputDataConfig': {'s3Uri': 's3://out/'},
                                         'creationTime': '2025-01-01T00:00:00Z'}, {'modelIdentifier': 'm'})
    s3 = aws.stub('s3')
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(policy)}, {'Bucket': 'data'})
    if 'StringLike' in condition:
        aws.no_account_public_access_block()
        s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                            expected_params={'Bucket': 'data'})
    with aws:
        with collect_contained_errors('aws-bedrock-010', 'us-east-1') as errors:
            findings = check_cross_account_model_access(session=aws.session, region='us-east-1')
    assert errors.messages == []
    return [f.issue for f in findings]


def test_bedrock_010_with_a_stringlike_source_arn():
    assert _bedrock_010({'StringLike': {'aws:SourceArn': f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*'}}) == [
        'Training data bucket has wildcard principal']
    assert _bedrock_010({'ArnLike': {'aws:SourceArn': f'arn:aws:cloudwatch:*:{ACCOUNT_ID}:*'}}) == []


# --- 3. rds-014 and RDS Custom ------------------------------------------------------------------------
def test_rds_014_skips_rds_custom():
    """Bug (audit 45): MEDIUM "Auto minor version upgrade disabled" on RDS Custom, which AWS
    requires to have it off (CreateDBInstance: "you must set AutoMinorVersionUpgrade to false")."""
    from tests.test_regress_lot162_security import _db, _ids
    dbs = [_db('ora', 'custom-oracle-ee', AutoMinorVersionUpgrade=False),
           _db('mss', 'custom-sqlserver-ee', AutoMinorVersionUpgrade=False),
           _db('cdb', 'Custom-Oracle-EE-CDB', AutoMinorVersionUpgrade=False),
           _db('app', 'oracle-ee', AutoMinorVersionUpgrade=False),          # RDS for Oracle: reported
           _db('mssql', 'sqlserver-ee', AutoMinorVersionUpgrade=False)]
    assert _ids('check_no_auto_minor_upgrade', 'check_no_auto_minor_upgrade', dbs) == ['app', 'mssql']


# --- 4 / 7. bedrock-005 / sagemaker-005: FIPS endpoints, endpoint states -------------------------------
def _vpc_endpoint_check(service, region, endpoints, names):
    import importlib
    mod = importlib.import_module(f'kosty.providers.aws.services.{service}.check_no_vpc_endpoint')
    aws = StubbedAWS(region=region)
    aws.stub('ec2').add_response('describe_vpc_endpoints', {'VpcEndpoints': endpoints},
                                 {'Filters': [{'Name': 'service-name', 'Values': names}]})
    used = 'bedrock_used' if service == 'bedrock' else 'sagemaker_used'
    with aws, patch.object(mod, used, return_value=True):
        with collect_contained_errors(f'aws-{service}-005', region) as errors:
            findings = mod.check_no_vpc_endpoint(session=aws.session, region=region)
    assert errors.messages == []
    return [f.issue for f in findings]


def _names(region, service):
    return [f'com.amazonaws.{region}.{service}', f'cn.com.amazonaws.{region}.{service}',
            f'com.amazonaws.{region}.{service}-fips', f'cn.com.amazonaws.{region}.{service}-fips']


@pytest.mark.parametrize('service,endpoint,issue', [
    ('bedrock', 'bedrock-runtime', 'No VPC endpoint for Bedrock runtime'),
    ('sagemaker', 'sagemaker.api', 'No VPC endpoint for SageMaker API'),
])
def test_fips_endpoint_service_is_read(service, endpoint, issue):
    """Bug (audit 45): the filter named only <service>: a GovCloud account with only the FIPS
    endpoint (com.amazonaws.us-gov-west-1.bedrock-runtime-fips) was told it had none."""
    region = 'us-gov-west-1'
    fips = [{'VpcEndpointId': 'vpce-1', 'ServiceName': f'com.amazonaws.{region}.{endpoint}-fips',
             'State': 'available'}]
    assert _vpc_endpoint_check(service, region, fips, _names(region, endpoint)) == []
    assert _vpc_endpoint_check(service, region, [], _names(region, endpoint)) == [issue]


@pytest.mark.parametrize('state,present', [
    ('available', True), ('Available', True), ('pending', True), ('pendingAcceptance', True), ('partial', True),
    (None, True),
    ('failed', False), ('rejected', False), ('deleted', False), ('deleting', False), ('expired', False),
    ('Failed', False),
])
@pytest.mark.parametrize('service,endpoint', [('bedrock', 'bedrock-runtime'), ('sagemaker', 'sagemaker.api')])
def test_only_endpoints_that_can_carry_traffic_count(service, endpoint, state, present):
    """Bug (audit 45): a failed / rejected / deleted endpoint counted as present ([])."""
    ep = {'VpcEndpointId': 'vpce-1', 'ServiceName': f'com.amazonaws.us-east-1.{endpoint}'}
    if state is not None:
        ep['State'] = state
    found = _vpc_endpoint_check(service, 'us-east-1', [ep], _names('us-east-1', endpoint))
    assert (found == []) is present
    # a usable one beside a failed one: present
    other = dict(ep, VpcEndpointId='vpce-2', State='available')
    assert _vpc_endpoint_check(service, 'us-east-1', [ep, other], _names('us-east-1', endpoint)) == []


# --- 5. ${*} / ${?} / ${$}: literal characters ------------------------------------------------------
@pytest.mark.parametrize('name,found', [
    ('${*}', []),             # the role named "*": none
    ('${?}', []),
    ('a${$}b', []),
    ('${*}*', ['AssumeRoleWildcard', 'AttachRolePolicy']),   # a prefix pattern, read as role/a* is
    ('x', []),
    ('*', ['AssumeRoleWildcard', 'AttachRolePolicy']),
    ('?*', ['AssumeRoleWildcard', 'AttachRolePolicy']),
])
def test_special_characters_are_literal(name, found):
    """Bug (audit 45): role/${*} read as role/* (AssumeRoleWildcard, AttachRolePolicy);
    ${*} is "an * (asterisk) character" (IAM User Guide, "Special characters")."""
    user = _user(_allow(['iam:AttachRolePolicy', 'sts:AssumeRole'], f'arn:aws:iam::{ACCOUNT_ID}:role/{name}'),
                 name='dev')
    assert _iam018(users=[user]) == [('dev', n) for n in found]
    # one name in every account: read as any literal role name is (AssumeRole crosses accounts)
    user = _user(_allow(['iam:AttachRolePolicy', 'sts:AssumeRole'], f'arn:aws:iam::*:role/{name}'), name='dev')
    literal = _iam018(users=[_user(_allow(['iam:AttachRolePolicy', 'sts:AssumeRole'], 'arn:aws:iam::*:role/x'),
                                   name='dev')])
    assert _iam018(users=[user]) == ([('dev', n) for n in found] if found else literal)


def test_special_characters_unit():
    from kosty.providers.aws.services.iam._permissions import (_LITERAL_DOLLAR, _LITERAL_QUESTION, _LITERAL_STAR,
                                                               _Permissions, _glob, _normalized_resources,
                                                               _pattern_matches_own_user)
    perms = _Permissions()
    perms.user_arn, perms.user_path = f'arn:aws:iam::{ACCOUNT_ID}:user/dev', '/'
    stmt = _normalized_resources({'Resource': ['a${*}b', 'a${?}b', 'a${$}b', '${$}{aws:username}', 'x'],
                                  'NotResource': 'n${*}'}, perms)
    assert stmt['Resource'][:4] == [f'a{_LITERAL_STAR}b', f'a{_LITERAL_QUESTION}b', f'a{_LITERAL_DOLLAR}b',
                                    f'{_LITERAL_DOLLAR}{{aws:username}}']
    assert stmt['NotResource'] == [f'n{_LITERAL_STAR}']
    assert _glob('a*b', stmt['Resource'][0]) and not _glob('axb', stmt['Resource'][0])
    assert _glob('a?b', stmt['Resource'][1]) and not _glob('axb', stmt['Resource'][1])
    assert _glob('a$b', stmt['Resource'][2]) and not _glob('axb', stmt['Resource'][2])
    # ${$}{aws:username} is the literal text "${aws:username}" (one substitution pass), not the user
    assert not _pattern_matches_own_user('arn:aws:iam::*:user/' + stmt['Resource'][3], perms, '*')
    assert _pattern_matches_own_user('arn:aws:iam::*:user/${aws:username}', perms)


# --- 6. a named boundary whose friendly name exists under another path ----------------------------
@pytest.mark.parametrize('other,reported', [
    ('arn:aws:iam::{a}:policy/team/TeamBoundary', False),   # CreatePolicy TeamBoundary fails
    ('arn:aws:iam::{a}:policy/teamboundary', False),        # names are not distinguished by case
    ('arn:aws:iam::{a}:policy/team/TeamBoundaryX', True),
    ('arn:aws:iam::{a}:policy/Other', True),
])
def test_named_boundary_creatable_only_when_its_name_is_free(other, reported):
    """Bug (audit 45): CreatePolicy TeamBoundary was assumed to succeed although a policy of
    that friendly name exists under /team/ ("IAM user, group, role, and policy names must be
    unique within the account. Names are not distinguished by case": CreatePolicy)."""
    arn = other.format(a=ACCOUNT_ID)
    existing = _managed(arn.rsplit('/', 1)[-1], _allow('s3:GetObject', '*'))
    existing['Arn'], existing['AttachmentCount'] = arn, 0
    found = _dev(_guarded_put(), _allow('iam:CreatePolicy', POLICIES), S3, policies=[existing])
    assert found == (PUT if reported else [])
    # the named policy itself exists: its document (S3 only) decides, as before
    assert _dev(_guarded_put(), _allow('iam:CreatePolicy', POLICIES), S3, policies=[_team(S3), existing]) == []


def test_same_name_in_another_account_does_not_count():
    """Only this account's policies hold its names (an ARN of another account in the listing
    is no clash)."""
    existing = _managed('TeamBoundary', _allow('s3:GetObject', '*'))
    existing['Arn'], existing['AttachmentCount'] = 'arn:aws:iam::999999999999:policy/team/TeamBoundary', 0
    assert _dev(_guarded_put(), _allow('iam:CreatePolicy', POLICIES), S3, policies=[existing]) == PUT


# --- 8. public exposure: only protections that hold count ------------------------------------------
@pytest.mark.parametrize('protections,level,label', [
    (['Account PublicAccessBlock ✗'], 'critical', 'Exposed & Unprotected'),
    (['Account PublicAccessBlock unknown'], 'critical', 'Exposed & Unprotected'),
    (['WAF ✗', 'HTTPS ✗'], 'critical', 'Exposed & Unprotected'),
    (['WAF ✗', 'HTTPS unknown (listeners unreadable)'], 'critical', 'Exposed & Unprotected'),
    ([], 'critical', 'Exposed & Unprotected'),
    (['HTTPS ✓ on 443, ✗ on 80'], 'critical', 'Exposed & Unprotected'),   # a ✗ in it: does not hold
    # HTTPS is shown, not rated, since lot 176 (high before): see test_regress_lot176_security.py
    (['WAF ✓', 'HTTPS ✗'], 'info', 'Exposed & Protected'),
    (['WAF ✓', 'HTTPS unknown (listeners unreadable)'], 'info', 'Exposed & Protected'),
    (['WAF ✓', 'HTTPS ✓'], 'info', 'Exposed & Protected'),
])
def test_classification_counts_only_protections_that_hold(protections, level, label):
    """Bug (audit 45): a ✗ (or unknown) entry counted as a protection: "Partially Protected"
    (high) with no protection in place."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    finding = PublicExposureService()._build_finding(ACCOUNT_ID, 'us-east-1', 'r', 'ALB/NLB', protections)
    assert (finding['severity'], finding['ExposureLevel']) == (level, label)


def test_world_readable_bucket_is_exposed_and_unprotected():
    """Bug (audit 45): a bucket open to everyone was HIGH "Partially Protected": its only entry
    is "Account PublicAccessBlock ✗"."""
    from tests.test_regress_lot144_security import _exposure_s3
    public = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject',
                                                      'Resource': 'arn:aws:s3:::data/*'}]}
    (result,), errors, _ = _exposure_s3(policy=public, expect_points=False, reported=True)
    assert errors == []
    assert result['Protections'] == ['Account PublicAccessBlock ✗']
    assert (result['severity'], result['ExposureLevel']) == ('critical', 'Exposed & Unprotected')


def test_literal_dollar_meets_a_written_dollar():
    """${$} is '$': a pattern with it and one with '$' written meet (the resource intersection
    of an identity policy and a boundary, lot 171), '*' / '?' stay literal there too."""
    from kosty.providers.aws.services.iam._permissions import (_LITERAL_DOLLAR, _LITERAL_STAR, _patterns_meet,
                                                               _read_resource_patterns)
    stmts = [{'Effect': 'Allow', 'Action': 'lambda:*', 'Resource': f'a{_LITERAL_DOLLAR}b'},
             {'Effect': 'Allow', 'Action': 'lambda:*', 'Resource': f'c{_LITERAL_STAR}d'}]
    patterns = _read_resource_patterns(stmts, 'lambda:createfunction', None)
    assert patterns == frozenset({'a$b', f'c{_LITERAL_STAR}d'})
    assert _patterns_meet('a$b', 'a$b') and _patterns_meet(f'c{_LITERAL_STAR}d', 'c*')
    assert not _patterns_meet(f'c{_LITERAL_STAR}d', 'cxd')


@pytest.mark.parametrize('value', ['arn:*:s3:::mybucket', 'arn:aws*:s3:::mybucket', 'arn:a?s:s3:::mybucket',
                                   'ar*:aws:s3:::mybucket'])
def test_stringlike_bucket_arn_needs_a_literal_partition(value):
    """Review of lot 175: the bucket-name reading ran before the StringLike rule: arn:*:s3:::mybucket
    was pinned, yet a foreign alarm named x:s3:::mybucket matches it."""
    import fnmatch
    from kosty.providers.aws.policy_utils import public_statements
    if '?' not in value:
        assert fnmatch.fnmatchcase('arn:aws:cloudwatch:us-east-1:999988887777:alarm:x:s3:::mybucket', value) or \
            fnmatch.fnmatchcase('arn:aws:cloudwatch:us-east-1:999988887777:alarm:x:aws:s3:::mybucket', value)
    assert public_statements(_doc('StringLike', 'aws:SourceArn', value))
    assert not public_statements(_doc('ArnLike', 'aws:SourceArn', value))   # per field: one bucket
    assert not public_statements(_doc('StringLike', 'aws:SourceArn', 'arn:aws:s3:::mybucket'))


# --- review of lot 175: policy variables only in Version 2012-10-17 documents ----------------------
def _docv(version, *statements):
    from urllib.parse import quote
    doc = {'Statement': list(statements)}
    if version is not None:
        doc['Version'] = version
    return quote(json.dumps(doc))


def _alice(version, *statements, where='inline', name='alice', attached_name=None):
    """User *name* (attached policy <name>-perms, s3 only) whose *statements* sit in a document
    of *version*: inline, in a group policy, or in another attached managed policy."""
    perms_name = attached_name or f'{name}-perms'
    mine = _named(_allow('s3:GetObject', '*'), name=perms_name)
    mine['AttachmentCount'] = 1
    user = _user(name=name, attached=[mine])
    user['UserPolicyList'] = []
    groups, policies = [], [mine]
    if where == 'inline':
        user['UserPolicyList'] = [{'PolicyName': 'p', 'PolicyDocument': _docv(version, *statements)}]
    elif where == 'group':
        user['GroupList'] = ['g']
        groups = [{'GroupName': 'g', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:group/g', 'Path': '/',
                   'GroupPolicyList': [{'PolicyName': 'gp', 'PolicyDocument': _docv(version, *statements)}],
                   'AttachedManagedPolicies': []}]
    else:   # another managed policy attached to the user
        other = _named(name='extra')
        other['AttachmentCount'] = 1
        other['PolicyVersionList'][0]['Document'] = _docv(version, *statements)
        user['AttachedManagedPolicies'].append({'PolicyName': 'extra', 'PolicyArn': other['Arn']})
        policies.append(other)
    return _iam018(users=[user], policies=policies, groups=groups)


OWN_POLICY = POLICY + 'alice-perms'
LITERAL = [None, '2008-10-17']   # no variable: "${aws:username}" is the text itself


@pytest.mark.parametrize('where', ['inline', 'group', 'managed'])
@pytest.mark.parametrize('version', [None, '2008-10-17', '2012-10-17'])
def test_deny_through_username_only_with_variables(version, where):
    """Review of lot 175 (regression): a Deny on policy/${aws:username}-* in a document without
    Version 2012-10-17 was applied to policy/alice-perms: [] although IAM reads the text
    literally (IAM User Guide, "Using variables in policies")."""
    deny = _deny('iam:CreatePolicyVersion', POLICY + '${aws:username}-*')
    found = _alice(version, _allow('iam:CreatePolicyVersion', OWN_POLICY), deny, where=where)
    assert (('alice', 'CreatePolicyVersion') in found) is (version in LITERAL)


@pytest.mark.parametrize('version', [None, '2008-10-17', '2012-10-17'])
def test_allow_through_username_only_with_variables(version):
    # (an exact name: a prefix pattern such as policy/x-* is read as broad over policies anyway)
    found = _alice(version, _allow('iam:CreatePolicyVersion', POLICY + '${aws:username}-perms'))
    assert (('alice', 'CreatePolicyVersion') in found) is (version not in LITERAL)


@pytest.mark.parametrize('version', [None, '2008-10-17', '2012-10-17'])
def test_own_user_deny_and_allow_only_with_variables(version):
    """The own-user rules too (lot 168): a Deny on user/${aws:username} in a document without
    variables names a user called "${aws:username}", not alice; nor does such an Allow."""
    found = _alice(version, _allow('iam:PutUserPolicy', f'arn:aws:iam::{ACCOUNT_ID}:user/alice'),
                   _deny('iam:PutUserPolicy', f'arn:aws:iam::{ACCOUNT_ID}:user/${{aws:username}}'))
    assert (('alice', 'PutUserPolicy') in found) is (version in LITERAL)
    found = _alice(version, _allow('iam:PutUserPolicy', f'arn:aws:iam::{ACCOUNT_ID}:user/${{aws:username}}'))
    assert (('alice', 'PutUserPolicy') in found) is (version not in LITERAL)


@pytest.mark.parametrize('version', [None, '2008-10-17', '2012-10-17'])
def test_boundary_document_without_variables(version):
    """A boundary policy version without Version 2012-10-17: its policy/${aws:username}-boundary
    rewrite names a policy called that, not dev-boundary."""
    b = _managed('DevBoundary')
    b['PermissionsBoundaryUsageCount'] = 1
    b['PolicyVersionList'][0]['Document'] = _docv(version, _guarded_put(named=NAMED),
                                                   _allow('iam:CreatePolicyVersion', BY_NAME), S3)
    user = _user(ADMIN_STMT, boundary=b['Arn'], name='dev')
    found = _iam018(users=[user], policies=[b, _named(S3)])
    assert (('dev', 'PutUserPermissionsBoundary') in found) is (version not in LITERAL)


def test_policy_version_unit():
    from kosty.providers.aws.services.iam._permissions import _LITERAL_DOLLAR, _literal_dollars, _policy_version
    assert _policy_version('{"Version": "2012-10-17"}') == '2012-10-17'
    assert _policy_version('not json') is None and _policy_version(None) is None
    assert _policy_version({'Statement': []}) is None
    stmt = {'Effect': 'Deny', 'Resource': ['a${aws:username}', 'b'], 'NotResource': 'c${*}', 'Action': 'x:${y}'}
    out = _literal_dollars(stmt)
    assert out['Resource'] == [f'a{_LITERAL_DOLLAR}{{aws:username}}', 'b']
    assert out['NotResource'] == [f'c{_LITERAL_DOLLAR}{{*}}'] and out['Action'] == 'x:${y}'
    assert stmt['Resource'] == ['a${aws:username}', 'b']   # the document is not changed
    assert _literal_dollars({'Resource': 'plain'}) == {'Resource': 'plain'}


# --- review of lot 175: tests on the unsafe direction -------------------------------------------------
def test_deny_through_an_unknown_variable_leaves_the_own_user_write():
    """A Deny on user/${aws:PrincipalTag/team} may not name alice: her own PutUserPolicy stays
    (reading the tag as any value on a Deny would drop the path)."""
    found = _iam018(users=[_user(_allow('iam:PutUserPolicy', f'arn:aws:iam::{ACCOUNT_ID}:user/alice'),
                                 _deny('iam:PutUserPolicy', f'arn:aws:iam::{ACCOUNT_ID}:user/${{aws:PrincipalTag/team}}'))])
    assert found == [('alice', 'PutUserPolicy')]


def test_username_keeps_its_case():
    """A name "is case-sensitive when you use it in a policy or as part of an ARN" (IAM
    identifiers): ${aws:username} for user Alice is Alice."""
    allow = _allow('iam:CreatePolicyVersion', POLICY + '${aws:username}-perms')
    assert ('Alice', 'CreatePolicyVersion') in _alice('2012-10-17', allow, name='Alice')
    assert ('Alice', 'CreatePolicyVersion') not in _alice('2012-10-17', allow, name='Alice',
                                                          attached_name='alice-perms')
