"""Regression tests of lot 176 (audit 46, security).

1. Public exposure: an EC2 instance whose security groups admit nothing from the internet had
   no SG entry (RDS / Redshift say "SG … restricted ✓"): with IMDSv1 its only entry, "IMDSv2 ✗",
   made it CRITICAL "Exposed & Unprotected" (3.13.0: HIGH).
2. Lambda function URL with AuthType NONE: the resource-based policy was never read. Without
   lambda:InvokeFunctionUrl granted to everyone every call answers 403 Forbidden (Lambda
   Developer Guide, "Control access to Lambda function URLs"); "CORS restricted ✓" counted as a
   protection though CORS only governs browsers.
3. iam-001 called a role "admin" only for the AWS-managed AdministratorAccess: an inline or
   customer-managed Allow *:* role was HIGH "Unused role" ("admin roles flagged critical").
4. Public exposure rated encryption, HTTPS / TLS, throttling, audit logging, CORS (and EKS's
   private endpoint) as protections: an open database "Encrypted ✓" was "Partially Protected".
   They are shown, not rated. A REST API never deployed (no stage) is not reachable. The
   restrictions kosty read without rating are rated now: an API Gateway resource policy that
   opens nothing to everyone, OpenSearch fine-grained access control. The S3 "Account
   PublicAccessBlock ✓" branch could not be reached.
5. iam-009 rated credential-issuing Get actions on Resource:* (redshift:GetClusterCredentials,
   redshift-serverless:GetCredentials, glue:GetConnection ...) LOW "read-only".
6. cloudtrail-001 said "Zero audit trail — blind to all API activity": the CloudTrail Event
   history keeps 90 days of management events, always on.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import json
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot20_security_high import FILTER, _managed, _role

ADMIN = {'Effect': 'Allow', 'Action': '*', 'Resource': '*'}


def _service():
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    return PublicExposureService()


def _run(aws, call):
    with aws:
        with collect_contained_errors('lot176', 'us-east-1') as errors:
            result = call()
    return result, list(errors.messages)


# --- 1. EC2: a security group admitting nothing from the internet is a restriction ---------------
def _instance(tokens='optional', groups=('sg-1',), endpoint='enabled'):
    return {'InstanceId': 'i-1', 'InstanceType': 't3.micro', 'State': {'Name': 'running'},
            'PublicIpAddress': '198.51.100.7', 'SecurityGroups': [{'GroupId': g, 'GroupName': g} for g in groups],
            'MetadataOptions': {'HttpTokens': tokens, 'HttpEndpoint': endpoint}}


def _group(group_id, *rules):
    return {'GroupId': group_id, 'GroupName': group_id, 'OwnerId': ACCOUNT_ID, 'Description': 'd',
            'IpPermissions': list(rules)}


def _rule(port, cidr):
    return {'IpProtocol': 'tcp', 'FromPort': port, 'ToPort': port, 'IpRanges': [{'CidrIp': cidr}]}


def _ec2(inst, *groups, ids=None):
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    ec2.add_response('describe_security_groups', {'SecurityGroups': list(groups)},
                     {'GroupIds': ids or sorted(g['GroupId'] for g in groups)})
    (result,), errors = _run(aws, lambda: _service()._check_ec2_public_ips(aws.session, aws.region))
    assert errors == []
    return result


@pytest.mark.parametrize('tokens,level,label', [
    ('optional', 'high', 'Exposed & Partially Protected'),    # observed (56ea70a): critical "Unprotected"
    ('required', 'info', 'Exposed & Protected'),
])
def test_ec2_closed_security_group_is_a_restriction(tokens, level, label):
    """Bug (audit 46): no SG entry for a group admitting nothing from the internet."""
    result = _ec2(_instance(tokens), _group('sg-1', _rule(22, '10.0.0.0/16')))
    assert result['Protections'][0] == 'SG restricted ✓'
    assert (result['severity'], result['ExposureLevel']) == (level, label)


def test_ec2_other_security_group_entries_unchanged():
    assert _ec2(_instance(), _group('sg-1', _rule(22, '0.0.0.0/0')))['Protections'] == \
        ['SG open ports: 22 ✗', 'IMDSv2 ✗']
    assert _ec2(_instance(), _group('sg-1', _rule(443, '0.0.0.0/0')))['Protections'] == ['SG web-only ✓', 'IMDSv2 ✗']
    # one group not returned (deleted, lookup failed): unknown, never "restricted"
    result = _ec2(_instance(groups=('sg-1', 'sg-2')), _group('sg-1'), ids=['sg-1', 'sg-2'])
    assert result['Protections'] == ['SG sg-2 unknown', 'IMDSv2 ✗']
    assert result['severity'] == 'critical'


def test_ec2_rules_that_could_not_be_evaluated_are_unknown():
    """world_open_ranges failing: the rules are unknown, not "restricted" (the error is recorded)."""
    from kosty.providers.aws.services.public_exposure import service as mod
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [_instance('required')]}]})
    ec2.add_response('describe_security_groups', {'SecurityGroups': [_group('sg-1')]}, {'GroupIds': ['sg-1']})
    with patch.object(mod, 'world_open_ranges', side_effect=ValueError('bad rule')):
        (result,), errors = _run(aws, lambda: _service()._check_ec2_public_ips(aws.session, aws.region))
    assert result['Protections'] == ['SG rules unknown', 'IMDSv2 ✓'] and errors


# --- 2. Lambda function URLs: the resource-based policy decides ----------------------------------
FN_ARN = f'arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:fn'


def _statement(action='lambda:InvokeFunctionUrl', principal='*', condition=None, key='Action'):
    statement = {'Effect': 'Allow', 'Principal': principal, key: action, 'Resource': FN_ARN}
    if condition:
        statement['Condition'] = condition
    return statement


NONE_ONLY = {'StringEquals': {'lambda:FunctionUrlAuthType': 'NONE'}}
DEFAULT_NONE_POLICY = [_statement(condition=NONE_ONLY),   # what the console / AWS SAM create
                       _statement('lambda:InvokeFunction', condition={'Bool': {'lambda:InvokedViaFunctionUrl': 'true'}})]


def _lambda_url(statements=None, error=None, auth='NONE', cors=None, alias=None):
    """The exposure of one function URL whose policy holds *statements* (None: no policy)."""
    aws = StubbedAWS()
    lam = aws.stub('lambda')
    lam.add_response('list_functions', {'Functions': [{'FunctionName': 'fn', 'FunctionArn': FN_ARN,
                                                       'Runtime': 'python3.12'}]})
    config = {'FunctionUrl': 'https://abc.lambda-url.us-east-1.on.aws/',
              'FunctionArn': FN_ARN + (f':{alias}' if alias else ''), 'AuthType': auth,
              'CreationTime': '2024-01-01T00:00:00Z', 'LastModifiedTime': '2024-01-01T00:00:00Z'}
    if cors:
        config['Cors'] = cors
    lam.add_response('list_function_url_configs', {'FunctionUrlConfigs': [config]}, {'FunctionName': 'fn'})
    # NONE and AWS_IAM URLs both read the policy (lot 176 review 3)
    params = {'FunctionName': 'fn', **({'Qualifier': alias} if alias else {})}
    if error:
        lam.add_client_error('get_policy', error, expected_params=params)
    elif statements is None:
        lam.add_client_error('get_policy', 'ResourceNotFoundException', http_status_code=404, expected_params=params)
    else:
        lam.add_response('get_policy', {'Policy': json.dumps({'Version': '2012-10-17', 'Statement': statements})},
                         params)
    return _run(aws, lambda: _service()._check_lambda_urls(aws.session, aws.region))


@pytest.mark.parametrize('statements', [
    None,                                                          # no resource-based policy
    [],
    [_statement('lambda:InvokeFunction')],                         # not the URL action
    [_statement(principal={'AWS': f'arn:aws:iam::{ACCOUNT_ID}:root'})],   # one account only
    [_statement(condition={'StringEquals': {'aws:SourceAccount': ACCOUNT_ID}})],   # caller pinned
    [_statement(condition={'StringEquals': {'lambda:FunctionUrlAuthType': 'AWS_IAM'}})],   # not for NONE
    [_statement(condition={'StringEquals': {'lambda:FunctionUrlAuthType': 'none'}})],   # StringEquals: case
    [_statement(condition={'StringLike': {'lambda:FunctionUrlAuthType': 'A*'}})],
    [_statement(condition={'StringEqualsIgnoreCase': {'lambda:FunctionUrlAuthType': 'aws_iam'}})],
    [_statement(condition={'StringEquals': {'LAMBDA:FunctionUrlAuthType': 'AWS_IAM'}})],   # keys: any case
    [_statement(['lambda:InvokeFunctionUrl', 'lambda:GetPolicy'], key='NotAction')],
    [_statement('lambda:Invoke*Url', key='NotAction')],
    [{'Effect': 'Deny', 'Principal': '*', 'Action': 'lambda:InvokeFunctionUrl', 'Resource': FN_ARN}],
])
def test_function_url_without_a_public_grant_is_not_exposed(statements):
    """Bug (audit 46): reported "Exposed & Unprotected" though every call answers 403."""
    results, errors = _lambda_url(statements)
    assert results == [] and errors == []


@pytest.mark.parametrize('statements', [
    DEFAULT_NONE_POLICY,
    [_statement()],                                                # InvokeFunctionUrl only (older URLs)
    [_statement('lambda:*')], [_statement('*')], [_statement('lambda:invokefunctionurl')],
    [_statement(['lambda:GetPolicy', 'lambda:InvokeFunctionUrl'])],
    [_statement(principal={'AWS': '*'})],
    [_statement(condition={'StringEqualsIgnoreCase': {'lambda:FunctionUrlAuthType': 'none'}})],
    [_statement(condition={'StringLike': {'Lambda:FunctionUrlAuthType': 'N*'}})],
    [_statement(condition={'StringEquals': {'lambda:FunctionUrlAuthType': ['AWS_IAM', 'NONE']}})],
    [_statement(condition={'StringNotEquals': {'lambda:FunctionUrlAuthType': 'NONE'}})],   # not read: kept
    [_statement('lambda:GetPolicy', key='NotAction')],
    [_statement('lambda:GetPolicy'), _statement()],
])
def test_function_url_granted_to_everyone_is_exposed(statements):
    (result,), errors = _lambda_url(statements)
    assert errors == []
    assert result['Protections'] == ['Auth NONE ✗', 'Resource policy ✗ (lambda:InvokeFunctionUrl granted to everyone)']
    assert (result['severity'], result['ExposureLevel']) == ('critical', 'Exposed & Unprotected')


def test_function_url_policy_of_an_alias_is_read():
    (result,), errors = _lambda_url(DEFAULT_NONE_POLICY, alias='prod')
    assert result['ResourceId'] == 'fn:prod' and errors == []
    assert _lambda_url(None, alias='prod')[0] == []


def test_function_url_policy_unreadable_is_unknown():
    """AccessDenied on lambda:GetPolicy: recorded as any access error, the URL kept with an unknown entry."""
    (result,), errors = _lambda_url(error='AccessDeniedException')
    assert result['Protections'] == ['Auth NONE ✗', 'Resource policy unknown (unreadable)']
    assert result['severity'] == 'critical' and errors


@pytest.mark.parametrize('cors,entry', [({'AllowOrigins': ['https://example.com']}, 'CORS restricted ✓'),
                                        ({'AllowOrigins': ['*']}, 'CORS wildcard ✗')])
def test_cors_is_shown_never_rated(cors, entry):
    """Bug (audit 46): "CORS restricted ✓" made an open URL "Partially Protected"."""
    (result,), _ = _lambda_url(DEFAULT_NONE_POLICY, cors=cors)
    assert result['Protections'][-1] == entry
    assert (result['severity'], result['ExposureLevel']) == ('critical', 'Exposed & Unprotected')
    assert result['Issue'].endswith(f'| Not rated: {entry}')


@pytest.mark.parametrize('statements,error,entry,level', [
    (None, None, 'Auth AWS_IAM ✓', 'info'),
    ([_statement(principal={'AWS': '111122223333'})], None, 'Auth AWS_IAM ✓', 'info'),      # one other account
    ([_statement(condition={'StringEquals': {'aws:PrincipalOrgID': 'o-abc123'}})], None, 'Auth AWS_IAM ✓', 'info'),
    ([_statement(condition=NONE_ONLY)], None, 'Auth AWS_IAM ✓', 'info'),                     # only for NONE URLs
    ([_statement(condition={'StringEquals': {'lambda:FunctionUrlAuthType': 'aws_iam'}})], None, 'Auth AWS_IAM ✓', 'info'),
    ([_statement()], None, 'Auth AWS_IAM (any AWS account allowed by the policy) ✗', 'critical'),
    ([_statement(condition={'StringEquals': {'lambda:FunctionUrlAuthType': 'AWS_IAM'}})], None,
     'Auth AWS_IAM (any AWS account allowed by the policy) ✗', 'critical'),
    ([_statement(condition={'StringEqualsIgnoreCase': {'lambda:FunctionUrlAuthType': 'aws_iam'}})], None,
     'Auth AWS_IAM (any AWS account allowed by the policy) ✗', 'critical'),
    ([_statement(condition={'StringLike': {'lambda:FunctionUrlAuthType': 'AWS_*'}})], None,
     'Auth AWS_IAM (any AWS account allowed by the policy) ✗', 'critical'),
])
def test_iam_auth_url_with_a_grant_to_every_account(statements, error, entry, level):
    """Review 3 (lot 176): AWS_IAM with lambda:InvokeFunctionUrl granted to Principal "*" lets
    any principal of any AWS account invoke the URL: "Auth AWS_IAM ✓" was shown."""
    (result,), errors = _lambda_url(statements, error=error, auth='AWS_IAM', cors={'AllowOrigins': ['*']})
    assert result['Protections'] == [entry, 'CORS wildcard ✗'] and bool(errors) == bool(error)
    assert result['severity'] == level


def test_iam_auth_url_with_an_unreadable_policy():
    """Review 4: authentication is known (rated ✓), the policy is not (unknown, counts as none):
    HIGH "Partially Protected" (review 3: CRITICAL; 3.13.0: INFO, the policy was never read)."""
    (result,), errors = _lambda_url(error='AccessDeniedException', auth='AWS_IAM')
    assert result['Protections'] == ['Auth AWS_IAM ✓', 'Resource policy unknown (unreadable)'] and errors
    assert (result['severity'], result['ExposureLevel']) == ('high', 'Exposed & Partially Protected')


# --- 3. iam-001: the admin test of iam-008 / iam-018 ---------------------------------------------
def _listed(name):
    return {'Path': '/', 'RoleName': name, 'RoleId': 'AROA' + name.upper().ljust(17, 'X'),
            'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/{name}', 'CreateDate': datetime(2020, 1, 1, tzinfo=timezone.utc)}


def _iam001(roles, policies=(), snapshot=True, extra=None):
    """iam-001 on *roles* (snapshot role details), every role unused; [(name, severity, issue)]."""
    from kosty.providers.aws.services.iam.check_unused_roles import check_unused_roles
    aws = StubbedAWS()
    iam = aws.stub('iam')
    iam.add_response('list_roles', {'Roles': [_listed(r['RoleName']) for r in roles]})
    for index, role in enumerate(roles):
        iam.add_response('get_role', {'Role': dict(_listed(role['RoleName']), RoleLastUsed={})},
                         {'RoleName': role['RoleName']})
        if index == 0:
            if snapshot:
                iam.add_response('get_account_authorization_details', {
                    'UserDetailList': [], 'GroupDetailList': [], 'RoleDetailList': list(roles),
                    'Policies': list(policies), 'IsTruncated': False}, FILTER)
            else:
                iam.add_client_error('get_account_authorization_details', 'AccessDenied', expected_params=FILTER)
        if extra:
            extra(iam, role)
    findings, errors = _run(aws, lambda: check_unused_roles(session=aws.session, region='global'))
    assert errors == []
    return sorted((f.resource_id, f.severity.value, f.issue) for f in findings)


ADMIN_ROLE = ('critical', 'Unused admin role (30+ days)')
PLAIN_ROLE = ('high', 'Unused role (30+ days)')


def _attached(role, *arns):
    role['AttachedManagedPolicies'] = [{'PolicyName': a.rsplit('/', 1)[-1], 'PolicyArn': a} for a in arns]
    return role


def test_iam_001_inline_and_customer_managed_admin_roles():
    """Bug (audit 46): an inline / customer-managed Allow *:* role was HIGH "Unused role"."""
    everything = _managed('Everything', ADMIN)
    roles = [_role('inline-admin', ADMIN), _attached(_role('customer-admin', {'Effect': 'Allow', 'Action': 's3:GetObject',
                                                                              'Resource': '*'}), everything['Arn']),
             _role('reader', {'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'})]
    assert _iam001(roles, [everything]) == [('customer-admin',) + ADMIN_ROLE, ('inline-admin',) + ADMIN_ROLE,
                                            ('reader',) + PLAIN_ROLE]


def test_iam_001_admin_semantics_of_iam_008():
    """AdministratorAccess stays admin (its well-known document: no call); a Deny on iam:* or
    a narrower boundary is not admin (iam-008's grants_everything), whatever grants Allow *:*."""
    boundary = _managed('ReadOnly', {'Effect': 'Allow', 'Action': 's3:Get*', 'Resource': '*'})
    roles = [_attached(_role('aws-admin', {'Effect': 'Allow', 'Action': 's3:GetObject', 'Resource': '*'}),
                       'arn:aws:iam::aws:policy/AdministratorAccess'),
             _role('denied', ADMIN, {'Effect': 'Deny', 'Action': 'iam:*', 'Resource': '*'}),
             _role('bounded', ADMIN, boundary=boundary['Arn']),
             _role('guardrail', ADMIN, {'Effect': 'Deny', 'Action': 'organizations:LeaveOrganization', 'Resource': '*'})]
    assert _iam001(roles, [boundary]) == [
        ('aws-admin',) + ADMIN_ROLE, ('bounded',) + PLAIN_ROLE, ('denied',) + PLAIN_ROLE, ('guardrail',) + ADMIN_ROLE]


def _fallback_reads(iam, role):
    name = role['RoleName']
    iam.add_response('list_role_policies', {'PolicyNames': ['p']}, {'RoleName': name})
    iam.add_response('get_role_policy', {'RoleName': name, 'PolicyName': 'p',
                                         'PolicyDocument': role['RolePolicyList'][0]['PolicyDocument']},
                     {'RoleName': name, 'PolicyName': 'p'})
    iam.add_response('list_attached_role_policies', {'AttachedPolicies': []}, {'RoleName': name})


def test_iam_001_without_the_snapshot_reads_each_role():
    """GetAccountAuthorizationDetails denied: the policies are read role by role (as iam-008)."""
    roles = [_role('inline-admin', ADMIN), _role('reader', {'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'})]
    assert _iam001(roles, snapshot=False, extra=_fallback_reads) == [('inline-admin',) + ADMIN_ROLE,
                                                                     ('reader',) + PLAIN_ROLE]


def test_iam_001_role_missing_from_the_snapshot_reads_its_policies():
    """A role created after the (cached) snapshot: read role by role."""
    from kosty.providers.aws.services.iam.check_unused_roles import check_unused_roles
    role = _role('late', ADMIN)
    aws = StubbedAWS()
    iam = aws.stub('iam')
    iam.add_response('list_roles', {'Roles': [_listed('late')]})
    iam.add_response('get_role', {'Role': dict(_listed('late'), RoleLastUsed={})}, {'RoleName': 'late'})
    iam.add_response('get_account_authorization_details', {
        'UserDetailList': [], 'GroupDetailList': [], 'RoleDetailList': [], 'Policies': [], 'IsTruncated': False}, FILTER)
    _fallback_reads(iam, role)
    findings, errors = _run(aws, lambda: check_unused_roles(session=aws.session, region='global'))
    assert [(f.resource_id, f.severity.value) for f in findings] == [('late', 'critical')] and errors == []


# --- 4. rating: only restrictions on who reaches or uses the resource ---------------------------
@pytest.mark.parametrize('protections,level', [
    # r_classify.py (audit 46): observed (56ea70a) high "Partially Protected" for all four
    (['VPC ✗ (public endpoint)', 'Access Policy ✗ (wildcard)', 'Encryption ✓', 'HTTPS enforced ✓'], 'critical'),
    (['SG sg-1 open to internet (ports 3306) ✗', 'Encrypted ✓'], 'critical'),
    (['WAF (prod) ✗', 'Throttling (prod) ✓', 'Auth ✗ (NONE endpoints)'], 'critical'),
    (['Private endpoint ✗', 'Public CIDR 0.0.0.0/0 ✗', 'Audit logging ✓'], 'critical'),
    (['Private endpoint ✓', 'Public CIDR 0.0.0.0/0 ✗', 'Audit logging ✓'], 'critical'),   # public one still open
    (['WAF ✗', 'HTTPS ✓', 'TLS 1.2 ✓'], 'critical'),
    (['Auth NONE ✗', 'CORS restricted ✓'], 'critical'),
    (['HTTPS ✓'], 'critical'),
    # a missing hygiene entry does not lower a resource whose access is restricted
    (['SG restricted ✓', 'Encrypted ✗'], 'info'),
    (['Private endpoint ✗', 'Public CIDR restricted ✓', 'Audit logging ✗'], 'info'),
    (['WAF ✓', 'HTTPS ✗', 'TLS 1.2 ✗'], 'info'),
    (['WAF (prod) ✓', 'Throttling (prod) ✗', 'Auth ✗ (NONE endpoints)'], 'high'),
    (['SG web-only ✓', 'IMDSv2 ✗'], 'high'),
    (['IMDS disabled ✓', 'SG open ports: 22 ✗'], 'high'),
    (['Resource policy restricted ✓', 'Auth ✗ (NONE endpoints)'], 'high'),
    (['VPC ✗ (public endpoint)', 'Access Policy ✗ (wildcard)', 'Fine-grained access control ✓'], 'high'),
])
def test_only_access_restrictions_are_rated(protections, level):
    """Bug (audit 46): encryption / HTTPS / throttling / audit logging / CORS counted as protections."""
    finding = _service()._build_finding(ACCOUNT_ID, 'us-east-1', 'r', 'X', protections)
    assert finding['severity'] == level
    assert finding['Protections'] == protections   # every entry still shown


def test_issue_groups_the_entries_not_rated():
    finding = _service()._build_finding(ACCOUNT_ID, 'us-east-1', 'db', 'RDS', [
        'SG sg-1 open to internet (ports 3306) ✗', 'SG sg-2 unknown', 'IMDSv2 ✓', 'Encrypted ✓', 'Throttling (p) ✗',
        'HTTPS unknown (listeners unreadable)'])
    assert finding['Issue'] == ('🟡 RDS [Exposed & Partially Protected] | Missing: SG sg-1 open to internet (ports 3306) ✗'
                                ' | Unknown: SG sg-2 unknown | OK: IMDSv2 ✓ | Not rated: Encrypted ✓, Throttling (p) ✗,'
                                ' HTTPS unknown (listeners unreadable)')


def _apigw(api, stages=None, resources=None):
    aws = StubbedAWS()
    gw = aws.stub('apigateway')
    gw.add_response('get_rest_apis', {'items': [api]})
    aws.stub('wafv2').add_response('list_web_acls', {'WebACLs': []}, {'Scope': 'REGIONAL'})
    if isinstance(stages, str):
        gw.add_client_error('get_stages', stages, expected_params={'restApiId': api['id']})
    else:
        gw.add_response('get_stages', {'item': stages or []}, {'restApiId': api['id']})
    if resources is not None:
        gw.add_response('get_resources', {'items': resources}, {'restApiId': api['id'], 'embed': ['methods']})
    return _run(aws, lambda: _service()._check_apigateway(aws.session, aws.region))


OPEN_METHOD = [{'id': 'r1', 'path': '/', 'resourceMethods': {'GET': {'authorizationType': 'NONE'}}}]


def test_rest_api_never_deployed_is_not_exposed():
    """Bug (audit 46): an API with no stage was "Exposed & Unprotected" (nothing can be invoked)."""
    results, errors = _apigw({'id': 'a1', 'name': 'draft'}, stages=[])
    assert results == [] and errors == []
    # stages unreadable: kept, unknown
    (result,), errors = _apigw({'id': 'a1', 'name': 'shop'}, stages='AccessDenied', resources=OPEN_METHOD)
    assert result['Protections'] == ['WAF / throttling unknown (stages unreadable)', 'Auth ✗ (NONE endpoints)']
    assert errors


def _escaped(*statements):
    return json.dumps({'Version': '2012-10-17', 'Statement': list(statements)}).replace('"', '\\"')


INVOKE = {'Effect': 'Allow', 'Principal': '*', 'Action': 'execute-api:Invoke', 'Resource': 'execute-api:/*'}


@pytest.mark.parametrize('policy,entry', [
    (_escaped(dict(INVOKE, Condition={'IpAddress': {'aws:SourceIp': '203.0.113.0/24'}})), ['Resource policy restricted ✓']),
    (_escaped(INVOKE, {'Effect': 'Deny', 'Principal': '*', 'Action': 'execute-api:Invoke', 'Resource': 'execute-api:/*',
                       'Condition': {'NotIpAddress': {'aws:SourceIp': '203.0.113.0/24'}}}), ['Resource policy restricted ✓']),
    (_escaped(dict(INVOKE, Principal={'AWS': f'arn:aws:iam::{ACCOUNT_ID}:root'})), ['Resource policy restricted ✓']),
    (_escaped(INVOKE), []),                       # open to everyone: no restriction
    (None, []),
])
def test_rest_api_resource_policy_restricting_callers(policy, entry):
    api = {'id': 'a1', 'name': 'shop', **({'policy': policy} if policy else {})}
    (result,), errors = _apigw(api, stages=[{'stageName': 'prod'}], resources=OPEN_METHOD)
    assert errors == []
    assert result['Protections'] == entry + ['WAF (prod) ✗', 'Throttling (prod) ✗', 'Auth ✗ (NONE endpoints)']
    assert result['severity'] == ('high' if entry else 'critical')


def test_rest_api_resource_policy_unreadable_is_recorded():
    (result,), errors = _apigw({'id': 'a1', 'name': 'shop', 'policy': '{not json'}, stages=[{'stageName': 'prod'}],
                               resources=OPEN_METHOD)
    assert not any(p.startswith('Resource policy') for p in result['Protections']) and errors


@pytest.mark.parametrize('security,entry,level', [
    ({'Enabled': True, 'InternalUserDatabaseEnabled': True}, 'Fine-grained access control ✓', 'high'),
    ({'Enabled': True, 'AnonymousAuthEnabled': True}, 'Fine-grained access control ✗ (anonymous access on)', 'critical'),
    ({'Enabled': False}, 'Fine-grained access control ✗', 'critical'),
    (None, 'Fine-grained access control ✗', 'critical'),
])
def test_opensearch_fine_grained_access_control(security, entry, level):
    """An open access policy with fine-grained access control is what AWS recommends: every
    request is authenticated (the anonymous migration period excepted)."""
    domain = {'DomainId': f'{ACCOUNT_ID}/search', 'DomainName': 'search', 'ARN': f'arn:aws:es:us-east-1:{ACCOUNT_ID}:domain/search',
              'ClusterConfig': {}, 'Endpoint': 'search-abc.us-east-1.es.amazonaws.com',
              'EncryptionAtRestOptions': {'Enabled': True}, 'DomainEndpointOptions': {'EnforceHTTPS': True},
              'AccessPolicies': json.dumps({'Version': '2012-10-17', 'Statement': [
                  {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'es:ESHttp*', 'Resource': '*'}]})}
    if security is not None:
        domain['AdvancedSecurityOptions'] = security
    aws = StubbedAWS()
    stub = aws.stub('opensearch')
    stub.add_response('list_domain_names', {'DomainNames': [{'DomainName': 'search'}]}, {})
    stub.add_response('describe_domains', {'DomainStatusList': [domain]}, {'DomainNames': ['search']})
    (result,), errors = _run(aws, lambda: _service()._check_opensearch(aws.session, aws.region))
    assert errors == []
    assert result['Protections'] == ['VPC ✗ (public endpoint)', 'Access Policy ✗ (wildcard)', entry,
                                     'Encryption ✓', 'HTTPS enforced ✓']
    assert result['severity'] == level


@pytest.mark.parametrize('account,entry', [
    ({'BlockPublicAcls': True, 'IgnorePublicAcls': False, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': False},
     'Account PublicAccessBlock ✗'),
    (None, 'Account PublicAccessBlock ✗'),            # not configured
    ('AccessDenied', 'Account PublicAccessBlock unknown'),
])
def test_s3_account_block_entry(account, entry):
    """The "✓" branch is gone (a block with its four settings on leaves no public bucket)."""
    aws = StubbedAWS()
    control = aws.stub('s3control')
    if account is None:
        control.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration',
                                 expected_params={'AccountId': ACCOUNT_ID})
    elif isinstance(account, str):
        control.add_client_error('get_public_access_block', account, expected_params={'AccountId': ACCOUNT_ID})
    else:
        control.add_response('get_public_access_block', {'PublicAccessBlockConfiguration': account},
                             {'AccountId': ACCOUNT_ID})
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'b'}]})
    s3.add_client_error('get_public_access_block', 'NoSuchPublicAccessBlockConfiguration', expected_params={'Bucket': 'b'})
    s3.add_response('get_bucket_acl', {'Grants': [{'Grantee': {'Type': 'Group', 'URI': 'http://acs.amazonaws.com/groups/global/AllUsers'},
                                                   'Permission': 'READ'}]}, {'Bucket': 'b'})
    aws.stub('cloudfront').add_response('list_distributions', {'DistributionList': {
        'Marker': '', 'MaxItems': 100, 'IsTruncated': False, 'Quantity': 0}})
    s3.add_response('get_bucket_location', {'LocationConstraint': 'eu-west-1'}, {'Bucket': 'b'})
    (result,), errors = _run(aws, lambda: _service()._check_s3_public(aws.session, aws.region))
    assert result['Protections'] == [entry] and result['severity'] == 'critical'
    assert bool(errors) == isinstance(account, str)


# --- 5. iam-009: credential-issuing Get actions are sensitive reads ------------------------------
@pytest.mark.parametrize('action', [
    'redshift:GetClusterCredentials', 'redshift:GetClusterCredentialsWithIAM', 'redshift-serverless:GetCredentials',
    'glue:GetConnection', 'glue:GetConnections', 'lambda:GetLayerVersion', 'lightsail:GetInstanceAccessDetails',
    'lightsail:GetRelationalDatabaseMasterUserPassword', 'emr-containers:GetManagedEndpointSessionCredentials',
    'glue:Get*', 'redshift:GetCluster*',
    'gamelift:GetInstanceAccess', 'gamelift:GetComputeAccess', 'ivs:GetStreamKey', 'ivs:BatchGetStreamKey',   # review 3
])
def test_iam_009_credential_issuing_reads(action):
    """Bug (audit 46): LOW "grants read-only actions on Resource:*"."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    doc = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action, 'Resource': '*'}]}
    assert _wildcard_finding(doc) == ('high', 'allows sensitive reads on Resource:*')


@pytest.mark.parametrize('action', ['glue:GetTables', 'redshift:DescribeClusters', 'lambda:GetLayerVersionPolicy',
                                    'redshift-serverless:GetWorkgroup', 'lightsail:GetInstances',
                                    'gamelift:GetGameSession', 'ivs:GetPlaybackKeyPair', 'connect:GetFederationToken'])
# (lot 182: ivs:GetChannel returns the channel's SRT passphrase: sensitive now)
def test_iam_009_other_reads_stay_low(action):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    doc = {'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action, 'Resource': '*'}]}
    assert _wildcard_finding(doc) == ('low', 'grants read-only actions on Resource:*')


# --- 6. cloudtrail-001: the Event history is always there ----------------------------------------
@pytest.mark.parametrize('trails,stopped', [([], False), ([{'Name': 't', 'TrailARN': 'arn:aws:cloudtrail:us-east-1:'
                                                             f'{ACCOUNT_ID}:trail/t', 'HomeRegion': 'us-east-1',
                                                             'IsMultiRegionTrail': True}], True)])
def test_cloudtrail_001_risk_names_the_event_history(trails, stopped):
    """Bug (audit 46): "Zero audit trail — blind to all API activity"."""
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    ct = aws.stub('cloudtrail')
    ct.add_response('describe_trails', {'trailList': trails}, {'includeShadowTrails': True})
    if stopped:
        ct.add_response('get_trail_status', {'IsLogging': False}, {'Name': trails[0]['TrailARN']})
    ct.add_response('list_event_data_stores', {'EventDataStores': []}, {})   # no CloudTrail Lake store (lot 179)
    (finding,), errors = _run(aws, lambda: check_not_enabled(session=aws.session, region=aws.region))
    assert errors == [] and finding.severity.value == 'critical'
    assert finding.risk == ('No trail or CloudTrail Lake event data store of this region records management events:'
                            ' unless a multi-region event data store of another region or an organization event'
                            ' data store (member accounts do not see it) does, only the 90-day Event history of'
                            ' management events remains (no data events, nothing kept beyond 90 days or delivered'
                            ' to S3 / CloudWatch Logs)')   # lot 182: the organization event data store


# --- review of lot 176: load balancer security groups, CloudFront signed URLs ---------------------
OPEN_443 = 'SG open to internet on listener ports 443 (public by design)'   # shown, not rated
LB_ARN = f'arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/web/1'
V4, V6 = {'0.0.0.0/0'}, {'::/0'}


T443 = [(443, 'HTTPS')]


def _ruleu(low, high, cidr):
    return {'IpProtocol': 'udp', 'FromPort': low, 'ToPort': high, 'IpRanges': [{'CidrIp': cidr}]}


def _rule6(port, cidr):
    return {'IpProtocol': 'tcp', 'FromPort': port, 'ToPort': port, 'Ipv6Ranges': [{'CidrIpv6': cidr}]}


@pytest.mark.parametrize('groups,ports,families,entry', [
    ([_group('sg-1', _rule(443, '0.0.0.0/0'))], T443, None, OPEN_443),
    ([_group('sg-1', _rule(443, '0.0.0.0/0'), _rule(80, '0.0.0.0/0'))], [(80, 'HTTP'), (443, 'HTTPS')], None,
     'SG open to internet on listener ports 80, 443 (public by design)'),
    ([_group('sg-1', _rule(443, '203.0.113.0/24'))], T443, None, 'SG restricted ✓'),
    ([_group('sg-1', _rule(22, '0.0.0.0/0'))], T443, None, 'SG restricted ✓'),        # no listener on 22
    ([_group('sg-1', _rule(443, '0.0.0.0/1')), _group('sg-2', _rule(443, '128.0.0.0/1'))], T443, None,
     OPEN_443),                                              # two groups together
    ([_group('sg-1', _rule6(443, '::/0'))], T443, V4, 'SG restricted ✓'),             # IPv4-only balancer
    ([_group('sg-1', _rule6(443, '::/0'))], T443, V4 | V6, OPEN_443),
    ([_group('sg-1', _rule(443, '0.0.0.0/0'))], T443, V6, 'SG restricted ✓'),        # no public IPv4
    ([_group('sg-1', _rule(443, '0.0.0.0/0'))], None, None, 'SG unknown (listeners unreadable)'),
    ([_group('sg-1', _rule(443, '10.0.0.0/8'))], None, None, 'SG restricted ✓'),      # nothing open at all
    ([_group('sg-1')], [], None, 'SG restricted ✓'),
    # review 3: the listener's protocol decides (HTTP / HTTPS / TCP / TLS / SSL: tcp, UDP, TCP_UDP both)
    ([_group('sg-1', _rule(443, '203.0.113.0/24'), _ruleu(0, 65535, '0.0.0.0/0'))], T443, None, 'SG restricted ✓'),
    ([_group('sg-1', _rule(53, '0.0.0.0/0'), _ruleu(53, 53, '203.0.113.0/24'))], [(53, 'UDP')], None, 'SG restricted ✓'),
    ([_group('sg-1', _ruleu(53, 53, '0.0.0.0/0'))], [(53, 'UDP')], None,
     'SG open to internet on listener ports 53 (public by design)'),
    ([_group('sg-1', _ruleu(53, 53, '0.0.0.0/0'))], [(53, 'TCP_UDP')], None,
     'SG open to internet on listener ports 53 (public by design)'),
    ([_group('sg-1', _rule(53, '0.0.0.0/0'))], [(53, 'TCP_UDP')], None,
     'SG open to internet on listener ports 53 (public by design)'),
    ([_group('sg-1', _ruleu(443, 443, '0.0.0.0/0'))], [(443, 'TLS')], None, 'SG restricted ✓'),
    ([_group('sg-1', _ruleu(443, 443, '0.0.0.0/0'))], [(443, 'SSL')], None, 'SG restricted ✓'),      # Classic LB
    ([_group('sg-1', _ruleu(443, 443, '0.0.0.0/0'))], [(443, 'SCTP')], None,                    # unknown: both
     OPEN_443),
    ([_group('sg-1', _rule(443, '0.0.0.0/0'))], [(443, 'SCTP')], None, OPEN_443),
    # review 4: QUIC over UDP, TCP_QUIC both, GENEVE UDP
    ([_group('sg-1', _rule(443, '0.0.0.0/0'), _ruleu(443, 443, '203.0.113.0/24'))], [(443, 'QUIC')], None,
     'SG restricted ✓'),
    ([_group('sg-1', _ruleu(443, 443, '0.0.0.0/0'))], [(443, 'QUIC')], None, OPEN_443),
    ([_group('sg-1', _rule(443, '0.0.0.0/0'))], [(443, 'TCP_QUIC')], None, OPEN_443),
    ([_group('sg-1', _ruleu(443, 443, '0.0.0.0/0'))], [(443, 'TCP_QUIC')], None, OPEN_443),
    ([_group('sg-1', _rule(6081, '0.0.0.0/0'))], [(6081, 'GENEVE')], None, 'SG restricted ✓'),
    ([_group('sg-1', _ruleu(6081, 6081, '0.0.0.0/0'))], [(6081, 'GENEVE')], None,
     'SG open to internet on listener ports 6081 (public by design)'),
    ([_group('sg-1', {'IpProtocol': '-1', 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]})], [(53, 'UDP')], None,
     'SG open to internet on listener ports 53 (public by design)'),                             # all traffic
    ([_group('sg-1', {'IpProtocol': 'icmp', 'FromPort': -1, 'ToPort': -1, 'IpRanges': [{'CidrIp': '0.0.0.0/0'}]})],
     T443, None, 'SG restricted ✓'),
    ([_group('sg-1', _ruleu(53, 53, '0.0.0.0/0'))], None, None, 'SG unknown (listeners unreadable)'),
    ([_group('sg-1', _rule(53, '0.0.0.0/0'))], [(53, 'udp')], None, 'SG restricted ✓'),        # protocol: any case
    ([_group('sg-1', _ruleu(53, 53, '0.0.0.0/0'))], [(53, 'TCP')], None, 'SG restricted ✓'),
])
def test_lb_security_group_entry(groups, ports, families, entry):
    by_id = {g['GroupId']: g for g in groups}
    assert _service()._lb_sg_protection('load balancer', list(by_id), by_id, ports, families) == entry


def test_lb_security_group_entry_unknowns():
    entry = _service()._lb_sg_protection
    assert entry('NLB', [], {}, T443) == "SG unknown (no security group on the NLB: the targets' groups decide)"
    assert entry('load balancer', [], {}, T443) == 'SG unknown (no security group listed)'   # only an NLB's targets decide
    assert entry('Classic LB', [], {}, T443) == 'SG unknown (no security group listed)'
    assert entry('load balancer', ['sg-1', 'sg-2'], {'sg-1': _group('sg-1')}, T443) == 'SG unknown (sg-2 unreadable)'


def _balancers(lbs, groups, listeners, waf=()):
    """public exposure of elbv2 load balancers *lbs* (listeners by name), the groups described once."""
    from kosty.providers.aws.services.public_exposure import service as mod
    aws = StubbedAWS()
    elb = aws.stub('elbv2')
    elb.add_response('describe_load_balancers', {'LoadBalancers': lbs})
    ids = sorted({g for lb in lbs for g in lb.get('SecurityGroups') or []})
    if ids:
        aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': groups}, {'GroupIds': ids})
    for lb in lbs:
        elb.add_response('describe_listeners', {'Listeners': listeners[lb['LoadBalancerName']]},
                         {'LoadBalancerArn': lb['LoadBalancerArn']})
    aws.no_classic_load_balancers()
    with patch.object(mod.PublicExposureService, '_get_waf_acl_resource_arns', return_value=set(waf)):
        results, errors = _run(aws, lambda: _service()._check_load_balancers(aws.session, aws.region))
    assert errors == []
    return {r['ResourceName']: (r['severity'], r['Protections']) for r in results}


def _alb(name, *groups, kind='application', address='ipv4'):
    lb = {'LoadBalancerName': name, 'Scheme': 'internet-facing', 'Type': kind, 'DNSName': 'x', 'IpAddressType': address,
          'LoadBalancerArn': LB_ARN.replace('/web/', f'/{name}/')}
    if groups:
        lb['SecurityGroups'] = list(groups)
    return lb


HTTPS = [{'Protocol': 'HTTPS', 'Port': 443}]
TLS = [{'Protocol': 'TLS', 'Port': 443}]


def test_alb_and_nlb_security_groups_are_rated():
    """Review (lot 176): HTTPS not rated, an ALB / NLB had no rated entry but WAF: every NLB was
    CRITICAL whatever its security groups."""
    lbs = [_alb('quic', 'sg-quic', kind='network'), _alb('dns', 'sg-dns', kind='network'), _alb('open', 'sg-open'), _alb('closed', 'sg-closed'), _alb('waf-open', 'sg-open'), _alb('waf-closed', 'sg-closed'),
           _alb('nlb-closed', 'sg-closed', kind='network'), _alb('nlb-none', kind='network'),
           _alb('v6', 'sg-open', address='dualstack-without-public-ipv4'),
           _alb('v4-six', 'sg-six'), _alb('dual-six', 'sg-six', address='dualstack')]
    groups = [_group('sg-open', _rule(443, '0.0.0.0/0')), _group('sg-closed', _rule(443, '203.0.113.0/24')),
              _group('sg-six', _rule6(443, '::/0')),
              _group('sg-dns', _rule(53, '0.0.0.0/0'), _ruleu(53, 53, '203.0.113.0/24')),
              _group('sg-quic', _rule(443, '0.0.0.0/0'), _ruleu(443, 443, '203.0.113.0/24'))]
    listeners = {lb['LoadBalancerName']: TLS if lb['Type'] == 'network' else HTTPS for lb in lbs}
    listeners['dns'] = [{'Protocol': 'UDP', 'Port': 53}]   # review 3: its UDP rule decides, not the TCP one
    listeners['quic'] = [{'Protocol': 'QUIC', 'Port': 443}]   # review 4: QUIC is UDP
    waf = {lb['LoadBalancerArn'] for lb in lbs if lb['LoadBalancerName'].startswith('waf')}
    found = _balancers(lbs, groups, listeners, waf)
    assert found == {
        'dns': ('info', ['HTTPS ✗', 'SG restricted ✓']),
        'quic': ('info', ['HTTPS ✗', 'SG restricted ✓']),
        'open': ('critical', ['WAF ✗', 'HTTPS ✓', OPEN_443]),
        'closed': ('high', ['WAF ✗', 'HTTPS ✓', 'SG restricted ✓']),
        'waf-open': ('info', ['WAF ✓', 'HTTPS ✓', OPEN_443]),   # a public website: as 3.13.0
        'waf-closed': ('info', ['WAF ✓', 'HTTPS ✓', 'SG restricted ✓']),
        'nlb-closed': ('info', ['HTTPS ✓', 'SG restricted ✓']),
        'nlb-none': ('critical', ['HTTPS ✓', "SG unknown (no security group on the NLB: the targets' groups decide)"]),
        'v6': ('high', ['WAF ✗', 'HTTPS ✓', 'SG restricted ✓']),   # the IPv4 rule reaches no public address
        'v4-six': ('high', ['WAF ✗', 'HTTPS ✓', 'SG restricted ✓']),   # ::/0 reaches no IPv6 address
        'dual-six': ('critical', ['WAF ✗', 'HTTPS ✓', OPEN_443]),
    }


def test_lb_entries_that_are_not_rated():
    """Review 2 (lot 176): open on a listener port is the load balancer's purpose, an NLB
    without groups the same, unreadable groups one of the two: shown, never a missing protection."""
    for entry in (OPEN_443, "SG unknown (no security group on the NLB: the targets' groups decide)",
                  'SG unknown (sg-1 unreadable)', 'SG unknown (listeners unreadable)'):
        finding = _service()._build_finding(ACCOUNT_ID, 'us-east-1', 'web', 'ALB/NLB', ['WAF ✓', 'HTTPS ✓', entry])
        assert (finding['severity'], finding['Issue']) == (
            'info', f'🟢 ALB/NLB [Exposed & Protected] | OK: WAF ✓ | Not rated: HTTPS ✓, {entry}')
    # the database's own format stays rated
    for entry in ('SG sg-1 open to internet (ports 443) ✗', 'SG sg-2 unknown', 'SG rules unknown',
                  'SG open ports: 443 ✗', 'SG open to internet (ports 5439) ✗'):   # the last: Redshift's
        assert _service()._build_finding(ACCOUNT_ID, 'us-east-1', 'db', 'RDS', [entry, 'IMDSv2 ✓'])['severity'] == 'high'


def test_alb_listeners_unreadable():
    from kosty.providers.aws.services.public_exposure import service as mod
    aws = StubbedAWS()
    elb = aws.stub('elbv2')
    lb = _alb('web', 'sg-1')
    elb.add_response('describe_load_balancers', {'LoadBalancers': [lb]})
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [_group('sg-1', _rule(443, '0.0.0.0/0'))]},
                                 {'GroupIds': ['sg-1']})
    elb.add_client_error('describe_listeners', 'AccessDenied', expected_params={'LoadBalancerArn': lb['LoadBalancerArn']})
    aws.no_classic_load_balancers()
    with patch.object(mod.PublicExposureService, '_get_waf_acl_resource_arns', return_value=set()):
        (result,), errors = _run(aws, lambda: _service()._check_load_balancers(aws.session, aws.region))
    assert result['Protections'] == ['WAF ✗', 'HTTPS unknown (listeners unreadable)', 'SG unknown (listeners unreadable)']
    assert errors


def _classic(name, *groups, ports=(443,)):
    lb = {'LoadBalancerName': name, 'Scheme': 'internet-facing', 'DNSName': 'x',
          'ListenerDescriptions': [{'Listener': {'Protocol': 'HTTPS', 'LoadBalancerPort': p, 'InstancePort': 80}}
                                   for p in ports]}
    if groups:
        lb['SecurityGroups'] = list(groups)
    return lb


def test_classic_lb_security_groups_are_rated():
    aws = StubbedAWS()
    aws.stub('elbv2').add_response('describe_load_balancers', {'LoadBalancers': []})
    aws.stub('wafv2').add_response('list_web_acls', {'WebACLs': []}, {'Scope': 'REGIONAL'})
    aws.stub('elb').add_response('describe_load_balancers', {'LoadBalancerDescriptions': [
        _classic('open', 'sg-open'), _classic('closed', 'sg-closed'), _classic('v6', 'sg-v6'), _classic('none'),
        _classic('alt', 'sg-open', ports=(8443,)), _classic('inner', 'sg-open') | {'Scheme': 'internal'}]})
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [
        _group('sg-open', _rule(443, '0.0.0.0/0')), _group('sg-closed', _rule(443, '10.0.0.0/8')),
        _group('sg-v6', _rule6(443, '::/0'))]}, {'GroupIds': ['sg-closed', 'sg-open', 'sg-v6']})
    results, errors = _run(aws, lambda: _service()._check_load_balancers(aws.session, aws.region))
    assert errors == []
    assert {r['ResourceName']: (r['severity'], r['Protections'][1]) for r in results} == {
        'open': ('critical', OPEN_443),
        'closed': ('info', 'SG restricted ✓'),
        'v6': ('info', 'SG restricted ✓'),        # a Classic LB in a VPC has no IPv6 address
        'alt': ('info', 'SG restricted ✓'),       # 443 open, but its listener is on 8443
        'none': ('critical', 'SG unknown (no security group listed)'),
    }


SOME_PATHS = 'Signed URLs / cookies on some paths only (the others public)'


def _behavior(signed=None):
    behavior = {'TargetOriginId': 'o', 'ViewerProtocolPolicy': 'https-only'}
    if signed == 'keys':
        behavior['TrustedKeyGroups'] = {'Enabled': True, 'Quantity': 1, 'Items': ['kg-1']}
    elif signed == 'signers':
        behavior['TrustedSigners'] = {'Enabled': True, 'Quantity': 1, 'Items': ['self']}
    elif signed == 'off':
        behavior['TrustedKeyGroups'] = {'Enabled': False, 'Quantity': 0}
        behavior['TrustedSigners'] = {'Enabled': False, 'Quantity': 0}
    return behavior


def _cloudfront(default, *others, waf='', geo='none'):
    from unittest.mock import MagicMock
    from kosty.providers.aws.services.public_exposure import service as mod
    dist = {'Id': 'E1', 'ARN': 'arn:aws:cloudfront::1:distribution/E1', 'Enabled': True, 'DomainName': 'd.cloudfront.net',
            'WebACLId': waf, 'DefaultCacheBehavior': default,
            'CacheBehaviors': {'Quantity': len(others), 'Items': list(others)},
            'ViewerCertificate': {'MinimumProtocolVersion': 'TLSv1.2_2021'},
            'Restrictions': {'GeoRestriction': {'RestrictionType': geo, 'Quantity': 0}}}
    with patch.object(mod, 'iter_pages', return_value=iter([{'DistributionList': {'Items': [dist]}}])), \
            patch.object(mod.PublicExposureService, '_get_account_id', return_value=ACCOUNT_ID):
        with collect_contained_errors('lot176', 'us-east-1') as errors:
            (result,) = _service()._check_cloudfront(MagicMock(), 'us-east-1', 'us-east-1')
    assert list(errors.messages) == []
    return result['severity'], result['Protections'][3:]


@pytest.mark.parametrize('default,others,waf,expected', [
    (_behavior('keys'), [], '', ('high', ['Signed URLs / cookies ✓'])),
    (_behavior('signers'), [_behavior('keys')], '', ('high', ['Signed URLs / cookies ✓'])),
    (_behavior('keys'), [_behavior('keys')], 'acl', ('info', ['Signed URLs / cookies ✓'])),
    # review 3: on some paths only, the others public: shown, not rated (a WAF site stays INFO)
    (_behavior('keys'), [_behavior()], '', ('critical', [SOME_PATHS])),
    (_behavior(), [_behavior('signers')], 'acl', ('info', [SOME_PATHS])),
    (_behavior('off'), [], '', ('critical', [])),              # a public site: no entry
    (_behavior(), [], 'acl', ('info', [])),
])
def test_cloudfront_signed_urls_are_rated(default, others, waf, expected):
    """Review (lot 176): signed URLs / cookies (trusted key groups or signers) authenticate the
    viewers of the behaviors that have them; only on every behavior is the distribution restricted."""
    assert _cloudfront(default, *others, waf=waf) == expected


@pytest.mark.parametrize('geo,entry', [('whitelist', 'Geo restriction (allow list) ✓'),
                                       ('blacklist', 'Geo restriction (block list) ✓')])
def test_cloudfront_geo_restriction_is_shown_not_rated(geo, entry):
    assert _cloudfront(_behavior(), geo=geo) == ('critical', [entry])


# --- review 3 of lot 176 ------------------------------------------------------------------------
def _domain_policy(policy):
    domain = {'DomainId': f'{ACCOUNT_ID}/search', 'DomainName': 'search', 'ARN': f'arn:aws:es:us-east-1:{ACCOUNT_ID}:domain/search',
              'ClusterConfig': {}, 'Endpoint': 'search-abc.us-east-1.es.amazonaws.com',
              'EncryptionAtRestOptions': {'Enabled': True}, 'DomainEndpointOptions': {'EnforceHTTPS': True}}
    if policy is not None:
        domain['AccessPolicies'] = policy
    aws = StubbedAWS()
    stub = aws.stub('opensearch')
    stub.add_response('list_domain_names', {'DomainNames': [{'DomainName': 'search'}]}, {})
    stub.add_response('describe_domains', {'DomainStatusList': [domain]}, {'DomainNames': ['search']})
    (result,), errors = _run(aws, lambda: _service()._check_opensearch(aws.session, aws.region))
    assert errors == []
    return result['severity'], result['Protections'][1]


@pytest.mark.parametrize('policy', [None, ''])
def test_opensearch_without_access_policy_is_restricted_to_the_account(policy):
    """Review 3: no access policy was no entry (CRITICAL): without a resource-based policy only an
    identity-based policy of the account allows a request ("When policies collide")."""
    assert _domain_policy(policy) == ('high', 'Access Policy ✓ (none: IAM principals of the account only)')
    # as a policy naming the account's principals
    named = json.dumps({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Principal': {
        'AWS': f'arn:aws:iam::{ACCOUNT_ID}:root'}, 'Action': 'es:*', 'Resource': '*'}]})
    assert _domain_policy(named) == ('high', 'Access Policy ✓')


def test_iam_001_fallback_honours_the_permissions_boundary():
    """Review 3: without the snapshot the boundary GetRole returns was ignored (admin within a
    read-only boundary: CRITICAL); read as the snapshot path reads it."""
    from kosty.providers.aws.services.iam.check_unused_roles import check_unused_roles
    boundary = f'arn:aws:iam::{ACCOUNT_ID}:policy/ReadOnly'
    for name, bound, managed, severity in (('bounded', boundary, None, 'high'),
                                           ('aws-bounded', 'arn:aws:iam::aws:policy/AdministratorAccess', 'aws', 'critical'),
                                           ('unreadable', boundary, 'denied', 'critical')):
        role = _role(name, ADMIN)
        aws = StubbedAWS()
        iam = aws.stub('iam')
        iam.add_response('list_roles', {'Roles': [_listed(name)]})
        iam.add_response('get_role', {'Role': dict(_listed(name), RoleLastUsed={}, PermissionsBoundary={
            'PermissionsBoundaryType': 'Policy', 'PermissionsBoundaryArn': bound})}, {'RoleName': name})
        iam.add_client_error('get_account_authorization_details', 'AccessDenied', expected_params=FILTER)
        _fallback_reads(iam, role)
        if managed is None:
            iam.add_response('get_policy', {'Policy': {'PolicyName': 'ReadOnly', 'Arn': boundary, 'DefaultVersionId': 'v1'}},
                             {'PolicyArn': boundary})
            iam.add_response('get_policy_version', {'PolicyVersion': {'VersionId': 'v1', 'IsDefaultVersion': True,
                             'Document': json.dumps({'Version': '2012-10-17', 'Statement': [
                                 {'Effect': 'Allow', 'Action': 's3:Get*', 'Resource': '*'}]})}},
                             {'PolicyArn': boundary, 'VersionId': 'v1'})
        elif managed == 'denied':
            iam.add_client_error('get_policy', 'NoSuchEntity', expected_params={'PolicyArn': boundary})
        with aws:
            with collect_contained_errors('lot176', 'global') as errors:
                findings = check_unused_roles(session=aws.session, region='global')
        assert [(f.resource_id, f.severity.value) for f in findings] == [(name, severity)], name
        assert bool(list(errors.messages)) is False   # NoSuchEntity is an absent-resource answer


def test_iam_001_snapshot_roles_by_name():
    """The snapshot is read once and its roles looked up by name (two unused roles)."""
    roles = [_role('a', ADMIN), _role('b', {'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'})]
    assert _iam001(roles) == [('a',) + ADMIN_ROLE, ('b',) + PLAIN_ROLE]
