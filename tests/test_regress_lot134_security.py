"""Regression tests for lot 134 (3.13.1): audit 33 security findings — public
access points behind a delegating bucket, StringLike on ARN keys, more AI
actions for bedrock-004, iam:PassedToService in the China partition."""
import fnmatch
import json

from botocore.exceptions import ClientError

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

NO_PAB = {'Error': {'Code': 'NoSuchPublicAccessBlockConfiguration', 'Message': 'none'}}


# --- A33-1 (MEDIUM): a bucket delegating to access points + a public access point -----------------
# The bucket policy below is the S3 guide's "delegate access control to access points" policy:
# not public by S3's definition (s3:DataAccessPointAccount is pinned), so kosty skips the bucket
# since 3.12.0. The access point's own policy opens the data to every AWS principal, and no
# kosty check (s3-009, public exposure) ever reads access points: the exposure is invisible.
DELEGATING = {'Statement': [{
    'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': '*',
    'Resource': ['arn:aws:s3:::data', 'arn:aws:s3:::data/*'],
    'Condition': {'StringEquals': {'s3:DataAccessPointAccount': ACCOUNT_ID}}}]}
AP_POLICY_PUBLIC = {'PolicyStatus': {'IsPublic': True}}   # GetAccessPointPolicyStatus of "open-ap"


def test_a33_1_public_access_point_behind_delegating_bucket_is_reported():
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    ctl = aws.stub('s3control')
    ctl.add_client_error('get_public_access_block', service_error_code='NoSuchPublicAccessBlockConfiguration')
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data', 'BucketRegion': 'us-east-1'}]})
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(DELEGATING)})
    s3.add_client_error('get_public_access_block', service_error_code='NoSuchPublicAccessBlockConfiguration')
    # what a fix must read: the bucket's access points and their policy status
    ctl.add_response('list_access_points', {'AccessPointList': [
        {'Name': 'open-ap', 'NetworkOrigin': 'Internet', 'Bucket': 'data'}]},
        {'AccountId': ACCOUNT_ID, 'Bucket': 'data'})
    ctl.add_response('get_access_point_policy_status', AP_POLICY_PUBLIC, {'AccountId': ACCOUNT_ID, 'Name': 'open-ap'})
    ctl.add_response('get_access_point', {'Name': 'open-ap', 'Bucket': 'data', 'NetworkOrigin': 'Internet',
                                          'PublicAccessBlockConfiguration': {'BlockPublicAcls': False,
                                                                             'IgnorePublicAcls': False,
                                                                             'BlockPublicPolicy': False,
                                                                             'RestrictPublicBuckets': False}},
                     {'AccountId': ACCOUNT_ID, 'Name': 'open-ap'})
    with aws:
        findings = check_wildcard_policy(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ['data'], findings   # observed (3.13.1): []


# --- A33-2 (LOW): StringLike on an ARN key with a wildcard before the account field ---------------
# StringLike '*' crosses ':' (only ArnLike compares the six fields separately), and an IAM path may
# hold ':' (pathType !-~). A role of ANY account with path "/:iam::<account>:role/"
# matches, yet _pinned reads the literal account field and calls the statement non-public.
def test_a33_2_stringlike_arn_wildcard_before_account_pins_nothing():
    from kosty.providers.aws.policy_utils import public_statements
    for value in ('arn:*:iam::111122223333:role/*', 'arn:aws*:iam::111122223333:*', 'arn:aws:*:*:111122223333:*'):
        attacker = 'arn:aws:iam::999999999999:role/:iam::111122223333:role/x'
        assert fnmatch.fnmatchcase(attacker, value) or fnmatch.fnmatchcase(
            'arn:aws:iam::999999999999:role/:aws:x:111122223333:role/x', value)
        doc = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject',
                              'Resource': 'arn:aws:s3:::b/*',
                              'Condition': {'StringLike': {'aws:PrincipalArn': value}}}]}
        assert public_statements(doc), value   # observed: [] (treated as pinned to 111122223333)
    # ArnLike compares field by field: the same value does pin the account (unchanged)
    doc = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject', 'Resource': 'arn:aws:s3:::b/*',
                          'Condition': {'ArnLike': {'aws:PrincipalArn': 'arn:*:iam::111122223333:role/*'}}}]}
    assert not public_statements(doc)


# --- A33-3 (LOW): bedrock-004 misses roles whose only AI permission is not one of 7 probes ----------
def test_a33_3_bedrock_004_other_model_invocation_actions():
    from kosty.providers.aws.services.bedrock.check_shadow_ai import _ai_grant
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract
    for action in ('bedrock:InvokeFlow', 'bedrock:CreateModelInvocationJob', 'sagemaker:InvokeEndpointWithResponseStream',
                   'sagemaker:InvokeEndpointAsync', 'bedrock-agentcore:InvokeAgentRuntime',
                   'bedrock-agentcore:InvokeAgentRuntimeForUser'):
        perms = _Permissions()
        perms.account = ACCOUNT_ID
        _extract({'Statement': [{'Effect': 'Allow', 'Action': action, 'Resource': '*'}]}, perms)
        assert _ai_grant(perms), action   # observed: False for each


# --- A33-4 (LOW): iam:PassedToService in the China partition ----------------------------------------
def test_a33_4_passed_to_service_china_principal():
    from kosty.providers.aws.services.iam._permissions import _Permissions, _extract
    from kosty.providers.aws.services.iam.check_privilege_escalation import ESCALATION_PATTERNS, _matches
    perms = _Permissions()
    perms.account, perms.partition = ACCOUNT_ID, 'aws-cn'
    _extract({'Statement': [
        {'Effect': 'Allow', 'Action': 'iam:PassRole', 'Resource': '*',
         'Condition': {'StringEquals': {'iam:PassedToService': 'ec2.amazonaws.com.cn'}}},
        {'Effect': 'Allow', 'Action': 'ec2:RunInstances', 'Resource': '*'}]}, perms)
    assert _matches(perms, ESCALATION_PATTERNS['PassRole+EC2'])   # observed: False


def _delegating_bucket(points, statuses=None, bucket_pab=None):
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    ctl = aws.stub('s3control')
    ctl.add_client_error('get_public_access_block', service_error_code='NoSuchPublicAccessBlockConfiguration')
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data', 'BucketRegion': 'us-east-1'}]})
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(DELEGATING)})
    if bucket_pab is None:
        s3.add_client_error('get_public_access_block', service_error_code='NoSuchPublicAccessBlockConfiguration')
    else:
        s3.add_response('get_public_access_block', {'PublicAccessBlockConfiguration': bucket_pab})
        with aws:
            return check_wildcard_policy(session=aws.session, region=aws.region)
    ctl.add_response('list_access_points', {'AccessPointList': points}, {'AccountId': ACCOUNT_ID, 'Bucket': 'data'})
    for name, public in (statuses or {}).items():
        ctl.add_response('get_access_point_policy_status', {'PolicyStatus': {'IsPublic': public}},
                         {'AccountId': ACCOUNT_ID, 'Name': name})
    with aws:
        return check_wildcard_policy(session=aws.session, region=aws.region)


def test_bucket_restrict_public_buckets_covers_its_access_points():
    """Block Public Access of the bucket (or account) applies to its access points."""
    assert _delegating_bucket([], bucket_pab={'BlockPublicAcls': False, 'IgnorePublicAcls': False,
                                              'BlockPublicPolicy': False, 'RestrictPublicBuckets': True}) == []


def test_vpc_and_private_access_points_are_not_public():
    findings = _delegating_bucket([{'Name': 'vpc-ap', 'NetworkOrigin': 'VPC', 'Bucket': 'data'},
                                   {'Name': 'closed', 'NetworkOrigin': 'Internet', 'Bucket': 'data'}],
                                  statuses={'closed': False})
    assert findings == []



# --------------------------------------------------------------------------
# Pre-merge review of lot 134
# --------------------------------------------------------------------------

import pytest  # noqa: E402


@pytest.mark.parametrize("key,value", [
    ("s3:DataAccessPointArn", f"arn:aws:s3:*:{ACCOUNT_ID}:accesspoint/*"),   # S3 says not public
    ("aws:SourceArn", f"arn:aws:sns:*:{ACCOUNT_ID}:*"),
])
def test_stringlike_on_other_arn_keys_still_pins(key, value):
    """Review: only aws:PrincipalArn values may hold ':' (IAM paths)."""
    from kosty.providers.aws.policy_utils import public_statements
    doc = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject', 'Resource': 'arn:aws:s3:::b/*',
                          'Condition': {'StringLike': {key: value}}}]}
    assert public_statements(doc) == []


@pytest.mark.parametrize("value", [f"arn:aws:iam:*:{ACCOUNT_ID}:role/*", f"arn:aws:iam:?:{ACCOUNT_ID}:role/*"])
def test_stringlike_principal_arn_wildcard_in_region_or_account(value):
    from kosty.providers.aws.policy_utils import public_statements
    doc = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': 's3:GetObject', 'Resource': 'arn:aws:s3:::b/*',
                          'Condition': {'StringLike': {'aws:PrincipalArn': value}}}]}
    assert public_statements(doc)


@pytest.mark.parametrize("condition,delegates", [
    ({'StringEquals': {'s3:DataAccessPointAccount': ACCOUNT_ID}}, True),
    ({'StringEquals': {'s3:DataAccessPointAccount': '999999999999'}}, False),          # another account
    ({'StringEquals': {'s3:DataAccessPointAccount': ACCOUNT_ID, 'aws:PrincipalOrgID': 'o-abc123'}}, False),
    ({'StringEquals': {'s3:DataAccessPointArn': f'arn:aws:s3:us-east-1:{ACCOUNT_ID}:accesspoint/ap'}}, True),
    ({'StringEquals': {'s3:DataAccessPointArn': 'arn:aws:s3:us-east-1:999999999999:accesspoint/ap'}}, False),
])
def test_delegation_to_this_accounts_access_points_only(condition, delegates):
    from kosty.providers.aws.services.s3._pab import delegates_to_access_points
    policy = {'Statement': [{'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': '*',
                             'Resource': 'arn:aws:s3:::data/*', 'Condition': condition}]}
    assert delegates_to_access_points(policy, ACCOUNT_ID) is delegates


@pytest.mark.parametrize("statement", [
    {'Effect': 'Deny', 'Principal': {'AWS': '*'}, 'Action': '*', 'Resource': 'arn:aws:s3:::data/*'},
    {'Effect': 'Allow', 'Principal': {'AWS': f'arn:aws:iam::{ACCOUNT_ID}:root'}, 'Action': '*', 'Resource': 'arn:aws:s3:::data/*'},
])
def test_delegation_needs_an_allow_to_everyone(statement):
    from kosty.providers.aws.services.s3._pab import delegates_to_access_points
    policy = {'Statement': [dict(statement, Condition={'StringEquals': {'s3:DataAccessPointAccount': ACCOUNT_ID}})]}
    assert delegates_to_access_points(policy, ACCOUNT_ID) is False


def _access_points(region, ap_detail=None, status_error=None):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.s3._pab import public_access_points
    aws = StubbedAWS(region=region)
    ctl = aws.stub_regional('s3control', region) if hasattr(aws, 'stub_regional') else aws.stub('s3control')
    ctl.add_response('list_access_points', {'AccessPointList': [{'Name': 'pub-ap', 'NetworkOrigin': 'Internet', 'Bucket': 'data'}]},
                     {'AccountId': ACCOUNT_ID, 'Bucket': 'data'})
    if status_error:
        ctl.add_client_error('get_access_point_policy_status', status_error, expected_params={'AccountId': ACCOUNT_ID, 'Name': 'pub-ap'})
    else:
        ctl.add_response('get_access_point_policy_status', AP_POLICY_PUBLIC, {'AccountId': ACCOUNT_ID, 'Name': 'pub-ap'})
        ctl.add_response('get_access_point', dict({'Name': 'pub-ap', 'Bucket': 'data', 'NetworkOrigin': 'Internet'}, **(ap_detail or {})),
                         {'AccountId': ACCOUNT_ID, 'Name': 'pub-ap'})
    with aws:
        with collect_contained_errors('aws-s3-009', region) as errors:
            names = public_access_points(aws.session, ACCOUNT_ID, 'data', region)
    return names, errors.messages, aws


def test_access_point_own_restrict_public_buckets():
    names, _, _ = _access_points('us-east-1', {'PublicAccessBlockConfiguration': {
        'BlockPublicAcls': True, 'IgnorePublicAcls': True, 'BlockPublicPolicy': True, 'RestrictPublicBuckets': True}})
    assert names == []


def test_access_point_error_is_recorded():
    names, errors, _ = _access_points('us-east-1', status_error='AccessDenied')
    assert names == [] and any('AccessDenied' in e for e in errors)


def test_access_points_read_in_the_buckets_region():
    names, _, aws = _access_points('eu-west-1')
    assert names == ['pub-ap']
    assert any(c.kwargs.get('region_name') == 'eu-west-1' for c in aws.session.client.call_args_list
               if c.args and c.args[0] == 's3control')



def test_delegation_written_with_the_resource_account_variable():
    """Review round 2: ${aws:ResourceAccount} is the bucket's own account."""
    from kosty.providers.aws.services.s3._pab import delegates_to_access_points
    for key, value in (('s3:DataAccessPointAccount', '${aws:ResourceAccount}'),
                       ('s3:DataAccessPointArn', 'arn:aws:s3:*:${aws:ResourceAccount}:accesspoint/*')):
        policy = {'Statement': [{'Effect': 'Allow', 'Principal': '*', 'Action': '*', 'Resource': 'arn:aws:s3:::data/*',
                                 'Condition': {'StringLike': {key: value}}}]}
        assert delegates_to_access_points(policy, ACCOUNT_ID), key


def test_access_point_finding_in_the_buckets_region():
    """Review round 2: s3-009 reads access points and reports in the bucket's region."""
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    ctl = aws.stub('s3control')
    ctl.add_client_error('get_public_access_block', service_error_code='NoSuchPublicAccessBlockConfiguration')
    s3 = aws.stub('s3')
    s3.add_response('list_buckets', {'Buckets': [{'Name': 'data', 'BucketRegion': 'eu-west-1'}]})
    s3.add_response('get_bucket_policy', {'Policy': json.dumps(DELEGATING)})
    s3.add_client_error('get_public_access_block', service_error_code='NoSuchPublicAccessBlockConfiguration')
    eu = aws.stub_regional('s3control', 'eu-west-1')
    eu.add_response('list_access_points', {'AccessPointList': [{'Name': 'open-ap', 'NetworkOrigin': 'Internet',
                                                                'Bucket': 'data'}]}, {'AccountId': ACCOUNT_ID, 'Bucket': 'data'})
    eu.add_response('get_access_point_policy_status', AP_POLICY_PUBLIC, {'AccountId': ACCOUNT_ID, 'Name': 'open-ap'})
    eu.add_response('get_access_point', {'Name': 'open-ap', 'Bucket': 'data', 'NetworkOrigin': 'Internet'},
                    {'AccountId': ACCOUNT_ID, 'Name': 'open-ap'})
    with aws:
        [finding] = check_wildcard_policy(session=aws.session, region=aws.region)
    assert (finding.resource_id, finding.region) == ('data', 'eu-west-1')
