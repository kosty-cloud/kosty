"""Regression tests for lot 146 (audit 36, security): iam-012 reads "Deny unless" statements
for AWS principals, ec2-008 counts only web ports open to the internet, and
sg_utils.world_open_runs stays fast on a thousand overlapping rules."""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import json
import random
import time

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _quietly(call):
    """Run *call* as the engine does; it must contain no error (a crash swallowed by
    handle_check_error would hide a resource)."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    with collect_contained_errors('lot146', 'us-east-1') as errors:
        result = call()
    assert list(errors.messages) == []
    return result


# --- 1. iam-012: "Deny unless" statements ---------------------------------------------------
def _iam012_findings(*statements):
    from datetime import datetime, timezone
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import \
        check_cross_account_no_external_id
    role = {'Path': '/', 'RoleName': 'r', 'RoleId': 'AROAXXXXXXXXXXXXXXXX', 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/r',
            'CreateDate': datetime(2025, 1, 1, tzinfo=timezone.utc),
            'AssumeRolePolicyDocument': json.dumps({'Version': '2012-10-17', 'Statement': list(statements)})}
    aws = StubbedAWS()
    aws.stub('iam').add_response('list_roles', {'Roles': [role], 'IsTruncated': False})
    with aws:
        return _quietly(lambda: check_cross_account_no_external_id(session=aws.session, region=aws.region))


def _iam012(*statements):
    return [f.severity.value for f in _iam012_findings(*statements)]


OTHER = '999988887777'
THIRD = '444455556666'
ORG = 'o-abc123def4'
OTHER_ROOT = f'arn:aws:iam::{OTHER}:root'
ALLOW_ANY = {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'sts:AssumeRole'}
ALLOW_OTHER = {'Effect': 'Allow', 'Principal': {'AWS': OTHER_ROOT}, 'Action': 'sts:AssumeRole'}


def _deny(condition, principal='*', action='sts:AssumeRole', field='Action'):
    return {'Effect': 'Deny', 'Principal': principal, field: action, 'Condition': condition}


NOT_ORG = {'StringNotEquals': {'aws:PrincipalOrgID': ORG}}
NOT_EXTERNAL_ID = {'StringNotEquals': {'sts:ExternalId': 'Unique-3f9a1c'}}


@pytest.mark.parametrize('deny', [
    _deny(NOT_ORG),                                                               # audit 36's case
    _deny(NOT_ORG, principal={'AWS': '*'}),
    _deny(NOT_ORG, principal={'AWS': ['*']}),
    _deny({'StringNotEqualsIfExists': {'aws:PrincipalOrgID': ORG}}),              # also denies no org
    _deny({'StringNotEqualsIgnoreCase': {'aws:PrincipalOrgID': ORG}}),
    _deny({'StringNotLike': {'aws:PrincipalOrgPaths': f'{ORG}/r-ab12/ou-ab12-11111111/*'}}),
    _deny({'StringNotEquals': {'aws:PrincipalAccount': ACCOUNT_ID}}),             # the role's own account
    _deny({'ArnNotLike': {'aws:PrincipalArn': f'arn:aws:iam::{ACCOUNT_ID}:role/ci-*'}}),
    _deny({'ArnNotEquals': {'aws:PrincipalArn': f'arn:aws:iam::{ACCOUNT_ID}:role/ci'}}),
    _deny({'NotIpAddress': {'aws:SourceIp': '203.0.113.0/24'}}),
    _deny({'StringNotEquals': {'aws:PrincipalOrgID': [ORG, 'o-zzzzzzzzzz']}}),   # either organization
    # keys ANDed in a Deny: a caller gets past it by matching ANY key, each one pins
    _deny({'StringNotEquals': {'aws:PrincipalOrgID': ORG, 'aws:PrincipalAccount': ACCOUNT_ID}}),
    _deny({'StringNotEquals': {'aws:PrincipalOrgID': ORG}, 'NotIpAddress': {'aws:SourceIp': '10.0.0.0/8'}}),
    _deny(NOT_ORG, action='sts:*'),
    _deny(NOT_ORG, action='*'),
    _deny(NOT_ORG, action='STS:ASSUMEROLE'),                                      # actions ignore case
    _deny(NOT_ORG, action='sts:Assume*'),
    _deny(NOT_ORG, action=['sts:TagSession', 'sts:AssumeRole']),
    _deny(NOT_ORG, action='sts:TagSession', field='NotAction'),
    _deny(NOT_ORG, action=['sts:AssumeRoleWith*'], field='NotAction'),
])
def test_iam_012_principal_star_with_a_deny_unless_pinned_caller(deny):
    """Bug (audit 36): Allow {"AWS": "*"} plus Deny unless aws:PrincipalOrgID = o-... lets only
    that organization in (an explicit Deny overrides the Allow: IAM User Guide, "Policy
    evaluation logic"), yet it was CRITICAL: the Deny was not read."""
    assert _iam012(ALLOW_ANY, deny) == []                                     # observed: ['critical']
    assert _iam012(deny, ALLOW_ANY) == []                                     # order does not matter
    # Allow "*": only a Deny naming "*" pins it ({"AWS": "*"} is documented as "*" for anonymous
    # users only: review of lot 159, conservative)
    assert _iam012(dict(ALLOW_ANY, Principal='*'), deny) == ([] if deny['Principal'] == '*' else ['critical'])
    # the same pin written on the Allow: no finding either
    assert _iam012(dict(ALLOW_ANY, Condition={'StringEquals': {'aws:PrincipalOrgID': ORG}})) == []


@pytest.mark.parametrize('deny', [
    _deny({'StringNotLike': {'aws:PrincipalOrgID': 'o-*'}}),                      # every organization
    _deny({'StringNotLike': {'aws:PrincipalOrgID': [ORG, 'o-*']}}),               # one value pins nothing
    _deny({'StringNotEquals': {'aws:PrincipalOrgID': ''}}),
    _deny({'StringNotEquals': {'aws:PrincipalOrgID': []}}),
    _deny({'NotIpAddress': {'aws:SourceIp': ['0.0.0.0/1', '128.0.0.0/1']}}),      # the whole internet
    _deny({'ArnNotLike': {'aws:PrincipalArn': 'arn:aws:iam::*:role/ci'}}),        # any account
    _deny({'StringNotEquals': {'aws:PrincipalTag/team': 'ci'}}),                  # anyone can tag a role
    _deny({'StringNotEquals': {'sts:ExternalId': 'Unique-3f9a1c'}}),              # pins no caller
    # keys ANDed: a caller matching the tag gets past it, whatever its organization
    _deny({'StringNotEquals': {'aws:PrincipalOrgID': ORG, 'aws:PrincipalTag/team': 'ci'}}),
    _deny(dict(NOT_ORG, Bool={'aws:SecureTransport': 'false'})),                  # only denies plain HTTP
    _deny(dict(NOT_ORG, Null={'aws:PrincipalOrgID': 'false'})),
    _deny({'ForAnyValue:StringNotEquals': {'aws:PrincipalOrgID': ORG}}),
    _deny({'ForAllValues:StringNotEquals': {'aws:PrincipalOrgID': ORG}}),
    _deny({'StringEquals': {'aws:PrincipalOrgID': 'o-evil000000'}}),              # a positive Deny
    _deny({'StringNotEquals': {}}),
    _deny({'StringNotEquals': ['x']}),
    _deny({}),
    _deny(None),
    _deny(['x']),
    _deny('x'),
    _deny(NOT_ORG, principal={'AWS': THIRD}),                                     # one account only
    _deny(NOT_ORG, principal={'AWS': f'arn:aws:iam::{ACCOUNT_ID}:root'}),
    _deny(NOT_ORG, principal={'Service': 'ec2.amazonaws.com'}),
    _deny(NOT_ORG, principal={'Federated': '*'}),
    _deny(NOT_ORG, action='sts:TagSession'),
    _deny(NOT_ORG, action='sts:AssumeRoleWithWebIdentity'),
    _deny(NOT_ORG, action='sts:AssumeRoleWith*'),
    _deny(NOT_ORG, action='sts:AssumeRole', field='NotAction'),
    _deny(NOT_ORG, action='sts:*', field='NotAction'),
    _deny(NOT_ORG, action='sts:Assume[R]ole'),                                    # '[' is literal in IAM
    dict(_deny(NOT_ORG), Effect='Allow'),                                         # an Allow is no Deny
])
def test_iam_012_principal_star_with_a_deny_that_does_not_pin_stays_critical(deny):
    assert _iam012(ALLOW_ANY, deny) == ['critical']


def test_iam_012_deny_without_principal_or_action_is_not_read():
    no_principal = {k: v for k, v in _deny(NOT_ORG).items() if k != 'Principal'}
    no_action = {k: v for k, v in _deny(NOT_ORG).items() if k != 'Action'}
    for deny in (no_principal, dict(no_principal, NotPrincipal={'AWS': THIRD}), no_action):
        assert _iam012(ALLOW_ANY, deny) == ['critical'], deny


def test_iam_012_principal_star_deny_unless_another_account_is_a_confused_deputy():
    """A Deny pinning the caller to another account, as the Allow-side condition does: HIGH
    without ExternalId (lot 138), none with one (on the Allow or in a second Deny)."""
    to_other = _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}})
    assert _iam012(ALLOW_ANY, to_other) == ['high']
    assert _iam012(ALLOW_ANY, _deny({'ArnNotLike': {'aws:PrincipalArn': f'arn:aws:iam::{OTHER}:role/x'}})) == ['high']
    assert _iam012(ALLOW_ANY, to_other, _deny(NOT_EXTERNAL_ID)) == []
    assert _iam012(dict(ALLOW_ANY, Condition={'StringEquals': {'sts:ExternalId': 'Unique-3f9a1c'}}),
                   to_other) == []
    assert _iam012(ALLOW_ANY, to_other, _deny(NOT_ORG)) == []                 # and a pinned organization
    # the organization OR another account: that account gets in without ExternalId
    either = _deny({'StringNotEquals': {'aws:PrincipalOrgID': ORG, 'aws:PrincipalAccount': OTHER}})
    assert _iam012(ALLOW_ANY, either) == ['high']
    assert _iam012(ALLOW_ANY, either, _deny(NOT_EXTERNAL_ID)) == []
    # Allow pinned to another account + a Deny requiring ExternalId of every caller
    allow_other = dict(ALLOW_ANY, Condition={'StringEquals': {'aws:PrincipalAccount': OTHER}})
    assert _iam012(allow_other) == ['high']
    assert _iam012(allow_other, _deny(NOT_EXTERNAL_ID)) == []
    assert _iam012(allow_other, _deny({'StringNotEqualsIfExists': {'sts:ExternalId': 'Unique-3f9a1c'}})) == []
    assert _iam012(allow_other, _deny({'StringNotLike': {'sts:ExternalId': 'Unique-*'}})) == ['high']
    assert _iam012(allow_other, _deny(NOT_EXTERNAL_ID, action='sts:TagSession')) == ['high']


def test_iam_012_finding_text_unchanged():
    finding, = _iam012_findings(ALLOW_ANY)
    assert finding.issue == 'Role trust policy allows any AWS principal (Principal: *)'
    finding, = _iam012_findings(ALLOW_ANY, _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}}))
    assert (finding.issue, finding.severity.value) == ('Cross-account role without ExternalId', 'high')
    finding, = _iam012_findings(ALLOW_OTHER)
    assert (finding.issue, finding.severity.value) == ('Cross-account role without ExternalId', 'high')


def test_iam_012_the_worst_way_past_the_denies_is_reported():
    # one way past is open to anyone (tag), another to one account: CRITICAL wins
    deny = _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER, 'aws:PrincipalTag/team': 'ci'}})
    assert _iam012(ALLOW_ANY, deny) == ['critical']
    deny = _deny({'StringNotEquals': {'aws:PrincipalTag/team': 'ci', 'aws:PrincipalAccount': OTHER}})
    assert _iam012(ALLOW_ANY, deny) == ['critical']


def test_iam_012_too_many_ways_past_the_denies_keeps_the_finding():
    """Each two-key Deny doubles the combinations: past 64 they are not read (conservative)."""
    two_keys = _deny({'StringNotEquals': {'aws:PrincipalOrgID': ORG, 'aws:PrincipalAccount': ACCOUNT_ID}})
    assert _iam012(ALLOW_ANY, *[two_keys] * 6) == []                          # 64 ways past
    assert _iam012(ALLOW_ANY, *[two_keys] * 7) == ['critical']                # 128: not read


@pytest.mark.parametrize('deny', [
    _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER_ROOT}),                        # audit 36's case
    _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER}),                             # the account as its id
    _deny(NOT_EXTERNAL_ID, principal={'AWS': [THIRD, OTHER_ROOT]}),
    _deny(NOT_EXTERNAL_ID),                                                       # every principal
    _deny(NOT_EXTERNAL_ID, principal={'AWS': '*'}),
    _deny({'StringNotEqualsIfExists': {'sts:ExternalId': 'Unique-3f9a1c'}}),
    _deny({'StringNotEqualsIgnoreCase': {'sts:ExternalId': 'Unique-3f9a1c'}}),
    _deny({'StringNotLike': {'sts:ExternalId': 'Unique-3f9a1c'}}),
    _deny({'StringNotEquals': {'sts:ExternalId': ['Unique-3f9a1c', 'Unique-77']}}),
    _deny(NOT_ORG, principal={'AWS': OTHER_ROOT}),                                # a pinned organization
    _deny({'StringNotLike': {'aws:PrincipalOrgPaths': f'{ORG}/r-ab12/*'}}),
    _deny(NOT_EXTERNAL_ID, action=['sts:TagSession', 'sts:Assume*']),
    _deny(NOT_EXTERNAL_ID, action='sts:SetSourceIdentity', field='NotAction'),
])
def test_iam_012_cross_account_with_a_deny_unless_external_id(deny):
    """Bug (audit 36): Allow arn:aws:iam::<other>:root plus Deny that principal unless
    sts:ExternalId = <literal> requires the ExternalId, yet it was HIGH "without ExternalId"."""
    assert _iam012(ALLOW_OTHER, deny) == []                                   # observed: ['high']
    assert _iam012(deny, ALLOW_OTHER) == []
    assert _iam012(dict(ALLOW_OTHER, Principal={'AWS': OTHER}), deny) == []
    # the same ExternalId on the Allow: no finding either
    assert _iam012(dict(ALLOW_OTHER, Condition={'StringEquals': {'sts:ExternalId': 'Unique-3f9a1c'}})) == []


@pytest.mark.parametrize('deny', [
    _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{THIRD}:root'}),     # another account
    _deny(NOT_EXTERNAL_ID, principal={'AWS': THIRD}),
    _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{OTHER}:role/one'}),  # one role of it only
    _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{OTHER}:rootx'}),
    _deny(NOT_EXTERNAL_ID, principal={'AWS': f'{OTHER}0'}),
    _deny(NOT_EXTERNAL_ID, principal={'AWS': None}),
    _deny(NOT_EXTERNAL_ID, principal={'Service': OTHER_ROOT}),
    _deny(NOT_EXTERNAL_ID, principal=OTHER_ROOT),                                 # not a principal object
    _deny({'StringNotLike': {'sts:ExternalId': '*'}}),
    _deny({'StringNotLike': {'sts:ExternalId': 'Unique-*'}}),
    _deny({'StringNotEquals': {'sts:ExternalId': ''}}),
    _deny({'StringNotEquals': {'sts:ExternalId': ['Unique-3f9a1c', '']}}),
    _deny({'Null': {'sts:ExternalId': 'true'}}),                                  # any ExternalId gets in
    _deny({'StringNotEquals': {'sts:ExternalId': 'Unique-3f9a1c', 'aws:SourceIp': '10.0.0.0/8'}}),
    _deny(dict(NOT_EXTERNAL_ID, Bool={'aws:SecureTransport': 'false'})),
    _deny({'ForAnyValue:StringNotEquals': {'sts:ExternalId': 'Unique-3f9a1c'}}),
    _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}}),                  # a no-op for the deputy
    _deny({'ArnNotLike': {'aws:PrincipalArn': f'arn:aws:iam::{OTHER}:role/*'}}),
    _deny({'StringNotLike': {'aws:PrincipalOrgID': 'o-*'}}),
    _deny({'StringEquals': {'sts:ExternalId': 'Unique-3f9a1c'}}),                 # a positive Deny
    _deny(NOT_EXTERNAL_ID, action='sts:TagSession'),
    _deny(NOT_EXTERNAL_ID, action='sts:AssumeRole', field='NotAction'),
    dict(_deny(NOT_EXTERNAL_ID), Effect='Allow'),
])
def test_iam_012_cross_account_with_a_deny_that_does_not_require_external_id_stays_high(deny):
    # lot 159: every Allow is judged, the worst reported: Allow "*" unless an ExternalId lets
    # any caller in (no ExternalId, or another one): CRITICAL
    assert _iam012(ALLOW_OTHER, deny) == (['critical'] if deny['Effect'] == 'Allow' else ['high'])


def test_iam_012_cross_account_deny_per_trusted_principal():
    """A Deny covering one trusted account leaves the other one without ExternalId."""
    allow = dict(ALLOW_OTHER, Principal={'AWS': [OTHER_ROOT, THIRD]})
    assert _iam012(allow) == ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER_ROOT})) == ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': THIRD})) == ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': [THIRD, OTHER]})) == []
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER_ROOT}),
                   _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{THIRD}:root'})) == []
    # the account's own principals and a role's own account are not cross-account (unchanged)
    assert _iam012(dict(ALLOW_OTHER, Principal={'AWS': [f'arn:aws:iam::{ACCOUNT_ID}:root', OTHER_ROOT]}),
                   _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER_ROOT})) == []
    # a role ARN of the other account, denied by its exact ARN
    role = f'arn:aws:iam::{OTHER}:role/deployer'
    assert _iam012(dict(ALLOW_OTHER, Principal={'AWS': role})) == ['high']
    assert _iam012(dict(ALLOW_OTHER, Principal={'AWS': role}), _deny(NOT_EXTERNAL_ID, principal={'AWS': role})) == []
    assert _iam012(dict(ALLOW_OTHER, Principal={'AWS': role}),
                   _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{OTHER}:role/other'})) == ['high']
    # the role's own account listed first does not hide the other account
    assert _iam012(dict(ALLOW_OTHER, Principal={'AWS': [f'arn:aws:iam::{ACCOUNT_ID}:root', OTHER_ROOT]})) == ['high']


@pytest.mark.parametrize('external_id', ['${aws:PrincipalAccount}', 'x-${aws:username}', '${aws:userid}'])
def test_iam_012_policy_variable_is_no_literal_external_id(external_id):
    """Review (lot 146): a policy variable is replaced by the caller's own value (its account,
    its name): anyone of the trusted account can send it. No ExternalId, on the Allow as in
    a Deny."""
    assert _iam012(ALLOW_OTHER, _deny({'StringNotEquals': {'sts:ExternalId': external_id}})) == ['high']
    assert _iam012(dict(ALLOW_OTHER, Condition={'StringEquals': {'sts:ExternalId': external_id}})) == ['high']
    assert _iam012(dict(ALLOW_OTHER, Condition={'StringLike': {'sts:ExternalId': external_id}})) == ['high']
    allow_other = dict(ALLOW_ANY, Condition={'StringEquals': {'aws:PrincipalAccount': OTHER}})
    assert _iam012(allow_other, _deny({'StringNotEquals': {'sts:ExternalId': external_id}})) == ['high']
    # a literal next to the variable: the variable still lets the account in
    assert _iam012(ALLOW_OTHER, _deny({'StringNotEquals': {'sts:ExternalId': ['Unique-3f9a1c', external_id]}})) \
        == ['high']


def test_iam_012_userid_of_an_account_root_is_that_account():
    """Review (lot 146): aws:userid of an account's root user is its account id, and
    <account>:<name> a federated user of it. Audit 37 (lot 150): neither can call
    AssumeRole, so Principal "*" pinned to them lets nobody in: no finding (it was HIGH)."""
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': OTHER}})) == []
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': f'{OTHER}:partner'}})) == []
    assert _iam012(dict(ALLOW_ANY, Condition={'StringEquals': {'aws:userid': OTHER}})) == []
    assert _iam012(dict(ALLOW_ANY, Condition={'StringLike': {'aws:userid': f'{OTHER}:partner'}})) == []
    # the same account pinned by aws:PrincipalAccount (its roles and users pass): HIGH, and
    # no finding with an ExternalId or for the role's own account
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}})) == ['high']
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}}),
                   _deny(NOT_EXTERNAL_ID)) == []
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:PrincipalAccount': ACCOUNT_ID}})) == []
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': ACCOUNT_ID}})) == []
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': f'{ACCOUNT_ID}:ops'}})) == []
    # a unique id (AROA...:session) of the account's own role: a pin with no other account;
    # a role id that is none of the account's is another account's (lot 149)
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': 'AROAXXXXXXXXXXXXXXXX:*'}})) == []
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': 'AROAEXAMPLEID1234567:*'}})) == ['high']
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': f'{OTHER}1234'}})) == []   # 16 digits: an id
    # <account>:* lets in only that account's federated users, who cannot call AssumeRole
    # (lot 150; it was CRITICAL, the wildcard pinning nothing)
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': f'{OTHER}:*'}})) == []


@pytest.mark.parametrize('trusted', [f'arn:aws:iam::{OTHER}:role/deputy', f'arn:aws:iam::{OTHER}:user/ci',
                                     f'arn:aws:sts::{OTHER}:assumed-role/deputy/session'])
def test_iam_012_deny_on_an_account_covers_its_principals(trusted):
    """Review (lot 146): a Deny on an account principal (its id or root ARN) applies to every
    principal of that account: the trusted role of it needs the ExternalId."""
    allow = dict(ALLOW_OTHER, Principal={'AWS': trusted})
    assert _iam012(allow) == ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER})) == []         # observed: ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': OTHER_ROOT})) == []
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': [THIRD, OTHER_ROOT]})) == []
    # another account's Deny, or another principal of the same account: not covered
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': THIRD})) == ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{THIRD}:root'})) == ['high']
    assert _iam012(allow, _deny(NOT_EXTERNAL_ID, principal={'AWS': f'arn:aws:iam::{OTHER}:role/other'})) == ['high']


def test_deny_unless_alternatives():
    from kosty.providers.aws.policy_utils import deny_unless_alternatives
    assert deny_unless_alternatives(_deny({'StringNotEquals': {'a': '1', 'b': '2'},
                                           'ArnNotLikeIfExists': {'c': '3'}})) == [
        {'stringequals': {'a': '1'}}, {'stringequals': {'b': '2'}}, {'arnlike': {'c': '3'}}]
    for statement in (_deny({'StringNotEquals': {'a': '1'}, 'Bool': {'b': 'true'}}), _deny({}), _deny(None),
                      dict(_deny(NOT_ORG), Effect='Allow'), 'x', _deny({'StringNotEquals': 'x'}),
                      _deny(['x']), _deny('x')):
        assert deny_unless_alternatives(statement) is None, statement


# --- 2. ec2-008: web ports open to the internet ---------------------------------------------
def _rule(port, *cidrs, protocol='tcp', to_port=None, **extra):
    rule = {'IpProtocol': protocol, 'IpRanges': [{'CidrIp': c} for c in cidrs if ':' not in c],
            'Ipv6Ranges': [{'CidrIpv6': c} for c in cidrs if ':' in c], **extra}
    if protocol != '-1':
        rule.update(FromPort=port, ToPort=port if to_port is None else to_port)
    return rule


def _group(group_id, *rules):
    return {'GroupId': group_id, 'GroupName': group_id, 'Description': group_id, 'OwnerId': ACCOUNT_ID,
            'VpcId': 'vpc-1', 'IpPermissions': list(rules)}


def _instance(*interfaces):
    """interfaces: (group ids, public IPv4?, IPv6?) per interface."""
    enis = []
    for index, (groups, public, ipv6) in enumerate(interfaces):
        eni = {'NetworkInterfaceId': f'eni-{index}', 'Attachment': {'DeviceIndex': index},
               'PrivateIpAddress': f'10.0.{index}.5', 'Groups': [{'GroupId': g, 'GroupName': g} for g in groups]}
        if public:
            eni['Association'] = {'PublicIp': f'203.0.113.{10 + index}', 'IpOwnerId': ACCOUNT_ID}
        if ipv6:
            eni['Ipv6Addresses'] = [{'Ipv6Address': f'2600:1f18::{index + 1}'}]
        enis.append(eni)
    groups = sorted({g for groups, _p, _v in interfaces for g in groups})
    return {'InstanceId': 'i-0123456789abcdef0', 'InstanceType': 't3.micro', 'State': {'Name': 'running'},
            'SecurityGroups': [{'GroupId': g, 'GroupName': g} for g in groups], 'NetworkInterfaces': enis}


SSH = _rule(22, '0.0.0.0/0')


def _ec2_008(*groups, inst=None):
    from kosty.providers.aws.services.ec2.check_public_non_web import check_public_non_web
    inst = inst or _instance((tuple(g['GroupId'] for g in groups), True, False))
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [inst]}]})
    public = sorted({g['GroupId'] for eni in inst['NetworkInterfaces'] if 'Association' in eni for g in eni['Groups']})
    ec2.add_response('describe_security_groups', {'SecurityGroups': [g for g in groups if g['GroupId'] in public]},
                     {'GroupIds': public})
    with aws:
        return [f.issue for f in _quietly(lambda: check_public_non_web(session=aws.session, region=aws.region))]


FLAGGED = ['Public IP (203.0.113.10) on non-web instance']


@pytest.mark.parametrize('web_rule', [
    _rule(443, '10.0.0.0/8'),                                                     # audit 36's case
    _rule(443, '172.16.0.0/12', '192.168.1.0/24'),                                # RFC 1918
    _rule(443, '100.64.0.0/10'),                                                  # carrier-grade NAT
    _rule(443, '169.254.169.254/32'),                                             # link-local
    _rule(443, '127.0.0.1/32'),
    _rule(443, '0.0.0.0/8'),                                                      # "this network"
    _rule(443, '192.0.0.0/24', '192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24'),   # IETF, TEST-NETs
    _rule(443, '198.18.0.0/15'),                                                  # benchmarking
    _rule(443, '224.0.0.0/3'),                                                    # multicast + reserved
    _rule(443, 'not-a-cidr', ''),
    {'IpProtocol': 'tcp', 'FromPort': 443, 'ToPort': 443, 'IpRanges': [{'CidrIp': '::/0'}, {}]},   # malformed
    _rule(443, '::/0'),                                                           # IPv4-only interface
    _rule(443, UserIdGroupPairs=[{'GroupId': 'sg-alb', 'UserId': ACCOUNT_ID}]),   # another group
    _rule(443, '0.0.0.0/0', protocol='udp'),                                      # QUIC only: not TCP
    _rule(81, '0.0.0.0/0'),                                                       # no web port
])
def test_ec2_008_web_port_open_to_no_public_source_is_no_web_server(web_rule):
    """Bug (audit 36): any rule covering 80 / 443 / 8080 / 8443 made the instance "web",
    whatever its source: SSH open to the internet plus 443 from the VPC only was quiet.
    A web port open to private or other non-global ranges (IANA special-purpose registry,
    "globally reachable: false") only serves no web traffic on the public IPv4."""
    assert _ec2_008(_group('sg-a', SSH, web_rule)) == FLAGGED                   # observed: []


CLOUDFLARE = ['173.245.48.0/20', '103.21.244.0/22', '103.22.200.0/22', '103.31.4.0/22', '141.101.64.0/18',
              '108.162.192.0/18', '190.93.240.0/20', '188.114.96.0/20', '197.234.240.0/22', '198.41.128.0/17',
              '162.158.0.0/15', '104.16.0.0/13', '104.24.0.0/14', '172.64.0.0/13', '131.0.72.0/22']


@pytest.mark.parametrize('rules', [
    (_rule(443, '0.0.0.0/0'),),
    (_rule(80, '0.0.0.0/0'),),
    (_rule(8080, '0.0.0.0/0'),),
    (_rule(8443, '0.0.0.0/0'),),
    (_rule(80, '0.0.0.0/0', to_port=8443),),                                      # a range of web ports
    (_rule(443, '10.0.0.0/8', '0.0.0.0/0'),),
    (_rule(443, '0.0.0.0/0', '::/0'),),
    (_rule(443, '0.0.0.0/0', protocol='6'),),
    # Review (lot 146): a CDN's or a partner's public ranges serve the web on the public IPv4
    (_rule(443, *CLOUDFLARE),),                                                   # a Cloudflare origin
    (_rule(443, '104.16.0.0/13'),),
    (_rule(443, '13.32.0.0/15'),),                                                # CloudFront, as CIDRs
    (_rule(80, '8.8.8.8/32'),),                                                   # one partner address
    (_rule(443, '0.0.0.0/1'),),                                                   # half the internet
    (_rule(443, '10.0.0.0/7'),),                                                  # 11.0.0.0/8 is public
    (_rule(443, '100.0.0.0/8'),),                                                 # around 100.64.0.0/10
    (_rule(443, '172.0.0.0/8'),),                                                 # around 172.16.0.0/12
    (_rule(443, '192.0.0.0/22'),),                                                # 192.0.1.0/24 is public
    (_rule(443, '104.16.1.2/13'),),                                               # host bits set
])
def test_ec2_008_web_port_open_to_a_public_source_stays_quiet(rules):
    """No false positive: an origin open to its CDN's or partner's public ranges is a web
    server (observed with the lot 146 first fix: HIGH for a Cloudflare origin)."""
    assert _ec2_008(_group('sg-a', SSH, *rules)) == []
    assert _ec2_008(_group('sg-a', *rules)) == []


def test_ec2_008_web_groups_of_the_public_interface():
    # the web rule in a second group of the public interface
    assert _ec2_008(_group('sg-a', SSH), _group('sg-b', _rule(443, *CLOUDFLARE))) == []
    # a web group on a private interface only: not the public IPv4's
    web = _group('sg-b', _rule(443, '0.0.0.0/0'))
    inst = _instance((('sg-a',), True, False), (('sg-b',), False, False))
    assert _ec2_008(_group('sg-a', SSH), web, inst=inst) == FLAGGED
    # a web group on an IPv6-only interface: no web for the public IPv4
    web = _group('sg-b', _rule(443, '0.0.0.0/0'))
    inst = _instance((('sg-a',), True, False), (('sg-b',), False, True))
    assert _ec2_008(_group('sg-a', SSH), web, inst=inst) == FLAGGED
    # a second public interface serving the web makes it a web server
    web = _group('sg-b', _rule(443, '0.0.0.0/0'))
    inst = _instance((('sg-a',), True, False), (('sg-b',), True, False))
    assert _ec2_008(_group('sg-a', SSH), web, inst=inst) == []


def test_ec2_008_instance_with_an_unknown_group_is_skipped_alone():
    """A group deleted since it was referenced: that instance is unknown (skipped), the
    next one is still judged."""
    from kosty.providers.aws.services.ec2.check_public_non_web import check_public_non_web
    gone = _instance((('sg-gone',), True, False))
    ssh_only = dict(_instance((('sg-a',), True, False)), InstanceId='i-0fedcba9876543210')
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [gone, ssh_only]}]})
    ec2.add_client_error('describe_security_groups', 'InvalidGroup.NotFound', 'gone', 400,
                         expected_params={'GroupIds': ['sg-a', 'sg-gone']})
    ec2.add_response('describe_security_groups', {'SecurityGroups': [_group('sg-a', SSH)]}, {'GroupIds': ['sg-a']})
    ec2.add_client_error('describe_security_groups', 'InvalidGroup.NotFound', 'gone', 400,
                         expected_params={'GroupIds': ['sg-gone']})
    with aws:
        findings = _quietly(lambda: check_public_non_web(session=aws.session, region=aws.region))
    assert [f.resource_id for f in findings] == ['i-0fedcba9876543210']


def test_ec2_008_all_ports_rule_is_still_no_web_evidence():
    """An all-ports rule is the exposure, not a web server, whatever its source."""
    assert _ec2_008(_group('sg-a', _rule(0, '0.0.0.0/0', protocol='-1'))) == FLAGGED
    assert _ec2_008(_group('sg-a', _rule(0, '0.0.0.0/0', to_port=65535))) == FLAGGED
    assert _ec2_008(_group('sg-a', _rule(1, '0.0.0.0/0', to_port=65535))) == FLAGGED
    assert _ec2_008(_group('sg-a', _rule(0, *CLOUDFLARE, protocol='-1'))) == FLAGGED
    assert _ec2_008(_group('sg-a', _rule(443, '10.0.0.0/8'), _rule(0, '0.0.0.0/0', protocol='-1'))) == FLAGGED
    # a web rule next to an all-ports rule still counts
    assert _ec2_008(_group('sg-a', _rule(0, '0.0.0.0/0', protocol='-1'), _rule(443, '0.0.0.0/0'))) == []
    assert _ec2_008(_group('sg-a', _rule(2, '0.0.0.0/0', to_port=65535))) == []      # 2-65535 is a range


def test_ec2_008_web_port_from_a_prefix_list_is_web_evidence():
    """A prefix list's entries are not read: the CloudFront origin-facing list on 443 is how
    an origin serves the web through CloudFront (CloudFront Developer Guide, "Restrict access
    to custom origins with the CloudFront managed prefix list"). Unknown, not "non-web"."""
    from_list = _rule(443, PrefixListIds=[{'PrefixListId': 'pl-3b927c52'}])
    assert _ec2_008(_group('sg-a', SSH, from_list)) == []
    # on a non-web port, or an all-ports rule: no web evidence
    assert _ec2_008(_group('sg-a', SSH, _rule(22, PrefixListIds=[{'PrefixListId': 'pl-1'}]))) == FLAGGED
    assert _ec2_008(_group('sg-a', SSH, _rule(0, protocol='-1', PrefixListIds=[{'PrefixListId': 'pl-1'}]))) \
        == FLAGGED
    assert _ec2_008(_group('sg-a', SSH, _rule(443, PrefixListIds=[]))) == FLAGGED


def test_ec2_008_ipv6_web_port_on_a_dual_stack_interface():
    """The finding is about the public IPv4: web served over IPv6 only does not need it."""
    inst = _instance((('sg-a',), True, True))
    assert _ec2_008(_group('sg-a', SSH, _rule(443, '::/0')), inst=inst) == FLAGGED
    assert _ec2_008(_group('sg-a', SSH, _rule(443, '0.0.0.0/0')), inst=inst) == []


# --- 3. world_open_runs: fast and exact -------------------------------------------------------
def _reference_runs(rules, protocol, world):
    """world_open_runs as 3.13.1 lot 144 wrote it: every elementary interval re-collapsed."""
    from kosty.providers.aws.sg_utils import _covers_everything, _port_entries
    entries = _port_entries(rules, protocol, world)
    bounds = sorted({start for (start, _end), _c in entries} | {end + 1 for (_start, end), _c in entries})
    runs = []
    for low, next_low in zip(bounds, bounds[1:]):
        cidrs = [c for (start, end), rule_cidrs in entries if start <= low and next_low - 1 <= end
                 for c in rule_cidrs]
        if _covers_everything(cidrs, world):
            if runs and runs[-1][1] == low - 1:
                runs[-1] = (runs[-1][0], next_low - 1)
            else:
                runs.append((low, next_low - 1))
    return runs


_V4 = ['0.0.0.0/0', '0.0.0.0/1', '128.0.0.0/1', '0.0.0.0/2', '64.0.0.0/2', '128.0.0.0/2', '192.0.0.0/2',
       '10.0.0.0/8', '192.0.0.0/3', '224.0.0.0/3', '127.0.0.1/1', 'not-a-cidr', '']
_V6 = ['::/0', '::/1', '8000::/1', '4000::/2', '::/2', 'c000::/2', '8000::/2', '2600::/16', 'fe80::1/1', 'x']


def _random_rules(rng, count):
    rules = []
    for _ in range(count):
        protocol = rng.choice(['tcp', 'udp', '-1', '6', '17', 'icmp'])
        rule = {'IpProtocol': protocol,
                'IpRanges': [{'CidrIp': c} for c in rng.sample(_V4, rng.randint(0, 3))],
                'Ipv6Ranges': [{'CidrIpv6': c} for c in rng.sample(_V6, rng.randint(0, 2))]}
        if protocol != '-1' and rng.random() < 0.95:
            start = rng.choice([0, 1, 22, 80, 443, rng.randint(0, 200)])
            rule.update(FromPort=start, ToPort=min(65535, start + rng.choice([0, 0, 5, 50, 300, 65535])))
        rules.append(rule)
    return rules


def test_world_open_runs_matches_the_reference_on_random_rules():
    from kosty.providers.aws.sg_utils import WORLD_IPV4, WORLD_IPV6, world_open_runs
    rng = random.Random(146)
    opened = 0
    for _ in range(600):
        rules = _random_rules(rng, rng.randint(0, 12))
        for world in (WORLD_IPV4, WORLD_IPV6):
            for protocol in ('tcp', 'udp'):
                expected = _reference_runs(rules, protocol, world)
                assert world_open_runs(rules, protocol, world) == expected, (rules, protocol, world)
                opened += bool(expected)
    assert opened > 300            # the random rules do open ports: the comparison means something


def test_world_open_runs_coverage_comes_and_goes():
    from kosty.providers.aws.sg_utils import WORLD_IPV4, WORLD_IPV6, world_open_runs
    rules = [_rule(10, '0.0.0.0/1', to_port=30), _rule(20, '128.0.0.0/1', to_port=40),
             _rule(25, '128.0.0.0/1', to_port=50), _rule(45, '0.0.0.0/1', to_port=60),
             _rule(70, '0.0.0.0/0', to_port=70), _rule(71, '0.0.0.0/2', '64.0.0.0/2', '128.0.0.0/1', to_port=72)]
    assert world_open_runs(rules, 'tcp', WORLD_IPV4) == [(20, 30), (45, 50), (70, 72)]
    # a CIDR listed twice, one copy leaving: still covered
    rules = [_rule(1, '0.0.0.0/0', to_port=10), _rule(5, '0.0.0.0/0', to_port=20)]
    assert world_open_runs(rules, 'tcp', WORLD_IPV4) == [(1, 20)]
    rules = [_rule(1, '0.0.0.0/1', to_port=10), _rule(5, '0.0.0.0/1', to_port=20), _rule(1, '128.0.0.0/1', to_port=20)]
    assert world_open_runs(rules, 'tcp', WORLD_IPV4) == [(1, 20)]
    # a sub-network inside a covered half, then the half leaving
    rules = [_rule(1, '0.0.0.0/1', to_port=5), _rule(1, '128.0.0.0/1', to_port=9), _rule(1, '10.0.0.0/8', to_port=9)]
    assert world_open_runs(rules, 'tcp', WORLD_IPV4) == [(1, 5)]
    # IPv6 halves; an IPv4 CIDR in the IPv6 field counts for nothing
    rules = [_rule(22, '::/1'), _rule(22, '8000::/1'), _rule(23, '::/1'),
             {'IpProtocol': 'tcp', 'FromPort': 23, 'ToPort': 23, 'Ipv6Ranges': [{'CidrIpv6': '0.0.0.0/0'}]}]
    assert world_open_runs(rules, 'tcp', WORLD_IPV6) == [(22, 22)]
    assert world_open_runs([_rule(30, '0.0.0.0/0', to_port=20)], 'tcp', WORLD_IPV4) == []   # From > To
    assert world_open_runs([_rule(30, '0.0.0.0/0', to_port=20), _rule(10, '0.0.0.0/1', to_port=40),
                            _rule(10, '128.0.0.0/1', to_port=40)], 'tcp', WORLD_IPV4) == [(10, 40)]
    # an empty range (From > To) removes nothing from another rule's same CIDR
    assert world_open_runs([_rule(30, '0.0.0.0/0', to_port=20), _rule(10, '0.0.0.0/0', to_port=40)],
                           'tcp', WORLD_IPV4) == [(10, 40)]


def test_world_open_ranges_on_a_thousand_rules_is_fast():
    """Bug (audit 36): 1000 rules (an interface's maximum) of overlapping port ranges took
    ~6 s: every elementary interval re-collapsed every covering CIDR. Generous guard."""
    from kosty.providers.aws.sg_utils import world_open_port_sources, world_open_ranges
    rng = random.Random(1)
    rules = [{'IpProtocol': 'tcp', 'FromPort': i, 'ToPort': 65535 - i,
              'IpRanges': [{'CidrIp': f'{rng.randint(1, 223)}.{rng.randint(0, 255)}.0.0/16'}], 'Ipv6Ranges': []}
             for i in range(1000)]
    started = time.perf_counter()
    assert world_open_ranges(rules, {'0.0.0.0/0', '::/0'}) == []
    world_open_port_sources(rules, (22, 3389, 3306, 5432, 1433, 27017))
    assert time.perf_counter() - started < 2.0                                # observed: 5.5 s
    # the same rules plus the other half of the internet on 100-200: opened there only
    rules += [_rule(0, '0.0.0.0/1', to_port=65535), _rule(100, '128.0.0.0/1', to_port=200)]
    started = time.perf_counter()
    assert world_open_ranges(rules) == [(100, 200)]
    assert time.perf_counter() - started < 2.0
