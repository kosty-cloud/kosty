"""Regression tests for lot 149 (follow-up of lot 146): iam-012 tells another account's
unique principal id (aws:userid AROA... / AIDA...) from the account's own, and the demo
text test reads iam-009's real issue / risk texts."""
# Offline: every AWS call is stubbed (tests/aws_stubs.py); a test fails on an unstubbed call.
import json
import re
from datetime import datetime, timezone

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _errors_and_result(call):
    from kosty.providers.aws.error_utils import collect_contained_errors
    with collect_contained_errors('lot149', 'us-east-1') as errors:
        result = call()
    return list(errors.messages), result


# --- 1. iam-012: unique ids of another account ----------------------------------------------
OTHER = '999988887777'
EXT = 'Unique-3f9a1c'
OWN_ROLE_ID = 'AROAOWNROLE000000001'        # another role of this account, listed on page 2
TRUST_ROLE_ID = 'AROATRUSTROLE0000001'      # the judged role itself
FOREIGN_ROLE_ID = 'AROAFOREIGNROLE00001'    # no role of this account: another account's (or deleted)
OWN_USER_ID = 'AIDAOWNUSER000000001'
FOREIGN_USER_ID = 'AIDAFOREIGNUSER00001'
ALLOW_ANY = {'Effect': 'Allow', 'Principal': {'AWS': '*'}, 'Action': 'sts:AssumeRole'}
NOT_EXTERNAL_ID = {'StringNotEquals': {'sts:ExternalId': EXT}}
NOT_ORG = {'StringNotEquals': {'aws:PrincipalOrgID': 'o-abc123def4'}}


def _deny(condition, principal='*'):
    return {'Effect': 'Deny', 'Principal': principal, 'Action': 'sts:AssumeRole', 'Condition': condition}


def _role(name, role_id, *statements):
    statements = statements or ({'Effect': 'Allow', 'Principal': {'Service': 'ec2.amazonaws.com'},
                                 'Action': 'sts:AssumeRole'},)
    return {'Path': '/', 'RoleName': name, 'RoleId': role_id, 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:role/{name}',
            'CreateDate': datetime(2025, 1, 1, tzinfo=timezone.utc),
            'AssumeRolePolicyDocument': json.dumps({'Version': '2012-10-17', 'Statement': list(statements)})}


def _user(name, user_id):
    return {'Path': '/', 'UserName': name, 'UserId': user_id, 'Arn': f'arn:aws:iam::{ACCOUNT_ID}:user/{name}',
            'CreateDate': datetime(2025, 1, 1, tzinfo=timezone.utc)}


def _run(*statements, users=None, second_page_error=False, users_error=None, more_roles=()):
    """iam-012 on the role 'trust' (page 1) and 'own' (page 2). *users*: ListUsers answer
    (None: not expected to be called). Returns (contained errors, [(role, severity)])."""
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import \
        check_cross_account_no_external_id
    aws = StubbedAWS()
    iam = aws.stub('iam')
    iam.add_response('list_roles', {'Roles': [_role('trust', TRUST_ROLE_ID, *statements), *more_roles],
                                    'IsTruncated': True, 'Marker': 'm1'}, {})
    if second_page_error:
        iam.add_client_error('list_roles', 'ServiceFailure', 'boom', 500, expected_params={'Marker': 'm1'})
    else:
        iam.add_response('list_roles', {'Roles': [_role('own', OWN_ROLE_ID)], 'IsTruncated': False},
                         {'Marker': 'm1'})
    if users_error:
        iam.add_client_error('list_users', users_error, 'no', 403 if users_error == 'AccessDenied' else 500)
    elif users is not None:
        iam.add_response('list_users', {'Users': list(users), 'IsTruncated': False}, {})
    with aws:
        errors, findings = _errors_and_result(
            lambda: check_cross_account_no_external_id(session=aws.session, region=aws.region))
    return errors, [(f.resource_id, f.severity.value) for f in findings]


def _iam012(*statements, **kwargs):
    errors, findings = _run(*statements, **kwargs)
    assert errors == []
    return [severity for role, severity in findings if role == 'trust']


@pytest.mark.parametrize('condition', [
    {'StringNotLike': {'aws:userid': f'{FOREIGN_ROLE_ID}:*'}},
    {'StringNotEquals': {'aws:userid': f'{FOREIGN_ROLE_ID}:session'}},
    {'StringNotEqualsIgnoreCase': {'aws:userid': f'{FOREIGN_ROLE_ID}:Session'}},
    {'StringNotLike': {'aws:userid': [f'{OWN_ROLE_ID}:*', f'{FOREIGN_ROLE_ID}:*']}},   # one of them is enough
    {'StringNotLike': {'aws:userid': f'{FOREIGN_ROLE_ID}'}},
])
def test_iam_012_userid_of_another_accounts_role_is_a_deputy(condition):
    """Bug (lot 146 review): {"AWS": "*"} pinned to aws:userid AROA<a role of another account>
    lets that role in without ExternalId, the deputy Principal arn:aws:iam::<other>:role/R
    is reported HIGH for; it gave no finding."""
    assert _iam012(ALLOW_ANY, _deny(condition)) == ['high']                   # observed: []
    positive = {op.replace('Not', ''): block for op, block in condition.items()}
    assert _iam012(dict(ALLOW_ANY, Condition=positive)) == ['high']
    # an ExternalId, or an organization pin, protects it
    assert _iam012(ALLOW_ANY, _deny(condition), _deny(NOT_EXTERNAL_ID)) == []
    assert _iam012(ALLOW_ANY, _deny(condition), _deny(NOT_ORG)) == []


@pytest.mark.parametrize('condition', [
    {'StringNotLike': {'aws:userid': f'{OWN_ROLE_ID}:*'}},                          # a role listed on page 2
    {'StringNotLike': {'aws:userid': f'{TRUST_ROLE_ID}:*'}},                        # the role itself
    {'StringNotEqualsIgnoreCase': {'aws:userid': f'{OWN_ROLE_ID}:ci'}},
    {'StringNotLike': {'aws:userid': f'{OWN_ROLE_ID}:*', 'aws:PrincipalOrgID': 'o-abc123def4'}},
])
def test_iam_012_userid_of_an_own_role_stays_quiet(condition):
    assert _iam012(ALLOW_ANY, _deny(condition)) == []
    positive = {op.replace('Not', ''): block for op, block in condition.items()}
    if len(next(iter(positive.values()))) == 1:
        assert _iam012(dict(ALLOW_ANY, Condition=positive)) == []


def test_iam_012_userid_wildcards_and_other_forms_unchanged():
    # a wildcard id pins nothing (lot 146)
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': 'AROA*'}})) == ['critical']
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': 'AROAFOREIGN?ROLE00001:*'}})) == ['critical']
    # the account forms: the root user / federated users cannot call AssumeRole (lot 150),
    # while the account pinned by aws:PrincipalAccount is another account's roles (HIGH)
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': OTHER}})) == []
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:PrincipalAccount': OTHER}})) == ['high']
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': ACCOUNT_ID}})) == []
    # another kind of unique id (an instance profile's AIPA...): not read, as before
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': 'AIPAFOREIGNPROFILE01:*'}})) == []
    # a lower-case id pins nothing (restricts_caller: unique ids are upper case, lot 146)
    assert _iam012(ALLOW_ANY, _deny({'StringNotEqualsIgnoreCase': {'aws:userid': FOREIGN_ROLE_ID.lower()}})) \
        == ['critical']
    # a wildcard id next to another pin (the source IP) names no account
    assert _iam012(dict(ALLOW_ANY, Condition={'IpAddress': {'aws:SourceIp': '203.0.113.0/24'},
                                              'StringLike': {'aws:userid': 'AROA*'}})) == []
    # a negated operator on the Allow pins nothing: not read for an account either
    assert _iam012(dict(ALLOW_ANY, Condition={'StringNotLike': {'aws:userid': f'{FOREIGN_ROLE_ID}:*'}})) \
        == ['critical']


def test_iam_012_roles_listed_before_judging():
    """The own role on page 2 is known when the role on page 1 is judged; every role of
    both pages is still judged (the open role on page 2 too)."""
    open_role = _role('open', 'AROAOPENROLE00000001', ALLOW_ANY)
    errors, findings = _run(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': f'{OWN_ROLE_ID}:*'}}),
                            more_roles=[open_role])
    # 'trust' (Allow {"AWS": "*"} + Deny unless the own role of page 2): no finding
    assert errors == [] and findings == [('open', 'critical')]


def test_iam_012_incomplete_role_list_keeps_unique_ids_unknown():
    """ListRoles failing on page 2: an id may be a role of that page, it is not called
    another account's (no false HIGH); the roles of page 1 are still judged."""
    errors, findings = _run(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': f'{FOREIGN_ROLE_ID}:*'}}),
                            second_page_error=True, more_roles=[_role('open', 'AROAOPENROLE00000001', ALLOW_ANY)])
    assert len(errors) == 1 and 'boom' in errors[0]
    # 'trust' is judged, but its id may be a role of the unread page: no false HIGH
    assert findings == [('open', 'critical')]


@pytest.mark.parametrize('condition', [
    {'StringNotEquals': {'aws:userid': FOREIGN_USER_ID}},
    {'StringNotEquals': {'aws:userid': [OWN_USER_ID, FOREIGN_USER_ID]}},
])
def test_iam_012_userid_of_another_accounts_user(condition):
    """AIDA...: the account's users are listed (ListUsers, already in the documented policy
    for iam-001 / 002 / 008 ...) only when a trust policy names a user id."""
    users = [_user('alice', OWN_USER_ID)]
    assert _iam012(ALLOW_ANY, _deny(condition), users=users) == ['high']     # observed: []
    assert _iam012(ALLOW_ANY, _deny(condition), _deny(NOT_EXTERNAL_ID), users=users) == []


def test_iam_012_userid_of_an_own_user_and_list_users_once():
    users = [_user('alice', OWN_USER_ID)]
    assert _iam012(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': OWN_USER_ID}}), users=users) == []
    # two roles naming user ids: one ListUsers call (the stub answers once)
    second = _role('second', 'AROASECONDROLE000001', ALLOW_ANY,
                   _deny({'StringNotEquals': {'aws:userid': FOREIGN_USER_ID}}))
    errors, findings = _run(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': FOREIGN_USER_ID}}),
                            users=users, more_roles=[second])
    assert errors == [] and findings == [('trust', 'high'), ('second', 'high')]


@pytest.mark.parametrize('failure', ['AccessDenied', 'ServiceFailure'])
def test_iam_012_user_ids_unknown_when_list_users_fails(failure):
    """ListUsers failing: the user ids stay unknown (no finding for them, as before), the
    error is recorded (AccessDenied: exit 4), the roles are still judged."""
    open_role = _role('open', 'AROAOPENROLE00000001', ALLOW_ANY)
    errors, findings = _run(ALLOW_ANY, _deny({'StringNotEquals': {'aws:userid': FOREIGN_USER_ID}}),
                            users_error=failure, more_roles=[open_role])
    assert len(errors) == 1
    assert findings == [('open', 'critical')]


def test_iam_012_no_list_users_without_a_user_id():
    """No AIDA id in any trust policy: no ListUsers call (a strict stub fails on it)."""
    assert _iam012(ALLOW_ANY, _deny({'StringNotLike': {'aws:userid': f'{FOREIGN_ROLE_ID}:*'}})) == ['high']
    assert _iam012(ALLOW_ANY) == ['critical']


# --- 2. the demo text test reads iam-009's real texts -------------------------------------------
def _iam009_texts(doc, label="Managed policy 'demo'"):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _LEVELS, _wildcard_finding
    level, predicate = _wildcard_finding({'Version': '2012-10-17', 'Statement': doc})
    return f'{label} {predicate}', _LEVELS[level][1]


@pytest.mark.parametrize('doc', [
    [{'Effect': 'Allow', 'Action': '*', 'Resource': '*'}],
    [{'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': '*'}],
    [{'Effect': 'Allow', 'Action': 's3:*', 'Resource': '*'}],
    [{'Effect': 'Allow', 'Action': 's3:*', 'Resource': 'arn:aws:s3:::b/*'}],
    [{'Effect': 'Allow', 'Action': 'secretsmanager:GetSecretValue', 'Resource': '*'}],
    [{'Effect': 'Allow', 'Action': 'ec2:Describe*', 'Resource': '*'}],
    [{'Effect': 'Allow', 'Action': ['logs:PutLogEvents', 'logs:CreateLogStream'], 'Resource': '*'}],
    [{'Effect': 'Allow', 'Action': 'ec2:RunInstances', 'NotResource': 'arn:aws:ec2:*:*:instance/x'}],
    [{'Effect': 'Allow', 'Action': 's3:PutObject', 'Resource': 'arn:aws:s3:::*/*'}],
])
def test_iam_009_templates_accept_the_checks_texts(doc):
    from tests.test_regress_lot99_cost import _templates
    issue, risk = _iam009_texts(doc)
    assert any(re.match(t, issue) for t in _templates('aws-iam-009', 'issue')), issue
    assert any(re.match(t, risk) for t in _templates('aws-iam-009', 'risk')), risk
    issue, _risk = _iam009_texts(doc, label="Policy 'inline-1'")
    assert any(re.match(t, issue) for t in _templates('aws-iam-009', 'issue')), issue


@pytest.mark.parametrize('text', [
    'garbage text',
    'Customer-managed policy grants Action:* on Resource:*',                     # the old demo text
    "Managed policy 'x' grants Action:* on Resource:*",
    "Managed policy 'x' uses Action:* and more",
    "Policy uses Action:*",
    "Role policy 'x' uses Action:*",
    '',
])
def test_iam_009_issue_template_rejects_other_texts(text):
    """Bug (lot 147 review): iam-009's issue is f"{label} {predicate}": the generic template
    of that f-string, ^.+?\\ .+?, accepted any demo text with a space."""
    from tests.test_regress_lot99_cost import _templates
    templates = _templates('aws-iam-009', 'issue')
    assert templates and not any(re.match(t, text) for t in templates)            # observed: matched


def test_iam_009_risk_template_rejects_other_texts():
    from tests.test_regress_lot99_cost import _templates
    templates = _templates('aws-iam-009', 'risk')
    assert templates
    for text in ('God-mode permissions — violates least privilege', 'Privilege escalation risk!', 'garbage'):
        assert not any(re.match(t, text) for t in templates), text


def test_demo_generator_reproduces_the_committed_demo_files():
    """Review of lot 149: dashboard/demo_full_audit.json was edited by hand while
    scripts/generate_demo_dashboard.py still wrote the old iam-009 texts: a regeneration
    reverted them and broke test_demo_texts_follow_the_checks."""
    import importlib.util
    import json
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location('gen_demo', os.path.join(root, 'scripts', 'generate_demo_dashboard.py'))
    gen = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(gen)
    expected = {'demo_full_audit.json': gen.build_report(gen.demo_full_findings()),
                'demo_ai_audit.json': gen.build_report(gen.demo_ai_findings(), extra_top_level={'method': 'ai_audit'})}
    for name, report in expected.items():
        with open(os.path.join(root, 'dashboard', name), encoding='utf-8') as fh:
            assert json.load(fh) == json.loads(json.dumps(report)), name
