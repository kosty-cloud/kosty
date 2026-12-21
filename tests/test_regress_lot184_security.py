"""Regression tests of lot 184 (audit 49, security).

1. iam-009 read apigateway:GET on every API key written as an ARN with one regex (`/apikeys`,
   `/apikeys/*`, `/usageplans/*`): `/usageplans/*/keys`, `/usageplans/*/keys/*` (the UsagePlanKeys /
   UsagePlanKey resource types of the Service Authorization Reference), `/apikeys*` and
   `/apikeys/?*` read every key value too and had no finding.
2. The lot 182 sweep reviewed the members botocore marks `sensitive` only when their name held
   token / key / secret / password ..., and kept a first-pass class decided on another member:
   quicksight:GetSessionEmbedUrl (an embed URL that opens a session), chime:GetAttendee (an
   attendee's JoinToken), thinclient:GetEnvironment (an activation code), profile:BatchGetProfile
   (customer profiles) ... were LOW "read-only". Every Get / BatchGet operation whose answer has a
   member with botocore's `sensitive` trait was classified, member by member.
3. A refresh handing back credentials already expired (credential_process, container or IMDS
   credentials expiring mid-scan): botocore raises a plain RuntimeError("Credentials were
   refreshed, but the refreshed credentials are still expired."), which kosty read as one of its
   own wrappers: every check failed and the run exited 1 (the same failure at startup exits 3).
"""
# Offline: no AWS call (iam-009 reads policy documents; the credentials fail before any request).
import datetime

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error, is_credential_error
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot180_core import posix


def _iam_009(action, resource='*'):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    return _wildcard_finding({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action,
                                                                      'Resource': resource}]})


# --- 1. apigateway:GET on every API key, whatever the pattern ------------------------------------
EVERY_KEY = ['arn:aws:apigateway:*::/usageplans/*/keys', 'arn:aws:apigateway:*::/usageplans/*/keys/*',
             'arn:aws:apigateway:*::/apikeys*', 'arn:aws:apigateway:*::/apikeys/?*',
             'arn:aws:apigateway:us-east-1::/usageplans/?*/keys/?*', 'arn:aws:apigateway:*::/usageplans*',
             'arn:aws:apigateway:*::/usageplans/*/keys*', 'arn:aws:apigateway:*::/*keys*',
             # ids of their real lengths: usage plans 6 characters, API keys 10 (review of lot 184)
             'arn:aws:apigateway:*::/usageplans/??????/keys', 'arn:aws:apigateway:*::/apikeys/??????????',
             'arn:aws:apigateway:*::/usageplans/??????/keys/??????????',
             # lot 182's forms
             'arn:aws:apigateway:*::/apikeys', 'arn:aws:apigateway:*::/apikeys/*',
             'arn:aws:apigateway:us-east-1::/apikeys/*', 'arn:aws:apigateway:*::/usageplans/*']


@pytest.mark.parametrize('resource', EVERY_KEY)
def test_api_gateway_every_key(resource):
    """Observed (b6d860d, audit 49): (None, None) for /usageplans/*/keys, /usageplans/*/keys/*,
    /apikeys*, /apikeys/?*."""
    assert _iam_009('apigateway:GET', resource) == ('high', f'allows sensitive reads on every resource ({resource})')
    # every action of the service there: "service-wide action" on every resource
    assert _iam_009('apigateway:*', resource)[0] == 'high'


@pytest.mark.parametrize('resource', [
    'arn:aws:apigateway:*::/apikeys/k1a2b3', 'arn:aws:apigateway:*::/apikeys/a*',       # one key / a name prefix
    'arn:aws:apigateway:*::/usageplans/p1/keys', 'arn:aws:apigateway:*::/usageplans/p1/keys/*',   # one plan
    'arn:aws:apigateway:*::/usageplans/*/keys/k1', 'arn:aws:apigateway:*::/usageplans/a*/keys/*',
    'arn:aws:apigateway:*::/usageplans/*/keys/k*', 'arn:aws:apigateway:*::/usageplans/a*/keys',   # id prefixes
    'arn:aws:apigateway:*::/usageplans/??????????/*', 'arn:aws:apigateway:*::/apikeys/??????',   # wrong id lengths
    'arn:aws:apigateway:*::/usageplans/*/keysx', 'arn:aws:apigateway:*::/usageplans',
    'arn:aws:apigateway:*::/usageplansx/*', 'arn:aws:apigateway:*::/apikeysx/*', 'arn:aws:apigateway:*::/restapis/*',
    'arn:aws:apigateway:*::/restapis/*/stages/*', 'arn:aws:apigateway:*::/ApiKeys/*'])
def test_api_gateway_other_paths_unchanged(resource):
    """One key, one usage plan, other resources: not every key (no finding, as before)."""
    assert _iam_009('apigateway:GET', resource) == (None, None)


@pytest.mark.parametrize('resource', ['arn:aws:appsync:*:*:/apikeys*', 'arn:aws:appsync:*:*:/usageplans/*/keys',
                                      'arn:aws:execute-api:*:*:/usageplans/*/keys/*', 'arn:aws:s3:::/apikeys/?*'])
def test_api_gateway_paths_of_other_services_unchanged(resource):
    assert _iam_009('appsync:GetGraphqlApi', resource) == (None, None)


def test_api_gateway_key_paths_in_a_list_and_not_resource():
    """A key path among other resources counts; NotResource is every resource anyway."""
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    doc = {'Statement': [{'Effect': 'Allow', 'Action': 'apigateway:GET',
                          'Resource': ['arn:aws:apigateway:*::/restapis/a1', 'arn:aws:apigateway:*::/usageplans/*/keys']}]}
    assert _wildcard_finding(doc) == (
        'high', 'allows sensitive reads on every resource (arn:aws:apigateway:*::/usageplans/*/keys)')


# --- 2. every sensitive-trait member of a Get / BatchGet answer, classified --------------------------
# The Get / BatchGet actions this review rates HIGH (they were LOW "read-only"): audit 49's cases first.
AUDIT_49 = ['quicksight:GetSessionEmbedUrl', 'quicksight:GetDashboardEmbedUrl', 'quicksight:Get*',
            'ec2:GetVpnConnectionDeviceSampleConfiguration', 'chime:GetAttendee', 'evs:GetEnvironment',
            'thinclient:GetEnvironment', 'lambda:GetWebFunctionRevision', 'ssm:GetMaintenanceWindowExecutionTaskInvocation',
            'lambda:GetDurableExecution', 'profile:BatchGetProfile', 'glue:GetEntityRecords',
            'codebuild:BatchGetCommandExecutions', 'geo:BatchGetDevicePosition', 'geo:GetDevicePosition',
            'frauddetector:GetEvent']
NEW_HIGH = [
    'agent-registry:GetDiscoverableRegistryRecord',
    'agent-registry:GetRegistryRecord', 'airflow-serverless:GetWorkflowRun', 'airflow:GetEnvironment',
    'amplifygen3:GetDeployment', 'amplifygen3:GetIntegrationConfiguration', 'arc-region-switch:GetPlan',
    'arc-region-switch:GetPlanExecution', 'arc-region-switch:GetPlanInRegion', 'bedrock-agentcore:GetHarness',
    'bedrock-agentcore:GetPaymentInstrument', 'bedrock-agentcore:GetRecommendation', 'bedrock:GetEvaluationJob',
    'chime:GetAttendee', 'chime:GetProxySession', 'cloudfront:GetDistribution',
    'cloudfront:GetDistributionConfig', 'codebuild:BatchGetCommandExecutions', 'datazone:GetNotebook',
    'datazone:GetNotebookRun', 'deadline:BatchGetJobEntity', 'deadline:GetFleet', 'deadline:GetQueueEnvironment',
    'devicefarm:GetRemoteAccessSession', 'ec2:GetVpnConnectionDeviceSampleConfiguration',
    'emr-serverless:GetApplication', 'emr-serverless:GetJobRun', 'emr-serverless:GetSession',
    'evs:GetEnvironment', 'frauddetector:GetEvent', 'geo:BatchGetDevicePosition', 'geo:GetDevicePosition',
    'geo:GetDevicePositionHistory', 'glue:GetEntityRecords', 'health-agent:GetMedicalCodingJob',
    'iotmanagedintegrations:GetManagedThingState', 'lambda:GetDurableExecution',
    'lambda:GetWebFunctionRevision', 'partnercentral:GetAwsOpportunitySummary',
    'partnercentral:GetChannelContract', 'partnercentral:GetCustomerAccountBulkJobReportUrl',
    'partnercentral:GetEngagement', 'partnercentral:GetOpportunity', 'partnercentral:GetResourceSnapshot',
    'personalize:GetPersonalizedRanking', 'personalize:GetRecommendations', 'profile:BatchGetProfile',
    'profile:GetSegmentMembership', 'quicksight:GetDashboardEmbedUrl', 'quicksight:GetSessionEmbedUrl',
    'sagemaker:GetSamplingOperationResult', 'ses:GetArchiveSearchResults', 'ses:GetExportJob',
    'ses:GetMessageInsights', 'ssm:GetMaintenanceWindowExecutionTask',
    'ssm:GetMaintenanceWindowExecutionTaskInvocation', 'thinclient:GetEnvironment', 'wisdom:GetRecommendations',
    'workdocs:GetDocumentVersion']
# ... and the wildcards that now cover one on every resource
NEW_WILDCARDS = [
    'agent-registry:Get*', 'airflow:Get*', 'arc-region-switch:Get*', 'deadline:Get*',
    'deadline:BatchGet*', 'evs:Get*', 'geo:Get*', 'geo:BatchGet*', 'partnercentral:Get*', 'personalize:Get*',
    'quicksight:Get*', 'sagemaker:Get*', 'thinclient:Get*', 'workdocs:Get*']


@pytest.mark.parametrize('action', AUDIT_49 + NEW_HIGH + NEW_WILDCARDS)
def test_sensitive_trait_reads_are_high(action):
    """Observed (b6d860d, audit 49): LOW "grants read-only actions on Resource:*"."""
    assert _iam_009(action) == ('high', 'allows sensitive reads on Resource:*')
    assert _iam_009(action.lower())[0] == 'high'   # IAM action names are case-insensitive


# Reviewed and LOW: caller-own, generated, contacts of the account itself, configuration, settings
# (Deadline job / task parameters: values substituted into the job template), public data, and the
# known limits (not rated, docs/SERVICES.md).
REVIEWED_LOW = ['account:GetContactInformation', 'account:GetAlternateContact', 'account:GetPrimaryEmail',
                'sts:GetSessionToken', 'cognito-idp:GetUser', 'secretsmanager:GetRandomPassword', 'geo-places:GetPlace',
                'bedrock:GetGuardrail', 'bedrock:GetAutomatedReasoningPolicy', 'cleanrooms:GetProtectedQuery',
                'route53domains:GetDomainDetail', 'deadline:GetJob', 'deadline:GetTask', 'deadline:GetSessionAction',
                'deadline:BatchGetJob', 'deadline:BatchGetTask', 'deadline:BatchGetSessionAction', 'glue:GetDashboardUrl',
                'secretsmanager:BatchGetSecretValue', 'appconfig:GetConfigurationProfile', 'ses:GetRuleSet',
                # known limits
                'cloudformation:GetResourceRequestStatus', 'cloudwatch:GetSpaceCredentialsForOrganization',
                'cloudwatch:GetLookupData', 'cloudwatch:Get*', 'lex:GetBotChannelAssociation',
                'lex:GetBotChannelAssociations', 'invoicing:GetProcurementPortalPreference', 'cloudformation:Get*',
                'launchwizard:GetDeployment', 'launchwizard:Get*', 'workspaces-web:GetIdentityProvider',
                'workspaces-web:Get*',
                # review of lot 184: HIGH only for a verified secret, credential or stored content
                'elemental-inference:GetFunction', 'elemental-inference:Get*', 'healthlake:GetDataTransformationProfile',
                'healthlake:Get*', 'lambda:GetDurableExecutionState', 'workdocs:GetDocument', 'workdocs:GetResources',
                'frauddetector:GetListElements', 'partnercentral:GetEngagementInvitation',
                'partnercentral:GetCustomerAccount', 'partnercentral:GetOpportunityBulkJobReportUrl',
                'gamelift:GetPlayerConnectionDetails',
                # lot 188: no AWS source for a secret or code in iot:GetPackageVersion's answer; no
                # BatchGet action in agent-registry (its BatchGet operation is authorized by
                # agent-registry:GetDiscoverableRegistryRecord)
                'iot:GetPackageVersion', 'agent-registry:BatchGetDiscoverableRegistryRecord',
                'agent-registry:BatchGet*']


@pytest.mark.parametrize('action', REVIEWED_LOW)
def test_reviewed_reads_stay_low(action):
    assert _iam_009(action) == ('low', 'grants read-only actions on Resource:*')


@pytest.mark.parametrize('name, statements, level', [
    # customer-managed copies of AWS-managed policy documents (moto's copy) newly HIGH, and the
    # action responsible (iam-009 rates inline and customer-managed policies, never AWS-managed ones)
    ('AmazonWorkSpacesThinClientReadOnlyAccess', [(['thinclient:GetDevice', 'thinclient:GetEnvironment',
                                                    'thinclient:ListEnvironments'], '*')], 'high'),
    ('CloudWatchInternetMonitorServiceRolePolicy', [(['cloudfront:GetDistribution', 'ec2:DescribeVpcs'], '*'),
                                                    (['logs:CreateLogGroup'], 'arn:aws:logs:*:*:log-group:/aws/im/*')],
     'high'),
    # ... and policies that stay LOW: their reads are known limits
    ('AmazonLexReadOnly', [(['lex:GetBot', 'lex:GetBotChannelAssociation', 'lex:GetBotChannelAssociations'], '*')], 'low'),
    ('AmazonRedshiftReadOnlyAccess', [(['redshift:Describe*', 'cloudwatch:Get*', 'cloudwatch:List*'], '*')], 'low'),
    ('AmazonWorkSpacesWebReadOnly', [(['workspaces-web:GetIdentityProvider', 'workspaces-web:GetPortal',
                                       'workspaces-web:ListIdentityProviders'], 'arn:aws:workspaces-web:*:*:*')], 'low'),
])
def test_managed_policies(name, statements, level):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    doc = {'Statement': [{'Effect': 'Allow', 'Action': a, 'Resource': r} for a, r in statements]}
    assert _wildcard_finding(doc)[0] == level, name


def test_docs_say_what_the_sensitive_trait_pass_covered():
    """Bug: the notes / SERVICES.md said the sweep classified the members botocore marks "sensitive"
    whose name holds token, key, secret ...: members named otherwise (EmbedUrl, JoinToken in a HIT
    operation, activationCode, parameters ...) were never reviewed."""
    from tests.test_regress_lot182_security import _section_3131, _services
    notes, services = _section_3131(), _services()
    for text in (notes, services):
        assert 'marks "sensitive" in a Get / BatchGet answer, whatever its name (581 operations, 2,275 members)' in text
        assert 'cloudwatch:GetLookupData' in text and 'lex:GetBotChannelAssociation' in text
        assert 'cloudformation:GetResourceRequestStatus' in text
        assert 'launchwizard:GetDeployment' in text and 'workspaces-web:GetIdentityProvider' in text
        assert 'Treat header names and values as secure credentials' in text
    assert '/usageplans/*/keys' in services and '/apikeys*' in services


# --- 3. credentials refreshed but still expired ---------------------------------------------------
STALE = 'Credentials were refreshed, but the refreshed credentials are still expired.'
AUTH_TOKEN = 'Auth token value is not a legal header value'


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def _stale_credentials():
    """botocore RefreshableCredentials whose refresh hands back expired credentials (a
    credential_process / container / IMDS source answering with stale ones)."""
    from botocore.credentials import RefreshableCredentials

    def refresh():
        return {'access_key': 'AKIAFAKEFAKEFAKEFAKE', 'secret_key': 'fake', 'token': 'fake',
                'expiry_time': (_now() - datetime.timedelta(hours=1)).isoformat()}
    return RefreshableCredentials('AKIAFAKEFAKEFAKEFAKE', 'fake', 'fake', _now() - datetime.timedelta(minutes=1),
                                  refresh, 'credential-process')


def _raised_by_botocore():
    with pytest.raises(RuntimeError) as info:
        _stale_credentials().get_frozen_credentials()
    return info.value


def _auth_token_error():
    from botocore.credentials import ContainerProvider
    with pytest.raises(ValueError) as info:
        ContainerProvider(environ={})._validate_auth_token('token\n')
    return info.value


def test_stale_refresh_is_a_credentials_error():
    """Observed (b6d860d, repro_stale.py): is_credential_error False, exit 1."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, describe_error
    exc = _raised_by_botocore()
    assert str(exc) == STALE   # botocore's exact text (credentials.py, RefreshableCredentials)
    assert is_credential_error(exc)
    recorded = f'aws-s3-001 [us-east-1]: {describe_error(exc)}'
    for message in (recorded, f'{recorded} {CONTAINED_SUFFIX}', f'123456789012: {recorded}',
                    f'organization: access validation failed: {describe_error(exc)}'):
        assert exit_code_for_errors([message]) == 3, message


def test_container_auth_token_error_is_a_credentials_error():
    """botocore's ContainerProvider re-reads AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE at each refresh
    and raises a plain ValueError for a token with a line break."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error
    exc = _auth_token_error()
    assert str(exc) == AUTH_TOKEN
    assert is_credential_error(exc)
    assert exit_code_for_errors([f'aws-s3-001 [us-east-1]: {describe_error(exc)}']) == 3


@pytest.mark.parametrize('exc', [RuntimeError(STALE), ValueError(AUTH_TOKEN)], ids=repr)
def test_unraised_botocore_text_is_judged_as_its_record(exc):
    """An exception built but not raised (no origin to read): its type and exact text decide, as
    exit_code_for_errors reads its record."""
    assert is_credential_error(exc)


def test_stale_refresh_stops_the_check():
    with collect_contained_errors('aws-s3-001', 'us-east-1') as errors:
        with pytest.raises(RuntimeError):
            handle_check_error(_raised_by_botocore())
    assert not errors.messages


@pytest.mark.parametrize('exc', [RuntimeError(STALE + ' '), RuntimeError('x ' + STALE), RuntimeError(STALE[:-1]),
                                 ValueError(STALE), KeyError(STALE), TypeError(AUTH_TOKEN), RuntimeError(AUTH_TOKEN),
                                 ValueError(AUTH_TOKEN + '.'), RuntimeError('Credentials were refreshed')],
                         ids=repr)
def test_other_texts_are_not_credentials_errors(exc):
    """Only botocore's exact (type, text): a programming error quoting it is no credentials error."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error
    assert not is_credential_error(exc)
    assert exit_code_for_errors([f'aws-s3-001 [us-east-1]: {describe_error(exc)}']) == 1


def _raise_elsewhere(cls, text):
    try:
        raise cls(text)   # raised by this test module, not by botocore's credentials module
    except cls as exc:
        return exc


@pytest.mark.parametrize('cls, text', [(RuntimeError, STALE), (ValueError, AUTH_TOKEN)])
def test_same_text_raised_outside_botocore_is_not(cls, text):
    """The live exception is judged by its origin too (botocore/credentials.py)."""
    assert not is_credential_error(_raise_elsewhere(cls, text))
    # another botocore module raising the same text: not the credentials module
    try:
        exec(compile('raise cls(text)', 'botocore/utils.py', 'exec'), {'__name__': 'botocore.utils', 'cls': cls, 'text': text})
    except cls as exc:
        assert not is_credential_error(exc)


@pytest.mark.parametrize('message', [
    # an AWS answer quoting the text: judged by its own code
    'aws-s3-001 [us-east-1]: ClientError: An error occurred (ValidationException) when calling the GetBucketTagging'
    f' operation: tag value RuntimeError: {STALE}',
    # a check's own error quoting it after its own text
    f'aws-s3-001 [us-east-1]: KeyError: RuntimeError: {STALE}',
    f'aws-s3-001 [us-east-1]: RuntimeError: bucket RuntimeError: {STALE} (copy)',
])
def test_quoted_texts_do_not_count(message):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) != 3


@pytest.mark.parametrize('message, code', [
    # no recorded type: the first answer decides, not one its message quotes (audit 49, docs)
    ('aws-exposure-001 [us-east-1]: Error checking S3 buckets: An error occurred (AccessDenied) when calling the'
     ' GetBucketPolicy operation: denied after An error occurred (ExpiredToken) when calling the GetCallerIdentity'
     ' operation: expired', 4),
    ('aws-exposure-001 [us-east-1]: Error checking S3 buckets: An error occurred (ExpiredToken) when calling the'
     ' GetBucketPolicy operation: expired', 3),
    ('organization: access validation failed: An error occurred (ValidationException) when calling the X operation:'
     ' An error occurred (ExpiredToken) when calling the Y operation: e', 1),
])
def test_untyped_record_judged_by_its_first_answer(message, code):
    """A recorded error naming no type: only its first AWS answer counts (an "An error occurred"
    after it is that answer's message quoting another)."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) == code


def test_account_id_lookup_raises_the_credentials_error(monkeypatch):
    """session_utils._session_key read creds.access_key after get_frozen_credentials failed: the
    refresh raised again from every check (the account id was cached)."""
    import boto3
    from kosty.providers.aws import session_utils
    session = boto3.Session(region_name='us-east-1')
    session._session._credentials = _stale_credentials()
    with pytest.raises(RuntimeError) as info:
        session_utils.get_account_id(session)
    assert is_credential_error(info.value)


def test_engine_scan_with_stale_refresh_exits_3(monkeypatch):
    """repro_stale.py (audit 49): the scan started with valid credentials (account id cached), a
    refresh then hands back expired ones: every check stops on a credentials error, exit 3."""
    import boto3
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.core.loader import native_plugins_dir
    from kosty.providers.aws import session_utils
    creds = _stale_credentials()
    creds._expiry_time = _now() + datetime.timedelta(hours=1)
    session = boto3.Session(region_name='us-east-1')
    session._session._credentials = creds
    monkeypatch.setitem(session_utils._cache, session_utils._session_key(session), '123456789012')
    creds._expiry_time = _now() - datetime.timedelta(minutes=1)
    engine = ScanEngine()
    engine.load_plugins(native_plugins_dir())
    result = engine.run(session, ['us-east-1'], services=['s3', 'kms'])
    assert result.errors and not result.findings
    assert all(STALE in e and '(check continued' not in e for e in result.errors), result.errors[:3]
    assert exit_code_for_errors(result.errors) == 3


_STALE_REFRESH = r"""
import threading, datetime
import botocore.credentials as _bc
_create = _bc.create_credential_resolver
_now = lambda: datetime.datetime.now(datetime.timezone.utc)
class _Stale(_bc.RefreshableCredentials):
    # valid on the main thread (startup, STS), expired in the check threads, where the refresh
    # hands back expired credentials (a credential_process cache serving stale ones)
    def _seconds_remaining(self):
        return 3600 if threading.current_thread() is threading.main_thread() else -1
class _Provider(_bc.CredentialProvider):
    METHOD = 'stale-sim'
    def load(self):
        def refresh():
            return {'access_key': 'AKIAFAKESTALE', 'secret_key': 'fake', 'token': 'token',
                    'expiry_time': (_now() - datetime.timedelta(hours=1)).isoformat()}
        return _Stale('AKIAFAKESTALE', 'fake', 'token', _now() + datetime.timedelta(hours=1), refresh, 'stale-sim')
def _resolver(*args, **kwargs):
    resolver = _create(*args, **kwargs)
    resolver.insert_before(resolver.providers[0].METHOD, _Provider())
    return resolver
_bc.create_credential_resolver = _resolver
"""


@posix
@pytest.mark.parametrize('args', [['ec2', 'audit'], ['s3', 'audit'], ['public-exposure']], ids=' '.join)
def test_subprocess_stale_refresh_mid_scan_exits_3(kosty, tmp_path, args):  # noqa: F811 (fixture)
    """End to end: exit 3 (was 1; public exposure, whose sections record the error and go on: 0),
    the checks stopped on the credentials error."""
    import os
    from tests.test_regress_lot136_core import GUARD, ROOT
    site = tmp_path / 'site'
    site.mkdir()
    (site / 'sitecustomize.py').write_text(GUARD + _STALE_REFRESH, encoding='utf-8')
    result = kosty(args, PYTHONPATH=os.pathsep.join([str(site), ROOT]))
    assert result.returncode == 3, result.stderr[-3000:]
    if args[0] != 'public-exposure':   # (its independent sections record each error and go on)
        assert '(check continued' not in result.stdout + result.stderr
