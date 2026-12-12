"""Regression tests of lot 182 (audit 48, security).

1. iam-009's sensitive reads missed Get actions returning a secret or stored data
   (ivs:GetIngestConfiguration's stream key, iot:GetRetainedMessage's payload,
   amplifybackend:GetBackendAuth's OAuth client secrets, wickr:GetOidcInfo's client secret,
   cloudfront:GetFunction's code, codeartifact:GetPackageVersionAsset's package ...) while the
   notes said every such botocore Get / BatchGet had been reviewed.
2. cloudtrail-001 said "only the 90-day Event history remains" in a member account, where an
   organization event data store of the management account may record the events: member
   accounts cannot see it (CloudTrail User Guide, "Understanding organization event data
   stores"). The text names that possibility.
3. exit_code_for_errors read every "An error occurred (X) when calling the Y operation" of a
   recorded error, one quoted in another answer's message included (an AccessDenied quoting an
   ExpiredToken answer exited 3), while is_credential_error judges an AWS answer by its own
   code: only the first answer of a recorded error counts.
4. (audit 48, core) An `aws login` session ending mid-scan: botocore raises LoginRefreshRequired,
   LoginInsufficientPermissions, LoginTokenLoadError or LoginError, none a credentials error:
   a failed check exited 1, a contained one 0, and the checks went on. LoginError and its
   subclasses (by the class hierarchy) and NoAuthTokenError are credentials errors (exit 3).
5. (audit 48, core) A botocore error without an AWS answer was read by its whole text, which
   carries the request URL and its names: a ConnectionClosedError on a Lambda function named
   ExpiredTokenRotator exited 3. A recorded botocore error is judged by its type only.
"""
# Offline: every AWS call is stubbed (tests/aws_stubs.py) or served by a local fake.
import pytest
from botocore.exceptions import ClientError

from kosty.providers.aws.error_utils import collect_contained_errors, is_credential_error
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot180_core import _ec2_fake, posix


# --- 1. iam-009: Get actions returning a secret or stored data ------------------------------------
def _iam_009(action, resource='*'):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    return _wildcard_finding({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action,
                                                                      'Resource': resource}]})


SENSITIVE = ('high', 'allows sensitive reads on Resource:*')
READ_ONLY = ('low', 'grants read-only actions on Resource:*')

# The audit's six (r_009.py / scan009.py) ...
AUDIT = ['ivs:GetIngestConfiguration', 'iot:GetRetainedMessage', 'amplifybackend:GetBackendAuth', 'wickr:GetOidcInfo',
         'cloudfront:GetFunction', 'codeartifact:GetPackageVersionAsset']
# ... and every action the lot 182 sweep classified sensitive (docs/SERVICES.md, "aws-iam-009")
NEW_SENSITIVE = [
    'amplifybackend:GetBackendAuth', 'amplifygen3:GetApiKey', 'apigateway:GET',
    'backup-external:GetActivationCredentials', 'bedrock-agentcore:GetResourcePaymentToken',
    'bedrock-agentcore:GetWorkloadAccessToken', 'bedrock-agentcore:GetWorkloadAccessTokenForJWT',
    'bedrock-agentcore:GetWorkloadAccessTokenForUserId', 'chime:GetMediaPipeline',
    'cloudextensions:GetProfileEntry',
    'credentialbroker:GetApiKey',
    'credentialbroker:GetOAuthToken', 'dataexchange:GetAsset', 'dataexchange:GetJob',
    'health-agent:GetPatientInsightsJob',
    'iotwireless:GetWirelessDevice', 'ivs:GetChannel', 'ivs:BatchGetChannel', 'ivs:GetStreamSession',
    'ivs:GetIngestConfiguration', 'lightsail:GetRelationalDatabase', 'lightsail:GetRelationalDatabases',
    'mobiletargeting:GetBaiduChannel', 'mobiletargeting:GetGcmChannel', 'route53globalresolver:GetAccessToken',
    'ssm:GetMaintenanceWindowTask', 'wickr:GetOidcInfo', 'wickr:GetOpentdfConfig',
    'appsync:GetGraphqlApiEnvironmentVariables', 'bedrock-agentcore:GetAgentRuntime',
    'cleanrooms-ml:GetTrainedModelInferenceJob', 'codebuild:BatchGetBuildBatches', 'codebuild:BatchGetBuilds',
    'codebuild:BatchGetProjects', 'codebuild:BatchGetSandboxes', 'codepipeline:GetPipeline',
    'devicefarm:GetProject', 'devicefarm:GetRun', 'gameliftstreams:GetStreamSession',
    'gameliftstreams:GetStreamUrl', 'greengrass:GetFunctionDefinitionVersion', 'lambda:GetMicrovmImageVersion',
    'lightsail:GetContainerServiceDeployments', 'airflow-serverless:GetWorkflow', 'appsync:GetFunction',
    'appsync:GetResolver', 'bedrock:GetFlow', 'bedrock:GetFlowVersion', 'cloudfront:GetFunction',
    'cloudfront:GetConnectionFunction', 'greengrass:GetComponent', 'greengrass:GetComponentVersionArtifact',
    'imagebuilder:GetComponent', 'imagebuilder:GetImage', 'imagebuilder:GetImageRecipe', 'ssm:GetDocument',
    'aidevops:GetAssetContent', 'aidevops:GetAssetFile', 'amplifygen3:GetFile', 'bedrock:GetDocumentContent',
    'bedrock:GetInvocationStep', 'bedrock-agentcore:GetDataset', 'bedrock-agentcore:GetEvent',
    'bedrock-agentcore:GetMemoryRecord', 'cases:GetCase', 'cassandra:GetRecords', 'chime:GetChannelMessage',
    'clouddirectory:GetLinkAttributes', 'clouddirectory:GetObjectAttributes',
    'cloudfront-keyvaluestore:GetKey', 'codeartifact:GetPackageVersionAsset', 'codecommit:GetBlobDifferences',
    'connect:GetAttachedFile', 'elasticloadbalancing:GetProxyConfigurationContents',
    'frauddetector:GetEventPredictionMetadata', 'gamelift:GetGameSessionLogUrl', 'iot:GetCommandExecution',
    'iot:GetRetainedMessage', 'iotsitewise:BatchGetAssetPropertyAggregates',
    'iotsitewise:BatchGetAssetPropertyValue', 'iotsitewise:BatchGetAssetPropertyValueHistory',
    'iotsitewise:GetAssetPropertyAggregates', 'iotsitewise:GetAssetPropertyValue',
    'iotsitewise:GetAssetPropertyValueHistory', 'iotsitewise:GetCaptureData',
    'iotsitewise:GetInterpolatedAssetPropertyValues', 'iottwinmaker:GetPropertyValueHistory',
    'iotwireless:GetResourcePosition', 'lambda:GetDurableExecutionHistory', 'lex:GetSession',
    'logs:GetQueryResults', 'logs:GetLogObject',
    'neptune-db:GetStreamRecords', 'osm:BatchGetEvent', 'osm:GetEvent', 'osm:GetMemory',
    'profile:BatchGetCalculatedAttributeForProfile', 'profile:BatchGetIntentForProfile',
    'profile:GetCalculatedAttributeForProfile', 'profile:GetProfileHistoryRecord',
    'profile:GetProfileRecommendations', 'rekognition:GetFaceLivenessSessionResults', 's3:GetObjectAnnotation',
    's3vectors:GetVectors', 'sdb:GetAttributes', 'security-ir:GetCaseAttachmentDownloadUrl',
    'ses:GetArchiveMessageContent', 'ses:GetArchiveMessage', 'states:GetExecutionHistory', 'textract:GetExpenseAnalysis',
    'textract:GetLendingAnalysis', 'textract:GetDocumentAnalysis', 'textract:GetDocumentTextDetection',
    'tnb:GetSolFunctionPackageContent', 'waf:GetSampledRequests',
    'waf-regional:GetSampledRequests', 'wafv2:GetSampledRequests', 'wisdom:GetContent', 'wisdom:GetImportJob',
    'wisdom:GetNextMessage', 'chime:GetBot', 'interconnect:GetConnection',
    'iotmanagedintegrations:GetManagedThing', 'states:GetActivityTask',
]


@pytest.mark.parametrize('action', AUDIT + NEW_SENSITIVE)
def test_iam_009_sensitive_reads_of_the_sweep(action):
    """Observed (fea2347, r_009.py): LOW "grants read-only actions on Resource:*"."""
    assert _iam_009(action) == SENSITIVE


@pytest.mark.parametrize('action', [
    # the wildcards of the upgrade note
    'cloudfront:Get*', 'codeartifact:Get*', 'amplifybackend:Get*', 'wickr:Get*', 'apigateway:G*', 'codebuild:BatchGet*',
    'ivs:GetChannel', 'textract:Get*', 'states:Get*', 'iotsitewise:BatchGet*',
])
def test_iam_009_wildcards_covering_them(action):
    assert _iam_009(action) == SENSITIVE


@pytest.mark.parametrize('action', [
    # caller-own: limited by the caller's own grants / role / ACLs, or issued for it
    'redshift-data:GetStatementResult', 'qbusiness:GetDocumentContent', 'qbusiness:GetMedia',
    'lakeformation:GetTemporaryGlueFunctionCredentials', 'cloudwatch:GetSpaceDataAccess',
    'cognito-identity:GetCredentialsForIdentity', 'cognito-idp:GetDerivedToken', 'ssm:GetAccessToken',
    'sts:GetDelegatedAccessToken', 'sts:GetWebIdentityToken', 'aws-marketplace:GetAgreementEntitlements',
    # metadata, public material, generated or AWS-provided content, findings, copies in findings
    'acm:GetCertificate', 'kms:GetPublicKey', 'kms:GetParametersForImport', 'iam:GetCredentialReport',
    # (lot 184: cloudfront:GetDistributionConfig returns the origin custom header values and
    # amplifygen3:GetDeployment the plain environment variables: HIGH, test_regress_lot184_security.py)
    'cloudfront:ListFunctions', 'cloudfront:DescribeFunction',
    'apigateway:GetPortal', 'apigateway:GetProductPage', 'secretsmanager:GetRandomPassword',
    # (lot 188: inspector2:BatchGetCodeSnippet's snippets "can show hardcoded credentials": HIGH,
    # test_regress_lot188_security.py)
    'securityhub:GetFindings', 'codeguru-security:GetFindings',
    'pi:GetDimensionKeyDetails', 'elasticmapreduce:GetOnClusterAppUIPresignedURL', 'athena:GetResourceDashboard',
    'lightsail:GetBucketAccessKeys', 'bedrock-agentcore:GetOauth2CredentialProvider', 'codedeploy:GetDeployment',
    'mediaconnect:GetRouterInputThumbnail', 'wafv2:GetWebACL', 'ivs:GetPublicKey', 'artifact:GetReport',
    # review of lot 182: no secret / data in the answer (Polly returns the recordings' S3 URLs, the
    # profile's secret key is masked, a network package's content is its descriptor) ...
    'polly:GetVoice', 'polly:Get*', 'cloudextensions:GetProfile', 'tnb:GetSolNetworkPackageContent',
    # ... and known limits: credentials for a member account's space, issued only to the management /
    # delegated-admin account; a beta API whose secret is unconfirmed (SERVICES.md)
    'cloudwatch:GetSpaceCredentialsForOrganization', 'cloudwatch:Get*', 'invoicing:GetProcurementPortalPreference',
    'invoicing:Get*',
    # review 2: Macie's samples also need the discovery result, the KMS key (and, with user
    # credentials, the S3 object), each rated on its own, as secretsmanager:BatchGetSecretValue
    'macie2:GetSensitiveDataOccurrences', 'macie2:Get*',
])
def test_iam_009_caller_own_and_metadata_reads_stay_low(action):
    assert _iam_009(action) == READ_ONLY


@pytest.mark.parametrize('name, actions, level', [
    # AWS-managed policies (their documents, from moto's copy): newly HIGH (AmazonRedshiftReadOnlyAccess
    # stays read-only: cloudwatch:GetSpaceCredentialsForOrganization is not rated, review of lot 182) ...
    ('CloudFrontReadOnlyAccess', ['acm:DescribeCertificate', 'acm:ListCertificates', 'cloudfront:Describe*',
                                  'cloudfront:Get*', 'cloudfront:List*', 'cloudfront-keyvaluestore:Describe*',
                                  'cloudfront-keyvaluestore:Get*', 'cloudfront-keyvaluestore:List*',
                                  'iam:ListServerCertificates', 'route53:List*', 'waf:ListWebACLs', 'waf:GetWebACL',
                                  'wafv2:ListWebACLs', 'wafv2:GetWebACL'], 'high'),
    ('AmazonMacieReadOnlyAccess', ['macie2:Describe*', 'macie2:Get*', 'macie2:List*',
                                   'macie2:BatchGetCustomDataIdentifiers', 'macie2:SearchResources'], 'low'),
    ('AmazonRedshiftReadOnlyAccess', ['redshift:Describe*', 'redshift:ListRecommendations', 'sns:Get*', 'sns:List*',
                                      'cloudwatch:Describe*', 'cloudwatch:List*', 'cloudwatch:Get*'], 'low'),
    # ... and one that stays read-only
    ('AWSBudgetsReadOnlyAccess-like', ['budgets:ViewBudget', 'budgets:Describe*', 'budgets:ListTagsForResource'], 'low'),
])
def test_iam_009_managed_policies(name, actions, level):
    assert _iam_009(actions)[0] == level, name


@pytest.mark.parametrize('resource', ['arn:aws:apigateway:*::/apikeys', 'arn:aws:apigateway:*::/apikeys/*',
                                      'arn:aws:apigateway:us-east-1::/apikeys/*',
                                      # review 2: usage-plan keys (GetUsagePlanKey(s) return the key values)
                                      'arn:aws:apigateway:*::/usageplans/*'])
def test_iam_009_api_gateway_keys_named_by_arn(resource):
    """Review of lot 182: apigateway:GET on every API key written as an ARN (/apikeys, /apikeys/*)
    reads the key values as apigateway:GET on "*" does: it had no finding."""
    assert _iam_009('apigateway:GET', resource) == ('high', f'allows sensitive reads on every resource ({resource})')


@pytest.mark.parametrize('resource', ['arn:aws:apigateway:*::/restapis/*', 'arn:aws:apigateway:*::/apikeys/k1a2b3',
                                      'arn:aws:apigateway:*::/apikeysx/*', 'arn:aws:apigateway:*::/usageplans/p1/keys',
                                      'arn:aws:apigateway:*::/usageplansx/*', 'arn:aws:apigateway:*::/usageplans'])
def test_iam_009_other_api_gateway_resources_unchanged(resource):
    """One key, or REST APIs: not every resource (no finding, as before)."""
    assert _iam_009('apigateway:GET', resource) == (None, None)


def test_iam_009_apikeys_paths_of_other_services_unchanged():
    """/apikeys/* is API Gateway's path: another service's resource named so is one resource."""
    assert _iam_009('appsync:GetGraphqlApi', 'arn:aws:appsync:*:*:/apikeys/*') == (None, None)
    assert _iam_009('appsync:GetGraphqlApi', 'arn:aws:appsync:*:*:/usageplans/*') == (None, None)


def _section_3131():
    import os
    with open(os.path.join(os.path.dirname(__file__), '..', 'docs', 'RELEASE_NOTES.md'), encoding='utf-8') as fh:
        text = fh.read()
    return ' '.join(text.split('\n## Version 3.13.1 ', 1)[1].split('\n## Version ', 1)[0].split())


def _services():
    import os
    with open(os.path.join(os.path.dirname(__file__), '..', 'docs', 'SERVICES.md'), encoding='utf-8') as fh:
        return ' '.join(fh.read().split())


def test_docs_say_what_the_sweep_covered():
    """Bug: "Every Get / BatchGet operation of botocore's models whose answer holds credentials ...
    was reviewed" (RELEASE_NOTES) / "a review ... of every Get / BatchGet operation" (SERVICES.md),
    with Get actions returning secrets or stored data still LOW."""
    notes, services = _section_3131(), _services()
    bullet = notes[notes.index('**iam-009: Get actions that return secrets or stored data (lot 179):**'):]
    bullet = bullet[:bullet.index(' - **', 5)]
    assert 'Every Get / BatchGet operation' not in bullet
    assert 'of every Get / BatchGet operation' not in services
    for text in (notes, services):
        assert 'botocore 1.44.19 and 1.43.1' in text and '2026-12-11' in text
        for word in ('password', 'secret', 'credential', 'token', 'blob', 'stream', 'environment'):
            assert word in text
    # review of lot 182: the known limits are said
    assert 'cloudwatch:GetSpaceCredentialsForOrganization' in services and 'not rated' in services
    assert 'invoicing:GetProcurementPortalPreference' in services
    assert 'macie2:GetSensitiveDataOccurrences' in services   # review 2: why it is not rated
    assert 'link, presigned or signed URL, or download' in services   # review 2: the third pass


# --- 2. cloudtrail-001: an organization event data store is invisible to member accounts ---------
MANAGEMENT = '999999999999'
ORG_TRAIL_ARN = f'arn:aws:cloudtrail:us-east-1:{MANAGEMENT}:trail/org'
ORG_STORE = 'an organization event data store (member accounts do not see it)'


def _cloudtrail(trails=(), stores_error=None, status=None, selectors=None):
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    ct = aws.stub('cloudtrail')
    ct.add_response('describe_trails', {'trailList': list(trails)}, {'includeShadowTrails': True})
    for trail in trails:
        ct.add_response('get_trail_status', status or {'IsLogging': True}, {'Name': trail['TrailARN']})
        if (status or {}).get('IsLogging', True):
            ct.add_response('get_event_selectors', selectors or {'TrailARN': trail['TrailARN']},
                            {'TrailName': trail['TrailARN']})
    if not any((status or {}).get('IsLogging', True) for _ in trails):
        if stores_error:
            ct.add_client_error('list_event_data_stores', stores_error, expected_params={})
        else:
            # a member account: the organization's store is not listed (CloudTrail User Guide)
            ct.add_response('list_event_data_stores', {'EventDataStores': []}, {})
    with aws:
        with collect_contained_errors('lot182', aws.region) as errors:
            findings = check_not_enabled(session=aws.session, region=aws.region)
    return findings, list(errors.messages)


def test_cloudtrail_risk_names_an_organization_event_data_store():
    """Observed (fea2347, r_ct_org.py): "unless a multi-region event data store of another region
    does, only the 90-day Event history of management events remains" in a member account whose
    organization event data store records every event."""
    (finding,), errors = _cloudtrail()
    assert errors == [] and finding.severity.value == 'critical'   # severity unchanged
    assert finding.risk == (
        'No trail or CloudTrail Lake event data store of this region records management events: unless a'
        f' multi-region event data store of another region or {ORG_STORE} does, only the 90-day Event history'
        ' of management events remains (no data events, nothing kept beyond 90 days or delivered to S3 /'
        ' CloudWatch Logs)')


def test_cloudtrail_stopped_trail_risk_names_an_organization_event_data_store():
    trail = {'Name': 't', 'TrailARN': f'arn:aws:cloudtrail:us-east-1:{ACCOUNT_ID}:trail/t', 'HomeRegion': 'us-east-1',
             'IsMultiRegionTrail': True}
    (finding,), errors = _cloudtrail([trail], status={'IsLogging': False})
    assert errors == [] and finding.severity.value == 'critical'
    assert finding.issue == 'CloudTrail trail(s) exist but logging is stopped' and ORG_STORE in finding.risk


def test_cloudtrail_unreadable_stores_risk_names_an_organization_event_data_store():
    (finding,), errors = _cloudtrail(stores_error='AccessDeniedException')
    assert finding.severity.value == 'critical' and len(errors) == 1
    assert finding.risk == (
        'No trail records API activity and the CloudTrail Lake event data stores could not be read: unless one'
        f' of them or {ORG_STORE} records management events, only the 90-day Event history of them remains (no'
        ' data events, nothing kept beyond 90 days or delivered to S3 / CloudWatch Logs)')


def test_organization_trail_seen_by_a_member_account_counts():
    """An organization trail is listed by DescribeTrails in member accounts (CloudTrail User Guide,
    "Creating a trail for an organization"): logging, it covers the member (no finding)."""
    trail = {'Name': 'org', 'TrailARN': ORG_TRAIL_ARN, 'HomeRegion': 'us-east-1', 'IsMultiRegionTrail': True,
             'IsOrganizationTrail': True}
    findings, errors = _cloudtrail([trail])
    assert findings == [] and errors == []


# --- 3. exit codes: the first AWS answer of a recorded error decides -----------------------------
QUOTED = 'An error occurred (ExpiredToken) when calling the AssumeRole operation: The security token expired'


def _client_error(code, message, operation='DescribeInstances'):
    return ClientError({'Error': {'Code': code, 'Message': message}}, operation)


def _recorded(exc, contained=True):
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, describe_error
    return f"aws-ec2-001 [us-east-1]: {describe_error(exc)}" + (f" {CONTAINED_SUFFIX}" if contained else '')


ANSWERS = [
    # an answer quoting a credentials answer in its message: judged by its own code
    (_client_error('AccessDenied', f'denied: {QUOTED}'), False),
    (_client_error('UnauthorizedOperation', f'not authorized ({QUOTED})'), False),
    (_client_error('InvalidParameterValue', f'Value ({QUOTED}) for parameter tag-value is invalid.'), False),
    (_client_error('ValidationException', 'An error occurred (SignatureDoesNotMatch) when calling the X operation'),
     False),
    # a credentials answer, whatever its message quotes
    (_client_error('ExpiredToken', 'An error occurred (AccessDenied) when calling the X operation: denied'), True),
    (_client_error('SignatureDoesNotMatch', 'signature'), True),
]


@pytest.mark.parametrize('exc, credentials', ANSWERS, ids=range(len(ANSWERS)))
@pytest.mark.parametrize('contained', [True, False])
def test_exit_code_agrees_with_is_credential_error(exc, credentials, contained):
    """Observed (fea2347, r_exit.py): ClientError(AccessDenied) whose message quotes an
    ExpiredToken answer: is_credential_error False, exit 3."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert is_credential_error(exc) is credentials
    assert (exit_code_for_errors([_recorded(exc, contained)]) == 3) is credentials


@pytest.mark.parametrize('exc, contained, code', [
    (_client_error('AccessDenied', f'denied: {QUOTED}'), True, 4),
    (_client_error('AccessDenied', f'denied: {QUOTED}'), False, 4),
    (_client_error('InvalidParameterValue', f'Value ({QUOTED}) is invalid.'), True, 0),
    (_client_error('InvalidParameterValue', f'Value ({QUOTED}) is invalid.'), False, 1),
])
def test_exit_code_of_an_answer_quoting_another(exc, contained, code):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([_recorded(exc, contained)]) == code


@pytest.mark.parametrize('message, credentials', [
    # wrapped in another error's text: its first answer decides, as for the exit code
    ('organization: access validation failed: ClientError: An error occurred (AccessDenied) when calling the'
     f' DescribeOrganization operation: denied ({QUOTED})', False),
    ('organization: access validation failed: ClientError: An error occurred (ExpiredTokenException) when'
     ' calling the DescribeOrganization operation: expired (An error occurred (AccessDenied) when calling the X'
     ' operation)', True),
    # the text before the first answer still counts (a credentials error type wrapping an answer)
    ('CredentialRetrievalError: Error when retrieving credentials from custom-process: An error occurred'
     f' (AccessDenied) when calling the GetSecretValue operation: denied ({QUOTED})', True),
], ids=['denied', 'expired', 'type-prefix'])
def test_wrapped_answers(message, credentials):
    from kosty.core.exit_codes import exit_code_for_errors
    assert is_credential_error(RuntimeError(message)) is credentials
    assert (exit_code_for_errors([f'aws-ec2-001 [us-east-1]: RuntimeError: {message}']) == 3) is credentials


@posix
def test_subprocess_denial_quoting_an_expired_answer_exits_4(kosty):  # noqa: F811 (fixture)
    """End to end (python -m kosty ec2 audit, EC2 answering UnauthorizedOperation whose message
    quotes an ExpiredToken answer): exit 4, not 3."""
    server = _ec2_fake(403, '<Response><Errors><Error><Code>UnauthorizedOperation</Code><Message>'
                            f'not authorized ({QUOTED})</Message></Error></Errors><RequestID>r</RequestID></Response>')
    try:
        result = kosty(['ec2', 'audit'], AWS_ENDPOINT_URL_EC2=f'http://127.0.0.1:{server.server_address[1]}')
    finally:
        server.shutdown()
        server.server_close()
    assert result.returncode == 4, result.stderr[-2000:]


# --- 4. `aws login` credentials that can no longer be refreshed ----------------------------------
import botocore.exceptions as botocore_exceptions  # noqa: E402

LOGIN_ERRORS = [botocore_exceptions.LoginRefreshRequired(), botocore_exceptions.LoginInsufficientPermissions(),
                botocore_exceptions.LoginTokenLoadError(error_msg='x'), botocore_exceptions.LoginError(),
                botocore_exceptions.LoginAuthorizationCodeError(error_msg='x'), botocore_exceptions.NoAuthTokenError()]


@pytest.mark.parametrize('exc', LOGIN_ERRORS, ids=lambda e: type(e).__name__)
@pytest.mark.parametrize('contained', [True, False])
def test_login_errors_are_credential_errors(exc, contained):
    """Observed (fea2347, login_classify.py): is_credential_error False, exit 1 (failed) / 0 (contained)."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert is_credential_error(exc)
    assert exit_code_for_errors([_recorded(exc, contained)]) == 3


@pytest.mark.parametrize('exc', LOGIN_ERRORS, ids=lambda e: type(e).__name__)
def test_login_error_stops_the_check(exc):
    from kosty.providers.aws.error_utils import handle_check_error
    with collect_contained_errors('aws-ec2-001', 'us-east-1'):
        with pytest.raises(type(exc)):
            handle_check_error(exc)


def test_a_future_login_error_subclass_counts(monkeypatch):
    """Matched by the class hierarchy, not by a list of names: a LoginError subclass botocore
    adds later is a credentials error too."""
    from kosty.core.exit_codes import exit_code_for_errors
    future = type('LoginSessionRevoked', (botocore_exceptions.LoginError,), {'fmt': 'revoked'})
    monkeypatch.setattr(botocore_exceptions, 'LoginSessionRevoked', future, raising=False)
    assert is_credential_error(future())
    assert exit_code_for_errors([_recorded(future())]) == 3


# Every botocore exception class about credentials, tokens, SSO, login, MFA or signing (botocore
# 1.43.1 and 1.44.19): credentials errors (3), or configuration / programming errors (not 3).
CREDENTIAL_CLASSES = ['NoCredentialsError', 'PartialCredentialsError', 'CredentialRetrievalError',
                      'TokenRetrievalError', 'SSOError', 'SSOTokenLoadError', 'UnauthorizedSSOTokenError',
                      'ProfileNotFound', 'RefreshWithMFAUnsupportedError', 'LoginError', 'LoginRefreshRequired',
                      'LoginInsufficientPermissions', 'LoginTokenLoadError', 'LoginAuthorizationCodeError',
                      'NoAuthTokenError']
OTHER_CLASSES = ['ConfigNotFound', 'ConfigParseError', 'InvalidConfigError', 'InfiniteLoopConfigError',
                 'UnknownCredentialError', 'UnknownTokenProviderError', 'UnknownSignatureVersionError',
                 'UnsupportedSignatureVersionError', 'EndpointProviderError', 'InvalidRetryConfigurationError']


def _instance(name):
    cls = getattr(botocore_exceptions, name, None)
    if cls is None:
        pytest.skip(f'{name}: not in this botocore')   # UnknownTokenProviderError: 1.44 only
    exc = cls.__new__(cls)
    Exception.__init__(exc, f'{name} message')
    exc.kwargs = {}
    return exc


@pytest.mark.parametrize('name', CREDENTIAL_CLASSES)
def test_botocore_credential_classes(name):
    from kosty.core.exit_codes import exit_code_for_errors
    exc = _instance(name)
    assert is_credential_error(exc)
    assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {name}: message']) == 3


@pytest.mark.parametrize('name', OTHER_CLASSES)
def test_botocore_configuration_classes_are_not_credential_errors(name):
    from kosty.core.exit_codes import exit_code_for_errors
    exc = _instance(name)
    assert not is_credential_error(exc)
    assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {name}: message (check continued; results may be'
                                 ' incomplete)']) == 0


_REFRESH_FAILS = r"""
import threading, datetime
import botocore.credentials as _bc, botocore.exceptions as _be
_create = _bc.create_credential_resolver
class _Login(_bc.RefreshableCredentials):
    # valid on the main thread (startup, STS), expired in the check threads: their refresh
    # raises what botocore's LoginCredentialFetcher raises once the login session ended
    def _seconds_remaining(self):
        return 3600 if threading.current_thread() is threading.main_thread() else 0
class _Provider(_bc.CredentialProvider):
    METHOD = 'login-sim'
    def load(self):
        def refresh():
            raise _be.LoginRefreshRequired()
        expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        return _Login('AKIAFAKELOGIN', 'fake', 'token', expiry, refresh, 'login-sim')
def _resolver(*args, **kwargs):
    resolver = _create(*args, **kwargs)
    resolver.insert_before(resolver.providers[0].METHOD, _Provider())
    return resolver
_bc.create_credential_resolver = _resolver
"""


@posix
def test_subprocess_login_session_ending_mid_scan_exits_3(kosty, tmp_path):  # noqa: F811 (fixture)
    """End to end: `aws login` credentials whose refresh raises LoginRefreshRequired in the check
    threads: exit 3, checks stopped (no contained error per call), not 1."""
    import os
    from tests.test_regress_lot136_core import GUARD, ROOT
    site = tmp_path / 'site'
    site.mkdir()
    (site / 'sitecustomize.py').write_text(GUARD + _REFRESH_FAILS, encoding='utf-8')
    result = kosty(['ec2', 'audit'], PYTHONPATH=os.pathsep.join([str(site), ROOT]))
    assert result.returncode == 3, result.stderr[-3000:]


# --- 5. a botocore error is judged by its type, not by the names in its text ---------------------
def _url(name):
    return f'https://lambda.us-east-1.amazonaws.com/2015-03-31/functions/{name}/aliases'


NAMED = ['ExpiredTokenRotator', 'SSOErrorNotifier', 'NoCredentialsErrorAlarm', 'AccessDeniedAlerts']


@pytest.mark.parametrize('name', NAMED)
@pytest.mark.parametrize('error', [botocore_exceptions.ConnectionClosedError, botocore_exceptions.ReadTimeoutError,
                                   botocore_exceptions.EndpointConnectionError, botocore_exceptions.ConnectTimeoutError],
                         ids=lambda e: e.__name__)
def test_unanswered_botocore_error_naming_a_code(name, error):
    """Observed (fea2347, url_name.py): ConnectionClosedError on .../functions/ExpiredTokenRotator/...:
    exit 3 (failed and contained)."""
    from kosty.core.exit_codes import exit_code_for_errors
    exc = error(endpoint_url=_url(name))
    assert name in str(exc) and not is_credential_error(exc)
    assert exit_code_for_errors([_recorded(exc, contained=False)]) == 5
    assert exit_code_for_errors([_recorded(exc)]) == 0


@pytest.mark.parametrize('message, code', [
    # a programming error quoting a name: judged by its type (KeyError), failed check: 1
    ("aws-ec2-001 [us-east-1]: KeyError: 'ExpiredTokenRotator'", 1),
    ("aws-ec2-001 [us-east-1]: ParamValidationError: Parameter validation failed: Invalid bucket name"
     " \"ExpiredToken-AccessDenied\"", 1),
    # an organization abort wrapped by kosty (RuntimeError, --profiles): what it wraps decides
    ('aws-ec2-001 [us-east-1]: RuntimeError: organization: access validation failed: NoCredentialsError: Unable'
     ' to locate credentials', 3),
    ('aws-ec2-001 [us-east-1]: RuntimeError: organization: access validation failed: EndpointConnectionError:'
     ' Could not connect to the endpoint URL: "https://x/ExpiredToken"', 5),
    # an error that records no type: its text (kept)
    ('organization: access validation failed: ExpiredToken', 3),
    # N3: a permission code quoted in an AWS answer's message still counts (lot 129 / 180)
    ('aws-ec2-001 [us-east-1]: ClientError: An error occurred (InvalidParameterValue) when calling the X'
     ' operation: Value (AccessDeniedAlerts) for parameter tag-value (check continued; results may be incomplete)', 4),
], ids=['keyerror', 'param-validation', 'wrapped-credentials', 'wrapped-unreachable', 'bare', 'N3'])
def test_recorded_type_decides(message, code):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) == code


@pytest.mark.parametrize('exc, credentials', [
    (KeyError('ExpiredTokenRotator'), False),
    (RuntimeError('organization: access validation failed: NoCredentialsError: Unable to locate credentials'), True),
    (RuntimeError('organization: access validation failed: ExpiredToken'), True),
    (RuntimeError('organization: access validation failed: EndpointConnectionError: Could not connect to the'
                  ' endpoint URL: "https://x/ExpiredToken"'), False),
], ids=['keyerror', 'wrapped', 'bare', 'wrapped-unreachable'])
def test_is_credential_error_by_recorded_type(exc, credentials):
    assert is_credential_error(exc) is credentials


@pytest.mark.parametrize('exc', [
    # botocore's waiter: reason "An error occurred (<Code>): <Message>" (waiter.py)
    botocore_exceptions.WaiterError(name='InstanceRunning', reason='An error occurred (ExpiredToken): The security'
                                    ' token included in the request is expired', last_response={
        'Error': {'Code': 'ExpiredToken', 'Message': 'The security token included in the request is expired'}}),
])
def test_waiter_error_judged_by_its_answer(exc):
    """A WaiterError records the AWS answer that stopped the waiter ("An error occurred (Code):"):
    its code decides, in both readings."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert is_credential_error(exc)
    assert exit_code_for_errors([_recorded(exc)]) == 3
    denied = botocore_exceptions.WaiterError(name='InstanceRunning', reason='An error occurred (AccessDenied): denied'
                                             ' by ExpiredTokenGuard', last_response={
        'Error': {'Code': 'AccessDenied', 'Message': 'denied by ExpiredTokenGuard'}})
    assert not is_credential_error(denied) and exit_code_for_errors([_recorded(denied)]) == 4


def test_authentication_error_is_a_credentials_error_by_its_type():
    """kosty's AuthenticationError (the session could not be built) recorded without an AWS
    answer: a credentials failure (as `--profiles` reads it), whatever its text."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(["222222222222: account not scanned: AuthenticationError: profile 'x': MFA code"
                                 " required for arn:aws:iam::1:mfa/u (none entered)"]) == 3


def test_errors_hint_of_an_unanswered_error_naming_a_permission_code():
    """The warning's hint reads errors as the exit code does: a ConnectionClosedError on
    .../functions/AccessDeniedAlerts/... is AWS not answering, not missing permissions."""
    from kosty.core.exit_codes import errors_hint
    exc = botocore_exceptions.ConnectionClosedError(endpoint_url=_url('AccessDeniedAlerts'))
    assert errors_hint([_recorded(exc, contained=False)]) == " (AWS could not be reached or did not answer in time)"
    denied = _recorded(_client_error('AccessDenied', 'denied'))
    assert errors_hint([denied]) == " (e.g. missing permissions)"


def test_authentication_error_wrapping_an_answer_of_another_code():
    """A failed AssumeRole: kosty's AuthenticationError quoting the AccessDenied it met is a
    credentials failure by its type ("Failed to assume role", exit 3, as with role_arn)."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(["222222222222: account not scanned: AuthenticationError: profile 'x': failed to"
                                 " assume arn:aws:iam::1:role/r: An error occurred (AccessDenied) when calling the"
                                 " AssumeRole operation: denied"]) == 3


def test_type_names_quoted_after_an_answer_do_not_count():
    """An AWS answer recorded without a type before it: a "<Type>: " in its message is the
    message's text (an SCP named SSOTokenLoadErrorGuard), not the recorded type."""
    from kosty.core.exit_codes import exit_code_for_errors
    text = ('organization: access validation failed: An error occurred (AccessDenied) when calling the'
            ' DescribeOrganization operation: explicit deny: SSOTokenLoadError: policy SSOTokenLoadErrorGuard')
    assert not is_credential_error(RuntimeError(text))
    assert exit_code_for_errors([text]) == 4
