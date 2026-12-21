"""Regression tests of lot 188 (audit 50, security).

1. iam-009: `inspector2:BatchGetCodeSnippet` returns the code snippets of Lambda code-scanning
   findings, which "can show hardcoded credentials and other sensitive materials" (Amazon
   Inspector User Guide, "Amazon Inspector Lambda code scanning"): LOW "read-only", now HIGH.
   `iot:GetPackageVersion` (HIGH in lot 184) has no AWS source documenting a secret or code in
   its answer: LOW again, a documented limit, as `codeguru-security:GetFindings` /
   `BatchGetFindings` (discontinued on 2025-11-20) and `continuum:GetCodeFinding`.
2. A malformed proxy variable was checked only for the startup STS endpoint: with NO_PROXY
   bypassing STS (or an HTTP_PROXY with https endpoints), every check failed with urllib3's
   parse error quoting the proxy user info (JSON errors[], --debug), and the run exited 0
   (HTTPClientError was neither "AWS could not answer" nor a failure).
3. acm-001 never listed ACME-origin nor Amazon N2 certificates (ListCertificates leaves them
   out unless CertificateKeyPairOrigins / RootHierarchyTypes ask for them).
4. ebs-004 raised KeyError on a volume attached to an AWS-managed resource (no InstanceId: an
   ECS Fargate task), which ended the region's loop: no later volume was reported.
5. waf-001 reported CLOUDFRONT-scope web ACLs used by an Amplify Gen 3 app or by a CloudFront
   distribution tenant as "not associated" (false HIGH).
6. waf-004 asked for the CUSTOMER logging configuration only: logging managed by Security Lake or a
   CloudWatch telemetry rule was "WAF logging not enabled" (false HIGH).
7. apigateway-009 ("methods without request validation") only checked that an API had a request
   validator object: an API whose methods use none was clean.
8. LOWs: ebs-006 / ec2-012 counted a failed snapshot / AMI as a recent backup; waf-005 missed rules
   of a critical managed group overridden to Allow; rds-016 trusted a static rds.force_ssl=1
   waiting for a reboot; exit_codes read a botocore credentials text raised by other code as
   credentials (exit 3) where the check had contained it; sg-004 named the ports of the first
   world-open rule only; the ElastiCache descriptions said "Redis clusters" only.
"""
# Offline: botocore Stubber, fake endpoints on 127.0.0.1 / localhost, network guard.
import datetime
import os
import pathlib
import sys
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import StubbedAWS
from tests.test_regress_lot132_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot177_core import _aws_profile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
posix = pytest.mark.skipif(os.name != 'posix', reason='POSIX (subprocess guard)')


# --------------------------------------------------------------------------------------------------
# 2. Proxy variables: every one checked, user info never shown, HTTPClientError not a success
# --------------------------------------------------------------------------------------------------
# The auditor's value: an unencoded '/' in the password, so urllib3 reads 'alice:S3' as the
# authority and quotes it ("'alice:S3' is not a valid host or port").
LEAK = 'http://alice:S3/cr3t@127.0.0.1:9'
SECRETS = ('alice:S3', 'S3/cr3t', 'cr3t')
BAD = 'http://[bad'
MASKED_PROBLEM = ("{name} is 'http://***': not a proxy URL botocore can use; write http://host:port"
                  " (percent-encode special characters of the user name / password: %2F, %23, %40), or unset it")


@pytest.fixture
def proxies(monkeypatch):
    """Set proxy variables (none from the test's own environment)."""
    for name in list(os.environ):
        if name.lower().endswith('_proxy'):
            monkeypatch.delenv(name)

    def set_(**values):
        for name, value in values.items():
            monkeypatch.setenv(name, value)
    return set_


IMDS_ON = {'AWS_EC2_METADATA_DISABLED': 'false'}


@pytest.mark.parametrize('env, name', [
    # STS alone bypassed: every other service still goes through the proxy
    ({'HTTPS_PROXY': LEAK, 'NO_PROXY': 'sts.us-east-1.amazonaws.com,sts.amazonaws.com'}, 'HTTPS_PROXY'),
    ({'https_proxy': LEAK, 'no_proxy': 'sts.amazonaws.com,.sts.us-east-1.amazonaws.com'}, 'https_proxy'),
    # HTTP_PROXY: the instance metadata endpoint (instance role credentials) uses it ...
    ({'HTTP_PROXY': LEAK, **IMDS_ON}, 'HTTP_PROXY'),
    ({'HTTP_PROXY': LEAK, 'HTTPS_PROXY': 'http://127.0.0.1:3128', **IMDS_ON}, 'HTTP_PROXY'),
    ({'HTTP_PROXY': LEAK, 'NO_PROXY': '.amazonaws.com', **IMDS_ON}, 'HTTP_PROXY'),
    # ... and so do http:// endpoints (AWS_ENDPOINT_URL, one service's, a profile's endpoint_url)
    ({'HTTP_PROXY': LEAK, 'AWS_ENDPOINT_URL': 'http://localhost:9'}, 'HTTP_PROXY'),
    ({'HTTP_PROXY': LEAK, 'AWS_ENDPOINT_URL_S3': 'http://localhost:9'}, 'HTTP_PROXY'),
], ids=str)
def test_every_proxy_variable_is_checked(tmp_path, monkeypatch, proxies, env, name):
    """Observed (5a33305, audit 50): [] whenever STS bypassed the proxy (NO_PROXY) or used the
    other scheme's: the scan ran and every check failed on the proxy."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(**env)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == [MASKED_PROBLEM.format(name=name)]


@pytest.mark.parametrize('env', [
    {'HTTPS_PROXY': BAD, 'NO_PROXY': '*'}, {'HTTPS_PROXY': BAD, 'no_proxy': '.amazonaws.com'},
    {'HTTPS_PROXY': BAD, 'NO_PROXY': 'amazonaws.com'}, {'HTTP_PROXY': BAD, 'NO_PROXY': '*', **IMDS_ON},
    {'HTTP_PROXY': BAD, 'NO_PROXY': '.amazonaws.com,169.254.169.254', **IMDS_ON},
    {'HTTP_PROXY': BAD},                    # https endpoints, no instance metadata (disabled): never used
    {'HTTP_PROXY': BAD, 'AWS_CONTAINER_CREDENTIALS_FULL_URI': 'http://169.254.170.2/c'},   # no proxy for it
], ids=str)
def test_proxy_no_aws_request_uses_passes(tmp_path, monkeypatch, proxies, env):
    """Review of lot 188: a malformed proxy NO_PROXY bypasses for every endpoint kosty calls (and the
    instance metadata one) is never used by botocore: 3.13.0 / 5a33305 ran, so does kosty."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(**env)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == []


def test_profile_endpoint_url_is_a_target(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTP_PROXY=LEAK)
    session = _aws_profile(tmp_path, monkeypatch, endpoint_url='http://localhost:9')
    assert proxy_settings_problems(session) == [MASKED_PROBLEM.format(name='HTTP_PROXY')]


def test_both_schemes_said(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=BAD, http_proxy=LEAK, **IMDS_ON)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == [
        f"HTTPS_PROXY is '{BAD}': not a proxy URL botocore can use (Invalid IPv6 URL); write http://host:port,"
        " or unset it", MASKED_PROBLEM.format(name='http_proxy')]


@pytest.mark.parametrize('env', [
    {},
    {'HTTPS_PROXY': 'http://127.0.0.1:3128', 'HTTP_PROXY': 'http://user:pw@proxy.example:8080'},
    {'HTTP_PROXY': 'proxy.example:8080', **IMDS_ON},           # botocore adds http://
    # used as written (review of lot 188: refused as "a scheme botocore does not read")
    {'HTTPS_PROXY': 'http://proxy:3128//'}, {'HTTPS_PROXY': '//proxy:3128'}, {'HTTPS_PROXY': '//proxy:3128//x'},
    {'HTTPS_PROXY': 'http://u:p@proxy:3128//'}, {'HTTPS_PROXY': 'https://proxy:3128/a://b'},
    {'HTTPS_PROXY': '//proxy:3128/a://b'},
    {'HTTPS_PROXY': BAD, 'https_proxy': 'http://127.0.0.1:3128'},   # never read: urllib reads the lower case one
    {'HTTP_PROXY': BAD, 'http_proxy': 'http://127.0.0.1:3128'},
    {'HTTPS_PROXY': '', 'HTTP_PROXY': ''},
    {'ALL_PROXY': BAD, 'FTP_PROXY': BAD, 'NO_PROXY': BAD},       # botocore reads http / https only
], ids=str)
def test_usable_or_unread_proxies_pass(tmp_path, monkeypatch, proxies, env):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(**env)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == []


def _no_secret(*texts):
    for text in texts:
        for secret in SECRETS:
            assert secret not in text, (secret, text[-3000:])


def _written(tmp_path):
    return [p for p in tmp_path.rglob('*') if p.is_file() and p.suffix in ('.json', '.csv', '.sha256', '.html')]


@posix
def test_audit_e2e_refused_without_the_secret(kosty, fake_aws, tmp_path):
    """The auditor's proxy_e2e.py: STS on 127.0.0.1 (NO_PROXY), every other service through
    HTTP_PROXY (localhost). Observed: exit 0, 7 checks failed, the JSON report's errors[]
    quoting 'alice:S3'. Refused before the scan now (exit 1), nothing shown of the user info."""
    endpoint = fake_aws['ok'].replace('127.0.0.1', 'localhost')
    result = kosty(['ebs', 'audit', '--output', 'json'], endpoint=endpoint, HTTP_PROXY=LEAK, NO_PROXY='127.0.0.1')
    assert result.returncode == 1, result.stderr[-2000:]
    assert MASKED_PROBLEM.format(name='HTTP_PROXY') in result.stderr
    _no_secret(result.stdout, result.stderr, *(p.read_text(errors='replace') for p in _written(tmp_path)))


@pytest.fixture
def slipped_proxy(fake_aws, tmp_path, monkeypatch, proxies):
    """A scan whose proxy is not refused at startup (the startup check patched away): every
    service but STS goes through a proxy URL urllib3 cannot parse."""
    import kosty.providers.aws.boto_session as boto_session
    monkeypatch.setattr(boto_session, 'proxy_settings_problems', lambda session, regions=None: [])
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    monkeypatch.setenv('AWS_ENDPOINT_URL_STS', fake_aws['sts'])
    monkeypatch.setenv('AWS_ENDPOINT_URL', fake_aws['ok'].replace('127.0.0.1', 'localhost'))
    proxies(HTTP_PROXY=LEAK, NO_PROXY='127.0.0.1')


@pytest.mark.parametrize('args', [['ebs', 'audit', '--debug', '--output', 'json'], ['ebs', 'audit', '--output', 'json'],
                                  ['ec2', 'check-ssh-open', '--output', 'all']], ids=' '.join)
def test_slipped_proxy_failure_not_a_success_and_masked(slipped_proxy, tmp_path, args):
    """Defence in depth: the errors recorded (JSON errors[], --debug lines) never show the user
    info, and a scan every check of which failed with HTTPClientError exits 5 (AWS could not be
    reached), not 0."""
    import json
    from click.testing import CliRunner
    from kosty.cli import cli
    outcome = CliRunner().invoke(cli, [*args, '--regions', 'us-east-1'])
    assert outcome.exit_code == 5, outcome.output[-3000:]
    _no_secret(outcome.output, *(p.read_text(errors='replace') for p in _written(tmp_path)))
    reports = [p for p in _written(tmp_path) if p.suffix == '.json']
    assert reports
    errors = json.loads(reports[0].read_text())['errors']
    assert errors and all('HTTPClientError' in e and 'check failed: AWS answered no check' in e for e in errors), errors
    if '--debug' in args:
        assert 'HTTPClientError' in outcome.output


@pytest.mark.parametrize('text, shown', [
    ('Failed to parse: http://bob:hunter2@host:99999', 'Failed to parse: http://***@host:99999'),
    ('Failed to parse: https://bob@host:x', 'Failed to parse: https://***@host:x'),
    ("Failed to parse: 'HTTP://bob:p@ss@w0rd@host:1'", "Failed to parse: 'HTTP://***@host:1'"),
    ('proxy "socks5h://u:p@[::1]:1080" refused', 'proxy "socks5h://***@[::1]:1080" refused'),
    # neighbours: no user info, an address in plain text
    ('Could not connect to the endpoint URL: "https://ec2.us-east-1.amazonaws.com/"',
     'Could not connect to the endpoint URL: "https://ec2.us-east-1.amazonaws.com/"'),
    ('owner admin@example.com denied', 'owner admin@example.com denied'),
    ('{"url":"https://ec2.amazonaws.com/","owner":"admin@example.com"}',
     '{"url":"https://ec2.amazonaws.com/","owner":"admin@example.com"}'),   # a quote ends the URL
    ('a:b@c', 'a:b@c'),
])
def test_user_info_masked_in_recorded_errors(proxies, text, shown):
    from kosty.providers.aws.error_utils import describe_error
    assert describe_error(ValueError(text)) == f'ValueError: {shown}'


def test_proxy_user_info_masked_where_urllib3_quotes_a_piece(proxies):
    """urllib3 quotes the authority it read, not the URL: the user info of the proxy variables
    in use is masked wherever it appears, whole or cut at a '/', '?' or '#'."""
    from botocore.exceptions import HTTPClientError
    from kosty.providers.aws.error_utils import describe_error
    proxies(https_proxy=LEAK, HTTP_PROXY='http://carol:x%2Fy@127.0.0.1:9', FTP_PROXY='http://dave:zz@h')
    exc = HTTPClientError(error=ValueError("Failed to parse: 'alice:S3' is not a valid host or port"))
    text = describe_error(exc)
    assert text == ("HTTPClientError: An HTTP Client raised an unhandled exception: Failed to parse: '***' is not"
                    " a valid host or port")
    assert describe_error(ValueError('user alice:S3/cr3t, carol:x%2Fy, carol:x/y')) == 'ValueError: user ***, ***, ***'
    assert describe_error(ValueError('dave:zz')) == 'ValueError: dave:zz'   # FTP_PROXY: not read by botocore
    # what follows a '/' of the password is no piece (urllib3 never quotes it alone; review of lot 188)
    assert describe_error(ValueError('x cr3t y')) == 'ValueError: x cr3t y'
    proxies(https_proxy='http://a:b@h')   # short pieces stay (3 characters or fewer: no meaning alone)
    assert describe_error(ValueError('a:b')) == 'ValueError: a:b'
    proxies(https_proxy='http://proxyhost:3128')   # no user info: nothing of it masked
    assert describe_error(ValueError('proxyhost:3128 refused')) == 'ValueError: proxyhost:3128 refused'


SECRET_URL = 'Failed to parse: http://bob:hunter2@host:99999'


def test_organization_failure_lines_masked(clean_registry, capsys):
    """The organization validation, account listing and account-not-scanned lines printed str(e)."""
    import asyncio
    from unittest.mock import AsyncMock, MagicMock
    from kosty.core.engine_scanner import EngineScanner
    with patch.object(EngineScanner, '_load_plugins'):
        scanner = EngineScanner(True, ['us-east-1'], 2, session=MagicMock())
    with patch.object(EngineScanner, '_org_session', AsyncMock(side_effect=ValueError(SECRET_URL))):
        assert asyncio.run(scanner._validate_organization_access()) is False
        assert asyncio.run(scanner._list_org_accounts(MagicMock())) == []
    assert 'hunter2' not in scanner._org_failure
    with patch.object(EngineScanner, '_validate_organization_access', AsyncMock(return_value=True)), \
            patch.object(EngineScanner, '_list_org_accounts', AsyncMock(return_value=['222222222222'])), \
            patch.object(EngineScanner, '_assume_role', AsyncMock(side_effect=ValueError(SECRET_URL))):
        asyncio.run(scanner.run_comprehensive_scan())
    err = capsys.readouterr().err
    assert 'hunter2' not in err and 'hunter2' not in str(scanner.errors)
    assert 'http://***@host:99999' in err and '222222222222: account not scanned' in str(scanner.errors)


def test_profile_failure_masked(tmp_path, monkeypatch, proxies, fake_aws):
    """`audit --profiles`: a failed profile's line and its summary entry printed / saved str(e)."""
    from click.testing import CliRunner
    from kosty.cli import cli
    _aws_profile(tmp_path, monkeypatch)
    monkeypatch.setenv('AWS_ENDPOINT_URL_STS', fake_aws['sts'])
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a:\n    aws_profile: p\n', encoding='utf-8')
    with patch('kosty.core.multi_profile_runner.EngineScanner', side_effect=ValueError(SECRET_URL)):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output', 'json'])
    assert outcome.exit_code == 1, outcome.output
    assert '[a] ✗ Failed: Failed to parse: http://***@host:99999' in outcome.output
    texts = [outcome.output] + [p.read_text(errors='replace') for p in tmp_path.rglob('*.json')]
    assert any('kosty_summary_' in p.name for p in tmp_path.rglob('*.json'))
    assert not [t for t in texts if 'hunter2' in t]


def test_credentials_messages_masked():
    from kosty.core.config import _summarize_auth_error
    from kosty.providers.aws.session_utils import describe_credentials_error
    assert _summarize_auth_error(ValueError(SECRET_URL)) == 'ValueError: Failed to parse: http://***@host:99999'
    assert 'hunter2' not in describe_credentials_error(ValueError(SECRET_URL))[1]
    assert 'http://***@host:99999' in describe_credentials_error(ValueError(SECRET_URL))[1]


def test_debug_line_of_a_failed_check_masked(capsys):
    """engine: the --debug line of a check that failed outright printed `{type}: {e}` itself."""
    from kosty.core.engine import ScanEngine
    from tests.test_regress_lot127_core import _entry

    def bad(session, region, **kwargs):
        raise ValueError('Failed to parse: http://bob:hunter2@host:99999')
    with patch('kosty.providers.aws.boto_session.wrap_session', lambda session, config_manager=None: session):
        _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', bad), 'us-east-1')],
                                                                 object(), debug=True)
    err = capsys.readouterr().err
    assert 'hunter2' not in err and 'hunter2' not in str(errors)
    assert 'ERROR ValueError: Failed to parse: http://***@host:99999 t=' in err


@pytest.mark.parametrize('error, code', [
    # a check that failed on it: AWS could not answer (5), as EndpointConnectionError
    ('aws-ebs-001 [us-east-1]: HTTPClientError: An HTTP Client raised an unhandled exception: x', 5),
    ('123456789012: account not scanned: HTTPClientError: An HTTP Client raised an unhandled exception: x', 5),
    # contained while AWS answered other calls of the scan: a warning (0)
    ('aws-ebs-001 [us-east-1]: HTTPClientError: An HTTP Client raised an unhandled exception: x'
     ' (check continued; results may be incomplete)', 0),
])
def test_http_client_error_is_unreachable(error, code):
    """Observed: 1 for a failed check, and contained in a scan AWS answered nothing of: 0."""
    from kosty.core.engine import _as_unreachable_scan
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([error]) == code
    assert exit_code_for_errors(_as_unreachable_scan([error])) == 5


def test_startup_sts_http_client_error_is_unavailable():
    from botocore.exceptions import HTTPClientError
    from kosty.providers.aws.error_utils import is_unavailable_error
    assert is_unavailable_error(HTTPClientError(error=ValueError('x')))


# --------------------------------------------------------------------------------------------------
# 8. exit_codes: a botocore credentials text raised by other code
# --------------------------------------------------------------------------------------------------
STALE = 'Credentials were refreshed, but the refreshed credentials are still expired.'


def _raise_here(exc):
    raise exc


@pytest.mark.parametrize('exc', [RuntimeError(STALE), ValueError('Auth token value is not a legal header value')],
                         ids=['RuntimeError', 'ValueError'])
def test_credentials_text_raised_elsewhere_contained_and_not_exit_3(exc):
    """Observed (5a33305): handle_check_error contained it (not raised by botocore.credentials),
    but its record read as credentials: exit 3. Both decide by its origin now."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import handle_check_error
    with collect_contained_errors('aws-test-001', 'us-east-1') as collector:
        try:
            _raise_here(exc)
        except Exception as caught:   # noqa: BLE001
            handle_check_error(caught)
    assert len(collector.messages) == 1
    assert exit_code_for_errors(collector.messages) == 0


def test_botocore_credentials_text_still_exit_3():
    """Neighbour: raised from botocore.credentials (a stale refresh), the check stops: exit 3."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error
    namespace = {'__name__': 'botocore.credentials'}
    exec('def refresh():\n    raise RuntimeError(%r)\n' % STALE, namespace)
    try:
        namespace['refresh']()
    except RuntimeError as exc:
        record = f'aws-test-001 [us-east-1]: {describe_error(exc)}'
    assert record == f'aws-test-001 [us-east-1]: RuntimeError: {STALE}'
    assert exit_code_for_errors([record]) == 3
    # an error built by a caller (no traceback): its type and text decide, as for its record
    assert exit_code_for_errors([f'aws-test-001 [us-east-1]: {describe_error(RuntimeError(STALE))}']) == 3


# --------------------------------------------------------------------------------------------------
# 1. iam-009: code snippets of Inspector findings; uncertain answers back to LOW
# --------------------------------------------------------------------------------------------------
def _iam_009(action, resource='*'):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    return _wildcard_finding({'Version': '2012-10-17', 'Statement': [{'Effect': 'Allow', 'Action': action,
                                                                      'Resource': resource}]})


@pytest.mark.parametrize('action', ['inspector2:BatchGetCodeSnippet', 'inspector2:batchgetcodesnippet',
                                    'inspector2:BatchGet*', 'inspector2:*Snippet'])
def test_inspector_code_snippets_are_high(action):
    """Observed (5a33305, audit 50): LOW "read-only". The Lambda code scanning snippets "can show
    hardcoded credentials and other sensitive materials" (Amazon Inspector User Guide)."""
    assert _iam_009(action) == ('high', 'allows sensitive reads on Resource:*')


@pytest.mark.parametrize('action', ['iot:GetPackageVersion', 'codeguru-security:GetFindings',
                                    'codeguru-security:BatchGetFindings', 'codeguru-security:Get*',
                                    'continuum:GetCodeFinding', 'continuum:Get*', 'inspector2:Get*',
                                    'inspector2:ListFindings', 'agent-registry:BatchGet*'])
def test_uncertain_reads_are_low(action):
    """iot:GetPackageVersion was HIGH (lot 184) on no AWS source; CodeGuru Security (discontinued
    on 2025-11-20) and AWS Continuum document no secret in their findings' code (known limits).
    agent-registry has no BatchGet action (BatchGetDiscoverableRegistryRecord is authorized by
    agent-registry:GetDiscoverableRegistryRecord: AgentCore Developer Guide)."""
    assert _iam_009(action)[0] == 'low'


@pytest.mark.parametrize('action', ['iot:Get*', 'iot:GetThingShadow', 'agent-registry:GetDiscoverableRegistryRecord',
                                    'agent-registry:Get*'])
def test_neighbours_still_high(action):
    assert _iam_009(action)[0] == 'high'


def test_known_limits_documented():
    services = pathlib.Path(os.path.join(ROOT, 'docs', 'SERVICES.md')).read_text(encoding='utf-8')
    text = ' '.join(services.split())
    for name in ('`inspector2:BatchGetCodeSnippet`', '`iot:GetPackageVersion`', '`codeguru-security:GetFindings`',
                 '`continuum:GetCodeFinding`', '`agent-registry:GetDiscoverableRegistryRecord`'):
        assert name in text, name


# --------------------------------------------------------------------------------------------------
# 3. acm-001: ACME-origin and Amazon N2 certificates
# --------------------------------------------------------------------------------------------------
def _cert(name, days, **extra):
    now = datetime.datetime.now(datetime.timezone.utc)
    return {'CertificateArn': f'arn:aws:acm:us-east-1:123456789012:certificate/{name}', 'DomainName': f'{name}.example.com',
            'Status': 'ISSUED', 'NotAfter': now + datetime.timedelta(days=days), **extra}


def _acm_new_filters():
    import botocore.session
    model = botocore.session.get_session().get_service_model('acm')
    return 'CertificateKeyPairOrigins' in model.operation_model('ListCertificates').input_shape.members


def stub_acm_listings(acm, certificates):
    """Queue acm-001's ListCertificates answers: *certificates* for the first listing, none
    for the N2 one (when the botocore model has the filters: lot 188)."""
    from kosty.providers.aws.services.acm.check_expiring_certificates import ALL_KEY_TYPES
    base = {'CertificateStatuses': ['ISSUED', 'EXPIRED'], 'Includes': {'keyTypes': ALL_KEY_TYPES}}
    if not _acm_new_filters():
        acm.add_response('list_certificates', {'CertificateSummaryList': certificates}, base)
        return
    origins = {**base, 'CertificateKeyPairOrigins': ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED']}
    acm.add_response('list_certificates', {'CertificateSummaryList': certificates}, origins)
    acm.add_response('list_certificates', {'CertificateSummaryList': []},
                     {**origins, 'RootHierarchyTypes': ['N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED']})


def stub_no_managed_logging(waf, arn):
    """Queue waf-004's answers for the managed log scopes: no configuration (lot 188)."""
    for scope in ('SECURITY_LAKE', 'CLOUDWATCH_TELEMETRY_RULE_MANAGED'):
        waf.add_client_error('get_logging_configuration', 'WAFNonexistentItemException',
                             expected_params={'ResourceArn': arn, 'LogScope': scope})


def stub_no_cloudfront_users(waf, cloudfront, arn):
    """Queue waf-001's answers after AMPLIFY for a CLOUDFRONT-scope ACL: no Amplify Gen 3 app, no
    distribution tenant (lot 188)."""
    waf.add_response('list_resources_for_web_acl', {'ResourceArns': []}, {'WebACLArn': arn, 'ResourceType': 'AMPLIFY_GEN_3'})
    cloudfront.add_response('list_distribution_tenants_by_customization', {'DistributionTenantList': []}, {'WebACLArn': arn})


def test_acm_lists_acme_and_n2_certificates():
    """Observed (5a33305): one ListCertificates call without CertificateKeyPairOrigins /
    RootHierarchyTypes: ACME-origin and N2 certificates were never listed (ACM API Reference,
    ListCertificates). Sent when the client's model has them (not botocore 1.43.1's)."""
    from kosty.providers.aws.services.acm.check_expiring_certificates import ALL_KEY_TYPES, check_expiring_certificates
    aws = StubbedAWS()
    acm = aws.stub('acm')
    base = {'CertificateStatuses': ['ISSUED', 'EXPIRED'], 'Includes': {'keyTypes': ALL_KEY_TYPES}}
    if _acm_new_filters():
        acm.add_response('list_certificates', {'CertificateSummaryList': [
            _cert('acme', 3, CertificateKeyPairOrigin='ACME'), _cert('plain', 20)]},
            {**base, 'CertificateKeyPairOrigins': ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED']})
        acm.add_response('list_certificates', {'CertificateSummaryList': [
            _cert('n2', 10, RootHierarchyType='N2_AMAZON_MANAGED'), _cert('plain', 20)]},
            {**base, 'CertificateKeyPairOrigins': ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED'],
             'RootHierarchyTypes': ['N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED']})
        expected = ['acme.example.com', 'plain.example.com', 'n2.example.com']
    else:
        acm.add_response('list_certificates', {'CertificateSummaryList': [_cert('plain', 20)]}, base)
        expected = ['plain.example.com']
    with aws, collect_contained_errors('aws-acm-001', 'us-east-1') as contained:
        findings = check_expiring_certificates(session=aws.session, region='us-east-1')
    assert [f.resource_id for f in findings] == expected   # the copy listed twice reported once
    assert contained.messages == []


@pytest.mark.parametrize('code, recorded', [('ThrottlingException', True), ('ValidationException', False),
                                            ('InvalidArgsException', False)])
def test_acm_n2_listing_error_keeps_the_others(code, recorded):
    """A pass AWS refuses is recorded and the certificates of the other pass are still reported; an
    N2 filter this ACM does not take (ValidationException / InvalidArgsException) means no N2
    certificate there, not an error (review of lot 188)."""
    from kosty.providers.aws.services.acm.check_expiring_certificates import ALL_KEY_TYPES, check_expiring_certificates
    if not _acm_new_filters():
        pytest.skip('botocore without the ACM origin / root filters')
    aws = StubbedAWS()
    acm = aws.stub('acm')
    base = {'CertificateStatuses': ['ISSUED', 'EXPIRED'], 'Includes': {'keyTypes': ALL_KEY_TYPES},
            'CertificateKeyPairOrigins': ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED']}
    acm.add_response('list_certificates', {'CertificateSummaryList': [_cert('plain', 2)]}, base)
    acm.add_client_error('list_certificates', code, expected_params={
        **base, 'RootHierarchyTypes': ['N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED']})
    with aws, collect_contained_errors('aws-acm-001', 'us-east-1') as contained:
        findings = check_expiring_certificates(session=aws.session, region='us-east-1')
    assert [f.resource_id for f in findings] == ['plain.example.com']
    assert [code in m for m in contained.messages] == ([True] if recorded else [])


@pytest.mark.parametrize('code', ['ValidationException', 'InvalidArgsException'])
def test_acm_origin_filter_refused_falls_back_to_the_plain_listing(code):
    """Review of lot 188: an ACM that does not take CertificateKeyPairOrigins answered the first
    listing with an error: no certificate of the region was reported. The 3.13.0 listing instead."""
    from kosty.providers.aws.services.acm.check_expiring_certificates import ALL_KEY_TYPES, check_expiring_certificates
    if not _acm_new_filters():
        pytest.skip('botocore without the ACM origin / root filters')
    aws = StubbedAWS()
    acm = aws.stub('acm')
    plain = {'CertificateStatuses': ['ISSUED', 'EXPIRED'], 'Includes': {'keyTypes': ALL_KEY_TYPES}}
    acm.add_client_error('list_certificates', code, expected_params={
        **plain, 'CertificateKeyPairOrigins': ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED']})
    acm.add_response('list_certificates', {'CertificateSummaryList': [_cert('plain', 2)]}, plain)
    with aws, collect_contained_errors('aws-acm-001', 'us-east-1') as contained:
        findings = check_expiring_certificates(session=aws.session, region='us-east-1')
    assert [f.resource_id for f in findings] == ['plain.example.com'] and contained.messages == []


def test_acm_first_listing_error_keeps_the_n2_one():
    from kosty.providers.aws.services.acm.check_expiring_certificates import ALL_KEY_TYPES, check_expiring_certificates
    if not _acm_new_filters():
        pytest.skip('botocore without the ACM origin / root filters')
    aws = StubbedAWS()
    acm = aws.stub('acm')
    base = {'CertificateStatuses': ['ISSUED', 'EXPIRED'], 'Includes': {'keyTypes': ALL_KEY_TYPES},
            'CertificateKeyPairOrigins': ['AWS_MANAGED', 'ACME', 'CUSTOMER_PROVIDED']}
    acm.add_client_error('list_certificates', 'ThrottlingException', expected_params=base)
    acm.add_response('list_certificates', {'CertificateSummaryList': [_cert('n2', 2)]},
                     {**base, 'RootHierarchyTypes': ['N2_AMAZON_MANAGED', 'N2_SFG2_AMAZON_MANAGED']})
    with aws, collect_contained_errors('aws-acm-001', 'us-east-1') as contained:
        findings = check_expiring_certificates(session=aws.session, region='us-east-1')
    assert [f.resource_id for f in findings] == ['n2.example.com'] and len(contained.messages) == 1


def test_acm_old_model_one_listing():
    from kosty.providers.aws.services.acm.check_expiring_certificates import _listings

    class Shape:
        members = {'CertificateStatuses': 1, 'Includes': 1}

    class Client:
        class meta:
            class service_model:
                @staticmethod
                def operation_model(name):
                    assert name == 'ListCertificates'
                    return type('Op', (), {'input_shape': Shape})
    assert _listings(Client()) == [{}]
    assert _listings(object()) == [{}]   # not a botocore client


# --------------------------------------------------------------------------------------------------
# 4. ebs-004: a volume attached to an AWS-managed resource
# --------------------------------------------------------------------------------------------------
def test_ebs004_aws_managed_attachment_reported_and_loop_goes_on():
    """Observed (5a33305): KeyError 'InstanceId' contained, no volume of the region reported."""
    from kosty.providers.aws.services.ebs.check_unencrypted_in_use import check_unencrypted_in_use
    aws = StubbedAWS()
    aws.stub('ec2').add_response('describe_volumes', {'Volumes': [
        {'VolumeId': 'vol-ecs', 'Encrypted': False, 'State': 'in-use',
         'Attachments': [{'VolumeId': 'vol-ecs', 'State': 'attached',
                          'AssociatedResource': 'arn:aws:ecs:us-east-1:123456789012:task/c/abc',
                          'InstanceOwningService': 'ecs.amazonaws.com'}]},
        {'VolumeId': 'vol-svc', 'Encrypted': False, 'State': 'in-use',
         'Attachments': [{'VolumeId': 'vol-svc', 'State': 'attached', 'InstanceOwningService': 'ecs.amazonaws.com'}]},
        {'VolumeId': 'vol-ec2', 'Encrypted': False, 'State': 'in-use',
         'Attachments': [{'VolumeId': 'vol-ec2', 'InstanceId': 'i-0123456789abcdef0', 'State': 'attached'}]},
        {'VolumeId': 'vol-multi', 'Encrypted': False, 'State': 'in-use',
         'Attachments': [{'VolumeId': 'vol-multi', 'InstanceId': 'i-1', 'State': 'attached'},
                         {'VolumeId': 'vol-multi', 'InstanceId': 'i-2', 'State': 'attached'}]},
        {'VolumeId': 'vol-none', 'Encrypted': False, 'State': 'in-use', 'Attachments': []},
        {'VolumeId': 'vol-bare', 'Encrypted': False, 'State': 'in-use', 'Attachments': [{'State': 'attached'}]},
    ]}, {'Filters': [{'Name': 'status', 'Values': ['in-use']}, {'Name': 'encrypted', 'Values': ['false']}]})
    with aws, collect_contained_errors('aws-ebs-004', 'us-east-1') as contained:
        findings = check_unencrypted_in_use(session=aws.session, region='us-east-1')
    assert [(f.resource_id, f.issue) for f in findings] == [
        ('vol-ecs', 'Unencrypted volume attached to an AWS-managed resource'
                    ' (arn:aws:ecs:us-east-1:123456789012:task/c/abc)'),
        ('vol-svc', 'Unencrypted volume attached to an AWS-managed resource (ecs.amazonaws.com)'),
        ('vol-ec2', 'Unencrypted volume attached to i-0123456789abcdef0'),
        ('vol-multi', 'Unencrypted volume attached to i-1, i-2'),
        ('vol-none', 'Unencrypted volume attached to N/A'),
        ('vol-bare', 'Unencrypted volume attached to an AWS-managed resource'),
    ]
    assert contained.messages == []


# --------------------------------------------------------------------------------------------------
# 5. waf-001: Amplify Gen 3 apps and CloudFront distribution tenants
# --------------------------------------------------------------------------------------------------
def _waf001_cloudfront(gen3=(), tenants=None, tenant_error=None, gen3_error=None, amplify_error=None,
                       distributions_error=None):
    from tests.test_regress_s3_waf_acm_ssm import _acl
    from kosty.providers.aws.services.waf.check_unassociated_acls import check_unassociated_acls
    aws = StubbedAWS()
    waf = aws.stub('wafv2')
    arn = _acl('cf', 'global')['ARN']
    waf.add_response('list_web_acls', {'WebACLs': []}, {'Scope': 'REGIONAL'})
    waf.add_response('list_web_acls', {'WebACLs': [_acl('cf', 'global')]}, {'Scope': 'CLOUDFRONT'})
    cloudfront = aws.stub('cloudfront')
    if distributions_error:
        cloudfront.add_client_error('list_distributions', distributions_error)
    else:
        cloudfront.add_response('list_distributions', {'DistributionList': {
            'Marker': '', 'MaxItems': 100, 'IsTruncated': False, 'Quantity': 0}})
    if amplify_error:
        waf.add_client_error('list_resources_for_web_acl', amplify_error,
                             expected_params={'WebACLArn': arn, 'ResourceType': 'AMPLIFY'})
    else:
        waf.add_response('list_resources_for_web_acl', {'ResourceArns': []}, {'WebACLArn': arn, 'ResourceType': 'AMPLIFY'})
    if gen3_error:
        waf.add_client_error('list_resources_for_web_acl', gen3_error,
                             expected_params={'WebACLArn': arn, 'ResourceType': 'AMPLIFY_GEN_3'})
    else:
        waf.add_response('list_resources_for_web_acl', {'ResourceArns': list(gen3)},
                         {'WebACLArn': arn, 'ResourceType': 'AMPLIFY_GEN_3'})
    if not gen3:
        if tenant_error:
            cloudfront.add_client_error('list_distribution_tenants_by_customization', tenant_error,
                                        expected_params={'WebACLArn': arn})
        else:
            cloudfront.add_response('list_distribution_tenants_by_customization',
                                    {'DistributionTenantList': list(tenants or [])}, {'WebACLArn': arn})
    with aws, collect_contained_errors('aws-waf-001', 'us-east-1') as contained:
        findings = check_unassociated_acls(session=aws.session, region='us-east-1', primary_region='us-east-1')
    return [f.resource_id for f in findings], contained.messages


def _tenant(arn):
    return {'Id': 'dt_1', 'DistributionId': 'E1', 'Name': 'shop', 'Arn': 'arn:aws:cloudfront::123456789012:distribution-tenant/dt_1',
            'Domains': [{'Domain': 'shop.example.com', 'Status': 'active'}], 'ConnectionGroupId': 'cg_1',
            'Customizations': {'WebAcl': {'Action': 'override', 'Arn': arn}},
            'CreatedTime': datetime.datetime(2026, 1, 1), 'LastModifiedTime': datetime.datetime(2026, 1, 1),
            'ETag': 'E', 'Enabled': True, 'Status': 'Deployed'}


def test_waf001_amplify_gen3_app_is_an_association():
    """Observed (5a33305, audit 50 fork C): HIGH "Web ACL not associated" (AMPLIFY_GEN_3 never asked)."""
    assert _waf001_cloudfront(gen3=['arn:aws:amplifygen3:us-east-1:123456789012:app/shop']) == ([], [])


def test_waf001_distribution_tenant_is_an_association():
    """Observed: HIGH (DistributionTenant.Customizations.WebAcl never read)."""
    from tests.test_regress_s3_waf_acm_ssm import _acl
    assert _waf001_cloudfront(tenants=[_tenant(_acl('cf', 'global')['ARN'])]) == ([], [])


def test_waf001_disabled_tenant_is_no_association():
    """Review of lot 188: a tenant whose WebAcl customization is "disable" runs without the ACL."""
    from tests.test_regress_s3_waf_acm_ssm import _acl
    disabled = _tenant(_acl('cf', 'global')['ARN'])
    disabled['Customizations'] = {'WebAcl': {'Action': 'disable'}}
    assert _waf001_cloudfront(tenants=[disabled]) == (['cf'], [])
    assert _waf001_cloudfront(tenants=[disabled, _tenant(_acl('cf', 'global')['ARN'])]) == ([], [])
    no_customization = dict(disabled, Customizations={})   # listed by the filter: trusted
    assert _waf001_cloudfront(tenants=[no_customization]) == ([], [])


def test_waf001_cloudfront_acl_used_by_nothing_still_reported():
    assert _waf001_cloudfront() == (['cf'], [])
    # a type the API does not offer here: nothing attached through it
    assert _waf001_cloudfront(gen3_error='WAFInvalidParameterException') == (['cf'], [])


@pytest.mark.parametrize('error', ['AccessDenied', 'InvalidArgument', 'InternalError'])
def test_waf001_tenant_listing_error_is_unknown(error):
    """No tenant listing (no cloudfront:ListDistributionTenantsByCustomization ...): unknown, the
    error recorded, no HIGH on a guess."""
    reported, messages = _waf001_cloudfront(tenant_error=error)
    assert reported == [] and len(messages) == 1 and error in messages[0]


def test_waf001_gen3_error_is_unknown():
    reported, messages = _waf001_cloudfront(gen3_error='AccessDeniedException')
    assert reported == [] and len(messages) == 1


@pytest.mark.parametrize('kwargs', [
    {'amplify_error': 'AccessDeniedException'}, {'distributions_error': 'AccessDenied'},
    # then a type the API does not offer (nothing attached through it): still unknown
    {'amplify_error': 'AccessDeniedException', 'gen3_error': 'WAFInvalidParameterException'},
    {'distributions_error': 'AccessDenied', 'gen3_error': 'WAFInvalidParameterException'}],
    ids=['amplify', 'distributions', 'amplify then not offered', 'distributions then not offered'])
def test_waf001_earlier_unknown_is_kept(kwargs):
    """An earlier unknown (Amplify Gen 1 refused, the distributions unreadable) is not forgotten
    when the later lookups find nothing."""
    reported, messages = _waf001_cloudfront(**kwargs)
    assert reported == [] and len(messages) == 1


# --------------------------------------------------------------------------------------------------
# 6. waf-004: logging managed by Security Lake or a CloudWatch telemetry rule
# --------------------------------------------------------------------------------------------------
def _waf004(answers):
    """answers: {LogScope or None: 'found' | 'none' | <error code>} in the order kosty asks."""
    from tests.test_regress_s3_waf_acm_ssm import _acl
    from kosty.providers.aws.services.waf.check_no_logging import check_no_logging
    aws = StubbedAWS(region='eu-west-1')
    waf = aws.stub('wafv2')
    arn = _acl('a')['ARN']
    waf.add_response('list_web_acls', {'WebACLs': [_acl('a')]}, {'Scope': 'REGIONAL'})
    for scope, answer in answers:
        params = {'ResourceArn': arn, **({'LogScope': scope} if scope else {})}
        if answer == 'found':
            waf.add_response('get_logging_configuration', {'LoggingConfiguration': {
                'ResourceArn': arn, 'LogDestinationConfigs': ['arn:aws:s3:::aws-waf-logs-x'],
                **({'LogScope': scope} if scope else {})}}, params)
        else:
            waf.add_client_error('get_logging_configuration', 'WAFNonexistentItemException' if answer == 'none' else answer,
                                 expected_params=params)
    with aws, collect_contained_errors('aws-waf-004', 'eu-west-1') as contained:
        findings = check_no_logging(session=aws.session, region='eu-west-1', primary_region='us-east-1')
    return [f.resource_id for f in findings], contained.messages


@pytest.mark.parametrize('answers', [
    [(None, 'none'), ('SECURITY_LAKE', 'found')],
    [(None, 'none'), ('SECURITY_LAKE', 'none'), ('CLOUDWATCH_TELEMETRY_RULE_MANAGED', 'found')],
    [(None, 'found')],
], ids=['security lake', 'telemetry rule', 'customer'])
def test_waf004_managed_logging_is_logging(answers):
    """Observed (5a33305, audit 50 fork C): HIGH "WAF logging not enabled" (LogScope defaults to
    CUSTOMER: the other configurations are only returned when asked for)."""
    assert _waf004(answers) == ([], [])


def test_waf004_no_logging_at_all_still_reported():
    assert _waf004([(None, 'none'), ('SECURITY_LAKE', 'none'), ('CLOUDWATCH_TELEMETRY_RULE_MANAGED', 'none')]) == (['a'], [])


def test_waf004_scope_not_offered_is_no_configuration():
    """Review of lot 188: WAFInvalidParameterException on a managed LogScope (not offered here) means
    no such configuration, not an unknown answer."""
    assert _waf004([(None, 'none'), ('SECURITY_LAKE', 'WAFInvalidParameterException'),
                    ('CLOUDWATCH_TELEMETRY_RULE_MANAGED', 'none')]) == (['a'], [])
    assert _waf004([(None, 'none'), ('SECURITY_LAKE', 'WAFInvalidParameterException'),
                    ('CLOUDWATCH_TELEMETRY_RULE_MANAGED', 'found')]) == ([], [])
    reported, messages = _waf004([(None, 'WAFInvalidParameterException')])   # the customer's own: unknown
    assert reported == [] and len(messages) == 1


@pytest.mark.parametrize('failing', ['SECURITY_LAKE', 'CLOUDWATCH_TELEMETRY_RULE_MANAGED'])
def test_waf004_scope_error_is_unknown(failing):
    answers = [(None, 'none')]
    for scope in ('SECURITY_LAKE', 'CLOUDWATCH_TELEMETRY_RULE_MANAGED'):
        answers.append((scope, 'WAFInternalErrorException' if scope == failing else 'none'))
        if scope == failing:
            break
    reported, messages = _waf004(answers)
    assert reported == [] and len(messages) == 1


# --------------------------------------------------------------------------------------------------
# 7. apigateway-009: methods without request validation
# --------------------------------------------------------------------------------------------------
def _apigw009(validators, methods_by_path):
    from kosty.providers.aws.services.apigateway.check_missing_request_validation import check_missing_request_validation
    aws = StubbedAWS()
    apigw = aws.stub('apigateway')
    apigw.add_response('get_rest_apis', {'items': [{'id': 'a1', 'name': 'orders'}]})
    apigw.add_response('get_request_validators', {'items': validators}, {'restApiId': 'a1'})
    apigw.add_response('get_resources', {'items': [
        {'id': f'r{i}', 'path': path, **({'resourceMethods': methods} if methods is not None else {})}
        for i, (path, methods) in enumerate(methods_by_path)]},
        {'restApiId': 'a1', 'embed': ['methods']})
    with aws, collect_contained_errors('aws-apigateway-009', 'us-east-1') as contained:
        findings = check_missing_request_validation(session=aws.session, region='us-east-1')
    assert contained.messages == []
    return [(f.resource_id, f.issue) for f in findings]


BODY = {'id': 'v1', 'name': 'body', 'validateRequestBody': True, 'validateRequestParameters': False}
NOTHING = {'id': 'v0', 'name': 'nothing', 'validateRequestBody': False, 'validateRequestParameters': False}


MODEL = {'requestModels': {'application/json': 'Order'}}
QUERY = {'requestParameters': {'method.request.querystring.id': True}}


def test_apigw009_validator_no_method_uses():
    """Observed (5a33305, audit 50 fork A): an API with a validator object was clean, whatever its
    methods used."""
    assert _apigw009([BODY], [('/orders', {'POST': {'httpMethod': 'POST', 'authorizationType': 'NONE', **MODEL}})]) == [
        ('orders', 'No request validation on 1 method(s): POST /orders')]


def test_apigw009_methods_validated_or_not():
    methods = [('/orders', {'POST': {'requestValidatorId': 'v1', **MODEL}, 'OPTIONS': {**QUERY},
                            'GET': {'requestValidatorId': 'v0', **QUERY}}),
               ('/orders/{id}', {'PUT': {**MODEL}, 'DELETE': {'requestValidatorId': 'gone', **QUERY}}),
               ('/', None)]
    assert _apigw009([BODY, NOTHING], methods) == [
        ('orders', 'No request validation on 3 method(s): GET /orders, PUT /orders/{id}, DELETE /orders/{id}')]


PARAMS = {'id': 'v2', 'name': 'params', 'validateRequestBody': False, 'validateRequestParameters': True}


def test_apigw009_every_method_validated_or_none():
    assert _apigw009([BODY], [('/orders', {'POST': {'requestValidatorId': 'v1', **MODEL}, 'OPTIONS': {}})]) == []
    assert _apigw009([PARAMS], [('/orders', {'GET': {'requestValidatorId': 'v2', **QUERY}})]) == []   # parameters only
    assert _apigw009([], [('/', {})]) == []   # nothing to validate


def test_apigw009_nothing_to_validate_not_reported():
    """Review of lot 188: a method without request parameters nor request model (a plain GET, a POST
    whose body has no model) gives a validator nothing to check: every REST API has some."""
    assert _apigw009([], [('/', {'GET': {}, 'POST': {'requestParameters': {}, 'requestModels': {}}}),
                          ('/health', {'GET': {'httpMethod': 'GET'}})]) == []
    assert _apigw009([], [('/', {'GET': {}}), ('/items', {'GET': {**QUERY}})]) == [
        ('orders', 'No request validation on 1 method(s): GET /items')]


def test_apigw009_many_methods_cut():
    methods = [(f'/p{i}', {'POST': {**MODEL}}) for i in range(7)]
    assert _apigw009([], methods) == [
        ('orders', 'No request validation on 7 method(s): POST /p0, POST /p1, POST /p2, POST /p3, POST /p4, …')]


# --------------------------------------------------------------------------------------------------
# 8. LOWs
# --------------------------------------------------------------------------------------------------
def _ebs006(snapshots):
    from kosty.providers.aws.services.ebs.check_no_recent_snapshot import check_no_recent_snapshot
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_volumes', {'Volumes': [{'VolumeId': 'vol-1', 'State': 'in-use'}]},
                     {'Filters': [{'Name': 'status', 'Values': ['in-use']}]})
    ec2.add_response('describe_snapshots', {'Snapshots': snapshots},
                     {'OwnerIds': ['123456789012'], 'Filters': [{'Name': 'volume-id', 'Values': ['vol-1']}]})
    with aws:
        return [f.resource_id for f in check_no_recent_snapshot(session=aws.session, region='us-east-1')]


def _snap(state, hours=2):
    now = datetime.datetime.now(datetime.timezone.utc)
    return {'SnapshotId': f'snap-{state}', 'VolumeId': 'vol-1', 'State': state, 'StartTime': now - datetime.timedelta(hours=hours)}


@pytest.mark.parametrize('states, reported', [(['error'], True), (['pending'], True), (['error', 'completed'], False),
                                              (['completed'], False), (['recoverable'], True)])
def test_ebs006_only_a_completed_snapshot_is_a_backup(states, reported):
    """Observed (5a33305): a snapshot in State error counted as the recent backup."""
    assert _ebs006([_snap(s) for s in states]) == (['vol-1'] if reported else [])


def test_ebs006_old_completed_snapshot_not_recent():
    assert _ebs006([_snap('completed', hours=24 * 8)]) == ['vol-1']


@pytest.mark.parametrize('states, reported', [(['failed'], True), (['pending'], True), (['error'], True),
                                              (['available'], False), (['failed', 'available'], False)])
def test_ec2012_only_an_available_ami_is_a_backup(states, reported):
    from kosty.providers.aws.services.ec2.check_security import check_no_recent_backup
    created = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)).strftime('%Y-%m-%dT%H:%M:%S.000Z')
    aws = StubbedAWS()
    ec2 = aws.stub('ec2')
    ec2.add_response('describe_images', {'Images': [
        {'ImageId': f'ami-{i}', 'State': state, 'CreationDate': created, 'SourceInstanceId': 'i-1'}
        for i, state in enumerate(states)]}, {'Owners': ['self']})
    ec2.add_response('describe_instances', {'Reservations': [{'Instances': [{'InstanceId': 'i-1', 'State': {'Name': 'running'}}]}]},
                     {'Filters': [{'Name': 'instance-state-name', 'Values': ['pending', 'running', 'stopping', 'stopped']}]})
    with aws:
        findings = check_no_recent_backup(session=aws.session, region='us-east-1')
    assert [f.resource_id for f in findings] == (['i-1'] if reported else [])


def _waf005(overrides, group_action=None):
    from tests.test_regress_s3_waf_acm_ssm import _acl, _web_acl
    from kosty.providers.aws.services.waf.check_default_count_action import check_default_count_action
    rule = {'Name': 'crs', 'Priority': 1,
            'Statement': {'ManagedRuleGroupStatement': {
                'VendorName': 'AWS', 'Name': 'AWSManagedRulesSQLiRuleSet',
                'RuleActionOverrides': [{'Name': name, 'ActionToUse': {action: {}}} for name, action in overrides]}},
            'OverrideAction': {group_action or 'None': {}},
            'VisibilityConfig': {'SampledRequestsEnabled': True, 'CloudWatchMetricsEnabled': True, 'MetricName': 'm'}}
    aws = StubbedAWS(region='eu-west-1')
    waf = aws.stub('wafv2')
    waf.add_response('list_web_acls', {'WebACLs': [_acl('a')]}, {'Scope': 'REGIONAL'})
    waf.add_response('get_web_acl', _web_acl('a', [rule]), {'Name': 'a', 'Scope': 'REGIONAL', 'Id': 'id-a'})
    with aws:
        return [(f.issue, f.risk) for f in check_default_count_action(session=aws.session, region='eu-west-1',
                                                                       primary_region='us-east-1')]


ALLOWED_RISK = 'Attacks the rules match are let through, not blocked'
COUNT_RISK = 'Attacks logged but not blocked — false sense of security'


def test_waf005_rules_overridden_to_allow():
    """Observed (5a33305, audit 50 fork C): no finding for rules overridden to Allow (worse than Count)."""
    assert _waf005([('SQLi_BODY', 'Allow'), ('SQLi_QUERYARGUMENTS', 'Allow')]) == [
        ('Rule group "AWSManagedRulesSQLiRuleSet" has 2 rule(s) overridden to Allow', ALLOWED_RISK)]
    assert _waf005([('SQLi_BODY', 'Count'), ('SQLi_QUERYARGUMENTS', 'Allow')]) == [
        ('Rule group "AWSManagedRulesSQLiRuleSet" has 1 rule(s) overridden to Count and 1 to Allow', ALLOWED_RISK)]


def test_waf005_neighbours():
    assert _waf005([('SQLi_BODY', 'Count')]) == [
        ('Rule group "AWSManagedRulesSQLiRuleSet" has 1 rule(s) overridden to Count', COUNT_RISK)]
    assert _waf005([], group_action='Count') == [
        ('Rule group "AWSManagedRulesSQLiRuleSet" set to Count instead of Block', COUNT_RISK)]
    # the group's Count overrides every rule action (Allow included)
    assert _waf005([('SQLi_BODY', 'Allow')], group_action='Count') == [
        ('Rule group "AWSManagedRulesSQLiRuleSet" set to Count instead of Block', COUNT_RISK)]
    assert _waf005([('SQLi_BODY', 'Block'), ('SQLi_QUERYARGUMENTS', 'Captcha'), ('X', 'Challenge')]) == []


def _rds016(engine, apply_status, apply_type, value='1', param='rds.force_ssl'):
    from kosty.providers.aws.services.rds.check_no_ssl_enforcement import check_no_ssl_enforcement
    aws = StubbedAWS(region='eu-west-1')
    rds = aws.stub('rds')
    rds.add_response('describe_db_instances', {'DBInstances': [{
        'DBInstanceIdentifier': 'db', 'Engine': engine, 'DBInstanceArn': 'arn:aws:rds:eu-west-1:123456789012:db:db',
        'DBParameterGroups': [{'DBParameterGroupName': 'pg', 'ParameterApplyStatus': apply_status}]}]})
    rds.add_response('describe_db_parameters', {'Parameters': [
        {'ParameterName': param, 'ParameterValue': value, 'ApplyType': apply_type, 'Source': 'user'}]},
        {'DBParameterGroupName': 'pg'})
    with aws:
        return [(f.issue, f.severity.value) for f in check_no_ssl_enforcement(session=aws.session, region='eu-west-1')]


def test_rds016_static_force_ssl_pending_reboot():
    """Observed (5a33305, audit 50 fork C): no finding while the instance has not rebooted since
    rds.force_ssl (static for SQL Server) was set: TLS not enforced yet, as far as AWS says."""
    assert _rds016('sqlserver-se', 'pending-reboot', 'static') == [
        ('SSL/TLS may not be enforced yet (rds.force_ssl=1 waits for a reboot: parameter group pending-reboot)',
         'low')]


@pytest.mark.parametrize('engine, status, apply_type, param', [
    ('sqlserver-se', 'in-sync', 'static', 'rds.force_ssl'),
    ('postgres', 'pending-reboot', 'dynamic', 'rds.force_ssl'),
    ('mysql', 'pending-reboot', 'dynamic', 'require_secure_transport'),
])
def test_rds016_applied_or_dynamic_not_reported(engine, status, apply_type, param):
    assert _rds016(engine, status, apply_type, param=param) == []


def test_rds016_cluster_member_not_judged():
    """An Aurora / Multi-AZ cluster member reads the cluster group (its TLS parameters are dynamic)."""
    from kosty.providers.aws.services.rds.check_no_ssl_enforcement import check_no_ssl_enforcement
    aws = StubbedAWS(region='eu-west-1')
    rds = aws.stub('rds')
    rds.add_response('describe_db_instances', {'DBInstances': [{
        'DBInstanceIdentifier': 'db', 'Engine': 'aurora-postgresql', 'DBClusterIdentifier': 'c1',
        'DBInstanceArn': 'arn:aws:rds:eu-west-1:123456789012:db:db',
        'DBParameterGroups': [{'DBParameterGroupName': 'pg', 'ParameterApplyStatus': 'pending-reboot'}]}]})
    rds.add_response('describe_db_clusters', {'DBClusters': [{'DBClusterIdentifier': 'c1', 'DBClusterParameterGroup': 'cpg'}]},
                     {'DBClusterIdentifier': 'c1'})
    rds.add_response('describe_db_cluster_parameters', {'Parameters': [
        {'ParameterName': 'rds.force_ssl', 'ParameterValue': '1', 'ApplyType': 'static'}]},
        {'DBClusterParameterGroupName': 'cpg'})
    with aws:
        assert check_no_ssl_enforcement(session=aws.session, region='eu-west-1') == []


def test_rds016_off_still_medium():
    assert _rds016('sqlserver-se', 'pending-reboot', 'static', value='0') == [
        ('SSL/TLS not enforced (rds.force_ssl=0)', 'medium')]


def _sg004(rules):
    from kosty.providers.aws.services.sg.check_sg_advanced import check_database_ports_open
    aws = StubbedAWS(region='eu-west-1')
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [
        {'GroupId': 'sg-1', 'GroupName': 'g', 'OwnerId': '123456789012', 'Description': 'd', 'VpcId': 'vpc-1',
         'IpPermissions': list(rules), 'IpPermissionsEgress': []}]})
    with aws:
        return [f.issue for f in check_database_ports_open(session=aws.session, region='eu-west-1')]


def _rule(lo, hi, v4=(), v6=(), proto='tcp'):
    return {'IpProtocol': proto, 'FromPort': lo, 'ToPort': hi, 'IpRanges': [{'CidrIp': c} for c in v4],
            'Ipv6Ranges': [{'CidrIpv6': c} for c in v6]}


def test_sg004_every_world_open_database_port_named():
    """Observed (5a33305, audit 50 fork C): "Database ports open to 0.0.0.0/0 (ports 3306)", the
    PostgreSQL port open to ::/0 by a second rule not named."""
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0']), _rule(22, 22, ['0.0.0.0/0']), _rule(5432, 5432, v6=['::/0']),
                   _rule(1433, 1433, ['10.0.0.0/8'])]) == [
        'Database ports open to 0.0.0.0/0 (ports 3306) and ::/0 (ports 5432)']   # each source its ports
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0']), _rule(5432, 5432, ['0.0.0.0/0'], ['::/0'])]) == [
        'Database ports open to 0.0.0.0/0 (ports 3306, 5432) and ::/0 (ports 5432)']


def test_sg004_neighbours():
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0'])]) == ['Database ports open to 0.0.0.0/0 (ports 3306)']
    assert _sg004([_rule(3000, 3306, ['0.0.0.0/0']), _rule(3307, 5432, ['0.0.0.0/0'])]) == [
        'Database ports open to 0.0.0.0/0 (ports 3000-5432)']   # adjacent rules merged
    assert _sg004([_rule(1000, 6000, ['0.0.0.0/0'], ['::/0'])]) == ['Database ports open to 0.0.0.0/0 and ::/0 (ports 1000-6000)']
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/1']), _rule(3306, 3306, ['128.0.0.0/1'])]) == [
        'Database ports open to 0.0.0.0/0 (several rules together) (ports 3306)']
    assert _sg004([_rule(3306, 3306, ['10.0.0.0/8'])]) == []


def test_elasticache_descriptions_name_every_engine():
    """SERVICES.md said "Redis clusters" for both: elasticache-002 also reports Memcached (and
    Valkey) clusters; elasticache-001 Valkey too (the catalogue is generated from the code)."""
    services = ' '.join(pathlib.Path(os.path.join(ROOT, 'docs', 'SERVICES.md')).read_text(encoding='utf-8').split())
    assert '| Find Redis and Valkey clusters without encryption at rest (Memcached has none) |' in services
    assert '| Find Redis, Valkey and Memcached clusters without encryption in transit |' in services


# --------------------------------------------------------------------------------------------------
# 9. A credential refresh that fails in botocore's credentials code (unparsable Expiration ...)
# --------------------------------------------------------------------------------------------------
def _refresh_failure(expiry):
    """The exception botocore raises on a refresh (credential_process / container / IMDS) whose
    answer has *expiry* as its Expiration: RefreshableCredentials._protected_refresh calls
    _set_from_data outside its try, so dateutil's error comes out of every later call."""
    import botocore.credentials as bc
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=800)   # advisory refresh
    creds = bc.RefreshableCredentials('AKIAFAKEFAKEFAKEFAKE', 's', 't', soon, lambda: {
        'access_key': 'A', 'secret_key': 's', 'token': 't', 'expiry_time': expiry}, 'custom-process')
    try:
        creds.get_frozen_credentials()
    except Exception as exc:   # noqa: BLE001
        return exc
    raise AssertionError('no error')


@pytest.mark.parametrize('expiry, name', [('garbage', 'ParserError'), ('2020-13-45T99:99:99Z', 'ParserError'),
                                          ('2020-02-30T00:00:00Z', 'ParserError'), (12345, 'TypeError')])
def test_refresh_failure_is_a_credentials_error(expiry, name):
    """Observed (5a33305, audit 50 core): "ParserError: Unknown string format: garbage" recorded by every
    check, exit 1 (organization: "account not scanned: ParserError"), while the same failure at
    startup exits 3. Lot 184 matched two exact texts only."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error, handle_check_error, is_credential_error
    exc = _refresh_failure(expiry)
    assert type(exc).__name__ == name
    assert is_credential_error(exc)
    with collect_contained_errors('aws-ec2-001', 'us-east-1') as collector, pytest.raises(type(exc)):
        handle_check_error(exc)   # the check stops, as on expired credentials
    assert collector.messages == []
    for record in (f'aws-ec2-001 [us-east-1]: {describe_error(exc)}',
                   f'100000000005: account not scanned: {describe_error(exc)}',
                   f'organization: access validation failed: {describe_error(exc)}'):
        assert exit_code_for_errors([record]) == 3, record


def test_refresh_failure_through_a_client_exits_3(monkeypatch):
    """End to end in the engine: a check whose client's credentials fail to refresh."""
    import botocore.credentials as bc
    import botocore.session
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors
    from tests.test_regress_lot127_core import _entry
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=800)
    creds = bc.RefreshableCredentials('AKIAFAKEFAKEFAKEFAKE', 's', 't', soon, lambda: {
        'access_key': 'A', 'secret_key': 's', 'token': 't', 'expiry_time': 'garbage'}, 'custom-process')

    def check(session, region, **kwargs):
        from kosty.providers.aws.error_utils import handle_check_error
        core = botocore.session.get_session()
        core._credentials = creds
        ec2 = core.create_client('ec2', region_name='us-east-1', endpoint_url='http://127.0.0.1:9')
        try:
            ec2.describe_volumes()
        except Exception as exc:   # noqa: BLE001 - the check convention
            handle_check_error(exc)
        return []
    with patch('kosty.providers.aws.boto_session.wrap_session', lambda session, config_manager=None: session):
        _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', check), 'us-east-1')], object())
    assert len(errors) == 1 and 'ParserError: Unknown string format: garbage' in errors[0], errors
    assert exit_code_for_errors(errors) == 3


def _raise_from(module, code):
    namespace = {'__name__': module}
    exec(code, namespace)
    try:
        namespace['run']()
    except Exception as exc:   # noqa: BLE001
        return exc
    raise AssertionError('no error')


@pytest.mark.parametrize('module, code', [
    # kosty or a plugin parsing a date itself, or raising the same types
    ('kosty.providers.aws.services.x', 'def run():\n    import dateutil.parser\n    dateutil.parser.parse("garbage")\n'),
    ('kosty.core.engine', 'def run():\n    raise ValueError("month must be in 1..12")\n'),
    ('tests.plugin', 'def run():\n    raise RuntimeError("boom")\n'),
    # another botocore module parsing a timestamp (a response's): not the credentials
    ('botocore.parsers', 'def run():\n    import dateutil.parser\n    dateutil.parser.parse("garbage")\n'),
], ids=['kosty dateutil', 'kosty ValueError', 'plugin RuntimeError', 'botocore.parsers'])
def test_other_errors_are_not_credentials(module, code):
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error, handle_check_error, is_credential_error
    exc = _raise_from(module, code)
    assert not is_credential_error(exc)
    with collect_contained_errors('aws-test-001', 'us-east-1') as collector:
        handle_check_error(exc)   # contained
    assert exit_code_for_errors(collector.messages) == 0
    assert exit_code_for_errors([f'aws-test-001 [us-east-1]: {describe_error(exc)}']) == 1


def test_credentials_module_raising_through_another_module_is_not_its_failure():
    """A frame of botocore.credentials above (a refresh calling STS) is not enough: the error must
    come from the credentials code itself (or dateutil called by it); an AWS answer of the
    AssumeRole of a refresh is judged by its code, as before."""
    from kosty.providers.aws.error_utils import _raised_by_botocore_credentials
    inner = _raise_from('botocore.client', 'def run():\n    raise ValueError("x")\n')
    namespace = {'__name__': 'botocore.credentials', 'inner': inner}
    exec('def run():\n    raise inner\n', namespace)
    try:
        namespace['run']()
    except ValueError as exc:   # re-raised: its traceback ends in botocore.client
        assert not _raised_by_botocore_credentials(exc)
    assert not _raised_by_botocore_credentials(ValueError('never raised'))


# --------------------------------------------------------------------------------------------------
# 2b. Proxy values urllib3 parses but cannot use (empty host, port 0, a scheme botocore re-prefixes)
# --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize('value, reason', [
    ('http://:3128', 'no host'), ('http://', 'no host'), (':3128', 'no host'),
    ('http://h:0', 'port 0'),
    ('socks5://proxy:1080', 'a scheme botocore does not read: it uses http:// and https:// proxies, written in lower case'),
    ('HTTP://proxy:3128', 'a scheme botocore does not read: it uses http:// and https:// proxies, written in lower case'),
], ids=str)
def test_unusable_proxy_values_refused(tmp_path, monkeypatch, proxies, value, reason):
    """Observed (5a33305, audit 50 docs Q00 / Q01): urllib3 builds a proxy manager for `http://:3128`
    (HTTPS_PROXY=http://$PROXY_HOST:3128 with PROXY_HOST unset) and fails at each request ("No host
    specified"): every check failed, exit 1, nothing naming the variable."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=value)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == [
        f"HTTPS_PROXY is {value!r}: not a proxy URL botocore can use ({reason}); write http://host:port, or unset it"]


@pytest.mark.parametrize('value', ['http://u:p@', 'http://alice:S3cr3t@:3128'])
def test_unusable_proxy_with_user_info_masked(tmp_path, monkeypatch, proxies, value):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=value)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == [MASKED_PROBLEM.format(name='HTTPS_PROXY')]


@pytest.mark.parametrize('value', ['http://h:3128', 'h:3128', 'https://h', 'http://[::1]:3128', 'http://h:3128/',
                                   'http://h:3128/x', 'http://u:p@h:3128', 'http://h:65535', 'http://h:1'])
def test_usable_proxy_values_pass(tmp_path, monkeypatch, proxies, value):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=value)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == []


def test_empty_host_proxy_with_role_arn_is_a_config_error(tmp_path, monkeypatch, capsys, proxies):
    """audit 50 docs E1: with role_arn, "Failed to assume role", exit 3."""
    from kosty.core.exceptions import ConfigValidationError
    from tests.test_regress_lot177_core import _manager
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n  role_arn: arn:aws:iam::111111111111:role/r\n')
    proxies(HTTPS_PROXY='http://:3128')
    with patch('kosty.providers.aws.assume.assumed_session') as assume, pytest.raises(ConfigValidationError) as caught:
        manager.get_aws_session(region='us-east-1')
    assert str(caught.value).startswith("HTTPS_PROXY is 'http://:3128': not a proxy URL botocore can use (no host)")
    assert not assume.called and 'Failed' not in capsys.readouterr().err


@pytest.mark.parametrize('args', [['ec2', 'audit', '--region', 'us-east-1'], ['audit', '--profiles', '--output', 'console']],
                         ids=' '.join)
def test_empty_host_proxy_exits_1_before_the_scan(tmp_path, monkeypatch, proxies, args):
    """audit 50 docs E2 (--profiles): every check of each profile failed."""
    from tests.test_regress_lot177_core import _cli
    proxies(HTTP_PROXY='http://:3128')
    outcome, scans = _cli(tmp_path, monkeypatch, args, config='profiles:\n  a: {}\n  b:\n    aws_profile: p\n')
    assert outcome.exit_code == 1, outcome.output
    assert "HTTP_PROXY is 'http://:3128': not a proxy URL botocore can use (no host)" in outcome.output
    assert scans == []


def test_startup_wording_of_a_refresh_failure_unchanged():
    """At startup the same failure keeps its 3.13.0 wording ("could not be loaded", exit 3): the
    origin rule decides the exit code, not the hint about expired credentials / `aws sso login`."""
    from kosty.providers.aws.session_utils import describe_credentials_error
    assert describe_credentials_error(_refresh_failure('garbage')) == (
        'credentials', 'The AWS credentials could not be loaded: ParserError: Unknown string format: garbage')


def test_refresh_failure_contained_by_a_section_still_exit_3():
    """record_check_error (public exposure sections) records it without stopping: still 3."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import record_check_error
    with collect_contained_errors('aws-pe-001', 'us-east-1') as collector:
        assert record_check_error(_refresh_failure('garbage'))
    assert collector.messages[0].endswith("(a failure of botocore's credentials) (check continued; results may be incomplete)")
    assert exit_code_for_errors(collector.messages) == 3


def test_credentials_type_from_botocore_needs_no_marker():
    """A CredentialRetrievalError of the refresh already reads as credentials: recorded as before."""
    import botocore.credentials as bc
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error
    soon = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=800)
    creds = bc.RefreshableCredentials('AKIAFAKEFAKEFAKEFAKE', 's', 't', soon, lambda: {
        'secret_key': 's', 'token': 't', 'expiry_time': '2099-01-01T00:00:00Z'}, 'custom-process')
    with pytest.raises(Exception) as caught:
        creds.get_frozen_credentials()
    record = describe_error(caught.value)
    assert record.startswith('CredentialRetrievalError: ') and not record.endswith(')')
    assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {record}']) == 3


# --------------------------------------------------------------------------------------------------
# Review of lot 188
# --------------------------------------------------------------------------------------------------
TOKEN = 'SECRETTOKENVALUE'


def _header_failure(**kwargs):
    """The HTTPClientError of an STS call whose credentials / config http.client refuses in a header
    (raised before any connection: the endpoint is never reached)."""
    import boto3
    from botocore.config import Config
    creds = {'aws_access_key_id': 'AKIAFAKEFAKEFAKEFAKE', 'aws_secret_access_key': 'fake', **kwargs.pop('creds', {})}
    config = Config(retries={'max_attempts': 0}, **kwargs)
    client = boto3.Session(region_name='us-east-1', **creds).client('sts', endpoint_url='http://127.0.0.1:9',
                                                                    config=config)
    try:
        client.get_caller_identity()
    except Exception as exc:   # noqa: BLE001
        return exc
    raise AssertionError('no error')


CREDENTIAL_HEADERS = [{'aws_session_token': TOKEN + '\n'}, {'aws_session_token': TOKEN + '\r'},
                      {'aws_access_key_id': 'AKIA' + TOKEN + '\n'}]


@pytest.mark.parametrize('creds', CREDENTIAL_HEADERS, ids=['token LF', 'token CR', 'access key LF'])
def test_invalid_credential_header_is_a_credentials_error(creds):
    """Review of lot 188: a CR / LF in AWS_SESSION_TOKEN (a CRLF .env file) made http.client refuse the
    header, botocore wrapped it as HTTPClientError: "AWS STS could not be reached ... retry later",
    exit 5 (3.13.0: 1), the token printed. A credentials error (3), the value never shown."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import (describe_error, handle_check_error, invalid_header_value,
                                                 is_credential_error, is_unavailable_error, mask_secrets,
                                                 record_check_error)
    exc = _header_failure(creds=creds)
    assert type(exc).__name__ == 'HTTPClientError' and TOKEN in str(exc)
    assert invalid_header_value(exc) == 'credentials'
    assert is_credential_error(exc) and not is_unavailable_error(exc)
    record = describe_error(exc)
    assert TOKEN not in record and TOKEN not in mask_secrets(exc)
    # (lot 191: the secret key named too)
    assert record.endswith('in the access key, secret key or session token: check its value, or the .env file it'
                           ' comes from)')
    assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {record}']) == 3
    with collect_contained_errors('aws-ec2-001', 'us-east-1') as collector:
        with pytest.raises(type(exc)):
            handle_check_error(exc)   # the check stops
        record_check_error(exc)       # a section records it: still 3
    assert exit_code_for_errors(collector.messages) == 3


def test_invalid_user_agent_header_is_a_configuration_error():
    from kosty.core.engine import _as_unreachable_scan
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import (describe_error, invalid_header_value, is_credential_error,
                                                 is_unavailable_error)
    exc = _header_failure(user_agent_extra='a\nb')
    assert invalid_header_value(exc) == 'config'
    assert not is_credential_error(exc) and not is_unavailable_error(exc)
    record = f'aws-ec2-001 [us-east-1]: {describe_error(exc)}'
    assert 'Boto3/' not in record and record.endswith('in the user agent: a configuration error)')
    assert exit_code_for_errors([record]) == 1   # a check that failed on it: not "AWS not reached"
    contained = record + ' (check continued; results may be incomplete)'
    assert exit_code_for_errors(_as_unreachable_scan([contained])) == 0


def test_other_http_client_errors_stay_unavailable():
    from botocore.exceptions import HTTPClientError
    from kosty.providers.aws.error_utils import invalid_header_value, is_unavailable_error
    for inner in (ValueError('No host specified.'), ValueError("Invalid header name b'x y'")):
        exc = HTTPClientError(error=inner)
        assert invalid_header_value(exc) == '' and is_unavailable_error(exc)
    assert invalid_header_value(ValueError("Invalid header value b'x'")) == ''   # not botocore's wrapper


@pytest.mark.parametrize('env', [{'AWS_SESSION_TOKEN': TOKEN + '\r'}, {'AWS_SESSION_TOKEN': TOKEN + '\n'}],
                         ids=['CR', 'LF'])
@pytest.mark.parametrize('args', [['ec2', 'audit', '--region', 'us-east-1'],
                                  ['audit', '--profiles', '--output', 'console']], ids=' '.join)
def test_invalid_credential_header_at_startup(tmp_path, monkeypatch, env, args):
    """Startup: exit 3 with the hint, the token never printed (3.13.0: 1, 5a33305: 5)."""
    from click.testing import CliRunner
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    monkeypatch.setenv('AWS_ENDPOINT_URL', 'http://127.0.0.1:9')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with patch('kosty.core.engine_scanner.EngineScanner', side_effect=AssertionError('the scan started')), \
            patch('kosty.core.multi_profile_runner.EngineScanner', side_effect=AssertionError('the scan started')):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', *args])
    assert outcome.exit_code == 3, outcome.output
    assert 'line break or an invalid character' in outcome.output and TOKEN not in outcome.output
    assert 'could not be reached' not in outcome.output and 'scan started' not in outcome.output
    for path in tmp_path.rglob('*.json'):
        assert TOKEN not in path.read_text(errors='replace')


def test_invalid_user_agent_at_startup_exits_1(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli
    exc = _header_failure(user_agent_extra='a\nb')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    with patch('kosty.providers.aws.session_utils.get_account_id', side_effect=exc):
        outcome = CliRunner().invoke(cli, ['ec2', 'audit', '--region', 'us-east-1'])
    assert outcome.exit_code == 1, outcome.output
    assert 'user agent' in outcome.output and 'Boto3/' not in outcome.output


def test_invalid_credential_header_mid_scan_exits_3():
    """Mid-scan (a refreshed token with a line break): the check stops, exit 3, nothing printed of it."""
    import botocore.credentials as bc
    import botocore.session
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors
    from tests.test_regress_lot127_core import _entry

    def check(session, region, **kwargs):
        from kosty.providers.aws.error_utils import handle_check_error
        core = botocore.session.get_session()
        core._credentials = bc.Credentials('AKIAFAKEFAKEFAKEFAKE', 's', TOKEN + '\r\n')
        ec2 = core.create_client('ec2', region_name='us-east-1', endpoint_url='http://127.0.0.1:9')
        try:
            ec2.describe_volumes()
        except Exception as exc:   # noqa: BLE001 - the check convention
            handle_check_error(exc)
        return []
    with patch('kosty.providers.aws.boto_session.wrap_session', lambda session, config_manager=None: session):
        _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', check), 'us-east-1')],
                                                                 object(), debug=True)
    assert len(errors) == 1 and TOKEN not in errors[0] and exit_code_for_errors(errors) == 3


def test_auth_summary_hides_the_header_value():
    from kosty.core.config import _summarize_auth_error
    text = _summarize_auth_error(_header_failure(creds={'aws_session_token': TOKEN + '\n'}))
    assert TOKEN not in text and 'access key, secret key or session token' in text   # (lot 191: secret key)


@pytest.mark.parametrize('case', ['create_from_metadata', 'arity', 'provider'])
def test_programming_errors_in_botocore_credentials_are_not_credentials(case):
    """Review of lot 188: the origin rule took any error of botocore.credentials for credentials (3);
    only a refresh answer it cannot store (_set_from_data) is."""
    import botocore.credentials as bc
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error, is_credential_error
    soon = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=60)).isoformat()
    good = {'access_key': 'a', 'secret_key': 'b', 'token': 'c', 'expiry_time': soon}
    try:
        if case == 'create_from_metadata':
            bc.RefreshableCredentials.create_from_metadata(metadata={}, refresh_using=lambda: good, method='x')
        elif case == 'arity':
            bc.RefreshableCredentials.create_from_metadata(
                metadata=good, refresh_using=lambda needed: good, method='x').get_frozen_credentials()
        else:
            bc.AssumeRoleProvider(load_config=None, client_creator=None, cache={}, profile_name='x').load()
    except Exception as exc:   # noqa: BLE001
        error = exc
    assert not is_credential_error(error)
    assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {describe_error(error)}']) == 1


@pytest.mark.parametrize('proxy, text', [
    ('http://admin:Expired/Token@p:1', 'An error occurred (ExpiredToken) when calling the GetCallerIdentity operation: x'),
    ('http://proxyuser:S3cret/role@proxy:3128', 'AssumeRole failed for arn:aws:iam::123456789012:role/proxyuser-role'),
    (None, 'An error occurred (ValidationException): https://example.com/path?email=bob@example.com is invalid'),
    (None, 'git::https://github.com/org/repo.git@v1.2 not found'),
    (None, 's3://bucket/key@2024 not found, https://a.b/c,d@e.f'),
    (None, 'see https://docs.aws.amazon.com/x#a@b'),
])
def test_mask_leaves_other_text(proxies, proxy, text):
    """Review of lot 188: the pieces after a '/' of a proxy password (`Token` masked the code of
    `(ExpiredToken)`, changing the exit code read from the record; `role` mangled ARNs) and an '@' of
    a path or query taken for user info."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import mask_secrets
    if proxy:
        proxies(HTTPS_PROXY=proxy)
    assert mask_secrets(text) == text
    if 'ExpiredToken' in text:
        assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: ClientError: {mask_secrets(text)}']) == 3


@pytest.mark.parametrize('proxy, quoted', [('http://alice:pa?ss@h:1', "'alice:pa'"), ('http://alice:pa#ss@h:1', "'alice:pa'"),
                                           ('http://alice:S3/cr3t@h:1', "'alice:S3'")])
def test_mask_the_part_urllib3_quotes(proxies, proxy, quoted):
    from kosty.providers.aws.error_utils import mask_secrets
    proxies(HTTPS_PROXY=proxy)
    assert mask_secrets(f'Failed to parse: {quoted} is not a valid host or port') == \
        "Failed to parse: '***' is not a valid host or port"


def test_network_guard_fails_the_test(_fail_on_network_access):
    """Review of lot 188: the conftest guard refuses a non-loopback lookup or connection (the test
    fails at teardown); this test empties its record after checking it."""
    import socket
    with pytest.raises(OSError):
        socket.getaddrinfo('sts.us-east-1.amazonaws.com', 443)
    sock = socket.socket()
    try:
        with pytest.raises(OSError):
            sock.connect(('192.0.2.1', 443))
    finally:
        sock.close()
    socket.getaddrinfo('127.0.0.1', 9)   # the loopback is allowed
    assert _fail_on_network_access == ['getaddrinfo sts.us-east-1.amazonaws.com', 'connect 192.0.2.1']
    _fail_on_network_access.clear()


@pytest.mark.parametrize('proxy, text, shown', [
    # botocore's own mask_proxy_url leaves what follows a '?' / '#' of the password, spaces included
    ('http://69XYKWK:#55V9YJ75 6V@127.0.0.1:9', 'Failed to connect to proxy URL: "http://***#55V9YJ75 ***@127.0.0.1:9"',
     'Failed to connect to proxy URL: "***@127.0.0.1:9"'),
    ('https:///6*XZZQV:67 ~9,5_7,J,WK2@[::1]:9', 'proxy URL: "https:///6*XZZQV:67 ***@[::1]:9"', 'proxy URL: "***@[::1]:9"'),
    # a value without scheme ("//" or none): what botocore reads after it
    ('//J3:V,J963894 7J49#@127.0.0.1:9', "Failed to parse: Host 'J3:V,J963894 7J49' contains invalid character ' '",
     "Failed to parse: Host '***' contains invalid character ' '"),
    # urllib3's host: the part after the last '@' of what it read as the authority
    ('https://W@8QW ;:973Q5Y4Q*8YY7%8/@[::1]:9', "Failed to parse: Host '8QW ;:973Q5Y4Q*8YY7%8' contains invalid",
     "Failed to parse: Host '***' contains invalid"),
], ids=['botocore mask', 'scheme ///', 'no scheme', 'urllib3 host'])
def test_mask_residual_fragments(proxies, proxy, text, shown):
    """Review of lot 188 (600-value fuzz): fragments of the proxy password left in records."""
    from kosty.providers.aws.error_utils import mask_secrets
    proxies(HTTPS_PROXY=proxy)
    assert mask_secrets(text) == shown


def test_session_building_error_with_an_invalid_header():
    """The other startup path (session building: a ~/.aws/config role, an SSO profile): the same hint
    (exit 3), or a configuration error for the user agent (exit 1)."""
    from kosty.core.exceptions import ConfigValidationError
    from kosty.providers.aws.session_utils import describe_credentials_error
    kind, message = describe_credentials_error(_header_failure(creds={'aws_session_token': TOKEN + '\r'}))
    assert kind == 'credentials' and message.startswith('The AWS credentials hold a line break') and TOKEN not in message
    with pytest.raises(ConfigValidationError, match='user agent'):
        describe_credentials_error(_header_failure(user_agent_extra='a\nb'))


# --------------------------------------------------------------------------------------------------
# Review 2 of lot 188
# --------------------------------------------------------------------------------------------------
GLOBALS = 'iam.amazonaws.com,sts.amazonaws.com,s3.amazonaws.com'


@pytest.mark.parametrize('no_proxy, regions', [
    ('.us-east-1.amazonaws.com', None),                                             # IAM, the global STS
    ('sts.us-east-1.amazonaws.com,ec2.us-east-1.amazonaws.com', None),              # S3, IAM ...
    (f'.us-east-1.amazonaws.com,{GLOBALS}', ['us-east-1', 'eu-west-1']),            # another scanned region
], ids=str)
def test_partial_no_proxy_still_checked(tmp_path, monkeypatch, proxies, no_proxy, regions):
    """Review 2 of lot 188: the first region's STS and EC2 bypassed was taken for "never used"."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=LEAK, NO_PROXY=no_proxy)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch), regions) == [
        MASKED_PROBLEM.format(name='HTTPS_PROXY')]


@pytest.mark.parametrize('no_proxy, regions, region', [
    (f'.us-east-1.amazonaws.com,{GLOBALS}', ['us-east-1'], 'us-east-1'),   # one region: every endpoint bypassed
    ('*', ['us-east-1', 'eu-west-1'], 'us-east-1'), ('amazonaws.com', ['us-east-1', 'ap-south-1'], 'us-east-1'),
    ('.amazonaws.com', ['eu-west-3', 'us-west-2'], 'eu-west-3'),
    ('.amazonaws.com.cn', ['cn-north-1', 'cn-northwest-1'], 'cn-north-1'),   # no global STS in aws-cn
    ('.amazonaws.com', ['us-gov-west-1'], 'us-gov-west-1'),
], ids=str)
def test_full_no_proxy_never_refused(tmp_path, monkeypatch, proxies, no_proxy, regions, region):
    import boto3
    from kosty.providers.aws.boto_session import proxy_settings_problems
    _aws_profile(tmp_path, monkeypatch)
    proxies(HTTPS_PROXY=LEAK, NO_PROXY=no_proxy)
    session = boto3.Session(profile_name='p', region_name=region)
    assert proxy_settings_problems(session, regions) == []


def test_china_hosts_not_covered_by_amazonaws_com(tmp_path, monkeypatch, proxies):
    import boto3
    from kosty.providers.aws.boto_session import proxy_settings_problems
    _aws_profile(tmp_path, monkeypatch)
    proxies(HTTPS_PROXY=LEAK, NO_PROXY='.amazonaws.com')
    session = boto3.Session(profile_name='p', region_name='cn-north-1')
    assert proxy_settings_problems(session, ['cn-north-1']) == [MASKED_PROBLEM.format(name='HTTPS_PROXY')]


@pytest.mark.parametrize('args, config', [
    (['ec2', 'audit', '--regions', 'us-east-1,eu-west-1'], 'default: {}\n'),
    (['audit', '--regions', 'us-east-1,eu-west-1'], 'default: {}\n'),
    (['audit', '--profiles', '--output', 'console'], 'profiles:\n  a:\n    regions: [us-east-1, eu-west-1]\n'),
], ids=['service', 'audit', 'profiles'])
def test_scanned_regions_reach_the_proxy_check(tmp_path, monkeypatch, proxies, args, config):
    """The CLI passes every scanned region (eu-west-1 is not bypassed): refused before the scan."""
    from tests.test_regress_lot177_core import _cli
    proxies(HTTPS_PROXY=BAD, NO_PROXY=f'.us-east-1.amazonaws.com,{GLOBALS}')
    outcome, scans = _cli(tmp_path, monkeypatch, args, config=config)
    assert outcome.exit_code == 1, outcome.output
    assert f"HTTPS_PROXY is '{BAD}'" in outcome.output and scans == []


def test_user_agent_message_names_no_app_id(tmp_path, monkeypatch):
    from kosty.core.exceptions import ConfigValidationError
    from kosty.providers.aws.session_utils import describe_credentials_error
    with pytest.raises(ConfigValidationError) as caught:
        describe_credentials_error(_header_failure(user_agent_extra='a\nb'))
    assert 'AWS_SDK_UA_APP_ID' not in str(caught.value) and 'user_agent_extra' in str(caught.value)


def test_credentials_header_record_gets_the_credentials_hint():
    """Review 2 of lot 188: a token with a line break mid-scan (exit 3) was hinted "AWS could not be
    reached or did not answer in time" (its record names HTTPClientError)."""
    from kosty.core.engine import _as_unreachable_scan
    from kosty.core.exit_codes import errors_hint, exit_code_for_errors, is_unreachable_error
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, describe_error
    record = f'aws-ec2-001 [us-east-1]: {describe_error(_header_failure(creds={"aws_session_token": TOKEN + chr(13)}))}'
    assert not is_unreachable_error(record) and errors_hint([record]) == ' (the AWS credentials failed)'
    contained = f'{record} {CONTAINED_SUFFIX}'
    assert _as_unreachable_scan([contained]) == [contained]   # stays a credentials record
    assert exit_code_for_errors(_as_unreachable_scan([contained])) == 3
    refresh = f'aws-ec2-001 [us-east-1]: {describe_error(_refresh_failure("garbage"))}'
    assert errors_hint([refresh]) == ' (the AWS credentials failed)'


def test_network_guard_blocks_before_the_real_call():
    """Review 2 of lot 188: every lookup and connect function is guarded, and refused before the
    underlying call (recorders stand for the real functions: nothing reaches the network)."""
    import socket
    from tests.conftest import install_network_guard
    mp = pytest.MonkeyPatch()
    calls, attempts = [], []
    try:
        for name in ('getaddrinfo', 'gethostbyname', 'gethostbyname_ex', 'gethostbyaddr', 'getnameinfo'):
            mp.setattr(socket, name, lambda *a, _name=name, **k: calls.append((_name, a[0])))
        for name in ('connect', 'connect_ex'):
            mp.setattr(socket.socket, name, lambda sock, address, _name=name: calls.append((_name, address[0])))
        install_network_guard(mp, attempts)
        sock = socket.socket()
        try:
            for call, target in ((socket.getaddrinfo, 'example.com'), (socket.gethostbyname, 'example.com'),
                                 (socket.gethostbyname_ex, 'example.com'), (socket.gethostbyaddr, '192.0.2.1'),
                                 (socket.getnameinfo, ('192.0.2.1', 443)), (sock.connect, ('192.0.2.1', 443)),
                                 (sock.connect_ex, ('192.0.2.1', 443))):
                with pytest.raises(OSError):
                    call(target) if not isinstance(target, tuple) or call in (sock.connect, sock.connect_ex) \
                        else call(target, 0)
            assert calls == []   # refused before the real function
            socket.getaddrinfo('127.0.0.1', 9)
            socket.gethostbyname('localhost')
            socket.getnameinfo(('127.0.0.1', 9), 0)
            sock.connect_ex(('127.0.0.1', 9))
            assert [c[0] for c in calls] == ['getaddrinfo', 'gethostbyname', 'getnameinfo', 'connect_ex']
        finally:
            sock.close()
        assert len(attempts) == 7
    finally:
        mp.undo()


@pytest.mark.parametrize('uncovered, no_proxy', [
    ('IAM', '.us-east-1.amazonaws.com,sts.amazonaws.com,s3.amazonaws.com'),
    ('S3 (us-east-1: the global name)', '.us-east-1.amazonaws.com,sts.amazonaws.com,iam.amazonaws.com'),
    ('the global STS', '.us-east-1.amazonaws.com,iam.amazonaws.com,s3.amazonaws.com'),
])
def test_each_global_endpoint_is_a_target(tmp_path, monkeypatch, proxies, uncovered, no_proxy):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=LEAK, NO_PROXY=no_proxy)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch), ['us-east-1']) == [
        MASKED_PROBLEM.format(name='HTTPS_PROXY')], uncovered


def test_mfa_not_asked_when_another_region_uses_the_proxy(tmp_path, monkeypatch, proxies):
    """role_arn with mfa_serial: the proxy is checked with every scanned region before the code is
    asked (ConfigManager._refuse_retry_settings)."""
    from kosty.core.exceptions import ConfigValidationError
    from tests.test_regress_lot177_core import _manager
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n  role_arn: arn:aws:iam::111111111111:role/r\n'
                                              '  mfa_serial: arn:aws:iam::111111111111:mfa/u\n')
    manager.scan_regions = ['us-east-1', 'eu-west-1']
    proxies(HTTPS_PROXY=BAD, NO_PROXY=f'.us-east-1.amazonaws.com,{GLOBALS}')
    with patch.object(type(manager), 'read_mfa_token', return_value='123456') as read, \
            patch('kosty.providers.aws.assume.assumed_session'), \
            pytest.raises(ConfigValidationError, match=r'^HTTPS_PROXY is'):
        manager.get_aws_session(region='us-east-1')
    assert not read.called


# --------------------------------------------------------------------------------------------------
# Review 3 of lot 188
# --------------------------------------------------------------------------------------------------
CN_CONFIG = ('default:\n  aws_profile: c\n  role_arn: arn:aws-cn:iam::111111111111:role/r\n'
             '  mfa_serial: arn:aws-cn:iam::111111111111:mfa/u\n  regions: [cn-north-1, cn-northwest-1]\n')


def _profile_without_region(tmp_path, monkeypatch):
    (tmp_path / 'awsconfig').write_text('[profile c]\n', encoding='utf-8')
    (tmp_path / 'awscreds').write_text('[c]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\naws_secret_access_key = fake\n',
                                       encoding='utf-8')
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'awsconfig'))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'awscreds'))
    monkeypatch.delenv('AWS_DEFAULT_REGION', raising=False)
    monkeypatch.delenv('AWS_REGION', raising=False)


def test_china_scan_with_mfa_role_not_refused(tmp_path, monkeypatch, proxies):
    """Review 3 of lot 188: role_arn + mfa_serial built its proxy probe (and the AssumeRole base
    session) without region, so us-east-1 and the global sts.amazonaws.com were probed: a China
    scan whose NO_PROXY bypasses every .amazonaws.com.cn host was refused (false exit 1)."""
    from tests.test_regress_lot177_core import _manager
    _profile_without_region(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, CN_CONFIG)
    manager.scan_regions = ['cn-north-1', 'cn-northwest-1']
    proxies(HTTPS_PROXY=BAD, NO_PROXY='.amazonaws.com.cn')
    with patch.object(type(manager), 'read_mfa_token', return_value='123456') as read, \
            patch('kosty.providers.aws.assume.assumed_session') as assume:
        manager.get_aws_session(region='cn-north-1')
    assert read.called and assume.called   # no proxy refusal: the role is assumed


def test_china_scan_with_mfa_role_still_refused_when_used(tmp_path, monkeypatch, proxies):
    """Neighbour: a China host not bypassed (only one region in NO_PROXY): refused before the MFA code."""
    from kosty.core.exceptions import ConfigValidationError
    from tests.test_regress_lot177_core import _manager
    _profile_without_region(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, CN_CONFIG)
    manager.scan_regions = ['cn-north-1', 'cn-northwest-1']
    proxies(HTTPS_PROXY=BAD, NO_PROXY='.cn-north-1.amazonaws.com.cn')
    with patch.object(type(manager), 'read_mfa_token', return_value='123456') as read, \
            pytest.raises(ConfigValidationError, match=r'^HTTPS_PROXY is'):
        manager.get_aws_session(region='cn-north-1')
    assert not read.called


def test_profiles_mfa_preparation_passes_the_scanned_regions(tmp_path, monkeypatch):
    """Review 3 of lot 188: the main-thread preparation of a profile asking an MFA code
    (MultiProfileRunner._prepare_session) passes every scanned region to the proxy check."""
    from kosty.core.config import ConfigManager
    from kosty.core.multi_profile_runner import MultiProfileRunner
    _aws_profile(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(
        'profiles:\n  a:\n    aws_profile: p\n    role_arn: arn:aws:iam::111111111111:role/r\n'
        '    mfa_serial: arn:aws:iam::111111111111:mfa/u\n    regions: [eu-west-1, us-west-2]\n', encoding='utf-8')
    seen = []

    def get_aws_session(self, region=None):
        seen.append((region, self.scan_regions))
        raise ConfigValidationError('stop here')
    from kosty.core.exceptions import ConfigValidationError
    runner = MultiProfileRunner(config_file='kosty.yaml')
    with patch.object(ConfigManager, 'get_aws_session', get_aws_session):
        prepared = runner._prepare_session('a', {})
    assert isinstance(prepared, ConfigValidationError)
    assert seen == [('eu-west-1', ['eu-west-1', 'us-west-2'])]
