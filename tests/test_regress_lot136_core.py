"""Regression tests for lot 136 (3.13.1, 33rd audit, core): what "AWS answered" means.

- a 5xx with a service-specific code (InternalServerException, ServiceException ...)
  and a code-less 429 are "AWS could not answer" (exit 5 when nothing else answered);
- a TLS failure (SSLError: an inspecting proxy, a certificate mismatch) is
  "unreachable", STS included;
- the throttling codes botocore retries are all "throttled";
- a proxy's HTML 403 / 404 / 407 page (no AWS request id, no AWS error code) is no
  answer from AWS;
- public exposure: one region down is a partial outage (0 + warnings), not a
  failed check (maintainer's decision).
"""

import asyncio
import http.server
import json
import os
import re
import subprocess
import sys
import threading
import urllib.parse
from types import SimpleNamespace

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError, SSLError

from tests.loopback_connections import SHARE_BOTOCORE_CONNECTIONS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFUSED = 'http://127.0.0.1:9'   # discard port: the connection is refused

# the 5xx codes AWS services model (botocore service models), none in kosty's lists before
NAMED_5XX = ['InternalServerException',        # Bedrock, SageMaker, Lambda URL ...
             'ServiceException',               # Lambda
             'InternalServerError',            # DynamoDB, CloudFront
             'ServiceFailure',                 # IAM
             'InternalServiceError',           # CloudWatch
             'ServerException',                # EKS
             'InternalServerErrorException']   # GuardDuty
# the throttling codes botocore retries that kosty did not know
NEW_THROTTLING = ['ThrottledException', 'RequestThrottledException', 'ProvisionedThroughputExceededException',
                  'PriorRequestNotComplete', 'EC2ThrottledException', 'BandwidthLimitExceeded',
                  'TransactionInProgressException']


def _client_error(code, status=400, request_id=None):
    metadata = {'HTTPStatusCode': status}
    if request_id is not None:
        metadata['RequestId'] = request_id
    error = {'Code': code, 'Message': 'fake'} if code is not None else {}
    response = {'ResponseMetadata': metadata}
    if code is not None:
        response['Error'] = error
    return ClientError(response, 'DescribeThings')


def _ssl_error():
    return SSLError(endpoint_url='https://ec2.us-east-1.amazonaws.com',
                    error='[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed')


# --------------------------------------------------------------------------
# helpers: fake checks run by the real engine (as tests/test_regress_lot132_core.py)
# --------------------------------------------------------------------------

def _entry(check_id, func):
    from kosty.core.models import CheckMetadata, FindingType
    return {'func': func, 'metadata': CheckMetadata(check_id=check_id, service='TEST', provider='aws',
                                                    finding_type=FindingType.SECURITY)}


def failing(make):
    """A check that contains the error *make()* (handle_check_error) and goes on."""
    from kosty.providers.aws.error_utils import handle_check_error

    def check(session, region, **kwargs):
        handle_check_error(make())
        return []
    return check


def raising(make):
    """A check that fails outright on the error *make()*."""
    def check(session, region, **kwargs):
        raise make()
    return check


def answered(session, region, **kwargs):
    return []


def _run(*funcs, regions=('us-east-1',), session=None):
    from kosty.core.engine import ScanEngine
    tasks = [(_entry(f"aws-test-{i:03d}", f), region) for i, f in enumerate(funcs, 1) for region in regions]
    return ScanEngine(max_workers=2)._run_tasks(tasks, session or object())


def _code(errors):
    from kosty.core.exit_codes import exit_code_for_errors
    return exit_code_for_errors(errors)


# --------------------------------------------------------------------------
# 1. A 5xx with a service-specific code is "AWS could not answer"
# --------------------------------------------------------------------------

@pytest.mark.parametrize('code', NAMED_5XX)
def test_named_5xx_everywhere_is_unavailable(code):
    """Bug: a 5xx whose code is service-specific counted as an answer: nothing was
    scanned, and the scan exited 0."""
    from kosty.providers.aws.error_utils import is_unavailable_error
    assert is_unavailable_error(_client_error(code, 500, request_id='r'))
    _findings, errors = _run(failing(lambda: _client_error(code, 500, request_id='r')),
                             failing(lambda: _client_error(code, 503, request_id='r')))
    assert _code(errors) == 5, errors
    assert '(HTTP 500)' in errors[0] + errors[1] and '(HTTP 503)' in errors[0] + errors[1]


@pytest.mark.parametrize('code', NAMED_5XX[:2])
def test_named_5xx_failing_a_check_is_5_not_1(code):
    """Bug: a check that failed outright on it gave 1 (a "plugin bug"), not 5."""
    _findings, errors = _run(raising(lambda: _client_error(code, 500)))
    assert errors == [f"aws-test-001 [us-east-1]: ClientError: An error occurred ({code}) when calling the "
                      f"DescribeThings operation: fake (HTTP 500)"]
    assert _code(errors) == 5


@pytest.mark.parametrize('code', NAMED_5XX[:2])
def test_named_5xx_next_to_an_answer_is_a_partial_outage(code):
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    _findings, errors = _run(failing(lambda: _client_error(code, 500)), answered)
    assert _code(errors) == 0 and len(errors) == 1 and errors[0].endswith(CONTAINED_SUFFIX)


@pytest.mark.parametrize('status,code', [(429, '429'), (429, ''), (429, None), (429, 'TooManyRequests'),
                                         (502, ''), (502, None), (500, 'Unknown')])
def test_code_less_429_and_5xx(status, code):
    """A proxy's 429 (code '429', or none in the query protocols) was an answer;
    a 5xx without code (S3 / query protocols: code '' or none) was too."""
    from kosty.core.exit_codes import is_unreachable_error
    from kosty.providers.aws.error_utils import describe_error, is_unavailable_error
    error = _client_error(code, status)
    assert is_unavailable_error(error)
    assert is_unreachable_error(f"aws-test-001 [us-east-1]: {describe_error(error)}")
    _findings, errors = _run(failing(lambda: _client_error(code, status)))
    assert _code(errors) == 5, errors


def test_the_note_is_not_repeated():
    """The message already says it: no note ("(503)", "(Throttling)")."""
    from kosty.providers.aws.error_utils import unanswered_note
    assert unanswered_note(_client_error('503', 503)) == ''
    assert unanswered_note(_client_error('429', 429)) == ''
    assert unanswered_note(_client_error('Throttling', 400)) == ''
    assert unanswered_note(_client_error('SlowDown', 503)) == ''
    assert unanswered_note(_client_error('InternalServerException', 500)) == ' (HTTP 500)'
    assert unanswered_note(_client_error('TooManyRequests', 429)) == ' (HTTP 429)'
    assert unanswered_note(KeyError('x')) == ''
    assert unanswered_note(ClientError({'Error': {'Code': 'X'}}, 'Op')) == ''
    assert unanswered_note(ClientError({'Error': {'Code': 'X'}, 'ResponseMetadata': {'HTTPStatusCode': '500'}},
                                       'Op')) == ''


@pytest.mark.parametrize('message,unreachable', [
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (ServiceException) when calling X: x (HTTP 500)", True),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (ServiceException) when calling X: x (HTTP 599)", True),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (X) when calling X: x (HTTP 429)", True),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (429) when calling X: x", True),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (403) when calling X: x (HTTP 403, not an AWS answer)",
     True),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (X) when calling X: x (HTTP 404)", False),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (X) when calling X: x (HTTP 4290)", False),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (X) when calling X: x (HTTP 403, an AWS answer)", False),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (4290) when calling X: x", False),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (X) when calling X: (HTTP 50)", False),
    ("aws-x-001 [us-east-1]: ClientError: An error occurred (X) when calling X: (HTTP 40, not an AWS answer)", False),
])
def test_messages_that_say_aws_could_not_answer(message, unreachable):
    from kosty.core.exit_codes import errors_hint, is_unreachable_error
    assert is_unreachable_error(message) is unreachable
    assert _code([message]) == (5 if unreachable else 1)   # a check that failed outright
    assert ('could not be reached' in errors_hint([message])) is unreachable


# --------------------------------------------------------------------------
# 2. A TLS failure is "unreachable", STS included
# --------------------------------------------------------------------------

def test_ssl_error_is_unreachable():
    """Bug: SSLError (a TLS-inspecting proxy, a certificate mismatch) was in no list:
    contained, the scan exited 0; failed outright (STS), 1."""
    from kosty.providers.aws.error_utils import is_unavailable_error
    assert is_unavailable_error(_ssl_error())
    _findings, errors = _run(failing(_ssl_error), failing(_ssl_error))
    assert _code(errors) == 5, errors
    _findings, errors = _run(raising(_ssl_error))
    assert _code(errors) == 5, errors
    _findings, errors = _run(failing(_ssl_error), answered)
    assert _code(errors) == 0, errors


def test_sts_tls_failure_is_sts_unavailable():
    """A role (kosty.yaml role_arn, ~/.aws/config) whose STS fails the handshake:
    "STS unavailable" (5), not a refused role (3). Named 5xx / proxy pages too."""
    from kosty.core.config import _sts_unavailable
    from kosty.providers.aws.session_utils import describe_credentials_error
    for error in (_ssl_error(), _client_error('InternalServerError', 500), _client_error(None, 407),
                  _client_error('ThrottledException'), _client_error('IDPCommunicationError', 400, 'r')):
        assert _sts_unavailable(error), error
        assert describe_credentials_error(error)[0] == 'unavailable'
    for error in (_client_error('AccessDenied', 403), _client_error('AccessDenied', 403, request_id='r'),
                  _client_error('403', 403, request_id='r'), KeyError('x')):
        assert not _sts_unavailable(error), error


def test_assume_role_failing_with_a_5xx_is_not_a_refused_role():
    from unittest.mock import patch
    from kosty.providers.aws import session_utils
    error = ClientError({'Error': {'Code': 'InternalServerError', 'Message': 'x'},
                         'ResponseMetadata': {'HTTPStatusCode': 500, 'RequestId': 'r'}}, 'AssumeRole')
    from kosty.core.exceptions import AWSUnavailableError
    with patch.object(session_utils, 'get_account_id', side_effect=error):
        with pytest.raises(AWSUnavailableError):   # STS unavailable (exit 5, lot 183), not refused (3)
            session_utils.rejected_credentials(object())
    refused = ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'x'},
                           'ResponseMetadata': {'HTTPStatusCode': 403, 'RequestId': 'r'}}, 'AssumeRole')
    with patch.object(session_utils, 'get_account_id', side_effect=refused):
        assert session_utils.rejected_credentials(object()) == 'AccessDenied on AssumeRole'


# --------------------------------------------------------------------------
# 3. Every throttling code botocore retries
# --------------------------------------------------------------------------

@pytest.mark.parametrize('code', NEW_THROTTLING)
def test_botocore_throttling_codes(code):
    """Bug: EC2ThrottledException, ProvisionedThroughputExceededException ... after the
    retries contained: exit 0 with nothing scanned; failed outright: 1."""
    from kosty.core.exit_codes import is_unreachable_error
    from kosty.providers.aws.error_utils import is_unavailable_error
    assert is_unavailable_error(_client_error(code))
    assert is_unreachable_error(f"aws-test-001 [us-east-1]: ClientError: An error occurred ({code}) when calling X")
    _findings, errors = _run(failing(lambda: _client_error(code)))
    assert _code(errors) == 5
    _findings, errors = _run(raising(lambda: _client_error(code)))
    assert _code(errors) == 5


def test_every_botocore_throttling_code_is_known():
    """botocore's own list (retries/standard.py) but LimitExceededException, which
    most services use for a quota (a real answer), not for throttling."""
    from botocore.retries.standard import ThrottledRetryableChecker
    from kosty.providers.aws.error_utils import TRANSIENT_ERROR_CODES
    botocore_codes = set(ThrottledRetryableChecker._THROTTLED_ERROR_CODES) - {'LimitExceededException'}
    assert botocore_codes <= set(TRANSIENT_ERROR_CODES)
    assert 'LimitExceededException' not in TRANSIENT_ERROR_CODES


# --------------------------------------------------------------------------
# 4. A proxy's page (no AWS request id, no AWS error code) is no AWS answer
# --------------------------------------------------------------------------

def _http(status):
    return SimpleNamespace(status_code=status)


def _parsed(code=None, request_id=None):
    parsed = {'ResponseMetadata': {'RequestId': request_id} if request_id is not None else {}}
    if code is not None:
        parsed['Error'] = {'Code': code}
    return parsed


@pytest.mark.parametrize('status,code,request_id,answer', [
    (403, None, None, False), (403, '', None, False), (403, '403', None, False), (404, '404', '', False),
    (407, '407', None, False), (301, None, None, False),
    (403, '403', 'r', True), (404, '404', 'r', True),     # S3 HeadBucket / HeadObject: AWS's answer
    (403, 'AccessDenied', None, True), (404, 'NoSuchBucketPolicy', None, True),   # named: an AWS error
    (400, 'ValidationException', None, True),
    (200, None, None, True), (204, None, None, True), (200, '', None, True),   # a success, whatever it says
    (500, 'InternalServerException', 'r', False), (429, None, 'r', False), (503, 'SlowDown', 'r', False),
    (400, 'ProvisionedThroughputExceededException', 'r', False),
])
def test_what_is_an_answer(status, code, request_id, answer):
    from kosty.providers.aws.error_utils import collect_contained_errors, is_unavailable_error, record_aws_answer
    with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
        record_aws_answer(http_response=_http(status), parsed=_parsed(code, request_id))
    assert contained.messages.aws_answered is answer
    if status >= 300:
        assert is_unavailable_error(_client_error(code, status, request_id)) is not answer


@pytest.mark.parametrize('status', [403, 404, 407])
def test_proxy_pages_everywhere_is_unavailable(status):
    """Bug: a proxy's 403 / 404 / 407 HTML page for every endpoint counted as an
    answer: nothing was scanned, exit 0."""
    from kosty.providers.aws.error_utils import NOT_AN_AWS_ANSWER, unanswered_note
    assert unanswered_note(_client_error(str(status), status)) == f" (HTTP {status}, {NOT_AN_AWS_ANSWER})"
    _findings, errors = _run(failing(lambda: _client_error(str(status), status)),
                             failing(lambda: _client_error(None, status)))
    assert _code(errors) == 5, errors
    _findings, errors = _run(failing(lambda: _client_error(str(status), status)), answered)
    assert _code(errors) == 0, errors


def test_real_aws_answers_are_answers():
    """An AWS error (named code, or a numeric one with its request id: S3 HEAD) is
    an answer: a scan that only got such errors is no outage."""
    from kosty.providers.aws.error_utils import unanswered_note
    for error in (_client_error('404', 404, request_id='r'), _client_error('AccessDenied', 403),
                  _client_error('ValidationException', 400)):
        assert unanswered_note(error) == ''
    _findings, errors = _run(failing(lambda: _client_error('404', 404, request_id='r')))
    assert _code(errors) == 0


# Real botocore clients against a local server: what the after-call handler sees

class _Page(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def log_message(self, *args):
        pass

    def _any(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        status, body, content_type, headers = self.server.response
        body = b'' if self.command == 'HEAD' else body
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        for name, value in headers.items():
            self.send_header(name, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    do_GET = do_POST = do_PUT = do_HEAD = _any


@pytest.fixture
def page_server():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Page)
    threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


CALLS = {'ec2': lambda c: c.describe_volumes(), 'iam': lambda c: c.list_users(),
         'dynamodb': lambda c: c.list_tables(), 'lambda': lambda c: c.list_functions(),
         's3': lambda c: c.list_buckets(), 's3-head': lambda c: c.head_bucket(Bucket='b'),
         'cloudwatch': lambda c: c.describe_alarms(), 'bedrock': lambda c: c.list_foundation_models(),
         'sts': lambda c: c.get_caller_identity()}


def _call(server, service, response):
    """(aws_answered, error) of one real client call answered by *response*."""
    import boto3
    from botocore.config import Config
    from kosty.providers.aws.boto_session import wrap_session
    from kosty.providers.aws.error_utils import collect_contained_errors
    server.response = response
    session = wrap_session(boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake',
                                         region_name='us-east-1'))
    client = session.client(service.split('-')[0], endpoint_url=f"http://127.0.0.1:{server.server_address[1]}",
                            config=Config(retries={'max_attempts': 1, 'mode': 'standard'}))
    with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
        try:
            CALLS[service](client)
            error = None
        except Exception as exc:   # noqa: BLE001 - ClientError, ResponseParserError
            error = exc
    return contained.messages.aws_answered, error


# A real proxy's page: Squid's is not well-formed XML (unclosed <meta>, <br>)
SQUID = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN"><html><head><meta http-equiv="Content-Type" '
         b'content="text/html; charset=utf-8"><title>ERROR: Access Denied</title></head><body><p>Blocked<br>'
         b'</body></html>')
PAGES = {'html': b'<html><body>proxy</body></html>', 'squid': SQUID, 'empty': b''}


@pytest.mark.parametrize('service', sorted(CALLS))
@pytest.mark.parametrize('page', sorted(PAGES))
@pytest.mark.parametrize('status', [403, 407, 429, 500])
def test_real_clients_proxy_pages(page_server, service, page, status):
    """Bug (review): a malformed page or an empty 407 made botocore raise
    ResponseParserError on query / EC2-protocol services (EC2, IAM, STS ...): no
    after-call answer, but no "AWS could not answer" error either: exit 0 (STS: 1)."""
    from kosty.core.config import _sts_unavailable
    from kosty.core.exit_codes import is_unreachable_error
    from kosty.providers.aws.error_utils import describe_error, is_unavailable_error
    aws_answered, error = _call(page_server, service, (status, PAGES[page], 'text/html', {}))
    assert aws_answered is False
    assert error is not None and is_unavailable_error(error), repr(error)
    assert is_unreachable_error(f"aws-test-001 [us-east-1]: {describe_error(error)}")
    assert _code([f"aws-test-001 [us-east-1]: {describe_error(error)}"]) == 5   # a check that failed on it
    if service == 'sts':
        assert _sts_unavailable(error)


@pytest.mark.parametrize('service', ['ec2', 'iam', 'sts'])
def test_response_parser_error_is_unreachable(page_server, service):
    from botocore.parsers import ResponseParserError
    _aws_answered, error = _call(page_server, service, (407, b'', 'text/html', {}))
    assert isinstance(error, ResponseParserError)
    _findings, errors = _run(failing(lambda: error), failing(lambda: error))
    assert _code(errors) == 5, errors
    _findings, errors = _run(failing(lambda: error), answered)
    assert _code(errors) == 0, errors


# (not CloudWatch: a query-protocol service before botocore 1.42 cannot parse an empty body)
@pytest.mark.parametrize('service', ['dynamodb', 'lambda', 's3', 's3-head', 'bedrock'])
def test_real_clients_numeric_code_with_request_id(page_server, service):
    """The handler sees the request id of every protocol (x-amzn-RequestId,
    S3's x-amz-request-id): a 404 without body from AWS is an answer."""
    from kosty.providers.aws.error_utils import is_unavailable_error
    header = 'x-amz-request-id' if service.startswith('s3') else 'x-amzn-RequestId'
    aws_answered, error = _call(page_server, service, (404, b'', 'application/xml', {header: 'REQ1'}))
    assert aws_answered is True
    assert error.response['ResponseMetadata']['RequestId'] == 'REQ1'
    assert not is_unavailable_error(error)


@pytest.mark.parametrize('service', ['iam', 'dynamodb', 'lambda', 's3'])
def test_real_clients_named_5xx(page_server, service):
    from kosty.providers.aws.error_utils import describe_error, is_unavailable_error
    if service == 'iam':
        response = (500, b'<ErrorResponse><Error><Code>ServiceFailure</Code><Message>x</Message></Error>'
                    b'<RequestId>REQ1</RequestId></ErrorResponse>', 'text/xml', {})
    elif service == 's3':
        response = (500, b'<Error><Code>InternalError</Code><Message>x</Message></Error>', 'application/xml',
                    {'x-amz-request-id': 'REQ1'})
    else:
        response = (500, json.dumps({'__type': 'InternalServerError', 'message': 'x'}).encode(),
                    'application/x-amz-json-1.0', {'x-amzn-RequestId': 'REQ1', 'x-amzn-ErrorType': 'ServiceException'})
    aws_answered, error = _call(page_server, service, response)
    assert aws_answered is False and is_unavailable_error(error)
    assert error.response['ResponseMetadata']['RequestId'] == 'REQ1'
    assert describe_error(error).endswith(' (HTTP 500)') or 'InternalError' in describe_error(error)


# --------------------------------------------------------------------------
# 5. A check that called no AWS answered nothing (once public exposure no
#    longer fails for an unreachable region, the scan-wide rule must hold alone)
# --------------------------------------------------------------------------

@pytest.fixture
def real_session(tmp_path, monkeypatch):
    """A boto3 session with fake keys, no AWS config of the user, one attempt."""
    import boto3
    for name in [n for n in os.environ if n.startswith('AWS_')]:
        monkeypatch.delenv(name)
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'none'))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'none'))
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    return boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake', region_name='us-east-1')


def calling(endpoint, swallow=False):
    """A check that calls DynamoDB at *endpoint* (contains the error, or swallows it)."""
    from kosty.providers.aws.error_utils import handle_check_error

    def check(session, region, **kwargs):
        try:
            session.client('dynamodb', region_name=region, endpoint_url=endpoint).list_tables()
        except Exception as exc:   # noqa: BLE001
            if not swallow:
                handle_check_error(exc)
        return []
    return check


def test_a_check_that_called_no_aws_is_no_answer(real_session):
    """Bug (hidden by aws-exposure-001 failing outright until lot 136): bedrock-007
    returns at once outside the primary region, without calling AWS; it counted as
    "answered", so `kosty audit --regions a,b` with AWS down exited 0."""
    _findings, errors = _run(calling(REFUSED), answered, session=real_session)
    assert _code(errors) == 5, errors
    _findings, errors = _run(calling(REFUSED), answered, regions=('us-east-1', 'eu-west-1'), session=real_session)
    assert _code(errors) == 5, errors


def test_a_call_whose_error_was_swallowed_is_no_answer(real_session):
    """A check that called AWS, got no answer and swallowed the error answered nothing."""
    _findings, errors = _run(calling(REFUSED), calling(REFUSED, swallow=True), session=real_session)
    assert _code(errors) == 5, errors


def test_a_real_answer_still_counts(real_session, page_server):
    page_server.response = (200, b'{}', 'application/x-amz-json-1.0', {})
    ok = f"http://127.0.0.1:{page_server.server_address[1]}"
    _findings, errors = _run(calling(REFUSED), calling(ok), answered, session=real_session)
    assert _code(errors) == 0 and len(errors) == 1, errors


def test_without_observable_calls_a_silent_check_still_counts():
    """Test doubles (no botocore client anywhere): unknown is an answer, as before."""
    _findings, errors = _run(failing(_ssl_error), answered)
    assert _code(errors) == 0


def test_record_aws_call():
    from kosty.providers.aws.error_utils import collect_contained_errors, record_aws_call
    record_aws_call()   # outside a check: nothing happens
    with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
        assert contained.messages.aws_called is False
        record_aws_call(model=None, params={})
    assert contained.messages.aws_called is True and contained.messages.aws_answered is False


# --------------------------------------------------------------------------
# 6. Organization messages carry the note too
# --------------------------------------------------------------------------

@pytest.mark.parametrize('scan', ['service', 'audit'])
def test_organization_account_not_scanned_on_a_named_5xx(clean_registry, monkeypatch, scan):
    """AssumeRole into a member account answered by a 5xx with STS's own code: the
    account was not scanned because AWS could not answer (5), not a plugin bug (1)."""
    from unittest.mock import AsyncMock, MagicMock
    from kosty.core.engine_scanner import EngineScanner
    clean_registry._checks['aws-test-001'] = _entry('aws-test-001', answered)
    scanner = EngineScanner(True, ['us-east-1'], 2, session=MagicMock(), load_plugins=False)

    async def session_for(session, account_id, caller):
        if account_id == '111111111111':
            raise _client_error('InternalServerException', 500)
        return object()
    monkeypatch.setattr(scanner, '_validate_organization_access', AsyncMock(return_value=True))
    monkeypatch.setattr(scanner, '_session_for', session_for)
    monkeypatch.setattr(scanner, '_caller_account', AsyncMock(return_value='000000000099'))
    monkeypatch.setattr(scanner, '_list_org_accounts', AsyncMock(return_value=['111111111111', '222222222222']))
    if scan == 'service':
        errors = asyncio.run(scanner.run_service_across_organization(service='TEST')).errors
    else:
        asyncio.run(scanner._run_organization_scan([]))
        errors = scanner.errors
    assert any('account not scanned' in e and e.endswith('(HTTP 500)') for e in errors), errors
    assert _code(errors) == 5


ORG_FAILURES = {'named-5xx': lambda: _client_error('InternalServerException', 500),
                'service-exception': lambda: _client_error('ServiceException', 503),
                'proxy-403': lambda: _client_error(None, 403)}


def _org_scanner(monkeypatch, make, fail):
    """An organization scanner whose Organizations client fails *fail* ('list_accounts':
    the access validation; 'paginate': the account listing) with *make()*."""
    from unittest.mock import AsyncMock, MagicMock
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ['us-east-1'], 2, session=MagicMock(), load_plugins=False)
    client = MagicMock()
    if fail == 'list_accounts':
        client.list_accounts.side_effect = make()
    else:
        client.get_paginator.return_value.paginate.side_effect = make()
    session = MagicMock()
    session.client.return_value = client
    monkeypatch.setattr(scanner, '_org_session', AsyncMock(return_value=session))
    monkeypatch.setattr(scanner, '_boto_config', lambda *a, **k: None)
    return scanner


@pytest.mark.parametrize('failure', sorted(ORG_FAILURES))
@pytest.mark.parametrize('scan', ['service', 'audit'])
def test_organization_validation_failing_on_aws_is_5(clean_registry, monkeypatch, capsys, failure, scan):
    """Organizations answering a 5xx with its own code, or a proxy's page, while
    validating access: "could not answer" (5), not a general error (1)."""
    scanner = _org_scanner(monkeypatch, ORG_FAILURES[failure], 'list_accounts')
    if scan == 'service':
        errors = asyncio.run(scanner.run_service_across_organization(service='TEST')).errors
    else:
        asyncio.run(scanner.run_comprehensive_scan())
        errors = scanner.errors
    assert errors and errors[0].startswith('organization: access validation failed: ClientError'), errors
    assert '(HTTP ' in errors[0], errors
    assert _code(errors) == 5, errors


@pytest.mark.parametrize('failure', sorted(ORG_FAILURES))
def test_organization_listing_failing_on_aws_is_5(clean_registry, monkeypatch, capsys, failure):
    from unittest.mock import AsyncMock
    scanner = _org_scanner(monkeypatch, ORG_FAILURES[failure], 'paginate')
    monkeypatch.setattr(scanner, '_validate_organization_access', AsyncMock(return_value=True))
    errors = asyncio.run(scanner.run_service_across_organization(service='TEST')).errors
    assert errors and errors[0].startswith('organization: no account to scan: ClientError'), errors
    assert '(HTTP ' in errors[0], errors
    assert _code(errors) == 5, errors


def test_account_not_scanned_on_a_named_5xx_is_5():
    from kosty.providers.aws.error_utils import describe_error
    error = _client_error('InternalServerException', 500)
    assert _code([f"111111111111: account not scanned: {describe_error(error)}"]) == 5
    assert _code([f"organization: access validation failed: {describe_error(error)}"]) == 5
    assert _code([f"111111111111: account not scanned: {describe_error(_ssl_error())}"]) == 5


# --------------------------------------------------------------------------
# 7. Public exposure: one region down is a partial outage
# --------------------------------------------------------------------------

def _exposure_tasks():
    from unittest.mock import MagicMock
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService

    def check(session, region, **kwargs):
        return PublicExposureService().audit(MagicMock(), region, primary_region='us-east-1')
    return [(_entry('aws-exposure-001', check), 'us-east-1'), (_entry('aws-exposure-001', check), 'eu-west-1')]


def _sections_raising(error):
    """PublicExposureService with its SQS section raising *error* (not contained) and
    its SNS section finding one exposed topic."""
    from unittest.mock import patch
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    names = [n for n in dir(PublicExposureService) if n.startswith('_check_')]
    patches = {n: (lambda self, *a, **k: []) for n in names}

    def sqs(self, *args, **kwargs):
        raise error
    patches['_check_sqs_public'] = sqs
    patches['_check_sns_public'] = lambda self, *a, **k: [{'ResourceId': 'topic'}]
    return patch.multiple(PublicExposureService, **patches)


def test_public_exposure_permission_error_outside_the_engine_is_raised():
    """Called directly (no engine collector), a denied section is raised."""
    from unittest.mock import MagicMock
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    with _sections_raising(_client_error('AccessDenied', 403, request_id='r')):
        with pytest.raises(ClientError):
            PublicExposureService().audit(MagicMock(), 'us-east-1', primary_region='us-east-1')


def test_public_exposure_other_error_outside_the_engine_keeps_the_results():
    from unittest.mock import MagicMock
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    with _sections_raising(KeyError('x')):
        assert PublicExposureService().audit(MagicMock(), 'us-east-1',
                                             primary_region='us-east-1') == [{'ResourceId': 'topic'}]


@pytest.mark.parametrize('make,code', [(lambda: _client_error('AccessDenied', 403, request_id='r'), 4),
                                       (lambda: EndpointConnectionError(endpoint_url='https://x'), 0),
                                       (lambda: KeyError('x'), 0)])
def test_public_exposure_section_error_under_the_engine_is_recorded(make, code):
    """Under the engine a section's error is recorded (exit 4 for a denial), and the
    other sections' findings are kept."""
    from unittest.mock import MagicMock
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    with _sections_raising(make()):
        with collect_contained_errors('aws-exposure-001', 'us-east-1') as collector:
            results = PublicExposureService().audit(MagicMock(), 'us-east-1', primary_region='us-east-1')
    assert results == [{'ResourceId': 'topic'}]
    assert len(collector.messages) == 1 and _code(collector.messages) == code


@pytest.mark.parametrize('make', [lambda: EndpointConnectionError(endpoint_url='https://x'),
                                  lambda: _client_error('Throttling'), _ssl_error])
def test_public_exposure_one_region_down(make):
    """Maintainer's decision: aws-exposure-001 raised when every section of a
    region could not answer: one region down failed the whole check and
    `kosty audit` / `public-exposure` exited 5 on a partial outage."""
    from unittest.mock import patch
    from kosty.core.engine import ScanEngine
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, handle_check_error
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    down = {'eu-west-1'}

    def section(name):
        def run(self, session, region, *args, **kwargs):
            # CloudFront / ECR Public (global) only run on the primary region
            if region in down and (name not in ('_check_cloudfront', '_check_ecr_public') or region == 'us-east-1'):
                handle_check_error(make())
            return []
        return run
    names = [n for n in dir(PublicExposureService) if n.startswith('_check_')]
    with patch.multiple(PublicExposureService, **{n: section(n) for n in names}):
        _findings, errors = ScanEngine(max_workers=2)._run_tasks(_exposure_tasks(), object())
        assert errors and all('[eu-west-1]' in e and e.endswith(CONTAINED_SUFFIX) for e in errors)
        assert _code(errors) == 0
        down.add('us-east-1')
        _findings, errors = ScanEngine(max_workers=2)._run_tasks(_exposure_tasks(), object())
        assert _code(errors) == 5


# --------------------------------------------------------------------------
# 8. Real commands, offline (fake AWS on 127.0.0.1, every other host blocked)
# --------------------------------------------------------------------------

GUARD = '''
import ipaddress, os, socket
_LOG = os.environ['KOSTY_TEST_GUARD_LOG']
def _local(host):
    # an address of the loopback only: '127.evil.example' is a name (a real DNS lookup, lot 193)
    if host in ('localhost', None, ''):
        return True
    try:
        address = ipaddress.ip_address(host.decode() if isinstance(host, bytes) else str(host).split('%')[0])
    except ValueError:
        return False
    mapped = getattr(address, 'ipv4_mapped', None)   # ::ffff:127.0.0.1
    return address.is_loopback or (mapped is not None and mapped.is_loopback)
def _blocked(host):
    with open(_LOG, 'a') as f:
        f.write(str(host) + chr(10))
    raise OSError('blocked by the lot 136 test guard: ' + str(host))
_gai, _connect = socket.getaddrinfo, socket.socket.connect
def getaddrinfo(host, *a, **k):
    return _gai(host, *a, **k) if _local(host) else _blocked(host)
def connect(self, address):
    if isinstance(address, tuple) and not _local(address[0]):
        _blocked(address[0])
    return _connect(self, address)
socket.getaddrinfo, socket.socket.connect = getaddrinfo, connect
''' + SHARE_BOTOCORE_CONNECTIONS

XML_SERVICES = {'s3', 'cloudfront', 'route53'}


def _cbor_map(items):
    out = bytes([0xa0 + len(items)])
    for key, value in items.items():
        for text in (key, value):
            data = text.encode()
            out += (bytes([0x60 + len(data)]) if len(data) < 24 else bytes([0x78, len(data)])) + data
    return out


def _fake_aws(rule):
    """AWS on 127.0.0.1, every protocol. *rule*(service, region) gives the mode of a
    call: ok (empty answers), throttle, deny, named:<code> (HTTP 500 with that code),
    html:<status> (a proxy's page). STS always answers."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def _send(self, status, body, content_type, headers=None):
            body = body.encode() if isinstance(body, str) else body
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _any(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
            scope = re.search(r'Credential=[^/]+/\d+/([^/]+)/([^/]+)/', self.headers.get('Authorization', ''))
            region, service = scope.groups() if scope else ('', '')
            target = self.headers.get('X-Amz-Target', '')
            cbor = 'rpc-v2-cbor' in (self.headers.get('smithy-protocol') or '')
            query = {}
            if not target and not cbor and body and b'Action=' in body:
                query = {k: v[0] for k, v in urllib.parse.parse_qs(body.decode()).items()}
            mode = rule(service, region)
            if mode.startswith('squid:'):   # a real proxy's page: not well-formed XML
                return self._send(int(mode[6:]), SQUID, 'text/html')
            if mode.startswith('empty:'):
                return self._send(int(mode[6:]), b'', 'text/html')
            if service == 'sts':
                return self._send(200, '<GetCallerIdentityResponse><GetCallerIdentityResult>'
                                       '<Arn>arn:aws:iam::111111111111:user/u</Arn><UserId>AIDA</UserId>'
                                       '<Account>111111111111</Account></GetCallerIdentityResult>'
                                       '</GetCallerIdentityResponse>', 'text/xml')
            if service == 'organizations' and target.endswith('ListAccounts') and mode == 'ok':
                return self._send(200, json.dumps({'Accounts': [{'Id': '111111111111', 'State': 'ACTIVE',
                                                                 'Status': 'ACTIVE'}]}),
                                  'application/x-amz-json-1.1')
            if mode.startswith('html:'):
                return self._send(int(mode[5:]), '<html><body>Blocked by proxy</body></html>', 'text/html')
            protocol = 'cbor' if cbor else 'json' if target else 'query' if query else 'rest'
            if mode == 'ok':
                if protocol == 'cbor':
                    return self._send(200, b'\xa0', 'application/cbor', {'smithy-protocol': 'rpc-v2-cbor'})
                if protocol == 'json':
                    return self._send(200, '{}', 'application/x-amz-json-1.1')
                if protocol == 'query':
                    action = query['Action']
                    return self._send(200, f'<{action}Response><{action}Result></{action}Result>'
                                           f'<requestId>r</requestId></{action}Response>', 'text/xml')
                if service in XML_SERVICES or body[:1] == b'<':
                    return self._send(200, '<R xmlns="http://s3.amazonaws.com/doc/2006-03-01/"></R>',
                                      'application/xml')
                return self._send(200, '{}', 'application/json')
            status, code = {'throttle': (400, 'ThrottlingException'), 'deny': (403, 'AccessDenied')}.get(
                mode, (500, mode[6:]))
            if service in XML_SERVICES:
                code = {'ThrottlingException': 'SlowDown'}.get(code, code)
                status = 503 if code == 'SlowDown' else status
            elif protocol == 'query':
                code = {'ThrottlingException': 'Throttling'}.get(code, code)
            elif code == 'AccessDenied':
                code = 'AccessDeniedException'
            if protocol == 'json':
                return self._send(status, json.dumps({'__type': code, 'message': 'x'}), 'application/x-amz-json-1.1')
            if protocol == 'cbor':
                return self._send(status, _cbor_map({'__type': code, 'message': 'x'}), 'application/cbor',
                                  {'smithy-protocol': 'rpc-v2-cbor'})
            if protocol == 'query' or service in XML_SERVICES:
                return self._send(status, f'<ErrorResponse><Error><Code>{code}</Code><Message>x</Message></Error>'
                                          f'<Errors><Error><Code>{code}</Code><Message>x</Message></Error></Errors>'
                                          f'<RequestId>r</RequestId></ErrorResponse>', 'text/xml')
            return self._send(status, json.dumps({'message': 'x'}), 'application/json', {'x-amzn-ErrorType': code})
        do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _any

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True
    threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope='module')
def fake_aws():
    """fake_aws(name, rule): the URL of a fake AWS answering by *rule* (one per name)."""
    servers = {}

    def get(name, rule=None):
        if name not in servers:
            servers[name] = _fake_aws(rule or (lambda service, region, mode=name: mode))
        return servers[name][1]
    yield get
    for server, _url in servers.values():
        server.shutdown()
        server.server_close()


@pytest.fixture
def kosty(tmp_path, fake_aws):
    """Run `python -m kosty` offline: scratch HOME and AWS files, fake keys, AWS on
    127.0.0.1 (STS included), any other host refused (and recorded)."""
    guard = tmp_path / 'guard'
    guard.mkdir()
    (guard / 'sitecustomize.py').write_text(GUARD, encoding='utf-8')
    log = tmp_path / 'blocked.log'

    def run(args, endpoint=None, sts=None, regions='us-east-1', config=None, credentials=True, **extra):
        (tmp_path / 'awsconfig').write_text("[default]\nregion = us-east-1\n", encoding='utf-8')
        (tmp_path / 'awscreds').write_text(
            "[default]\naws_access_key_id = AKIAFAKEFAKEFAKE\naws_secret_access_key = fake\n" if credentials else "",
            encoding='utf-8')
        if config:
            (tmp_path / 'kosty.yaml').write_text(config, encoding='utf-8')
        env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'KOSTY_', 'PYTHON'))}
        env.update(HOME=str(tmp_path), USERPROFILE=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / 'awsconfig'),
                   AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'awscreds'), AWS_EC2_METADATA_DISABLED='true',
                   AWS_MAX_ATTEMPTS='1', AWS_ENDPOINT_URL=endpoint or fake_aws('ok'),
                   AWS_ENDPOINT_URL_STS=sts or fake_aws('ok'),
                   PYTHONPATH=os.pathsep.join([str(guard), ROOT]), KOSTY_TEST_GUARD_LOG=str(log))
        env.update(extra)
        result = subprocess.run([sys.executable, '-m', 'kosty', *args, '--regions', regions], cwd=str(tmp_path),
                                env=env, capture_output=True, text=True, encoding='utf-8', errors='replace',
                                timeout=300)
        blocked = log.read_text(encoding='utf-8').split() if log.exists() else []
        assert not [h for h in blocked if 'amazonaws' in h or not h.startswith('111111111111.')], blocked
        return result
    return run


def _https(url):
    return url.replace('http://', 'https://')   # a TLS handshake with a plain HTTP server fails


@pytest.mark.parametrize('mode', ['named:InternalServerException', 'named:ServiceException',
                                  'named:InternalServerError', 'named:ServiceFailure'])
@pytest.mark.parametrize('command', [['lambda', 'audit'], ['ai', 'bedrock', 'audit'], ['iam', 'audit']],
                         ids=' '.join)
def test_named_5xx_command_exits_5(kosty, fake_aws, mode, command):
    """Bug: every endpoint answering HTTP 500 InternalServerException / ServiceException
    ... exited 0 (nothing scanned)."""
    result = kosty(command, endpoint=fake_aws(mode))
    assert result.returncode == 5, result.stderr[-2000:]
    assert 'AWS could not be reached' in result.stderr


def test_named_5xx_full_audit_exits_5(kosty, fake_aws):
    result = kosty(['audit'], endpoint=fake_aws('named:InternalServerException'))
    assert result.returncode == 5, result.stderr[-2000:]


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['audit']], ids=' '.join)
def test_tls_failure_exits_5(kosty, fake_aws, command):
    """Bug: every endpoint but STS failing the TLS handshake exited 0."""
    result = kosty(command, endpoint=_https(fake_aws('ok')))
    assert result.returncode == 5, result.stderr[-2000:]
    assert 'SSLError' in result.stderr or 'could not be reached' in result.stderr


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['public-exposure']], ids=' '.join)
def test_sts_tls_failure_exits_5(kosty, fake_aws, command):
    """Bug: STS failing the TLS handshake (every check failed on the account id) exited 1."""
    result = kosty(command, sts=_https(fake_aws('ok')))
    assert result.returncode == 5, result.stderr[-2000:]


@pytest.mark.parametrize('mode', ['html:403', 'html:404', 'html:407', 'html:429'])
@pytest.mark.parametrize('command', [['ec2', 'audit'], ['lambda', 'audit'], ['s3', 'audit']], ids=' '.join)
def test_proxy_pages_exit_5(kosty, fake_aws, mode, command):
    """Bug: a proxy's HTML 403 / 404 / 407 page (and a code-less 429) for every
    endpoint but STS counted as an answer: exit 0, nothing scanned."""
    result = kosty(command, endpoint=fake_aws(mode))
    assert result.returncode == 5, result.stderr[-2000:]


def test_proxy_pages_full_audit_exits_5(kosty, fake_aws):
    result = kosty(['audit'], endpoint=fake_aws('html:403'))
    assert result.returncode == 5, result.stderr[-2000:]


@pytest.mark.parametrize('mode', ['squid:403', 'empty:407'])
@pytest.mark.parametrize('command', [['ec2', 'audit'], ['iam', 'audit'], ['sg', 'audit'], ['rds', 'audit'],
                                     ['ec2', 'check-ssh-open'], ['public-exposure'], ['ai', 'audit'], ['audit']],
                         ids=' '.join)
def test_real_proxy_pages_exit_5(kosty, fake_aws, mode, command):
    """Bug (review): a Squid-style page (not well-formed XML) or an empty 407 for
    every endpoint but STS: ResponseParserError on EC2 / IAM / RDS ..., counted as
    an answer: exit 0, nothing scanned."""
    result = kosty(command, endpoint=fake_aws(mode))
    assert result.returncode == 5, result.stderr[-2000:]


@pytest.mark.parametrize('mode', ['squid:403', 'empty:407'])
@pytest.mark.parametrize('command', [['ec2', 'audit'], ['audit']], ids=' '.join)
def test_sts_proxy_page_exits_5(kosty, fake_aws, mode, command):
    """Bug (review): STS answered by such a page exited 1 (every check failed on
    the account id with ResponseParserError, "a plugin bug")."""
    result = kosty(command, sts=fake_aws(mode))
    assert result.returncode == 5, result.stderr[-2000:]


def _region_down(mode):
    return lambda service, region: mode if region == 'eu-west-1' else 'ok'


@pytest.mark.parametrize('mode', ['throttle', 'html:503', 'named:InternalServerException'])
@pytest.mark.parametrize('command', [['public-exposure'], ['audit']], ids=' '.join)
def test_one_region_down_is_a_partial_outage(kosty, fake_aws, mode, command):
    """Maintainer's decision: one region down made aws-exposure-001 fail outright,
    so `kosty audit` / `public-exposure` exited 5 on a partial outage."""
    result = kosty(command, endpoint=fake_aws(f'eu-west-1:{mode}', _region_down(mode)),
                   regions='us-east-1,eu-west-1')
    assert result.returncode == 0, result.stderr[-2000:]
    assert 'could not complete or returned partial results (AWS could not be reached' in result.stderr


@pytest.mark.parametrize('command', [['public-exposure'], ['audit']], ids=' '.join)
def test_every_region_down_still_exits_5(kosty, fake_aws, command):
    result = kosty(command, endpoint=fake_aws('throttle'), regions='us-east-1,eu-west-1')
    assert result.returncode == 5, result.stderr[-2000:]


# neighbours: what must not change

@pytest.mark.parametrize('command', [['ec2', 'audit'], ['iam', 'audit'], ['s3', 'audit'], ['lambda', 'audit'],
                                     ['ai', 'audit'], ['public-exposure'], ['audit'],
                                     ['audit', '--organization'], ['ec2', 'audit', '--organization'],
                                     ['ai', 'audit', '--organization']], ids=' '.join)
def test_healthy_scan_exits_0(kosty, command):
    result = kosty(command)
    assert result.returncode == 0, result.stderr[-2000:]


def test_healthy_profiles_exit_0(kosty):
    result = kosty(['audit', '--profiles'], config="profiles:\n  a: {}\n  b: {}\n")
    assert result.returncode == 0, result.stderr[-2000:]


def test_partial_outage_keeps_exit_0(kosty, fake_aws):
    """Only EC2 answers; everything else gets a named 5xx."""
    result = kosty(['audit'], endpoint=fake_aws('named:InternalServerException'),
                   AWS_ENDPOINT_URL_EC2=fake_aws('ok'))
    assert result.returncode == 0, result.stderr[-2000:]


def test_unreachable_still_exits_5(kosty):
    result = kosty(['ec2', 'audit'], endpoint=REFUSED)
    assert result.returncode == 5, result.stderr[-2000:]


def test_denied_still_exits_4(kosty, fake_aws):
    result = kosty(['iam', 'audit'], endpoint=fake_aws('deny'))
    assert result.returncode == 4, result.stderr[-2000:]


def test_no_credentials_still_exits_3(kosty):
    result = kosty(['ec2', 'audit'], credentials=False)
    assert result.returncode == 3, result.stderr[-2000:]


@pytest.mark.parametrize('command', [['ai', 'audit'], ['audit']], ids=' '.join)
def test_bedrock_without_an_endpoint_keeps_exit_0(kosty, command):
    """Bedrock in a region without a Bedrock endpoint, everything else answering."""
    result = kosty(command, AWS_ENDPOINT_URL_BEDROCK=REFUSED, AWS_ENDPOINT_URL_BEDROCK_AGENT=REFUSED)
    assert result.returncode == 0, result.stderr[-2000:]
