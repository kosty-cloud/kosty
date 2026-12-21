"""Regression tests for lot 140 (3.13.1, 34th audit, core).

- a proxy answering every AWS call with an HTML page and HTTP 200 (the block or
  "caution" page of a TLS-inspecting proxy: Zscaler, Netskope ...) is no AWS answer:
  botocore read it as an empty answer, the scan exited 0 ("No issues found") with
  nothing scanned; an AWS answer (it always carries its request id) is still one;
- a mistyped S3 URL in --save-to / save_to (S3://bkt/, s3:/bkt/) is refused: it
  was written to a local ./S3:/bkt/ directory and reported "saved";
- exit_code_for_errors' docstring no longer gives a disabled region as an exit 1.
"""

import http.server
import io
import os
import re
import subprocess
import sys
import threading
import urllib.parse

import pytest
from botocore.response import StreamingBody

from tests.test_regress_lot132_core import GUARD, STS_OK

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFUSED = 'http://127.0.0.1:9'   # discard port: the connection is refused

PAGE = b'<html><head><title>Blocked</title></head><body>Blocked by policy</body></html>'
SQUID = (b'<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN"><html><head><meta http-equiv="Content-Type" '
         b'content="text/html; charset=utf-8"><title>ERROR: Access Denied</title></head><body><p>Blocked<br>'
         b'</body></html>')
XHTML = (b'<?xml version="1.0" encoding="UTF-8"?><html xmlns="http://www.w3.org/1999/xhtml"><head><title>'
         b'Caution</title></head><body><p>Continue?</p></body></html>')


# --------------------------------------------------------------------------
# 1. refuse_html_page: the before-parse handler
# --------------------------------------------------------------------------

def _response(status=200, content_type='text/html', body=PAGE, **headers):
    if content_type is not None:
        headers['Content-Type'] = content_type
    return {'status_code': status, 'headers': headers, 'body': body}


@pytest.mark.parametrize('response', [
    _response(),
    _response(204, body=b''),
    _response(content_type='text/html; charset=UTF-8', body=SQUID),
    _response(content_type='TEXT/HTML'),
    _response(content_type=' text/html'),
    _response(content_type='application/xhtml+xml', body=XHTML),
    _response(**{'x-amzn-RequestId': ''}),                  # an empty request id is none
    _response(body=StreamingBody(io.BytesIO(PAGE), len(PAGE))),   # not read
    # a page that names a request id in its text or a form is no AWS <RequestId> element
    _response(body=b'<html><body>Request ID: 42<form><input name="requestId" value="42"></form>'
                   b'<a href="/block?requestid=42">details</a></body></html>'),
], ids=['200', '204-empty', 'squid', 'upper-case', 'space', 'xhtml', 'empty-request-id', 'streaming',
        'page-naming-a-request-id'])
def test_html_page_with_2xx_is_refused(response):
    from botocore.parsers import ResponseParserError
    from kosty.providers.aws.error_utils import is_unavailable_error, refuse_html_page
    with pytest.raises(ResponseParserError, match=r'an HTML page \(HTTP 2\d\d\)') as raised:
        refuse_html_page(response_dict=response)
    assert is_unavailable_error(raised.value)


@pytest.mark.parametrize('response', [
    _response(**{'x-amzn-RequestId': 'REQ1'}),            # JSON / REST / CBOR protocols
    _response(**{'X-AMZN-REQUESTID': 'REQ1'}),
    _response(**{'x-amz-request-id': 'REQ1'}),            # S3
    _response(body=b'<DescribeVolumesResponse><requestId>r</requestId></DescribeVolumesResponse>'),   # EC2
    _response(body=b'<ListUsersResponse><ResponseMetadata><RequestId>r</RequestId></ResponseMetadata>'
                   b'</ListUsersResponse>'),                # query protocol (IAM, STS ...)
    _response(body=b'<Response><RequestID>r</RequestID></Response>'),
    _response(300),
    _response(403),                                           # error pages: lot 136's rule
    _response(407, body=b''),
    _response(content_type='application/x-amz-json-1.1', body=b'{}'),
    _response(content_type='text/xml', body=b'<R/>'),
    _response(content_type='application/xml', body=b'<R/>'),
    _response(content_type='application/json', body=b'{}'),
    _response(content_type=None),
    {'status_code': '200', 'headers': {'Content-Type': 'text/html'}, 'body': PAGE},
    {'headers': {'Content-Type': 'text/html'}, 'body': PAGE},
    {'status_code': 200, 'headers': None, 'body': PAGE},
    {'status_code': 200, 'headers': object(), 'body': PAGE},
    None, 'x',
])
def test_aws_answers_are_not_refused(response):
    from kosty.providers.aws.error_utils import refuse_html_page
    assert refuse_html_page(response_dict=response) is None


def test_streaming_body_is_not_read():
    """A streaming body (no operation kosty calls has one) is left for the caller to read:
    the headers decide."""
    from botocore.parsers import ResponseParserError
    from kosty.providers.aws.error_utils import refuse_html_page
    raw = io.BytesIO(b'<html>a page</html><RequestId>r</RequestId>')
    with pytest.raises(ResponseParserError):
        refuse_html_page(response_dict=_response(body=StreamingBody(raw, None)))
    assert raw.tell() == 0
    refuse_html_page(response_dict=_response(body=StreamingBody(raw, None), **{'x-amz-request-id': 'REQ1'}))
    assert raw.tell() == 0


# Real botocore clients against a local server (as tests/test_regress_lot136_core.py)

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
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


# service: (call, a healthy empty answer of its protocol as AWS sends it)
CALLS = {
    'dynamodb': (lambda c: c.list_tables(), (b'{}', {'x-amzn-RequestId': 'REQ1'})),
    'lambda': (lambda c: c.list_functions(), (b'{}', {'x-amzn-RequestId': 'REQ1'})),
    'bedrock': (lambda c: c.list_foundation_models(), (b'{}', {'x-amzn-RequestId': 'REQ1'})),
    'cloudfront': (lambda c: c.list_distributions(),
                   (b'<DistributionList><Marker></Marker><MaxItems>100</MaxItems><IsTruncated>false</IsTruncated>'
                    b'<Quantity>0</Quantity></DistributionList>', {'x-amzn-RequestId': 'REQ1'})),
    's3': (lambda c: c.list_buckets(), (b'<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>',
                                         {'x-amz-request-id': 'REQ1', 'x-amz-id-2': 'H'})),
    's3-head': (lambda c: c.head_bucket(Bucket='b'), (b'', {'x-amz-request-id': 'REQ1'})),
    'ec2': (lambda c: c.describe_volumes(),
            (b'<DescribeVolumesResponse><requestId>REQ1</requestId><volumeSet/></DescribeVolumesResponse>', {})),
    'iam': (lambda c: c.list_users(),
            (b'<ListUsersResponse><ListUsersResult><Users/><IsTruncated>false</IsTruncated></ListUsersResult>'
             b'<ResponseMetadata><RequestId>REQ1</RequestId></ResponseMetadata></ListUsersResponse>', {})),
    'cloudwatch': (lambda c: c.describe_alarms(),
                   (b'<DescribeAlarmsResponse><DescribeAlarmsResult><MetricAlarms/></DescribeAlarmsResult>'
                    b'<ResponseMetadata><RequestId>REQ1</RequestId></ResponseMetadata></DescribeAlarmsResponse>',
                    {})),
}
NOT_HEAD = sorted(s for s in CALLS if s != 's3-head')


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
            CALLS[service][0](client)
            error = None
        except Exception as exc:   # noqa: BLE001 - ResponseParserError
            error = exc
    return contained.messages.aws_answered, error


@pytest.mark.parametrize('service', NOT_HEAD)
@pytest.mark.parametrize('page,content_type', [(PAGE, 'text/html'), (SQUID, 'text/html; charset=utf-8'),
                                               (XHTML, 'application/xhtml+xml'), (b'', 'text/html')],
                         ids=['html', 'squid', 'xhtml', 'empty'])
def test_real_clients_html_200_is_no_answer(page_server, service, page, content_type):
    """Bug: a 200 HTML page was read as an empty answer by the JSON services (and by the
    XML ones when well-formed): "AWS answered", nothing scanned, exit 0."""
    from botocore.parsers import ResponseParserError
    from kosty.core.exit_codes import exit_code_for_errors, is_unreachable_error
    from kosty.providers.aws.error_utils import describe_error, is_unavailable_error
    aws_answered, error = _call(page_server, service, (200, page, content_type, {}))
    assert aws_answered is False
    assert error is not None and is_unavailable_error(error), repr(error)
    if service == 's3' and page == SQUID:
        # botocore's own S3 rule (_handle_200_error) runs first: an unparsable 200 is a 500
        assert error.response['ResponseMetadata']['HTTPStatusCode'] == 500
    else:
        assert isinstance(error, ResponseParserError), repr(error)
    message = f"aws-test-001 [us-east-1]: {describe_error(error)}"
    assert is_unreachable_error(message) and exit_code_for_errors([message]) == 5


@pytest.mark.parametrize('service', sorted(CALLS))
@pytest.mark.parametrize('content_type', ['application/x-amz-json-1.0', 'text/xml', 'text/html',
                                          'text/html; charset=UTF-8'])
def test_real_clients_aws_answers_are_answers(page_server, service, content_type):
    """No false 5: every AWS answer carries its request id where botocore reads it
    (header, or <RequestId> / <requestId> in the query and EC2 bodies), even one
    labelled text/html."""
    body, headers = CALLS[service][1]
    if content_type == 'application/x-amz-json-1.0' and body.startswith(b'<'):
        content_type = 'text/xml'
    aws_answered, error = _call(page_server, service, (200, body, content_type, headers))
    assert error is None, repr(error)
    assert aws_answered is True


def test_sts_is_left_out():
    """STS (the engine asks it for the account id) is not observed, as for "AWS answered",
    but its HTML pages are refused too (review of lot 140: a page failed every check with
    KeyError 'GetCallerIdentityResult', exit 1)."""
    import boto3
    from botocore.parsers import ResponseParserError
    from kosty.providers.aws.boto_session import wrap_session
    session = wrap_session(boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake',
                                         region_name='us-east-1'))
    page = dict(response_dict=_response(), operation_model=None, customized_response_dict={})
    with pytest.raises(ResponseParserError):
        session.client('ec2', endpoint_url=REFUSED).meta.events.emit('before-parse.ec2.DescribeVolumes', **page)
    sts = session.client('sts', endpoint_url=REFUSED)
    with pytest.raises(ResponseParserError):
        sts.meta.events.emit('before-parse.sts.GetCallerIdentity', **page)
    from kosty.providers.aws.error_utils import collect_contained_errors

    def called(client, operation):
        """aws_called after the client's before-call handlers ran for *operation*."""
        model = client.meta.service_model.operation_model(operation)
        with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
            client.meta.events.emit(f'before-call.{client.meta.service_model.endpoint_prefix}.{operation}',
                                    model=model, params={'headers': {}, 'body': {}}, request_signer=None,
                                    context={})
        return contained.messages.aws_called
    assert called(session.client('ec2', endpoint_url=REFUSED), 'DescribeVolumes') is True
    assert called(sts, 'GetCallerIdentity') is False


def test_refuse_html_pages_registers_once_and_leaves_doubles_alone():
    import boto3
    from unittest.mock import MagicMock
    from botocore.parsers import ResponseParserError
    from kosty.providers.aws.error_utils import refuse_html_pages
    double = MagicMock()
    assert refuse_html_pages(double) is double and not double.meta.events.register.called
    client = boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake',
                           region_name='us-east-1').client('organizations', endpoint_url=REFUSED)
    assert refuse_html_pages(refuse_html_pages(client)) is client
    page = dict(response_dict=_response(), operation_model=None, customized_response_dict={})
    with pytest.raises(ResponseParserError):
        client.meta.events.emit('before-parse.organizations.ListAccounts', **page)


@pytest.mark.parametrize('build', ['session_utils', 'assume'])
def test_kosty_sts_clients_refuse_html_pages(build):
    import boto3
    from botocore.parsers import ResponseParserError
    from unittest.mock import patch
    session = boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake',
                            region_name='us-east-1')
    if build == 'session_utils':
        from kosty.providers.aws.session_utils import _sts
        sts = _sts(session)
    else:
        from kosty.providers.aws import assume
        made = []
        real = session.client

        def client(*args, **kwargs):   # the discard port: the call is refused locally
            made.append(real(*args, **dict(kwargs, endpoint_url=REFUSED)))
            return made[-1]
        with patch.object(session, 'client', side_effect=client), pytest.raises(Exception):
            assume.assumed_session(session, 'arn:aws:iam::222222222222:role/R', 's', 'us-east-1',
                                   serial_number='arn:aws:iam::111111111111:mfa/u', token_code='123456')
        sts, = made
    page = dict(response_dict=_response(), operation_model=None, customized_response_dict={})
    with pytest.raises(ResponseParserError):
        sts.meta.events.emit('before-parse.sts.GetCallerIdentity', **page)


# The engine: a scan every endpoint answered with a 200 page exits 5

def _entry(check_id, func):
    from kosty.core.models import CheckMetadata, FindingType
    return {'func': func, 'metadata': CheckMetadata(check_id=check_id, service='TEST', provider='aws',
                                                    finding_type=FindingType.SECURITY)}


def _calling(endpoint, service='dynamodb'):
    """A check that lists DynamoDB tables (or EC2 volumes) at *endpoint*, containing errors."""
    from kosty.providers.aws.error_utils import handle_check_error

    def check(session, region, **kwargs):
        try:
            client = session.client(service, region_name=region, endpoint_url=endpoint)
            client.list_tables() if service == 'dynamodb' else client.describe_volumes()
        except Exception as exc:   # noqa: BLE001
            handle_check_error(exc)
        return []
    return check


@pytest.fixture
def real_session(monkeypatch):
    import boto3
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    return boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake', region_name='us-east-1')


@pytest.fixture
def second_server():
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), _Page)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield server
    server.shutdown()
    server.server_close()


def test_engine_html_200_everywhere_exits_5(real_session, page_server, second_server):
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors
    page_server.response = (200, PAGE, 'text/html', {})
    proxy = f"http://127.0.0.1:{page_server.server_address[1]}"
    tasks = [(_entry('aws-test-001', _calling(proxy)), 'us-east-1'),
             (_entry('aws-test-002', _calling(proxy, 'ec2')), 'us-east-1')]
    _findings, errors = ScanEngine(max_workers=2)._run_tasks(tasks, real_session)
    assert exit_code_for_errors(errors) == 5, errors
    assert all('an HTML page (HTTP 200)' in e for e in errors), errors
    # one endpoint answering (AWS, with its request id): a partial outage, 0 and warnings
    second_server.response = (200, b'{}', 'application/x-amz-json-1.0', {'x-amzn-RequestId': 'REQ1'})
    aws = f"http://127.0.0.1:{second_server.server_address[1]}"
    tasks.append((_entry('aws-test-003', _calling(aws)), 'us-east-1'))
    _findings, errors = ScanEngine(max_workers=2)._run_tasks(tasks, real_session)
    assert exit_code_for_errors(errors) == 0 and len(errors) == 2, errors


# --------------------------------------------------------------------------
# 1b. End to end: `kosty ... audit` behind a proxy answering 200 pages
# --------------------------------------------------------------------------

def _fake_aws(mode):
    """AWS on 127.0.0.1: STS answers; every other call gets *mode*: 'html' / 'squid'
    (a proxy's 200 page), 'aws' (empty AWS answers, request id as AWS sends it) or
    'aws-html' (the same answers labelled text/html)."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def _reply(self, status, body, content_type, headers=None):
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _any(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0))
            text = body.decode('utf-8', 'replace')
            if mode == 'html-all':
                return self._reply(200, PAGE, 'text/html')     # STS too
            if 'Action=GetCallerIdentity' in text:
                return self._reply(200, STS_OK, 'text/xml')
            if mode == 'html':
                return self._reply(200, PAGE, 'text/html')
            if mode == 'squid':
                return self._reply(200, SQUID, 'text/html; charset=utf-8')
            html = mode == 'aws-html'
            service = (re.search(r'Credential=[^/]+/[^/]+/[^/]+/([^/]+)/', self.headers.get('Authorization', ''))
                       or re.search('(.*)', ''))[1]
            if not self.headers.get('X-Amz-Target') and text.startswith('Action='):
                # query protocol: the request id in the body (EC2: <requestId>), no header
                action = urllib.parse.parse_qs(text)['Action'][0]
                tag = 'requestId' if service == 'ec2' else 'RequestId'
                return self._reply(200, (f'<{action}Response><{action}Result/><ResponseMetadata><{tag}>REQ1'
                                         f'</{tag}></ResponseMetadata></{action}Response>').encode(),
                                   'text/html' if html else 'text/xml')
            if service == 's3':
                return self._reply(200, b'' if self.command == 'HEAD' else b'<R/>',
                                   'text/html' if html else 'application/xml',
                                   {'x-amz-request-id': 'REQ1', 'x-amz-id-2': 'H'})
            return self._reply(200, b'{}', 'text/html' if html else 'application/x-amz-json-1.1',
                               {'x-amzn-RequestId': 'REQ1'})
        do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _any

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope='module')
def fake_aws():
    servers = {mode: _fake_aws(mode) for mode in ('html', 'squid', 'aws', 'aws-html', 'html-all')}
    yield {mode: url for mode, (_server, url) in servers.items()}
    for server, _url in servers.values():
        server.shutdown()
        server.server_close()


@pytest.fixture
def kosty(tmp_path):
    """Run `python -m kosty` offline: scratch HOME and AWS files, fake keys, AWS on
    127.0.0.1, any other host refused (and recorded)."""
    guard = tmp_path / 'guard'
    guard.mkdir()
    (guard / 'sitecustomize.py').write_text(GUARD)
    log = tmp_path / 'blocked.log'
    (tmp_path / 'awsconfig').write_text("[default]\nregion = us-east-1\n")
    (tmp_path / 'awscreds').write_text("[default]\naws_access_key_id = AKIAFAKEFAKEFAKE\n"
                                       "aws_secret_access_key = fake\n")

    def run(args, endpoint):
        env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'KOSTY_', 'PYTHON'))}
        env.update(HOME=str(tmp_path), USERPROFILE=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / 'awsconfig'),
                   AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'awscreds'), AWS_EC2_METADATA_DISABLED='true',
                   AWS_MAX_ATTEMPTS='1', AWS_ENDPOINT_URL=endpoint,
                   PYTHONPATH=os.pathsep.join([str(guard), ROOT]), KOSTY_TEST_GUARD_LOG=str(log))
        result = subprocess.run([sys.executable, '-m', 'kosty', *args, '--regions', 'us-east-1'], cwd=str(tmp_path),
                                env=env, capture_output=True, text=True, encoding='utf-8', errors='replace',
                                timeout=240)
        blocked = log.read_text(encoding='utf-8').split() if log.exists() else []
        # (S3 Control's <account>.127.0.0.1 is refused by the guard, as in lot 132)
        assert not [h for h in blocked if 'amazonaws' in h or not h.startswith('111111111111.')], blocked
        return result
    return run


COMMANDS = [['dynamodb', 'audit'], ['lambda', 'audit'], ['ec2', 'audit'], ['s3', 'audit']]


@pytest.mark.parametrize('mode', ['html', 'squid'])
@pytest.mark.parametrize('command', COMMANDS, ids=' '.join)
def test_cli_behind_a_proxy_answering_200_pages_exits_5(kosty, fake_aws, command, mode):
    """Bug: `kosty dynamodb audit` printed "✅ DYNAMODB: No issues found" and exited 0
    (ec2 too with a well-formed page): nothing was scanned."""
    result = kosty(command, fake_aws[mode])
    assert result.returncode == 5, result.stdout[-1500:] + result.stderr[-1500:]
    assert 'No issues found' not in result.stdout


@pytest.mark.parametrize('mode', ['aws', 'aws-html'])
@pytest.mark.parametrize('command', COMMANDS, ids=' '.join)
def test_cli_against_aws_answers_exits_0(kosty, fake_aws, command, mode):
    """No false 5: AWS's empty answers (even labelled text/html) are answers."""
    result = kosty(command, fake_aws[mode])
    assert result.returncode == 0, result.stdout[-1500:] + result.stderr[-1500:]


def test_full_audit_behind_a_proxy_exits_5(kosty, fake_aws):
    result = kosty(['audit'], fake_aws['html'])
    assert result.returncode == 5, result.stdout[-1500:] + result.stderr[-1500:]


ROLES = ("default:\n  role_arn: arn:aws:iam::222222222222:role/Audit\n"
         "profiles:\n  b:\n    role_arn: arn:aws:iam::333333333333:role/Audit\n")


@pytest.mark.parametrize('args', [['dynamodb', 'audit'], ['dynamodb', 'audit', '--organization'],
                                  ['--config-file', 'k.yaml', 'dynamodb', 'audit'],
                                  ['--config-file', 'k.yaml', 'audit', '--profiles']],
                         ids=['account id', 'organization', 'assume role', 'profiles'])
def test_cli_sts_and_organizations_pages_exit_5(kosty, fake_aws, tmp_path, args):
    """Review of lot 140: with STS behind the proxy too, every check failed with KeyError
    'GetCallerIdentityResult' (exit 1), an organization scan with "Failed to list accounts:
    'Accounts'" (exit 1). The page is refused there too: AWS could not answer, exit 5."""
    (tmp_path / 'k.yaml').write_text(ROLES, encoding='utf-8')
    result = kosty(args, fake_aws['html-all'])
    output = result.stdout + result.stderr
    assert result.returncode == 5, output[-3000:]
    assert 'KeyError' not in output and "'Accounts'" not in output


# --------------------------------------------------------------------------
# 2. A mistyped S3 URL in --save-to / save_to is refused
# --------------------------------------------------------------------------

MISTYPED = ['S3://bkt/reports/', 's3:/bkt/reports/', 's3:bkt', 'S3:/bkt/', 's3:\\\\bkt\\', 'S3://bkt/x.json']
NOT_S3 = ['s3x/dir/', './S3:/bkt/', 'reports/s3:/x/', 's3', 's3_reports/']   # ' s3://bkt/' is mistyped since lot 142


@pytest.mark.parametrize('value', MISTYPED)
def test_mistyped_s3_url(value):
    from kosty.core.config import mistyped_s3_url
    assert mistyped_s3_url(value) == (f"{value!r} is not an S3 URL: write s3://bucket/path (lowercase s3, two slashes, "
                                      "no spaces around)")


@pytest.mark.parametrize('value', NOT_S3 + ['s3://bkt/reports/', 's3://bkt', None, 3, ''])
def test_not_a_mistyped_s3_url(value):
    from kosty.core.config import mistyped_s3_url
    assert mistyped_s3_url(value) == ''


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """In-process CLI, offline: fake keys, every AWS endpoint refused."""
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('AWS_ENDPOINT_URL', REFUSED)
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')

    def run(args, config="default:\n  regions: [us-east-1]\n"):
        (tmp_path / 'kosty.yaml').write_text(config)
        return CliRunner().invoke(kosty_cli, ['--config-file', 'kosty.yaml'] + args)
    return run


def _written(tmp_path):
    return sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob('*') if p.suffix in ('.json', '.csv'))


@pytest.mark.parametrize('args', [
    ['ec2', 'audit', '--save-to', 'S3://bkt/reports/'],
    ['ec2', 'audit', '--save-to', 's3:/bkt/reports/', '--output', 'csv'],
    ['audit', '--save-to', 's3:/bkt/'],
    ['audit', '--profiles', '--save-to', 'S3://bkt/'],
    ['iam', 'check-root-mfa', '--save-to', 'S3://bkt/'],
], ids=lambda a: ' '.join(a))
def test_mistyped_s3_save_to_option_exits_2(cli, tmp_path, args):
    """Bug: the report landed in ./S3:/bkt/reports/ and kosty said "saved", exit 0."""
    result = cli(args)
    assert result.exit_code == 2, result.output
    assert "Invalid value for '--save-to'" in result.output and 'is not an S3 URL' in result.output
    assert _written(tmp_path) == []


@pytest.mark.parametrize('args,config', [
    (['ec2', 'audit'], 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: "S3://bkt/reports/"\n'),
    (['audit'], 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: "s3:/bkt/"\n'),
    (['audit', '--profiles'], 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: "s3:/bkt/"\n'
                              'profiles:\n  a: {}\n'),
    # a profile's save_to: refused where it is used
    (['ec2', 'audit', '--profile', 'p'], 'default:\n  regions: [us-east-1]\n  output: json\n'
                                         'profiles:\n  p:\n    save_to: "S3://bkt/"\n'),
    (['audit', '--profile', 'p'], 'default:\n  regions: [us-east-1]\n  output: json\n'
                                  'profiles:\n  p:\n    save_to: "S3://bkt/"\n'),
], ids=['service', 'audit', 'profiles', 'profile-service', 'profile-audit'])
def test_mistyped_s3_save_to_in_kosty_yaml_is_a_config_error(cli, tmp_path, args, config):
    result = cli(args, config)
    assert result.exit_code == 1, result.output
    assert "'save_to' 'S3://bkt/" in result.output or "'save_to' 's3:/bkt/'" in result.output
    assert 'is not an S3 URL' in result.output
    assert _written(tmp_path) == []


def test_profiles_ignore_a_profile_save_to(cli):
    """--profiles ignores a profile's save_to (as an empty one): loading the profile is
    no error, its use is (test_mistyped_s3_save_to_in_kosty_yaml_is_a_config_error)."""
    from kosty.core.config import ConfigManager
    with open('kosty.yaml', 'w') as fh:
        fh.write('profiles:\n  p:\n    save_to: "S3://bkt/"\n')
    ConfigManager(config_file='kosty.yaml')                      # the base config loads
    assert ConfigManager(config_file='kosty.yaml', profile='p').get('save_to') == 'S3://bkt/'


@pytest.mark.parametrize('value', NOT_S3 + ['s3://bkt/reports/'])
def test_other_save_to_values_pass_the_option(value):
    from kosty.cli.utils import nonempty_save_to
    assert nonempty_save_to(None, None, value) == value


# --------------------------------------------------------------------------
# 3. exit_code_for_errors: a disabled region is a permission error (4), not 1
# --------------------------------------------------------------------------

def test_disabled_region_docstring():
    from kosty.core.exit_codes import exit_code_for_errors
    doc = ' '.join(exit_code_for_errors.__doc__.split())
    assert 'a disabled region' not in doc
    assert 'AuthFailure / InvalidClientTokenId' in doc
    for code in ('AuthFailure', 'InvalidClientTokenId'):
        message = (f"aws-ec2-001 [ap-east-1]: ClientError: An error occurred ({code}) when calling the "
                   f"DescribeInstances operation: AWS was not able to validate the provided access credentials")
        assert exit_code_for_errors([message]) == 4


# --------------------------------------------------------------------------
# Review of lot 140, round 2: botocore's own credential clients, the
# organization's account list and the S3 save behind the proxy
# --------------------------------------------------------------------------

ROLE_PROFILE = ("[default]\nregion = us-east-1\n[profile src]\nregion = us-east-1\n"
                "[profile r]\nrole_arn = arn:aws:iam::222222222222:role/R\nsource_profile = src\nregion = us-east-1\n")
SRC_KEYS = "[src]\naws_access_key_id = AKIAFAKEFAKEFAKE\naws_secret_access_key = fake\n"
SSO_START = 'https://example.awsapps.com/start'


def _sso_profile(home):
    import datetime
    import hashlib
    import json
    cache = home / '.aws' / 'sso' / 'cache'
    cache.mkdir(parents=True)
    expires = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=2)).strftime('%Y-%m-%dT%H:%M:%SZ')
    (cache / (hashlib.sha1(SSO_START.encode()).hexdigest() + '.json')).write_text(json.dumps(
        {'startUrl': SSO_START, 'region': 'us-east-1', 'accessToken': 'x', 'expiresAt': expires}), encoding='utf-8')
    return (f"[default]\nregion = us-east-1\nsso_start_url = {SSO_START}\nsso_region = us-east-1\n"
            "sso_account_id = 111111111111\nsso_role_name = R\n")


@pytest.mark.parametrize('case', ['aws config role', 'aws config role, --profiles', 'sso profile',
                                  'kosty role on an aws config role'])
def test_cli_botocore_credential_clients_refuse_pages(kosty, fake_aws, tmp_path, case):
    """Review of lot 140 round 2: a role of ~/.aws/config (source_profile) or an SSO
    profile is resolved by botocore's own STS / SSO client: the page failed with
    KeyError 'AssumeRoleResult' / 'roleCredentials', "credentials could not be
    loaded", exit 3. The scan session's clients, botocore's too, refuse it: exit 5."""
    if case == 'sso profile':
        (tmp_path / 'awsconfig').write_text(_sso_profile(tmp_path), encoding='utf-8')
        (tmp_path / 'awscreds').write_text('', encoding='utf-8')
        args = ['dynamodb', 'audit']
    else:
        (tmp_path / 'awsconfig').write_text(ROLE_PROFILE, encoding='utf-8')
        (tmp_path / 'awscreds').write_text(SRC_KEYS, encoding='utf-8')
        (tmp_path / 'k.yaml').write_text("default:\n  aws_profile: r\nprofiles:\n  b:\n    aws_profile: r\n",
                                         encoding='utf-8')
        args = (['--config-file', 'k.yaml', 'audit', '--profiles'] if case.endswith('--profiles')
                else ['--config-file', 'k.yaml', 'dynamodb', 'audit'])
        if case == 'kosty role on an aws config role':   # botocore resolves the base's role first
            (tmp_path / 'k.yaml').write_text("default:\n  aws_profile: r\n  role_arn: arn:aws:iam::333333333333:role/A\n",
                                             encoding='utf-8')
    result = kosty(args, fake_aws['html-all'])
    output = result.stdout + result.stderr
    assert result.returncode == 5, output[-3000:]
    assert 'KeyError' not in output


def _serve(answer):
    """A fake AWS on 127.0.0.1 whose replies are answer(handler, service, body) ->
    (body, content_type, headers)."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def _any(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode('utf-8', 'replace')
            service = (re.search(r'Credential=[^/]+/[^/]+/[^/]+/([^/]+)/', self.headers.get('Authorization', ''))
                       or re.search('(.*)', ''))[1]
            reply, content_type, headers = answer(self, service, body)
            self.send_response(200)
            self.send_header('Content-Type', content_type)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)
        do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _any

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


JSON_OK = (b'{}', 'application/x-amz-json-1.0', {'x-amzn-RequestId': 'REQ1'})


def test_cli_organization_account_list_page_exits_5(kosty):
    """The account list (after a validation AWS answered) behind the page: "Failed to
    list accounts: 'Accounts'", exit 1; now the page is refused there too, exit 5."""
    calls = {'organizations': 0}

    def answer(handler, service, body):
        if 'Action=GetCallerIdentity' in body:
            return STS_OK, 'text/xml', {}
        if service == 'organizations':
            calls['organizations'] += 1
            if calls['organizations'] == 1:   # the validation: AWS answers
                return b'{"Accounts":[]}', 'application/x-amz-json-1.1', {'x-amzn-RequestId': 'REQ1'}
            return PAGE, 'text/html', {}
        return JSON_OK
    server = _serve(answer)
    try:
        result = kosty(['dynamodb', 'audit', '--organization'], f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
        server.server_close()
    output = result.stdout + result.stderr
    assert calls['organizations'] >= 2
    assert result.returncode == 5, output[-3000:]
    assert 'Failed to list accounts: an HTML page (HTTP 200)' in output and "'Accounts'" not in output


def test_cli_s3_save_behind_the_page_is_not_saved(kosty, tmp_path):
    """Bug: STS and DynamoDB answered by AWS, the S3 upload by a proxy's 200 page (a DLP
    proxy blocking uploads): "JSON report saved: s3://...", exit 0, nothing in S3."""
    def answer(handler, service, body):
        if 'Action=GetCallerIdentity' in body:
            return STS_OK, 'text/xml', {}
        if service == 's3':
            return PAGE, 'text/html', {}
        return JSON_OK
    server = _serve(answer)
    (tmp_path / 'awsconfig').write_text("[default]\nregion = us-east-1\ns3 =\n  addressing_style = path\n",
                                        encoding='utf-8')
    try:
        result = kosty(['dynamodb', 'audit', '--output', 'json', '--save-to', 's3://bkt/reports/'],
                       f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
        server.server_close()
    output = result.stdout + result.stderr
    # refused at the save location check, before the scan, as any S3 failure there (exit 1)
    assert result.returncode == 1, output[-3000:]
    assert 'saved: s3://' not in output
    assert 'S3 access validation failed' in output and 'an HTML page (HTTP 200)' in output


def test_session_refuses_html_pages_leaves_other_objects_alone():
    import boto3
    from botocore.parsers import ResponseParserError
    from kosty.providers.aws.error_utils import session_refuses_html_pages
    other = object()
    assert session_refuses_html_pages(other) is other
    session = boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake', region_name='us-east-1')
    assert session_refuses_html_pages(session_refuses_html_pages(session)) is session
    page = dict(response_dict=_response(), operation_model=None, customized_response_dict={})
    with pytest.raises(ResponseParserError):   # a client created afterwards inherits it
        session.client('sqs', endpoint_url=REFUSED).meta.events.emit('before-parse.sqs.ListQueues', **page)


def test_storage_s3_client_refuses_pages_without_a_kosty_session(monkeypatch):
    """The save client of a StorageManager built without the scan session (boto3's default)."""
    from botocore.parsers import ResponseParserError
    from kosty.core.storage import StorageManager
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
    client = StorageManager()._get_s3_client()
    page = dict(response_dict=_response(), operation_model=client.meta.service_model.operation_model('PutObject'),
                customized_response_dict={})
    with pytest.raises(ResponseParserError):
        client.meta.events.emit('before-parse.s3.PutObject', **page)


def test_org_account_list_client_refuses_pages_on_a_raw_session(page_server):
    """_list_org_accounts on a session kosty did not build (no session-level refusal)."""
    import asyncio
    import boto3
    from kosty.core.engine_scanner import EngineScanner
    page_server.response = (200, PAGE, 'text/html', {})
    session = boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake', region_name='us-east-1')
    real_client = session.client

    def client(*args, **kwargs):
        return real_client(*args, **dict(kwargs, endpoint_url=f"http://127.0.0.1:{page_server.server_address[1]}"))
    session.client = client
    scanner = EngineScanner(organization=True, regions=['us-east-1'], max_workers=1, session=session,
                            load_plugins=False)
    assert asyncio.run(scanner._list_org_accounts(session)) == []
    assert 'an HTML page (HTTP 200)' in scanner._org_failure, scanner._org_failure


ASSUME_OK = (b'<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>'
             b'<Credentials><AccessKeyId>ASIAFAKEFAKEFAKE</AccessKeyId><SecretAccessKey>fake</SecretAccessKey>'
             b'<SessionToken>token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>'
             b'<AssumedRoleUser><AssumedRoleId>AROAFAKE:s</AssumedRoleId>'
             b'<Arn>arn:aws:sts::222222222222:assumed-role/R/s</Arn></AssumedRoleUser></AssumeRoleResult>'
             b'<ResponseMetadata><RequestId>REQ1</RequestId></ResponseMetadata></AssumeRoleResponse>')


@pytest.mark.parametrize('mfa', [False, True], ids=['refreshing', 'mfa'])
def test_assumed_session_clients_refuse_pages(page_server, mfa):
    """The role's session refuses the page in every client it creates (not only those
    kosty's wrapper builds)."""
    import boto3
    from botocore.parsers import ResponseParserError
    from kosty.providers.aws.assume import assumed_session
    page_server.response = (200, ASSUME_OK, 'text/xml', {})
    base = boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake', region_name='us-east-1')
    real_client = base.client
    base.client = lambda *a, **k: real_client(*a, **dict(k, endpoint_url=f"http://127.0.0.1:{page_server.server_address[1]}"))
    extra = dict(serial_number='arn:aws:iam::111111111111:mfa/u', token_code='123456') if mfa else {}
    session = assumed_session(base, 'arn:aws:iam::222222222222:role/R', 'kosty-test', 'us-east-1', **extra)
    page = dict(response_dict=_response(), operation_model=None, customized_response_dict={})
    with pytest.raises(ResponseParserError):
        session.client('sqs', endpoint_url=REFUSED).meta.events.emit('before-parse.sqs.ListQueues', **page)
