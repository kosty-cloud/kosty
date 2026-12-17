"""Regression tests for lot 132 (3.13.1, 32nd audit, core): a scan AWS answered
no check of exits 5 (per account, per profile), not 0; `kosty --help` on a
cp1252 stdout; `regions: "a,b"` in kosty.yaml is read as --regions reads it."""

import asyncio
import http.server
import json
import os
import subprocess
import sys
import threading
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from botocore.exceptions import (ClientError, ConnectTimeoutError, EndpointConnectionError,
                                 NoCredentialsError, ReadTimeoutError)
from click.testing import CliRunner

from tests.loopback_connections import SHARE_BOTOCORE_CONNECTIONS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
REFUSED = 'http://127.0.0.1:9'   # discard port: the connection is refused


def _client_error(code, status=400):
    return ClientError({'Error': {'Code': code, 'Message': 'fake'},
                        'ResponseMetadata': {'HTTPStatusCode': status}}, 'DescribeThings')


UNREACHABLE = {
    'endpoint': lambda: EndpointConnectionError(endpoint_url='https://ec2.us-east-1.amazonaws.com'),
    'connect-timeout': lambda: ConnectTimeoutError(endpoint_url='https://ec2.us-east-1.amazonaws.com'),
    'read-timeout': lambda: ReadTimeoutError(endpoint_url='https://ec2.us-east-1.amazonaws.com'),
    '500': lambda: _client_error('InternalFailure', 500),
    'throttling': lambda: _client_error('Throttling'),
    'throttling-exception': lambda: _client_error('ThrottlingException'),
}


# --------------------------------------------------------------------------
# helpers: fake checks run by the real engine
# --------------------------------------------------------------------------

def _entry(check_id, func, service='TEST', scope='regional'):
    from kosty.core.models import CheckMetadata, FindingType
    return {'func': func, 'metadata': CheckMetadata(check_id=check_id, service=service, provider='aws',
                                                    finding_type=FindingType.SECURITY, region_scope=scope)}


def _finding(check_id='aws-test-001', region='us-east-1'):
    from kosty.core.models import Finding, FindingType, Severity
    return Finding(check_id=check_id, service='TEST', resource_id='r-1', region=region,
                   account_id='123456789012', issue='x', severity=Severity.LOW, finding_type=FindingType.SECURITY)


def failing(*errors, found=False):
    """A check that contains *errors* (handle_check_error) and goes on."""
    from kosty.providers.aws.error_utils import handle_check_error

    def check(session, region, **kwargs):
        for make in errors:
            handle_check_error(make())
        return [_finding(region=region)] if found else []
    return check


def answered(session, region, **kwargs):
    return []   # an empty listing: AWS answered


def _run(*funcs, regions=('us-east-1',)):
    """errors of the real engine running *funcs* as checks aws-test-001, 002 ..."""
    from kosty.core.engine import ScanEngine
    tasks = [(_entry(f"aws-test-{i:03d}", f), region)
             for i, f in enumerate(funcs, 1) for region in regions]
    return ScanEngine(max_workers=2)._run_tasks(tasks, object())


def _code(errors):
    from kosty.core.exit_codes import exit_code_for_errors
    return exit_code_for_errors(errors)


# --------------------------------------------------------------------------
# 1. A scan AWS answered no check of: exit 5 (was 0)
# --------------------------------------------------------------------------

@pytest.mark.parametrize('kind', sorted(UNREACHABLE))
def test_no_check_answered_is_service_unavailable(kind):
    """Bug: every check contained its listing error ("check continued"): nothing
    was scanned, and the scan exited 0 as if nothing had been found."""
    from kosty.core.engine import UNREACHABLE_SUFFIX
    from kosty.core.exit_codes import failed_check_count
    findings, errors = _run(failing(UNREACHABLE[kind]), failing(UNREACHABLE[kind]))
    assert findings == []
    assert _code(errors) == 5, errors
    assert failed_check_count(errors) == 2
    assert all(e.endswith(UNREACHABLE_SUFFIX) and '(check continued' not in e for e in errors)


def test_no_check_answered_over_several_regions():
    _findings, errors = _run(failing(UNREACHABLE['endpoint']), regions=('us-east-1', 'eu-west-1'))
    assert _code(errors) == 5 and len(errors) == 2


@pytest.mark.parametrize('kind', sorted(UNREACHABLE))
def test_one_check_answered_keeps_the_containment(kind):
    """A partial outage (one check answered): exit 0 and warnings, as documented."""
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    _findings, errors = _run(failing(UNREACHABLE[kind]), answered, failing(UNREACHABLE[kind]))
    assert _code(errors) == 0
    assert len(errors) == 2 and all(e.endswith(CONTAINED_SUFFIX) for e in errors)


def test_one_region_answered_keeps_the_containment():
    def regional(session, region, **kwargs):
        return failing(UNREACHABLE['endpoint'])(session, region) if region == 'eu-west-1' else []
    _findings, errors = _run(regional, regions=('us-east-1', 'eu-west-1'))
    assert _code(errors) == 0 and len(errors) == 1


def test_a_check_with_findings_was_answered():
    """A check that found something next to an unreachable call got an answer."""
    findings, errors = _run(failing(UNREACHABLE['throttling'], found=True), failing(UNREACHABLE['throttling']))
    assert len(findings) == 1 and _code(errors) == 0


def test_a_contained_error_that_is_an_answer_keeps_0():
    """A malformed response (KeyError) is an answer from AWS: not "unreachable"."""
    _findings, errors = _run(failing(lambda: KeyError('Users')), failing(UNREACHABLE['endpoint']))
    assert _code(errors) == 0
    _findings, errors = _run(failing(lambda: KeyError('Users')), failing(lambda: KeyError('Users')))
    assert _code(errors) == 0


def test_only_the_unreachable_errors_become_failures():
    """In a scan AWS answered nothing of, another contained error stays a warning."""
    from kosty.core.engine import UNREACHABLE_SUFFIX
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    _findings, errors = _run(failing(UNREACHABLE['endpoint'], lambda: KeyError('Users')))
    assert _code(errors) == 5
    by_type = {e.split(': ')[1]: e for e in errors}
    assert by_type['EndpointConnectionError'].endswith(UNREACHABLE_SUFFIX)
    assert by_type['KeyError'].endswith(CONTAINED_SUFFIX)


def test_permission_errors_still_give_4():
    """3 > 4 > 5: a denied call next to an unreachable AWS is still exit 4."""
    _findings, errors = _run(failing(UNREACHABLE['endpoint'], lambda: _client_error('AccessDenied', 403)),
                             failing(UNREACHABLE['endpoint']))
    assert _code(errors) == 4
    _findings, errors = _run(failing(lambda: _client_error('AccessDenied', 403)))
    assert _code(errors) == 4


def test_credentials_errors_still_give_3():
    _findings, errors = _run(failing(lambda: NoCredentialsError()), failing(UNREACHABLE['endpoint']))
    assert _code(errors) == 3


def test_a_check_that_failed_outright_does_not_count_as_an_answer():
    """A check that raised (a plugin bug) got no answer either: the contained
    unreachable errors of the others still fail the scan (5 over 1)."""
    def bug(session, region, **kwargs):
        raise RuntimeError("plugin bug")
    _findings, errors = _run(bug, failing(UNREACHABLE['endpoint']))
    assert _code(errors) == 5


def test_no_check_no_error():
    assert _run() == ([], [])
    assert _run(answered) == ([], [])


def test_bedrock_region_without_an_endpoint_next_to_checks_that_ran():
    """Kept (lot 8): Bedrock unreachable in one region, the other checks answered."""
    from kosty.core.engine import ScanEngine
    tasks = [(_entry('aws-bedrock-001', failing(UNREACHABLE['endpoint']), service='Bedrock'), 'ap-east-2'),
             (_entry('aws-sagemaker-001', answered, service='SageMaker'), 'ap-east-2')]
    _findings, errors = ScanEngine(max_workers=2)._run_tasks(tasks, object())
    assert _code(errors) == 0 and len(errors) == 1


def test_a_marker_inside_a_message_is_not_the_suffix():
    """Only the suffix the collector writes is replaced, not a look-alike text."""
    from kosty.core.engine import _as_unreachable_scan
    text = "aws-test-001 [us-east-1]: EndpointConnectionError: x (check continued; results may be incomplete) y"
    assert _as_unreachable_scan([text]) == [text]


def test_engine_run_and_run_service_apply_the_rule(clean_registry):
    """`kosty audit` (run) and the per-service commands (run_service)."""
    from kosty.core.engine import ScanEngine
    for i, func in enumerate((failing(UNREACHABLE['endpoint']), failing(UNREACHABLE['500'])), 1):
        entry = _entry(f"aws-test-{i:03d}", func, scope='global' if i == 1 else 'regional')
        clean_registry._checks[entry['metadata'].check_id] = entry
    engine = ScanEngine(max_workers=2)
    assert _code(engine.run(object(), ['us-east-1', 'eu-west-1']).errors) == 5
    assert _code(engine.run_service(object(), ['us-east-1'], service='TEST').errors) == 5
    assert _code(engine.run_service(object(), ['us-east-1'], check_id='aws-test-002').errors) == 5
    clean_registry._checks['aws-test-003'] = _entry('aws-test-003', answered)
    assert _code(engine.run(object(), ['us-east-1']).errors) == 0
    assert _code(engine.run_service(object(), ['us-east-1'], service='TEST').errors) == 0


# --------------------------------------------------------------------------
# 2. Organization scans: per account
# --------------------------------------------------------------------------

DOWN, UP = '111111111111', '222222222222'


def per_account(session, region, **kwargs):
    if session.account == DOWN:
        return failing(UNREACHABLE['endpoint'])(session, region)
    return []


@pytest.fixture
def organization(clean_registry, monkeypatch):
    from kosty.core.engine_scanner import EngineScanner
    clean_registry._checks['aws-test-001'] = _entry('aws-test-001', per_account)
    scanner = EngineScanner(True, ['us-east-1'], 2, session=MagicMock(), load_plugins=False)

    async def session_for(session, account_id, caller):
        return SimpleNamespace(account=account_id)
    monkeypatch.setattr(scanner, '_validate_organization_access', AsyncMock(return_value=True))
    monkeypatch.setattr(scanner, '_session_for', session_for)
    monkeypatch.setattr(scanner, '_caller_account', AsyncMock(return_value='000000000099'))
    return scanner


@pytest.mark.parametrize('accounts,code', [([DOWN, UP], 5), ([UP], 0), ([DOWN], 5)])
def test_organization_per_service_is_per_account(organization, monkeypatch, accounts, code):
    """One member account AWS answered nothing of was not scanned: exit 5."""
    monkeypatch.setattr(organization, '_list_org_accounts', AsyncMock(return_value=accounts))
    result = asyncio.run(organization.run_service_across_organization(service='TEST'))
    assert _code(result.errors) == code, result.errors
    from kosty.core.engine import unanswered_accounts
    assert unanswered_accounts(result.errors) == ({DOWN} if DOWN in accounts else set())


@pytest.mark.parametrize('accounts,code', [([DOWN, UP], 5), ([UP], 0)])
def test_organization_full_audit_is_per_account(organization, monkeypatch, accounts, code, capsys):
    monkeypatch.setattr(organization, '_list_org_accounts', AsyncMock(return_value=accounts))
    asyncio.run(organization._run_organization_scan([]))
    assert _code(organization.errors) == code, organization.errors


# --------------------------------------------------------------------------
# 3. `kosty ai audit`: Bedrock + SageMaker are one scan
# --------------------------------------------------------------------------

def _marked(check, account=''):
    from kosty.core.engine import _as_unreachable_scan
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    [error] = _as_unreachable_scan([f"{check} [us-east-1]: EndpointConnectionError: x {CONTAINED_SUFFIX}"])
    return f"{account}: {error}" if account else error


def test_ai_one_service_answered_is_a_partial_scan(loaded_registry):
    """Bedrock throttled throughout while SageMaker answered: exit 0 as in
    `kosty audit` (each service is its own engine run)."""
    from kosty.cli.ai_commands import _as_one_scan
    errors = _as_one_scan([('Bedrock', [_marked('aws-bedrock-001')]), ('SageMaker', [])], None)
    assert _code(errors) == 0 and errors[0].endswith('(check continued; results may be incomplete)')
    errors = _as_one_scan([('Bedrock', []), ('SageMaker', [_marked('aws-sagemaker-001')])], None)
    assert _code(errors) == 0


def test_ai_no_service_answered_is_unavailable(loaded_registry):
    from kosty.cli.ai_commands import _as_one_scan
    errors = [('Bedrock', [_marked('aws-bedrock-001')]), ('SageMaker', [_marked('aws-sagemaker-001')])]
    assert _code(_as_one_scan(errors, None)) == 5
    assert _code(_as_one_scan(errors[:1], None)) == 5   # SageMaker excluded by kosty.yaml


def test_ai_a_service_without_checks_answered_nothing():
    from kosty.cli.ai_commands import _as_one_scan
    from kosty.core.engine import ScanEngine
    errors = [('Bedrock', [_marked('aws-bedrock-001')]), ('SageMaker', [])]
    with patch.object(ScanEngine, 'select_service_checks',
                      side_effect=lambda service, **kw: [] if service == 'SageMaker' else [object()]):
        assert _code(_as_one_scan(errors, None)) == 5


def test_ai_the_finding_type_decides_which_checks_ran(clean_registry):
    """`kosty ai security-audit`: a service with only cost checks ran nothing."""
    from kosty.cli.ai_commands import _as_one_scan
    from kosty.core.models import FindingType
    clean_registry._checks['aws-bedrock-001'] = dict(_entry('aws-bedrock-001', answered, service='Bedrock'))
    clean_registry._checks['aws-bedrock-001']['metadata'].finding_type = FindingType.COST
    clean_registry._checks['aws-sagemaker-001'] = _entry('aws-sagemaker-001', answered, service='SageMaker')
    errors = [('Bedrock', []), ('SageMaker', [_marked('aws-sagemaker-001')])]
    assert _code(_as_one_scan(errors, FindingType.SECURITY)) == 5
    assert _code(_as_one_scan(errors, FindingType.COST)) == 0


@pytest.mark.parametrize('command,finding_type', [('security-audit', 'security'), ('cost-audit', 'cost')])
def test_ai_typed_audit_passes_its_finding_type(tmp_path, monkeypatch, command, finding_type):
    from kosty.cli import cli
    from kosty.core.engine import ScanEngine
    from kosty.core.models import ScanResult
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    seen = []

    def select(service, finding_type=None, **kwargs):
        seen.append(getattr(finding_type, 'value', finding_type))
        return [] if service == 'Bedrock' else [object()]   # Bedrock ran nothing

    def scan(*args, service=None, **kwargs):
        return ScanResult(errors=[_marked('aws-sagemaker-001')] if service == 'SageMaker' else [])
    with patch('kosty.core.config.ConfigManager.get_aws_session', return_value=MagicMock()), \
            patch('kosty.cli.ai_commands._run_scan', side_effect=scan), \
            patch.object(ScanEngine, 'select_service_checks', side_effect=select):
        outcome = CliRunner().invoke(cli, ['ai', command])
    assert outcome.exit_code == 5, outcome.output
    assert seen and set(seen) == {finding_type}


def test_ai_organization_is_per_account(loaded_registry):
    from kosty.cli.ai_commands import _as_one_scan
    from kosty.core.engine import unanswered_accounts
    other = '333333333333'
    errors = _as_one_scan([
        ('Bedrock', [_marked('aws-bedrock-001', DOWN), _marked('aws-bedrock-001', UP), _marked('aws-bedrock-001', other)]),
        ('SageMaker', [_marked('aws-sagemaker-001', DOWN),
                       f"{other}: account not scanned: RuntimeError: the role could not be used"]),
    ], None)
    # DOWN: no answer in either; UP: SageMaker answered; other: SageMaker never ran there
    assert unanswered_accounts(errors) == {DOWN, other}
    assert _code(errors) == 5


def test_unanswered_accounts_and_restore_contained():
    from kosty.core.engine import restore_contained, unanswered_accounts
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX
    contained = f"{UP}: aws-test-002 [us-east-1]: KeyError: 'Users' {CONTAINED_SUFFIX}"
    failed = f"{UP}: aws-test-003 [us-east-1]: RuntimeError: bug"
    errors = [_marked('aws-test-001', DOWN), _marked('aws-test-001', UP), _marked('aws-test-001'), contained, failed]
    assert unanswered_accounts(errors) == {DOWN, UP, ''}
    assert unanswered_accounts([contained, failed]) == set()
    restored = restore_contained(errors, {UP})
    assert restored[0] == errors[0] and restored[2] == errors[2] and restored[3:] == [contained, failed]
    assert restored[1] == f"{UP}: aws-test-001 [us-east-1]: EndpointConnectionError: x {CONTAINED_SUFFIX}"
    assert restore_contained(errors, {''})[2].endswith(CONTAINED_SUFFIX)
    assert _code(restore_contained(errors, {DOWN, UP, ''})) == 1   # the outright failure is left


@pytest.mark.parametrize('bedrock,sagemaker,code', [(True, False, 0), (True, True, 5), (False, False, 0)])
def test_ai_audit_command(tmp_path, monkeypatch, bedrock, sagemaker, code):
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    down = {'Bedrock': bedrock, 'SageMaker': sagemaker}

    def scan(*args, service=None, **kwargs):
        return ScanResult(errors=[_marked(f"aws-{service.lower()}-001")] if down[service] else [])
    with patch('kosty.core.config.ConfigManager.get_aws_session', return_value=MagicMock()), \
            patch('kosty.cli.ai_commands._run_scan', side_effect=scan):
        outcome = CliRunner().invoke(cli, ['ai', 'audit'])
    assert outcome.exit_code == code, outcome.output


# --------------------------------------------------------------------------
# 4. Real commands, offline (fake AWS on 127.0.0.1, every other host blocked)
# --------------------------------------------------------------------------

STS_OK = (b'<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult>'
          b'<Arn>arn:aws:iam::111111111111:user/u</Arn><UserId>AIDAFAKE</UserId><Account>111111111111</Account>'
          b'</GetCallerIdentityResult></GetCallerIdentityResponse>')
FAKE_ERRORS = {'500': (500, 'InternalFailure'), 'throttle': (400, 'Throttling'), 'denied': (403, 'AccessDenied')}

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
    raise OSError('blocked by the lot 132 test guard: ' + str(host))
_gai, _connect = socket.getaddrinfo, socket.socket.connect
def getaddrinfo(host, *a, **k):
    return _gai(host, *a, **k) if _local(host) else _blocked(host)
def connect(self, address):
    if isinstance(address, tuple) and not _local(address[0]):
        _blocked(address[0])
    return _connect(self, address)
socket.getaddrinfo, socket.socket.connect = getaddrinfo, connect
''' + SHARE_BOTOCORE_CONNECTIONS


S3NS = 'xmlns="http://s3.amazonaws.com/doc/2006-03-01/"'


def _s3_one_slow_bucket(path):
    """(status, body, type) of S3 with two buckets: 'good' (versioned) answers,
    'bad' answers 503 SlowDown to everything (the reviewer's scenario)."""
    if path == '/' or path.startswith('/?'):
        return 200, (f'<ListAllMyBucketsResult {S3NS}><Owner><ID>o</ID></Owner><Buckets>'
                     '<Bucket><Name>good</Name><CreationDate>2020-01-01T00:00:00Z</CreationDate></Bucket>'
                     '<Bucket><Name>bad</Name><CreationDate>2020-01-01T00:00:00Z</CreationDate></Bucket>'
                     '</Buckets></ListAllMyBucketsResult>').encode(), 'application/xml'
    if path.startswith('/bad'):
        return 503, b'<Error><Code>SlowDown</Code><Message>Please reduce your request rate.</Message></Error>', \
            'application/xml'
    if 'versioning' in path:
        return 200, (f'<VersioningConfiguration {S3NS}><Status>Enabled</Status></VersioningConfiguration>').encode(), \
            'application/xml'
    return 404, b'<Error><Code>NoSuchThing</Code><Message>x</Message></Error>', 'application/xml'


def _fake_aws(mode):
    """An AWS endpoint on 127.0.0.1 answering every call with *mode*."""
    class Handler(http.server.BaseHTTPRequestHandler):
        # keep-alive (every answer has a Content-Length): HTTP/1.0 closed the connection after
        # each answer, one loopback connection (and port in TIME_WAIT) per AWS call (lot 193)
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def _reply(self, status, body, content_type, error_type=None):
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            if error_type:   # as AWS: what rest-json clients (Lambda ...) read the code from
                self.send_header('x-amzn-ErrorType', error_type)
            self.send_header('Content-Length', str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _any(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode('utf-8', 'replace')
            json_protocol = bool(self.headers.get('X-Amz-Target')) or 'json' in (self.headers.get('Content-Type') or '')
            if mode == 'sts' or 'Action=GetCallerIdentity' in body:
                return self._reply(200, STS_OK, 'text/xml')
            if mode == 's3slow':
                return self._reply(*_s3_one_slow_bucket(self.path))
            if mode in ('502', '503', '504'):   # a proxy's HTML page: no AWS error code
                return self._reply(int(mode), b'<html><body><h1>Bad Gateway</h1></body></html>', 'text/html')
            if mode == 'ok':   # an empty answer to everything
                if json_protocol:
                    return self._reply(200, b'{}', 'application/x-amz-json-1.1')
                action = body.split('Action=')[1].split('&')[0] if 'Action=' in body else 'X'
                return self._reply(200, f'<{action}Response><{action}Result/></{action}Response>'.encode(), 'text/xml')
            status, code = FAKE_ERRORS[mode]
            if json_protocol:
                return self._reply(status, json.dumps({'__type': code, 'message': 'fake'}).encode(),
                                   'application/x-amz-json-1.1')
            return self._reply(status, (f'<ErrorResponse><Error><Code>{code}</Code><Message>fake</Message></Error>'
                                        f'<Errors><Error><Code>{code}</Code><Message>fake</Message></Error></Errors>'
                                        f'</ErrorResponse>').encode(), 'text/xml', error_type=code)
        do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _any

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    server.daemon_threads = True   # server_close() must not wait for a client's idle keep-alive connection
    threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True).start()
    return server, f"http://127.0.0.1:{server.server_address[1]}"


@pytest.fixture(scope='module')
def fake_aws():
    servers = {mode: _fake_aws(mode) for mode in ('sts', 'ok', '500', 'throttle', 'denied', 's3slow',
                                                  '502', '503', '504')}
    yield {mode: url for mode, (_server, url) in servers.items()}
    for server, _url in servers.values():
        server.shutdown()
        server.server_close()


@pytest.fixture
def kosty(tmp_path, fake_aws):
    """Run `python -m kosty` offline: scratch HOME and AWS files, fake keys,
    AWS endpoints on 127.0.0.1, any other host refused (and recorded)."""
    guard = tmp_path / 'guard'
    guard.mkdir()
    (guard / 'sitecustomize.py').write_text(GUARD)
    log = tmp_path / 'blocked.log'

    def run(args, endpoint=REFUSED, config=None, aws_config=None, credentials=True, **extra):
        (tmp_path / 'awsconfig').write_text(aws_config or "[default]\nregion = us-east-1\n")
        (tmp_path / 'awscreds').write_text(
            credentials if isinstance(credentials, str) else
            "[default]\naws_access_key_id = AKIAFAKEFAKEFAKE\naws_secret_access_key = fake\n" if credentials else "")
        if config:
            (tmp_path / 'kosty.yaml').write_text(config)
        env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'KOSTY_', 'PYTHON'))}
        env.update(HOME=str(tmp_path), USERPROFILE=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / 'awsconfig'),
                   AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'awscreds'), AWS_EC2_METADATA_DISABLED='true',
                   AWS_MAX_ATTEMPTS='1', AWS_ENDPOINT_URL_STS=fake_aws['sts'],
                   PYTHONPATH=os.pathsep.join([str(guard), ROOT]), KOSTY_TEST_GUARD_LOG=str(log))
        if endpoint:
            env['AWS_ENDPOINT_URL'] = endpoint
        env.update(extra)
        result = subprocess.run([sys.executable, '-m', 'kosty', *args, '--regions', 'us-east-1'], cwd=str(tmp_path),
                                env=env, capture_output=True, text=True, encoding='utf-8', errors='replace',
                                timeout=240)
        blocked = log.read_text(encoding='utf-8').split() if log.exists() else []
        assert not [h for h in blocked if 'amazonaws' in h or not h.startswith('111111111111.')], blocked
        return result
    return run


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['iam', 'audit'], ['lambda', 'audit'], ['sg', 'audit'],
                                     ['rds', 'audit'], ['cloudtrail', 'audit'], ['s3', 'audit'], ['ai', 'audit'],
                                     ['ai', 'bedrock', 'audit'], ['ec2', 'check-ssh-open'], ['public-exposure']],
                         ids=' '.join)
def test_unreachable_aws_exits_5(kosty, command):
    """Bug: per-service commands exited 0 with every endpoint refused."""
    result = kosty(command)
    assert result.returncode == 5, result.stderr[-2000:]
    assert 'AWS could not be reached' in result.stderr


@pytest.mark.parametrize('mode', ['500', 'throttle'])
@pytest.mark.parametrize('command', [['ec2', 'audit'], ['iam', 'audit']], ids=' '.join)
def test_failing_or_throttling_aws_exits_5(kosty, fake_aws, mode, command):
    result = kosty(command, endpoint=fake_aws[mode])
    assert result.returncode == 5, result.stderr[-2000:]


def test_full_audit_unreachable_still_exits_5(kosty):
    result = kosty(['audit'])
    assert result.returncode == 5, result.stderr[-2000:]


def test_partial_outage_keeps_exit_0(kosty, fake_aws):
    """SageMaker answers, Bedrock (and everything else) is down: a partial
    scan, exit 0 + warnings (Bedrock and SageMaker are two engine runs)."""
    result = kosty(['ai', 'audit'], AWS_ENDPOINT_URL_SAGEMAKER=fake_aws['ok'])
    assert result.returncode == 0, result.stderr[-2000:]
    assert 'could not complete or returned partial results (AWS could not be reached' in result.stderr
    result = kosty(['ai', 'bedrock', 'audit'], AWS_ENDPOINT_URL_SAGEMAKER=fake_aws['ok'])
    assert result.returncode == 5, result.stderr[-2000:]


def test_full_audit_partial_outage_keeps_exit_0(kosty, fake_aws):
    """Only EC2 answers: `kosty audit` was scanned in part (exit 0 + warnings)."""
    result = kosty(['audit'], AWS_ENDPOINT_URL_EC2=fake_aws['ok'])
    assert result.returncode == 0, result.stderr[-2000:]
    assert 'could not complete or returned partial results (AWS could not be reached' in result.stderr


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['iam', 'audit']], ids=' '.join)
def test_normal_scan_exits_0(kosty, fake_aws, command):
    result = kosty(command, endpoint=fake_aws['ok'])
    assert result.returncode == 0, result.stderr[-2000:]


def test_denied_still_exits_4(kosty, fake_aws):
    result = kosty(['iam', 'audit'], endpoint=fake_aws['denied'])
    assert result.returncode == 4, result.stderr[-2000:]


def test_no_credentials_still_exits_3(kosty):
    result = kosty(['ec2', 'audit'], credentials=False)
    assert result.returncode == 3, result.stderr[-2000:]


@pytest.mark.parametrize('down,code', [(('a',), 5), ((), 0)])
def test_profiles_are_judged_one_by_one(kosty, fake_aws, down, code):
    """`audit --profiles`: one profile AWS answered nothing of fails (5); a
    profile whose AWS answered keeps the containment (0). The AWS profiles get
    their endpoints from ~/.aws/config, distinct keys (no shared caches)."""
    endpoint = {name: REFUSED if name in down else fake_aws['ok'] for name in ('a', 'b')}
    aws_config = (f"[default]\nregion = us-east-1\nendpoint_url = {REFUSED}\n"
                  + ''.join(f"[profile p{n}]\nregion = us-east-1\nendpoint_url = {endpoint[n]}\n" for n in 'ab'))
    credentials = ''.join(f"[{p}]\naws_access_key_id = AKIAFAKE{p.upper()}\naws_secret_access_key = fake\n"
                          for p in ('default', 'pa', 'pb'))
    config = ("default:\n  aws_profile: pb\nprofiles:\n  a:\n    aws_profile: pa\n  b:\n    aws_profile: pb\n"
              "exclude:\n  services: [s3, public_exposure]\n")
    result = kosty(['audit', '--profiles'], endpoint=None, config=config, aws_config=aws_config,
                   credentials=credentials)
    assert result.returncode == code, result.stderr[-2000:]


# --------------------------------------------------------------------------
# 5. `kosty --help` on a stdout that is not UTF-8
# --------------------------------------------------------------------------

def _help_targets():
    from kosty.cli import cli
    groups = [[name] for name, command in sorted(cli.commands.items()) if hasattr(command, 'commands')]
    return [[]] + groups + [['ai', 'bedrock'], ['ai', 'sagemaker'], ['public-exposure']]


@pytest.mark.parametrize('module', ['kosty', 'kosty.cli'])
@pytest.mark.parametrize('args', [['--help'], ['ec2', '--help'], ['ai', 'bedrock', '--help'], []], ids=' '.join)
def test_help_on_a_cp1252_stdout(tmp_path, module, args):
    """Bug: `kosty --help > help.txt` on Windows (cp1252): UnicodeEncodeError
    traceback, exit 1 (the helper ran in the group callback, after --help)."""
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'PYTHON'))}
    env.update(HOME=str(tmp_path), PYTHONPATH=ROOT, PYTHONIOENCODING='cp1252', AWS_EC2_METADATA_DISABLED='true',
               AWS_CONFIG_FILE=str(tmp_path / 'none'), AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'none'))
    result = subprocess.run([sys.executable, '-m', module, *args], cwd=str(tmp_path), env=env,
                            capture_output=True, timeout=120)
    assert result.returncode == 0, result.stderr.decode('cp1252', 'replace')
    assert b'Traceback' not in result.stderr
    assert b'Usage: kosty' in result.stdout


def test_every_group_help_tolerates_a_narrow_stdout(monkeypatch):
    """Every group (emoji docstrings): main() makes the stream tolerant first."""
    import io
    from kosty import cli as cli_mod
    for args in _help_targets():
        raw = io.BytesIO()
        stream = io.TextIOWrapper(raw, encoding='cp1252', errors='strict', write_through=True)
        monkeypatch.setattr(sys, 'stdout', stream)
        monkeypatch.setattr(sys, 'argv', ['kosty', *args, '--help'])
        with pytest.raises(SystemExit) as exit_info:
            cli_mod.main(restore_signals=True)
        monkeypatch.undo()
        assert exit_info.value.code == 0, args
        assert b'Usage: kosty' in raw.getvalue(), args


# --------------------------------------------------------------------------
# 6. kosty.yaml `regions: "a,b"`: read as --regions reads it
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value,regions', [
    ('"us-east-1,eu-west-1"', ['us-east-1', 'eu-west-1']),
    ('"us-east-1, eu-west-1 ,"', ['us-east-1', 'eu-west-1']),
    ('us-east-1', ['us-east-1']),
    ('[us-east-1, eu-west-1]', ['us-east-1', 'eu-west-1']),
])
def test_comma_separated_regions_string(tmp_path, value, regions):
    """Bug: `regions: "a,b"` was refused ("Invalid region: a,b") although the
    run would have split it, as --regions does."""
    from kosty.core.config import ConfigManager, resolve_run_settings
    for block in (f"default:\n  regions: {value}\n", f"profiles:\n  p:\n    regions: {value}\n"):
        (tmp_path / 'kosty.yaml').write_text(block)
        manager = ConfigManager(config_file=str(tmp_path / 'kosty.yaml'), profile='p' if 'p:' in block else 'default')
        assert resolve_run_settings(manager)['regions'] == regions


@pytest.mark.parametrize('value,message', [('"us-east-1,us-east-x"', 'Invalid region: us-east-x'),
                                           ('"us-east-1;eu-west-1"', 'Invalid region: us-east-1;eu-west-1'),
                                           ('42', "'regions' must be a list of region names")])
def test_invalid_regions_string_is_named(tmp_path, value, message):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / 'kosty.yaml').write_text(f"default:\n  regions: {value}\n")
    with pytest.raises(ConfigValidationError, match=message):
        ConfigManager(config_file=str(tmp_path / 'kosty.yaml'))


def test_empty_regions_string_is_the_empty_regions_error(tmp_path):
    """`regions: ""`, like `regions: []`: the documented "regions is empty" error."""
    from kosty.core.config import ConfigManager, resolve_run_settings
    (tmp_path / 'kosty.yaml').write_text('default:\n  regions: ""\n')
    manager = ConfigManager(config_file=str(tmp_path / 'kosty.yaml'))
    with pytest.raises(Exception, match="'regions' is empty in the default block"):
        resolve_run_settings(manager)


def test_cli_scans_the_regions_of_a_string(tmp_path, monkeypatch):
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    (tmp_path / 'kosty.yaml').write_text('default:\n  regions: "us-east-1,eu-west-1"\n')
    seen = []
    with patch('kosty.core.config.ConfigManager.get_aws_session', return_value=MagicMock()), \
            patch('kosty.cli.utils._run_scan', side_effect=lambda s, regions, *a, **k: seen.append(regions) or ScanResult()):
        outcome = CliRunner().invoke(cli, ['ec2', 'audit'])
    assert outcome.exit_code == 0, outcome.output
    assert seen == [['us-east-1', 'eu-west-1']]


# --------------------------------------------------------------------------
# 7. Review: AWS's real answers decide, not the errors alone
# --------------------------------------------------------------------------

def _http(status):
    return SimpleNamespace(status_code=status)


def _answering(status, code=None, then=None):
    """A check whose call got an HTTP *status* answer, then contained *then*."""
    from kosty.providers.aws.error_utils import handle_check_error, record_aws_answer

    def check(session, region, **kwargs):
        record_aws_answer(http_response=_http(status), parsed={'Error': {'Code': code}} if code else {})
        if then:
            handle_check_error(then())
        return []
    return check


def test_one_slow_resource_of_an_answered_listing_is_not_unreachable():
    """Bug (review): 2 buckets listed, one versioned, the other's GetBucketVersioning
    503 SlowDown: the check found nothing and contained a SlowDown, so the scan
    exited 5 although S3 answered."""
    _findings, errors = _run(_answering(200, then=lambda: _client_error('SlowDown', 503)))
    assert len(errors) == 1 and _code(errors) == 0


@pytest.mark.parametrize('status,code,answered', [
    (200, None, True), (404, 'NoSuchBucketPolicy', True), (403, 'AccessDenied', True),
    (400, 'ValidationError', True), (301, 'PermanentRedirect', True),
    (500, 'InternalFailure', False), (500, 'InternalServerException', False), (503, 'SlowDown', False), (502, '502', False),
    (400, 'Throttling', False), (400, 'ThrottlingException', False), (429, 'TooManyRequestsException', False),
    (429, '429', False),
])
def test_what_is_an_answer(status, code, answered):
    from kosty.providers.aws.error_utils import collect_contained_errors, record_aws_answer
    with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
        record_aws_answer(http_response=_http(status), parsed={'Error': {'Code': code}} if code else {})
    assert contained.messages.aws_answered is answered
    _findings, errors = _run(_answering(status, code, then=UNREACHABLE['endpoint']))
    assert _code(errors) == (0 if answered else 5)


def test_record_aws_answer_without_a_check_or_a_response():
    from kosty.providers.aws.error_utils import collect_contained_errors, record_aws_answer
    record_aws_answer(http_response=_http(200), parsed={})   # no check running: nothing happens
    with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
        record_aws_answer(http_response=None, parsed={})
        record_aws_answer(http_response=SimpleNamespace(), parsed={})
        record_aws_answer(http_response=_http(503), parsed={'Error': {'Code': None}})
        record_aws_answer(http_response=_http(503), parsed='not a dict')
        record_aws_answer(http_response=MagicMock(), parsed={})   # no int status: unknown, no error
    assert contained.messages.aws_answered is False
    for parsed in ('not a dict', {'Error': 'odd'}, {'Error': {'Code': None}}, None):
        with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
            record_aws_answer(http_response=_http(200), parsed=parsed)
        assert contained.messages.aws_answered is True, parsed


def test_real_clients_report_their_answers():
    """The engine's session wraps .client(): every non-STS client reports to the
    check running the call (contextvar, read at call time); STS is left out."""
    import boto3
    from botocore.stub import Stubber
    from kosty.providers.aws.boto_session import wrap_session
    from kosty.providers.aws.error_utils import collect_contained_errors
    session = wrap_session(boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKE', aws_secret_access_key='fake',
                                         region_name='us-east-1'))
    ec2, sts = session.client('ec2'), session.client('sts')
    with Stubber(ec2) as ec2_stub, Stubber(sts) as sts_stub:
        sts_stub.add_response('get_caller_identity', {'Account': '111111111111'})
        ec2_stub.add_client_error('describe_volumes', 'RequestLimitExceeded', http_status_code=503)
        ec2_stub.add_response('describe_instances', {'Reservations': []})
        with collect_contained_errors('aws-test-001', 'us-east-1') as first:
            sts.get_caller_identity()
        with collect_contained_errors('aws-test-002', 'us-east-1') as second:
            with pytest.raises(ClientError):
                ec2.describe_volumes()   # a client created before the check: still observed
        with collect_contained_errors('aws-test-003', 'us-east-1') as third:
            ec2.describe_instances()
    assert (first.messages.aws_answered, second.messages.aws_answered, third.messages.aws_answered) == \
        (False, False, True)


def test_a_client_that_cannot_be_observed_counts_as_answered():
    """A test double (MagicMock session): unknown is an answer, never a false 5."""
    from kosty.core.engine import ScanEngine
    from kosty.providers.aws.boto_session import wrap_session
    from kosty.providers.aws.error_utils import collect_contained_errors, observe_aws_answers
    observe_aws_answers(MagicMock())   # outside a check: nothing to mark
    with collect_contained_errors('aws-test-001', 'us-east-1') as contained:
        wrap_session(MagicMock()).client('ec2')
    assert contained.messages.aws_answered is True

    def mocked(session, region, **kwargs):
        session.client('ec2')
        return failing(UNREACHABLE['endpoint'])(session, region)
    _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', mocked), 'us-east-1')],
                                                             MagicMock())
    assert len(errors) == 1 and _code(errors) == 0


def test_a_plain_error_list_counts_as_answered():
    """_execute_check patched to return a plain list (older tests): answered."""
    from kosty.core.engine import ScanEngine
    message = "aws-test-001 [us-east-1]: EndpointConnectionError: x (check continued; results may be incomplete)"
    with patch.object(ScanEngine, '_execute_check', return_value=([], [message])):
        _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', answered), 'us-east-1')],
                                                                 object())
    assert errors == [message] and _code(errors) == 0


def test_checks_start_no_thread():
    """Answers are credited through a contextvar of the check's thread: a check
    calling AWS from a thread of its own would not be credited (a false 5)."""
    import pathlib
    import re
    providers = pathlib.Path(ROOT) / 'kosty' / 'providers'
    offenders = [str(p.relative_to(ROOT)) for p in providers.rglob('*.py')
                 if re.search(r'\b(ThreadPoolExecutor|ProcessPoolExecutor|threading\.Thread|Thread\(|_thread)\b', p.read_text(encoding='utf-8'))]
    assert offenders == []


def test_one_slow_bucket_in_process(fake_aws, monkeypatch, loaded_registry):
    """The reviewer's scenario with real boto3 and the real aws-s3-007 check."""
    import boto3
    from kosty.core.engine import ScanEngine
    for name, value in (('AWS_ENDPOINT_URL', REFUSED), ('AWS_ENDPOINT_URL_S3', fake_aws['s3slow']),
                        ('AWS_ENDPOINT_URL_STS', fake_aws['sts']), ('AWS_MAX_ATTEMPTS', '1')):
        monkeypatch.setenv(name, value)
    session = boto3.Session(aws_access_key_id='AKIAFAKES3SLOW', aws_secret_access_key='fake', region_name='us-east-1')
    result = ScanEngine(max_workers=1).run_service(session, ['us-east-1'], check_id='aws-s3-007')
    assert result.findings == []
    assert len(result.errors) == 1 and 'SlowDown' in result.errors[0], result.errors
    assert _code(result.errors) == 0


def test_one_slow_bucket_subprocess(kosty, fake_aws):
    result = kosty(['s3', 'check-no-versioning'], AWS_ENDPOINT_URL_S3=fake_aws['s3slow'])
    assert result.returncode == 0, result.stderr[-2000:]
    assert 'could not complete or returned partial results' in result.stderr


# HTML 5xx (a proxy): botocore's error code is the HTTP status

@pytest.mark.parametrize('status', ['502', '503', '504'])
def test_html_5xx_is_unreachable(status):
    """Bug (review): a 502 with an HTML body has the code '502', in no code list:
    contained it left the scan at 0, failed outright it gave 1 instead of 5."""
    from kosty.core.exit_codes import errors_hint, is_unreachable_error
    from kosty.providers.aws.error_utils import is_unavailable_error
    message = f"aws-test-001 [us-east-1]: ClientError: An error occurred ({status}) when calling the ListUsers operation"
    assert is_unreachable_error(message)
    assert _code([message]) == 5   # failed outright
    assert 'could not be reached' in errors_hint([message])
    assert is_unavailable_error(_client_error(status, int(status)))
    _findings, errors = _run(failing(lambda: _client_error(status, int(status))))
    assert _code(errors) == 5


@pytest.mark.parametrize('code', ['400', '404', '5000', '50', 'S03', '5x3'])
def test_other_numeric_codes_are_not_unreachable(code):
    from kosty.core.exit_codes import is_unreachable_error
    from kosty.providers.aws.error_utils import is_unavailable_error
    assert not is_unreachable_error(f"aws-test-001 [us-east-1]: ClientError: An error occurred ({code}) when calling X")
    # with an AWS request id: an answer from AWS (without one, a numeric code is a
    # proxy's page, not an AWS answer: lot 136)
    error = _client_error(code)
    error.response['ResponseMetadata']['RequestId'] = 'req-1'
    assert not is_unavailable_error(error)


def test_a_5xx_like_text_elsewhere_is_not_unreachable():
    from kosty.core.exit_codes import is_unreachable_error
    assert not is_unreachable_error("aws-test-001 [us-east-1]: KeyError: 'bucket (503)'")


@pytest.mark.parametrize('status', ['502', '503'])
def test_html_5xx_command_exits_5(kosty, fake_aws, status):
    result = kosty(['iam', 'audit'], endpoint=fake_aws[status])
    assert result.returncode == 5, result.stderr[-2000:]


# ai: an aborted organization scan keeps the errors of the services before it

def _ai_organization(tmp_path, monkeypatch, bedrock_errors):
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))

    def scan(*args, service=None, **kwargs):
        if service == 'Bedrock':
            return ScanResult(errors=list(bedrock_errors))
        return ScanResult(errors=["organization: access validation failed (Throttling)"])
    with patch('kosty.core.config.ConfigManager.get_aws_session', return_value=MagicMock()), \
            patch('kosty.cli.ai_commands._run_scan', side_effect=scan):
        return CliRunner().invoke(cli, ['ai', 'audit', '--organization'])


@pytest.mark.parametrize('first,code', [
    ("111111111111: aws-bedrock-001 [us-east-1]: ClientError: An error occurred (AccessDenied) when calling X", 4),
    ("111111111111: aws-bedrock-001 [us-east-1]: NoCredentialsError: Unable to locate credentials", 3),
])
def test_ai_organization_abort_keeps_the_precedence(tmp_path, monkeypatch, first, code):
    """Bug (review): Bedrock's AccessDenied was dropped when the SageMaker
    organization scan aborted on throttling: exit 5 instead of 4."""
    outcome = _ai_organization(tmp_path, monkeypatch, [first])
    assert outcome.exit_code == code, outcome.output


def test_ai_organization_abort_alone_is_5(tmp_path, monkeypatch):
    outcome = _ai_organization(tmp_path, monkeypatch, [])
    assert outcome.exit_code == 5, outcome.output
