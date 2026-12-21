"""Regression tests of lot 142 (audit 35, core / CLI).

1. A proxy's HTML page answering the S3 report upload (after the 4-byte save probe got
   through, a DLP proxy blocking by size / content) crashed kosty with a traceback:
   ResponseParserError (lot 140's refusal) is no BotoCoreError, so the report writers'
   `except _save_errors()` missed it; the CSV was never tried and exit 3 / 4 / 5 was lost.
2. A save_to with a stray space (' s3://bkt/') wrote the report to a local './ s3:/bkt/'.
3. The organization validation client refuses the page too (a mutant removing it survived).
"""
import http.server
import re
import threading

import pytest

from tests.test_regress_lot140_core import (JSON_OK, PAGE, STS_OK, cli, kosty, page_server)  # noqa: F401 (fixtures)


def _serve(answer):
    """A fake AWS on 127.0.0.1: answer(handler, service, body) -> (body, content type,
    headers) or (status, body, content type, headers)."""
    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def _any(self):
            body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode('utf-8', 'replace')
            service = (re.search(r'Credential=[^/]+/[^/]+/[^/]+/([^/]+)/', self.headers.get('Authorization', ''))
                       or re.search('(.*)', ''))[1]
            reply = answer(self, service, body)
            status, reply = (reply[0], reply[1:]) if len(reply) == 4 else (200, reply)
            content, content_type, headers = reply
            self.send_response(status)
            self.send_header('Content-Type', content_type)
            for name, value in headers.items():
                self.send_header(name, value)
            self.send_header('Content-Length', str(len(content)))
            self.end_headers()
            self.wfile.write(content)
        do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _any

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


# --------------------------------------------------------------------------
# 1. The report upload answered by a proxy's page
# --------------------------------------------------------------------------

def _dlp_answer(sqs_denied=False):
    """STS and SQS answer as AWS; S3 lets the 4-byte probe through and answers the
    report upload with a proxy's HTML page."""
    puts = []

    def answer(handler, service, body):
        if 'Action=GetCallerIdentity' in body:
            return STS_OK, 'text/xml', {}
        if service == 's3':
            puts.append(f"{handler.command} {handler.path}")
            if handler.command == 'PUT' and 'kosty_access_test' not in handler.path:
                return PAGE, 'text/html', {}
            return b'', 'application/xml', {'x-amz-request-id': 'REQ1', 'x-amz-id-2': 'H'}
        if service == 'sqs' and sqs_denied:
            return (400, b'{"__type":"AccessDenied","message":"denied"}', 'application/x-amz-json-1.0',
                    {'x-amzn-RequestId': 'REQ1', 'x-amzn-query-error': 'AccessDenied;Sender'})
        return JSON_OK
    return answer, puts


S3_PATH_STYLE = "[default]\nregion = us-east-1\ns3 =\n  addressing_style = path\n"


@pytest.mark.parametrize('args', [
    ['sqs', 'audit', '--output', 'all', '--save-to', 's3://bkt/reports/'],
    ['ai', 'audit', '--output', 'all', '--save-to', 's3://bkt/reports/'],
    ['audit', '--output', 'json', '--save-to', 's3://bkt/reports/'],
], ids=['service', 'ai', 'audit'])
def test_report_upload_answered_by_a_page_is_a_save_failure(kosty, tmp_path, args):
    answer, puts = _dlp_answer()
    server = _serve(answer)
    (tmp_path / 'awsconfig').write_text(S3_PATH_STYLE, encoding='utf-8')
    try:
        result = kosty(args, f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
        server.server_close()
    output = result.stdout + result.stderr
    assert 'Traceback' not in output, output[-3000:]
    assert result.returncode == 1, output[-3000:]           # a report that could not be saved
    assert 'report not saved' in output and 'an HTML page (HTTP 200)' in output
    assert 'saved: s3://' not in output
    if '--output' in args and args[args.index('--output') + 1] == 'all':
        assert any(p.endswith('.csv') for p in puts), puts   # the CSV is still tried


def test_report_upload_page_keeps_a_higher_exit_code(kosty, tmp_path):
    """A permission error of the scan (4) still wins over the failed save (1)."""
    answer, _puts = _dlp_answer(sqs_denied=True)
    server = _serve(answer)
    (tmp_path / 'awsconfig').write_text(S3_PATH_STYLE, encoding='utf-8')
    try:
        result = kosty(['sqs', 'audit', '--output', 'all', '--save-to', 's3://bkt/reports/'],
                       f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
        server.server_close()
    output = result.stdout + result.stderr
    assert 'Traceback' not in output, output[-3000:]
    assert result.returncode == 4, output[-3000:]


def test_save_errors_include_the_page_refusal():
    from botocore.parsers import ResponseParserError
    from kosty.cli.utils import _save_errors
    assert ResponseParserError in _save_errors()


# --------------------------------------------------------------------------
# 2. A save_to with spaces around an S3 URL
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value', [' s3://bkt/', 's3://bkt/ ', '\ts3://bkt/reports/', ' S3://bkt/', ' s3:/bkt/',
                                   '\u200bs3://bkt/', '\ufeffs3://bkt/', '\u00a0s3://bkt/'])
def test_s3_url_with_spaces_is_mistyped(value):
    from kosty.core.config import mistyped_s3_url
    assert 'is not an S3 URL' in mistyped_s3_url(value)


@pytest.mark.parametrize('value', ['s3://bkt/', 'reports/ s3:/x', ' reports/', '  ', 's3x://bkt'])
def test_other_values_with_spaces_are_not_s3_urls(value):
    from kosty.core.config import mistyped_s3_url
    assert mistyped_s3_url(value) == ''


@pytest.mark.parametrize('args,config,code', [
    (['sqs', 'audit', '--save-to', ' s3://bkt/'], 'default:\n  regions: [us-east-1]\n  output: json\n', 2),
    (['sqs', 'audit'], 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: " s3://bkt/"\n', 1),
], ids=['option', 'kosty.yaml'])
def test_s3_url_with_a_space_writes_nothing_locally(cli, tmp_path, args, config, code):
    """Bug: the report landed in './ s3:/bkt/' and kosty said "saved", exit 0."""
    result = cli(args, config)
    assert result.exit_code == code, result.output
    assert 'is not an S3 URL' in result.output
    assert not [p for p in tmp_path.rglob('*') if p.suffix in ('.json', '.csv')]


# --------------------------------------------------------------------------
# 3. The organization validation client refuses the page
# --------------------------------------------------------------------------

def test_organization_validation_page_is_refused(kosty):
    """Only the validation call gets the page, the listing an AWS answer: the validation
    must fail on it (removing its refusal let the page pass as "access OK")."""
    calls = {'organizations': 0}

    def answer(handler, service, body):
        if 'Action=GetCallerIdentity' in body:
            return STS_OK, 'text/xml', {}
        if service == 'organizations':
            calls['organizations'] += 1
            if calls['organizations'] == 1:
                return PAGE, 'text/html', {}
            return b'{"Accounts":[]}', 'application/x-amz-json-1.1', {'x-amzn-RequestId': 'REQ1'}
        return JSON_OK
    server = _serve(answer)
    try:
        result = kosty(['sqs', 'audit', '--organization'], f"http://127.0.0.1:{server.server_address[1]}")
    finally:
        server.shutdown()
        server.server_close()
    output = result.stdout + result.stderr
    assert result.returncode == 5, output[-3000:]
    assert 'Organization access validation failed' in output and 'an HTML page (HTTP 200)' in output


def test_organization_validation_client_refuses_pages_on_a_raw_session(page_server):
    """_validate_organization_access on a session kosty did not build (no session-level
    refusal: the CLI's sessions refuse the page already, so the client-level refusal is
    only seen here): a page is no "access OK"."""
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
    assert asyncio.run(scanner._validate_organization_access()) is False
    assert 'an HTML page (HTTP 200)' in scanner._org_failure, scanner._org_failure
