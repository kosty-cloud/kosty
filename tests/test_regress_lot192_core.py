"""Regression tests of lot 192 (audit 51, core).

1. (docs) The memory figures of docs/CLI_REFERENCE.md ("Memory Usage") and the 3.13.1 release
   notes were exceeded by 5-17 % on the auditor's run (`kosty ec2 audit` 142 MB for "about
   130", 50 accounts at once 903-938 MB for "up to about 800"). Measured again with two fake
   AWS endpoints, several runs each: the figures now hold on both, with a margin.
2. (docs) The documented example of a report name taking the next free suffix was
   `kosty_ec2_123456789012_<ts>_2.json`; kosty names a per-service report after the service as
   it passes it (`kosty_EC2_...`): every documented report name now matches the code.
3. The warning's hint ("N check(s) could not complete ... (e.g. missing permissions)") tested
   permissions before credentials, while the exit code ranks credentials (3) above
   permissions (4): one AccessDenied and eight ExpiredToken exited 3 with a hint naming
   permissions. The hint now names the cause of the exit code first (both when both).
4. AWS_CA_BUNDLE (or `ca_bundle`) naming a missing / unreadable / non-PEM file: the TLS
   failure exits 5 (documented) but said "AWS STS could not be reached or is throttling (...);
   retry later.": retrying never fixes a local file. It now says to check AWS_CA_BUNDLE /
   ca_bundle; a TLS failure of the network (a handshake refused) still says "retry later".
"""
import os
import pathlib
import re
import socket
import ssl
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError

from tests.test_regress_lot177_core import _cli

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ROOT_USER = hasattr(os, 'geteuid') and os.geteuid() == 0


def _doc(*parts):
    return pathlib.Path(os.path.join(ROOT, *parts)).read_text(encoding='utf-8')


# --------------------------------------------------------------------------
# 1. Memory figures: upper bounds over every measured run
# --------------------------------------------------------------------------

# The highest peak RSS measured (MB) for each case: lot 192's runs (two fake AWS endpoints,
# three runs each with idle CPU cores, one with every core busy) and audit 51's independent run.
MEASURED_MAX = {'ec2': 145, 'single': 259, 4: 352, 10: 381, 20: 511, 50: 938}


def _memory_section():
    text = _doc('docs', 'CLI_REFERENCE.md')
    return ' '.join(text.split('### Memory Usage', 1)[1].split('---', 1)[0].split())


def _mb(figure):
    number, unit = figure.split()
    return float(number) * (1000 if unit == 'GB' else 1)


def test_memory_figures_hold_over_every_measured_run():
    """Bug (audit 51): `kosty ec2 audit` 142 MB for "about 130 MB", 50 accounts at once
    903-938 MB for "up to about 800 MB": each figure is now an upper bound with a margin."""
    section = _memory_section()
    found = {
        'ec2': re.search(r'`kosty ec2 audit`\): up to about (\d+ MB)', section),
        'single': re.search(r'`kosty audit`\): up to about (\d+ MB)', section),
        4: re.search(r'up to about (\d+ MB) with `--max-accounts 4`', section),
        10: re.search(r'up to about (\d+ MB) with 10\b', section),
        20: re.search(r'up to about (\d+ MB) with 20\b', section),
        50: re.search(r'up to about (\d+ (?:MB|GB)) with 50\b', section),
    }
    for case, match in found.items():
        assert match, f'no figure for {case}'
        figure = _mb(match.group(1))
        # at least 5 % above the highest run, at most 30 % (a bound, not a guess)
        assert MEASURED_MAX[case] * 1.05 <= figure <= MEASURED_MAX[case] * 1.3, (case, figure)
        assert f'({MEASURED_MAX[case]} MB)' in section, case   # the highest measured, as stated
    assert 'about 10-15 MB more per account scanned at once' in section
    assert 'every core busy' in section and '--max-workers 20' in section and 'one region' in section


def test_release_notes_memory_figures_match_cli_reference():
    notes = ' '.join(_doc('docs', 'RELEASE_NOTES.md').split('## Version 3.13.0', 1)[0].split())
    assert 'up to about 330 MB with 4 at once, 480 MB with 20, 800 MB with 50' not in notes
    assert ('about 10-15 MB per account scanned at once, up to about 400 MB with 4 at once, 560 MB with 20,'
            ' 1 GB with 50; up to about 280 MB for a single account and 160 MB for `kosty ec2 audit`') in notes


# --------------------------------------------------------------------------
# 2. Documented report names are the names kosty writes
# --------------------------------------------------------------------------

class _Frozen(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 12, 12, 2, 30, 54, tzinfo=timezone.utc)


def _service_name_of(args):
    """The service name `kosty <args>` passes to execute_engine_command (no scan)."""
    from click.testing import CliRunner
    from kosty.cli import cli
    seen = []
    with patch('kosty.cli.ec2_commands.execute_engine_command', side_effect=lambda ctx, name, *a, **k: seen.append(name)):
        outcome = CliRunner().invoke(cli, args)
    assert outcome.exit_code == 0, outcome.output
    return seen[0]


def test_ec2_report_names_carry_the_service_as_passed(tmp_path, monkeypatch, capsys):
    """`kosty ec2 audit` passes 'EC2': its reports are kosty_EC2_<account>_<ts>[_N].json."""
    from kosty.cli.utils import _output_findings
    service = _service_name_of(['ec2', 'audit'])
    assert service == 'EC2'
    monkeypatch.chdir(tmp_path)
    for _ in range(2):
        with patch('kosty.cli.utils.datetime', _Frozen), \
                patch('kosty.cli.utils._report_account', return_value='123456789012'):
            _output_findings([], service, 'json')
    names = sorted(p.name for p in tmp_path.glob('*.json'))
    assert names == ['kosty_EC2_123456789012_20261212_023054.json', 'kosty_EC2_123456789012_20261212_023054_2.json']
    # the documented example is the second one, as written
    section = ' '.join(_doc('docs', 'CLI_REFERENCE.md').split())
    assert f'`{names[1]}`' in section


# kosty_ names in the docs that are no report (a probe file, an image, a config key ...)
_NOT_REPORTS = ('kosty_access_test', 'kosty_dashboard', 'kosty_ignore', 'kosty_plugins', 'kosty_test_profiles')
_DOCS = ('README.md', 'docs/CLI_REFERENCE.md', 'docs/DOCUMENTATION.md', 'docs/EXAMPLES.md',
         'docs/MULTI_PROFILE_GUIDE.md', 'docs/CONFIGURATION.md', 'docs/RELEASE_NOTES.md')


def _service_names():
    """Service names the per-service and `kosty ai` commands pass (their report names' prefix)."""
    names = set()
    cli_dir = pathlib.Path(ROOT, 'kosty', 'cli')
    for path in cli_dir.glob('*.py'):
        names |= set(re.findall(r"execute_engine_command\(ctx, '(\w+)'", path.read_text(encoding='utf-8')))
    return names


def _documented_report_names():
    found = []
    for doc in _DOCS:
        for name in re.findall(r'kosty_[A-Za-z0-9_<>.*{}-]+', _doc(*doc.split('/'))):
            if not name.startswith(_NOT_REPORTS):
                found.append((doc, name))
    return found


# the name of each kind of report (kosty/cli/utils.py, cli/ai_commands.py, core/reporter.py,
# core/multi_profile_runner.py), with `<...>` / `*` placeholders and the `_N` suffix
_TS = r'(?:<timestamp>|\d{8}_\d{6})'
_ACCOUNT = r'(?:<account>|\d{12}|org|unknown)'
_TAIL = r'(?:_\d+)?(?:\.json|\.csv)?(?:\.sha256)?'


def _report_name_patterns():
    services = '|'.join(sorted(_service_names()))
    return [
        rf'kosty_<\.\.\.>_<timestamp>',                       # any default name
        rf'kosty_<service>_<account>_<timestamp>\.json',
        rf'kosty_(?:{services})_(?:{_ACCOUNT}_{_TS}{_TAIL}|\*{_TAIL})',
        rf'kosty_(?:{services})_',                            # elided: `kosty_S3_...` (the dots stripped)
        rf'kosty_ai_(?:{_ACCOUNT}_{_TS}{_TAIL}|\*{_TAIL})',
        rf'kosty_full_(?:{_ACCOUNT}|org_(?:<account>|\d{{12}}))_{_TS}{_TAIL}',
        rf'kosty_full_\*{_TAIL}',
        rf'kosty_audit_(?:<profile>|\w+?)_{_TS}{_TAIL}',
        rf'kosty_audit_\*{_TAIL}',
        rf'kosty_audit_',                                     # the dashboard's hint (kosty_audit_<profile>_*.json)
        rf'kosty_summary_(?:{_TS}{_TAIL}|\*{_TAIL})',
    ]


def test_every_documented_report_name_is_one_kosty_writes():
    """Bug: `kosty_ec2_123456789012_20261212_023054_2.json` (CLI_REFERENCE), `kosty_ec2_<account>_..._2.json`
    (release notes), `kosty_ec2_*.json` (3.6.0 notes): kosty writes kosty_EC2_..."""
    patterns = [re.compile(p) for p in _report_name_patterns()]
    names = _documented_report_names()
    assert len(names) > 20   # the docs name reports (the scan above found them)
    wrong = sorted({f'{doc}: {name}' for doc, name in names
                    if not any(p.fullmatch(name.rstrip('.')) for p in patterns)})
    assert not wrong, wrong


def test_report_name_patterns_refuse_a_lower_case_service():
    """Neighbour: the check above would see the old example (no over-broad pattern)."""
    patterns = [re.compile(p) for p in _report_name_patterns()]
    for name in ('kosty_ec2_123456789012_20261212_023054_2.json', 'kosty_ec2_*.json', 'kosty_s3_<account>_<timestamp>.csv'):
        assert not any(p.fullmatch(name) for p in patterns), name
    for name in ('kosty_EC2_123456789012_20261212_023054_2.json', 'kosty_PublicExposure_org_20261212_023054.csv',
                 'kosty_full_org_20261212_023054.json', 'kosty_summary_20250115_103000.json.sha256'):
        assert any(p.fullmatch(name) for p in patterns), name


def test_documented_kinds_of_report_names():
    """CLI_REFERENCE.md names each kind of default report (per-service, ai, full, organization, profiles)."""
    section = ' '.join(_doc('docs', 'CLI_REFERENCE.md').split())
    for name in ('kosty_EC2_<account>_<timestamp>.json', 'kosty_ai_<account>_<timestamp>.json',
                 'kosty_full_<account>_<timestamp>.json', 'kosty_full_org_<timestamp>.json',
                 'kosty_audit_<profile>_<timestamp>.json', 'kosty_summary_<timestamp>.json'):
        assert f'`{name}`' in section, name


def test_organization_full_report_names_as_documented(tmp_path, monkeypatch):
    """Neighbour: the full-audit names the docs give for an organization scan."""
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    reporter = CostOptimizationReporter()
    timestamp = reporter.scan_timestamp.strftime('%Y%m%d_%H%M%S')
    reporter.save_json_report(organization=True)
    reporter.save_json_report(organization=True, org_admin_account_id='123456789012')
    assert sorted(p.name for p in tmp_path.glob('*.json')) == [
        f'kosty_full_org_123456789012_{timestamp}.json', f'kosty_full_org_{timestamp}.json']


# --------------------------------------------------------------------------
# 3. The warning's hint names the cause of the exit code
# --------------------------------------------------------------------------

def _recorded(code, message='x', contained=False, check='aws-ec2-001'):
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, describe_error
    exc = ClientError({'Error': {'Code': code, 'Message': message}}, 'DescribeInstances')
    return f"{check} [us-east-1]: {describe_error(exc)}" + (f" {CONTAINED_SUFFIX}" if contained else '')


DENIED = _recorded('AccessDenied', 'denied')
EXPIRED = _recorded('ExpiredToken', 'The security token included in the request is expired')
UNREACHABLE = "aws-ec2-002 [us-east-1]: EndpointConnectionError: Could not connect to the endpoint URL"


@pytest.mark.parametrize('errors, code, hint', [
    # the audit 51 case: 1 AccessDenied + 8 ExpiredToken, exit 3
    ([DENIED] + [_recorded('ExpiredToken', 'expired', check=f'aws-ec2-00{i}') for i in range(2, 10)], 3,
     ' (the AWS credentials failed; missing permissions too)'),
    ([EXPIRED, DENIED], 3, ' (the AWS credentials failed; missing permissions too)'),
    ([EXPIRED], 3, ' (the AWS credentials failed)'),
    ([EXPIRED, UNREACHABLE], 3, ' (the AWS credentials failed)'),
    ([DENIED], 4, ' (e.g. missing permissions)'),
    ([DENIED, UNREACHABLE], 4, ' (e.g. missing permissions)'),
    ([_recorded('AccessDenied', 'denied', contained=True), EXPIRED], 3,
     ' (the AWS credentials failed; missing permissions too)'),
    ([UNREACHABLE], 5, ' (AWS could not be reached or did not answer in time)'),
    (['aws-ec2-001 [us-east-1]: KeyError: x'], 1, ''),
], ids=['audit51', 'both', 'credentials', 'credentials+unreachable', 'permission', 'permission+unreachable',
        'contained permission', 'unreachable', 'other'])
def test_errors_hint_follows_the_exit_code(errors, code, hint):
    from kosty.core.exit_codes import errors_hint, exit_code_for_errors
    assert exit_code_for_errors(errors) == code
    assert errors_hint(errors) == hint


def test_errors_hint_ignores_an_account_not_scanned_as_before():
    """Neighbour: the hint describes the checks counted; an account whose AssumeRole was refused
    (said on its own line) does not make it say "credentials"."""
    from kosty.core.exit_codes import NOT_SCANNED_MARKER, errors_hint
    not_scanned = f"222222222222: {NOT_SCANNED_MARKER}: ClientError: An error occurred (ExpiredToken)"
    assert errors_hint([not_scanned, DENIED]) == ' (e.g. missing permissions)'


def test_warning_line_of_a_scan_says_credentials_first(capsys):
    """Through the warning every command prints (kosty/cli/utils.report_scan_errors)."""
    from kosty.cli.utils import report_scan_errors
    report_scan_errors([DENIED] + [_recorded('ExpiredToken', 'expired', check=f'aws-ec2-00{i}') for i in range(2, 10)])
    err = capsys.readouterr().err
    assert '9 check(s) could not complete or returned partial results (the AWS credentials failed;' \
           ' missing permissions too); re-run with --debug' in err


# --------------------------------------------------------------------------
# 4. A CA bundle kosty cannot read: check AWS_CA_BUNDLE / ca_bundle, not "retry later"
# --------------------------------------------------------------------------

@contextmanager
def _listener(answer=None):
    """A TCP listener on 127.0.0.1 (urllib3 loads the CA bundle once the connection is up); with
    *answer*, it sends those bytes to whatever arrives (not TLS: the handshake fails)."""
    server = socket.socket()
    server.bind(('127.0.0.1', 0))
    server.listen(16)
    server.settimeout(0.2)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                conn, _ = server.accept()
            except OSError:
                continue
            with conn:
                if answer is not None:
                    try:
                        conn.settimeout(2)
                        conn.recv(4096)
                        conn.sendall(answer)
                    except OSError:
                        pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        server.close()


def _sts_failure(monkeypatch, port, bundle):
    """The exception kosty's startup STS call meets, through a real botocore client."""
    import boto3
    from kosty.providers.aws import session_utils
    monkeypatch.setenv('AWS_CA_BUNDLE', str(bundle))
    monkeypatch.setenv('AWS_ENDPOINT_URL_STS', f'https://127.0.0.1:{port}')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    session = boto3.Session(aws_access_key_id='AKIAFAKEFAKEFAKEFAKE', aws_secret_access_key='fake',
                            region_name='us-east-1')
    with pytest.raises(Exception) as raised:
        session_utils.rejected_credentials(session)
    return raised.value


# a readable PEM bundle in every supported install: botocore's own (certifi is no dependency of kosty)
_READABLE_BUNDLE = os.path.join(os.path.dirname(__import__('botocore').__file__), 'cacert.pem')


def _bad_bundles(tmp_path):
    garbage = tmp_path / 'garbage.pem'
    garbage.write_text('not a certificate\n', encoding='utf-8')
    empty = tmp_path / 'empty.pem'
    empty.write_text('', encoding='utf-8')
    (tmp_path / 'adir').mkdir()
    return {'missing': tmp_path / 'missing.pem', 'garbage': garbage, 'empty': empty, 'directory': tmp_path / 'adir'}


@pytest.mark.parametrize('kind', ['missing', 'garbage', 'empty', 'directory'])
def test_unreadable_ca_bundle_says_check_it(tmp_path, monkeypatch, kind):
    from kosty.core.exceptions import AWSUnavailableError
    with _listener() as port:
        exc = _sts_failure(monkeypatch, port, _bad_bundles(tmp_path)[kind])
    assert isinstance(exc, AWSUnavailableError)   # exit 5, as documented for a TLS failure
    text = str(exc)
    assert text.startswith('AWS STS could not be reached (SSLError: ')
    assert text.endswith('; check AWS_CA_BUNDLE / ca_bundle (the CA certificate bundle file: missing,'
                         ' unreadable or not PEM).')
    assert 'retry later' not in text and 'throttling' not in text


@pytest.mark.skipif(_ROOT_USER or os.name != 'posix', reason='root reads a chmod 000 file')
def test_ca_bundle_without_read_permission_says_check_it(tmp_path, monkeypatch):
    bundle = tmp_path / 'locked.pem'
    bundle.write_bytes(pathlib.Path(_READABLE_BUNDLE).read_bytes())
    bundle.chmod(0)
    try:
        with _listener() as port:
            exc = _sts_failure(monkeypatch, port, bundle)
    finally:
        bundle.chmod(0o600)
    assert 'check AWS_CA_BUNDLE / ca_bundle' in str(exc) and 'retry later' not in str(exc)


def test_tls_handshake_failure_still_says_retry_later(tmp_path, monkeypatch):
    """Neighbour: a readable CA bundle and a server that does not speak TLS (an inspecting proxy,
    a wrong port): a network failure, exit 5, "retry later" as before."""
    from kosty.core.exceptions import AWSUnavailableError
    with _listener(answer=b'HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n') as port:
        exc = _sts_failure(monkeypatch, port, _READABLE_BUNDLE)
    assert isinstance(exc, AWSUnavailableError)
    assert str(exc).startswith('AWS STS could not be reached or is throttling (SSLError: ')
    assert str(exc).endswith('; retry later.')


def _ssl_error(cause):
    """botocore's SSLError as botocore.httpsession raises it for urllib3's SSLError(cause)."""
    from botocore.exceptions import SSLError
    from urllib3.exceptions import SSLError as URLLib3SSLError
    try:
        try:
            try:
                raise cause
            except OSError as e:
                raise URLLib3SSLError(e) from e
        except URLLib3SSLError as e:
            raise SSLError(endpoint_url='https://sts.amazonaws.com/', error=e)
    except SSLError as e:
        return e


def _x509_error(tmp_path):
    """The error of a CA bundle file holding no certificate, as load_verify_locations raises it."""
    bundle = tmp_path / 'garbage.pem'
    bundle.write_text('not a certificate\n', encoding='utf-8')
    context = ssl.create_default_context()
    with pytest.raises(ssl.SSLError) as raised:
        context.load_verify_locations(cafile=str(bundle))
    assert raised.value.library == 'X509'
    return raised.value


def _verify_error():
    error = ssl.SSLCertVerificationError(1, '[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed')
    error.library, error.reason = 'SSL', 'CERTIFICATE_VERIFY_FAILED'
    return error


@pytest.mark.parametrize('exc, local', [
    (_ssl_error(FileNotFoundError(2, 'No such file or directory')), True),
    (_ssl_error(PermissionError(13, 'Permission denied')), True),
    (_ssl_error(IsADirectoryError(21, 'Is a directory')), True),
    (_ssl_error(NotADirectoryError(20, 'Not a directory')), True),
    (_ssl_error(OSError('Could not find a suitable TLS CA certificate bundle, invalid path: /x')), True),
    (_ssl_error(_verify_error()), False),
    (_ssl_error(ssl.SSLError(1, '[SSL: WRONG_VERSION_NUMBER] wrong version number')), False),
    (_ssl_error(ConnectionResetError(54, 'Connection reset by peer')), False),
    # a file error that is not under an SSLError (a firewall's EPERM on connect ...): not a CA bundle
    (FileNotFoundError(2, 'No such file or directory'), False),
    (PermissionError(1, 'Operation not permitted'), False),
], ids=['missing', 'permission', 'directory', 'not a directory', 'requests text', 'verify failed',
        'handshake', 'reset', 'bare file error', 'bare EPERM'])
def test_local_tls_file_problem(exc, local):
    from kosty.providers.aws.session_utils import local_tls_file_problem
    assert local_tls_file_problem(exc) is local


def test_local_tls_file_problem_reads_an_x509_error_of_the_bundle(tmp_path):
    from kosty.providers.aws.session_utils import local_tls_file_problem
    assert local_tls_file_problem(_ssl_error(_x509_error(tmp_path))) is True


def test_local_tls_file_problem_reads_the_error_kwarg_and_args():
    """botocore keeps urllib3's error in kwargs['error']; urllib3 1.26 raised SSLError(e) without `from`."""
    from botocore.exceptions import SSLError
    from urllib3.exceptions import SSLError as URLLib3SSLError
    from kosty.providers.aws.session_utils import local_tls_file_problem
    inner = URLLib3SSLError(FileNotFoundError(2, 'No such file or directory'))
    assert local_tls_file_problem(SSLError(endpoint_url='https://x/', error=inner)) is True
    loop = SSLError(endpoint_url='https://x/', error='text')
    loop.__context__ = loop.__cause__ = None
    assert local_tls_file_problem(loop) is False


def test_local_tls_file_problem_under_either_ssl_error_type():
    """urllib3's SSLError unwrapped, and botocore's SSLError holding the file error itself."""
    from botocore.exceptions import SSLError
    from urllib3.exceptions import SSLError as URLLib3SSLError
    from kosty.providers.aws.session_utils import local_tls_file_problem
    assert local_tls_file_problem(URLLib3SSLError(FileNotFoundError(2, 'No such file or directory'))) is True
    assert local_tls_file_problem(SSLError(endpoint_url='https://x/', error=FileNotFoundError(2, 'x'))) is True


@pytest.mark.parametrize('link', ['__cause__', '__context__'])
def test_local_tls_file_problem_follows_cause_and_context(link):
    from botocore.exceptions import SSLError
    from kosty.providers.aws.session_utils import local_tls_file_problem
    error = SSLError(endpoint_url='https://x/', error='text')
    setattr(error, link, IsADirectoryError(21, 'Is a directory'))
    assert local_tls_file_problem(error) is True


def test_local_tls_file_problem_ends_on_a_cycle():
    """Exceptions that reference each other (a context loop): read once each, an answer, no hang;
    the file error behind the loop is still found."""
    from botocore.exceptions import SSLError
    from kosty.providers.aws.session_utils import local_tls_file_problem
    first, second = SSLError(endpoint_url='https://x/', error='a'), SSLError(endpoint_url='https://x/', error='b')
    first.__context__, second.__context__ = second, first
    first.kwargs['error'], second.kwargs['error'] = second, first
    assert local_tls_file_problem(first) is False
    # the loop is read before the cause (kwargs last in, first out): the cause is reached only
    # when each exception is read once
    first.__cause__ = FileNotFoundError(2, 'No such file or directory')
    assert local_tls_file_problem(first) is True


def _chain(depth):
    """botocore's SSLError, then *depth* exceptions each the cause of the one before, then the file error."""
    from botocore.exceptions import SSLError
    top = link = SSLError(endpoint_url='https://x/', error='x')
    for _ in range(depth):
        link.__cause__ = Exception('link')
        link = link.__cause__
    link.__cause__ = FileNotFoundError(2, 'No such file or directory')
    return top


def test_local_tls_file_problem_reads_a_bounded_chain():
    """A chain longer than any TLS failure's (3-6 exceptions) is not walked to its end: no
    endless walk; a short one is."""
    from kosty.providers.aws.session_utils import local_tls_file_problem
    assert local_tls_file_problem(_chain(10)) is True
    assert local_tls_file_problem(_chain(100)) is False


def test_local_tls_file_problem_wants_an_ssl_library_error():
    """An exception that only carries a `library` attribute is no X509 error of the bundle."""
    from kosty.providers.aws.session_utils import local_tls_file_problem

    class LookAlike(Exception):
        library = 'X509'
    assert local_tls_file_problem(_ssl_error(ConnectionResetError(54, 'reset'))) is False
    from botocore.exceptions import SSLError
    assert local_tls_file_problem(SSLError(endpoint_url='https://x/', error=LookAlike('x'))) is False


def test_describe_credentials_error_kind_stays_unavailable():
    """`--profiles` reads the kind: exit 5 for a CA bundle kosty cannot read, as for any TLS failure."""
    from kosty.providers.aws.session_utils import describe_credentials_error
    kind, message = describe_credentials_error(_ssl_error(FileNotFoundError(2, 'No such file or directory')))
    assert kind == 'unavailable' and 'check AWS_CA_BUNDLE / ca_bundle' in message
    kind, message = describe_credentials_error(_ssl_error(_verify_error()))
    assert kind == 'unavailable' and message.endswith('; retry later.')


def test_cli_exits_5_with_the_ca_bundle_advice(tmp_path, monkeypatch):
    """`kosty ec2 audit` with AWS_CA_BUNDLE naming a missing file (audit 51)."""
    with _listener() as port:
        outcome, scans = _cli(tmp_path, monkeypatch, ['ec2', 'audit', '--region', 'us-east-1'],
                              AWS_CA_BUNDLE=str(tmp_path / 'missing.pem'),
                              AWS_ENDPOINT_URL_STS=f'https://127.0.0.1:{port}', AWS_MAX_ATTEMPTS='1',
                              AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE', AWS_SECRET_ACCESS_KEY='fake')
    assert outcome.exit_code == 5 and not scans, outcome.output
    assert '❌ AWS STS could not be reached (SSLError: ' in outcome.output
    assert 'check AWS_CA_BUNDLE / ca_bundle' in outcome.output and 'retry later' not in outcome.output


@pytest.mark.parametrize('args', [['audit', '--region', 'us-east-1'], ['audit', '--profiles', '--output', 'console']],
                         ids=' '.join)
def test_audit_and_profiles_exit_5_with_the_ca_bundle_advice(tmp_path, monkeypatch, args):
    config = 'default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n' if '--profiles' in args else 'default: {}\n'
    with _listener() as port:
        outcome, scans = _cli(tmp_path, monkeypatch, args, config=config,
                              AWS_CA_BUNDLE=str(tmp_path / 'missing.pem'),
                              AWS_ENDPOINT_URL_STS=f'https://127.0.0.1:{port}', AWS_MAX_ATTEMPTS='1',
                              AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE', AWS_SECRET_ACCESS_KEY='fake')
    assert outcome.exit_code == 5 and not scans, outcome.output
    assert 'check AWS_CA_BUNDLE / ca_bundle (the CA certificate bundle file' in outcome.output
    assert 'retry later' not in outcome.output and 'Traceback' not in outcome.output


def test_role_arn_with_a_missing_ca_bundle_says_check_it(tmp_path, monkeypatch, capsys):
    """kosty.yaml role_arn: the AssumeRole STS client meets the same file (exit 5)."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import AWSUnavailableError
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(
        'default:\n  role_arn: arn:aws:iam::123456789012:role/Audit\n', encoding='utf-8')
    with _listener() as port:
        monkeypatch.setenv('AWS_CA_BUNDLE', str(tmp_path / 'missing.pem'))
        monkeypatch.setenv('AWS_ENDPOINT_URL_STS', f'https://127.0.0.1:{port}')
        monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
        monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
        monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
        monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
        manager = ConfigManager(config_file=str(tmp_path / 'kosty.yaml'))
        with pytest.raises(AWSUnavailableError):
            manager.get_aws_session()
    err = capsys.readouterr().err
    assert 'Failed to assume role' in err and '[Errno 2] No such file or directory' in err
    assert '\nAWS STS could not be reached: check AWS_CA_BUNDLE / ca_bundle (the CA certificate bundle file:' \
           ' missing, unreadable or not PEM). Aborting.\n' in err
    assert 'retry later' not in err


def test_role_arn_with_sts_unreachable_still_says_retry_later(tmp_path, monkeypatch, capsys):
    """Neighbour: kosty.yaml role_arn and STS refusing the connection: "retry later" as before."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import AWSUnavailableError
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(
        'default:\n  role_arn: arn:aws:iam::123456789012:role/Audit\n', encoding='utf-8')
    closed = socket.socket()
    closed.bind(('127.0.0.1', 0))
    port = closed.getsockname()[1]
    closed.close()   # nothing listens there: the connection is refused
    monkeypatch.setenv('AWS_ENDPOINT_URL_STS', f'http://127.0.0.1:{port}')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    monkeypatch.setenv('AWS_DEFAULT_REGION', 'us-east-1')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    manager = ConfigManager(config_file=str(tmp_path / 'kosty.yaml'))
    with pytest.raises(AWSUnavailableError):
        manager.get_aws_session()
    err = capsys.readouterr().err
    assert '\nAWS STS could not answer; retry later. Aborting.\n' in err and 'AWS_CA_BUNDLE' not in err
