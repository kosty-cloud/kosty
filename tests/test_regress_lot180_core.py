"""Regression tests of lot 180 (audit 47, core / CLI).

1. (docs) The lot 177 bullet and upgrade note said what 3.13.0 did with an invalid retry
   setting for the default chain and a plain aws_profile only: with kosty.yaml role_arn, the
   AssumeRole STS client refused the values ("Failed to assume role", exit 3), and a ~/.aws/config
   role profile failed every check. Checked in test_regress_lot137_docs (CHANGES) and below.
2. A max_attempts / retry_mode written in the shared credentials file ([p] of
   ~/.aws/credentials, which botocore merges over the config file's [profile p]) was said to be
   "in AWS profile 'p' (AWS config file)": the file named is the one botocore read it from.
3. `audit --profiles`: a profile's failure was a credentials failure (exit 3) when its message
   merely contained an error code name, and a configuration error quotes the user's values:
   AWS_RETRY_MODE=ExpiredToken exited 3 (a single run exits 1); a profile named ExpiredToken
   whose regions are all excluded, 3; STS unavailable for it, 3 (not 5). kosty's configuration
   errors and AWSUnavailableError are never credential errors, and botocore's own errors are
   judged by their type (their text quotes profile names, endpoints and values).
4. (review) An AWS answer whose message quotes a name containing a credentials code (an SCP
   ExpiredTokenGuard, a tag value ExpiredTokenCleanup) exited 3 and stopped its check: an AWS
   answer is a credentials error by its code only (is_credential_error, exit_code_for_errors).
5. (review, round 2) The same for an AWS answer wrapped in another error's text: a --profiles
   profile whose organization scan was denied by an SCP named ExpiredTokenGuard exited 3.
"""
import os

import pytest
from botocore.exceptions import (ClientError, EndpointConnectionError, InvalidConfigError, NoCredentialsError,
                                 ProfileNotFound)

from kosty.core.exceptions import (AuthenticationError, AWSUnavailableError, ConfigNotFoundError,
                                   ConfigValidationError, EmptyRegionsError)
from kosty.providers.aws.error_utils import is_credential_error
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot177_core import _cli, _Manager

ROOT = os.path.join(os.path.dirname(__file__), '..')
posix = pytest.mark.skipif(os.name != 'posix', reason='POSIX (subprocess guard)')


# --------------------------------------------------------------------------
# 1. The release notes say what 3.13.0 did on each path
# --------------------------------------------------------------------------

def _section_3131():
    with open(os.path.join(ROOT, 'docs', 'RELEASE_NOTES.md'), encoding='utf-8') as fh:
        text = fh.read()
    return ' '.join(text.split('\n## Version 3.13.1 ', 1)[1].split('\n## Version ', 1)[0].split())


def _retry_texts():
    section = _section_3131()
    notes = section.split('### Upgrade notes', 1)[1].split(' ### ', 1)[0]
    note = notes[notes.index('An `AWS_RETRY_MODE` other than'):]
    note = note[:note.index('`role_arn: ""`')]
    bullet = section[section.index('**Invalid retry settings (lot 177):**'):]
    bullet = bullet[:bullet.index(' - **', 5)]
    return note, bullet


def test_notes_no_longer_say_3130_scanned_on_every_path():
    """Bug: "3.13.0 scanned with every check failing (exit 1)" for every invalid setting, and
    the bullet's exit 3 for AWS_RETRY_MODE on every path: true for the default chain and a
    plain aws_profile only."""
    note, bullet = _retry_texts()
    assert '3.13.0 scanned with every check failing (exit 1). An AWS profile' not in note
    assert 'reported as a credentials failure (exit 3, "default credential chain unusable"' not in bullet


@pytest.mark.parametrize('words', [
    # kosty.yaml role_arn: the AssumeRole STS client read the settings, "Failed to assume role", exit 3
    'Failed to assume role',
    # role_arn + mfa_serial: the code was asked first
    'after the MFA code',
    # a [default] retry_mode with role_arn, a ~/.aws/config role profile's: scanned now
    'those two now scan',
    'a ~/.aws/config role profile',
    # --organization stopped at its access validation (exit 1)
    'organization: access validation failed',
    # AWS_RETRY_MODE=ExpiredToken: "expired or unusable" (role_arn: "Failed to assume role"), exit 3
    'exit 3 on every path',
    'Reason: InvalidRetryModeError',
    # review of lot 180: an SSO profile refused an invalid profile retry_mode too
    'an `aws_profile` naming an SSO profile',
    'invalid attempts under `max_retries`',
    # role_arn + max_retries + AWS_MAX_ATTEMPTS=abc: 3 -> 0
    'max_retries',
    '--profiles',
])
def test_notes_say_the_role_paths(words):
    note, _bullet = _retry_texts()
    assert words in note, words


def test_bullet_says_the_role_paths():
    _note, bullet = _retry_texts()
    for words in ('Failed to assume role', 'every check', 'role profile', 'These now scan',
                  'exited 3 everywhere', 'SSO profile', 'are not read (nor checked)'):
        assert words in bullet, words


# --------------------------------------------------------------------------
# 2. The file named is the one botocore read the setting from
# --------------------------------------------------------------------------

def _session(tmp_path, monkeypatch, config='', credentials='', profile='p'):
    import boto3
    (tmp_path / 'awsconfig').write_text(config, encoding='utf-8')
    (tmp_path / 'awscreds').write_text(credentials, encoding='utf-8')
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'awsconfig'))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'awscreds'))
    for name in ('AWS_PROFILE', 'AWS_DEFAULT_PROFILE', 'AWS_RETRY_MODE', 'AWS_MAX_ATTEMPTS'):
        monkeypatch.delenv(name, raising=False)
    return boto3.Session(profile_name=profile) if profile else boto3.Session()


KEYS = '[p]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\naws_secret_access_key = fake\n'


def _problem(session):
    from kosty.providers.aws.boto_session import retry_settings_problems
    [problem] = retry_settings_problems(session, _Manager())
    return problem


def test_max_attempts_of_the_credentials_file_named_so(tmp_path, monkeypatch):
    """Bug (rm5.sh): "max_attempts in AWS profile 'p' (AWS config file) is 'abc'"."""
    session = _session(tmp_path, monkeypatch, credentials=KEYS + 'max_attempts = abc\n')
    assert _problem(session).startswith("max_attempts in AWS profile 'p' (AWS credentials file) is 'abc'")


def test_max_attempts_of_the_config_file_still_named_so(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = abc\n', credentials=KEYS)
    assert _problem(session).startswith("max_attempts in AWS profile 'p' (AWS config file) is 'abc'")


def test_in_both_files_the_credentials_file_wins(tmp_path, monkeypatch):
    """botocore (Session.full_config) updates the profile with the credentials file's keys."""
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = x\n',
                       credentials=KEYS + 'max_attempts = y\n')
    assert _problem(session).startswith("max_attempts in AWS profile 'p' (AWS credentials file) is 'y'")


def test_valid_config_file_value_overridden_by_the_credentials_file(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = 3\n',
                       credentials=KEYS + 'max_attempts = 0\n')
    assert _problem(session).startswith("max_attempts in AWS profile 'p' (AWS credentials file) is '0'")


def test_invalid_config_file_value_overridden_by_a_valid_credentials_file_one(tmp_path, monkeypatch):
    from kosty.providers.aws.boto_session import retry_settings_problems
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = x\n',
                       credentials=KEYS + 'max_attempts = 2\n')
    assert retry_settings_problems(session, _Manager()) == []


def test_another_profile_of_the_credentials_file_is_not_the_source(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = abc\n',
                       credentials=KEYS + '[q]\nmax_attempts = abc\n')
    assert '(AWS config file)' in _problem(session)


def test_profile_absent_from_the_credentials_file(tmp_path, monkeypatch):
    """Review of lot 180: p has no block in the credentials file, whose only block (another
    profile's) has the key: the value is the config file's."""
    session = _session(tmp_path, monkeypatch,
                       config='[profile p]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\n'
                              'aws_secret_access_key = fake\nmax_attempts = abc\n',
                       credentials='[q]\nmax_attempts = abc\n')
    assert _problem(session).startswith("max_attempts in AWS profile 'p' (AWS config file) is 'abc'")


def test_profile_prefixed_section_of_the_credentials_file_is_another_profile(tmp_path, monkeypatch):
    """[profile p] in the credentials file is the profile named "profile p" for botocore."""
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = abc\n',
                       credentials=KEYS + '[profile p]\nmax_attempts = abc\n')
    assert '(AWS config file)' in _problem(session)


def test_default_profile_of_the_credentials_file(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, profile=None,
                       credentials='[default]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\n'
                                   'aws_secret_access_key = fake\nmax_attempts = abc\n')
    assert _problem(session).startswith("max_attempts in AWS profile 'default' (AWS credentials file)")


def test_unreadable_credentials_file_names_the_config_file(tmp_path, monkeypatch):
    """The credentials file cannot be read again: the config file, as before (never a crash)."""
    from kosty.providers.aws import boto_session
    session = _session(tmp_path, monkeypatch, config='[profile p]\nmax_attempts = abc\n', credentials=KEYS)
    session._session.get_scoped_config()   # read once, cached by botocore
    (tmp_path / 'awscreds').unlink()
    assert boto_session._retry_scope(session, 'max_attempts')[1] == "in AWS profile 'p' (AWS config file)"


def test_retry_mode_warning_names_the_credentials_file(tmp_path, monkeypatch):
    from kosty.providers.aws.boto_session import ignored_profile_retry_mode
    session = _session(tmp_path, monkeypatch, config='[profile p]\nretry_mode = standard\n',
                       credentials=KEYS + 'retry_mode = Adaptive\n')
    assert ignored_profile_retry_mode(session).startswith(
        "retry_mode in AWS profile 'p' (AWS credentials file) is 'Adaptive'")


def test_retry_mode_warning_of_the_config_file(tmp_path, monkeypatch):
    """The file of retry_mode, not of max_attempts (in the credentials file here)."""
    from kosty.providers.aws.boto_session import ignored_profile_retry_mode
    session = _session(tmp_path, monkeypatch, config='[profile p]\nretry_mode = Adaptive\n',
                       credentials=KEYS + 'max_attempts = 2\n')
    assert ignored_profile_retry_mode(session).startswith(
        "retry_mode in AWS profile 'p' (AWS config file) is 'Adaptive'")


def test_aws_profile_environment_profile(tmp_path, monkeypatch):
    session = _session(tmp_path, monkeypatch, profile=None, credentials=KEYS + 'max_attempts = abc\n')
    monkeypatch.setenv('AWS_PROFILE', 'p')
    import boto3
    assert _problem(boto3.Session()).startswith("max_attempts in AWS profile 'p' (AWS credentials file)")


def test_cli_names_the_credentials_file(tmp_path, monkeypatch):
    """End to end (CliRunner): the configuration error names the credentials file, exit 1."""
    _session(tmp_path, monkeypatch, credentials=KEYS + 'max_attempts = abc\n')
    outcome, scans = _cli_keep_files(tmp_path, monkeypatch, ['ec2', 'audit', '--region', 'us-east-1'],
                                     'default:\n  aws_profile: p\n')
    assert outcome.exit_code == 1, outcome.output
    assert "max_attempts in AWS profile 'p' (AWS credentials file) is 'abc'" in outcome.output
    assert scans == []


def _cli_keep_files(tmp_path, monkeypatch, args, config):
    """_cli without rewriting the AWS files."""
    from unittest.mock import patch
    from click.testing import CliRunner
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(config, encoding='utf-8')
    scans = []

    class Scanner:
        def __init__(self, *a, **k):
            scans.append(True)
            raise AssertionError('the scan started')
    with patch('kosty.core.engine_scanner.EngineScanner', Scanner), \
            patch('kosty.core.multi_profile_runner.EngineScanner', Scanner):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', *args])
    return outcome, scans


# --------------------------------------------------------------------------
# 3. A configuration error is never a credentials failure, whatever its text
# --------------------------------------------------------------------------

@pytest.mark.parametrize('exc', [
    ConfigValidationError("AWS_RETRY_MODE is 'ExpiredToken': the retry modes are legacy, standard or adaptive"),
    EmptyRegionsError("profile 'NoCredentialsError': regions is empty"),
    ConfigNotFoundError('Config file not found: SignatureDoesNotMatch.yaml'),
    AWSUnavailableError("profile 'ExpiredToken': AWS STS unavailable assuming arn:aws:iam::1:role/r: Throttling"),
    # botocore's errors quote the user's names: their type decides
    InvalidConfigError(error_msg='The source profile "ExpiredToken" must have credentials.'),
    EndpointConnectionError(endpoint_url='https://RequestExpired.example'),
], ids=lambda e: type(e).__name__)
def test_user_text_is_not_a_credential_error(exc):
    assert not is_credential_error(exc)


@pytest.mark.parametrize('exc', [
    ClientError({'Error': {'Code': 'ExpiredToken', 'Message': 'x'}}, 'GetCallerIdentity'),
    NoCredentialsError(),
    ProfileNotFound(profile='gone'),
    # a message wrapping a credential error keeps its meaning (the organization abort)
    RuntimeError('organization: access validation failed: ExpiredTokenException: expired'),
    Exception('An error occurred (ExpiredToken) when calling the ListAccounts operation'),
], ids=lambda e: type(e).__name__)
def test_credential_errors_still_are(exc):
    assert is_credential_error(exc)


def test_type_name_of_a_config_error_subclass_does_not_count():
    """A kosty configuration error is a configuration error, whatever its class is called."""
    named = type('ExpiredToken', (ConfigValidationError,), {})
    assert not is_credential_error(named('x'))


def _runner(tmp_path, monkeypatch, names=('ExpiredToken',)):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(
        'profiles:\n' + ''.join(f'  {name}:\n    regions: [us-east-1]\n' for name in names), encoding='utf-8')
    return MultiProfileRunner(config_file='kosty.yaml')


@pytest.mark.parametrize('exc, credentials, unavailable', [
    (ConfigValidationError("profile 'ExpiredToken': every region is excluded, nothing to scan"), False, False),
    (AWSUnavailableError("profile 'ExpiredToken': AWS STS unavailable assuming arn:aws:iam::1:role/r"), False, True),
    (AuthenticationError("profile 'x': no AWS credentials found"), True, False),
    (ClientError({'Error': {'Code': 'ExpiredToken', 'Message': 'x'}}, 'GetCallerIdentity'), True, False),
    (RuntimeError('boom'), False, False),
], ids=['config', 'unavailable', 'authentication', 'expired', 'other'])
def test_profile_failure_kind(tmp_path, monkeypatch, capsys, exc, credentials, unavailable):
    """Bug: a profile named ExpiredToken that fails on its configuration was a credentials
    failure (exit 3); STS unavailable for it too (3, not 5)."""
    runner = _runner(tmp_path, monkeypatch)
    result = runner._run_profile_audit('ExpiredToken', {}, prepared=exc)
    assert result['status'] == 'error'
    assert (result['credentials'], result['unavailable']) == (credentials, unavailable)


def test_profiles_retry_mode_named_after_an_error_code_exits_1(tmp_path, monkeypatch):
    """Bug: AWS_RETRY_MODE=ExpiredToken: `audit --profiles` exit 3 (the single run: 1)."""
    outcome, scans = _cli(tmp_path, monkeypatch, ['audit', '--profiles', '--output', 'console'],
                          config='profiles:\n  a:\n    aws_profile: p\n  b: {}\n', AWS_RETRY_MODE='ExpiredToken')
    assert outcome.exit_code == 1, outcome.output
    assert "[a] ✗ Failed: AWS_RETRY_MODE is 'ExpiredToken'" in outcome.output
    assert scans == []


def test_single_run_retry_mode_named_after_an_error_code_exits_1(tmp_path, monkeypatch):
    outcome, scans = _cli(tmp_path, monkeypatch, ['audit', '--region', 'us-east-1'], AWS_RETRY_MODE='ExpiredToken')
    assert outcome.exit_code == 1, outcome.output
    assert scans == []


def test_profile_named_after_an_error_code_with_every_region_excluded(tmp_path, monkeypatch):
    """Bug: "[ExpiredToken] ✗ Failed: profile 'ExpiredToken': every region is excluded": exit 3."""
    outcome, scans = _cli(tmp_path, monkeypatch, ['audit', '--profiles', '--output', 'console'],
                          config='profiles:\n  ExpiredToken:\n    regions: [us-east-1]\n'
                                 '    exclude:\n      regions: [us-east-1]\n')
    assert outcome.exit_code == 1, outcome.output
    assert "[ExpiredToken] ✗ Failed: profile 'ExpiredToken': every region is excluded" in outcome.output
    assert scans == []


def test_source_profile_named_after_an_error_code_message(tmp_path, monkeypatch):
    """describe_credentials_error: botocore's InvalidConfigError naming a source profile
    "ExpiredToken" said "expired or unusable ... run `aws sso login`" (still exit 3)."""
    from kosty.providers.aws.session_utils import describe_credentials_error
    kind, message = describe_credentials_error(
        InvalidConfigError(error_msg='The source profile "ExpiredToken" must have credentials.'))
    assert kind == 'credentials'
    assert message.startswith('The AWS credentials could not be loaded: InvalidConfigError'), message
    kind, message = describe_credentials_error(ClientError({'Error': {'Code': 'ExpiredToken', 'Message': 'x'}},
                                                           'GetCallerIdentity'))
    assert 'expired or unusable (ExpiredToken)' in message


@posix
def test_subprocess_profiles_exit_code(kosty):
    """End to end (python -m kosty): --profiles exits 1 as the single run does."""
    result = kosty(['audit', '--profiles'], config='profiles:\n  a: {}\n', AWS_RETRY_MODE='ExpiredToken')
    assert result.returncode == 1, result.stderr
    assert "[a] ✗ Failed: AWS_RETRY_MODE is 'ExpiredToken'" in result.stderr


# --------------------------------------------------------------------------
# Review of lot 180: the retry_mode warnings printed once hold warnings only, per test
# --------------------------------------------------------------------------

def test_no_warning_is_not_recorded(tmp_path, monkeypatch, capsys):
    """Bug: a session without a warning added None to _RETRY_MODE_WARNED."""
    from kosty.core import config
    from kosty.core.config import ConfigManager
    _session(tmp_path, monkeypatch, config='[profile p]\nregion = us-east-1\n', credentials=KEYS)
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('default:\n  aws_profile: p\n', encoding='utf-8')
    ConfigManager(config_file='kosty.yaml').get_aws_session(region='us-east-1')
    assert config._RETRY_MODE_WARNED == set()
    err = capsys.readouterr().err
    assert '⚠️' not in err and 'None' not in err, err


def test_warning_recorded_once(tmp_path, monkeypatch, capsys):
    from kosty.core import config
    from kosty.core.config import ConfigManager
    _session(tmp_path, monkeypatch, config='[profile p]\nretry_mode = bogus\n', credentials=KEYS)
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('default:\n  aws_profile: p\n', encoding='utf-8')
    for _ in range(2):
        ConfigManager(config_file='kosty.yaml').get_aws_session(region='us-east-1')
    assert len(config._RETRY_MODE_WARNED) == 1
    assert capsys.readouterr().err.count("retry_mode in AWS profile 'p'") == 1


def test_warnings_do_not_leak_to_the_next_test():
    """conftest _reset_kosty_caches clears them (the previous test recorded one)."""
    from kosty.core import config
    assert config._RETRY_MODE_WARNED == set()


# --------------------------------------------------------------------------
# 4. Review of lot 180: a resource name in an AWS error message decides nothing
# --------------------------------------------------------------------------
# AWS error messages quote the user's names: an SCP named ExpiredTokenGuard in an
# UnauthorizedOperation (N1: exit 3, should be 4), a tag value ExpiredTokenCleanup in an
# InvalidParameterValue (N2: exit 3, and handle_check_error re-raised it as a credentials
# error, stopping the check; should be contained, exit 0). 3.13.0 did the same.

N1_MESSAGE = ('You are not authorized to perform this operation. User: arn:aws:iam::123456789012:user/audit is not'
              ' authorized to perform: ec2:DescribeInstances with an explicit deny in a service control policy'
              ' (policy ExpiredTokenGuard)')
N2_MESSAGE = 'Value (ExpiredTokenCleanup) for parameter tag-value is invalid.'


def _client_error(code, message, operation='DescribeInstances'):
    return ClientError({'Error': {'Code': code, 'Message': message}}, operation)


@pytest.mark.parametrize('exc', [
    _client_error('UnauthorizedOperation', N1_MESSAGE),
    _client_error('InvalidParameterValue', N2_MESSAGE),
    _client_error('ResourceNotFoundException', 'Requested resource not found: Table: SignatureDoesNotMatchLog'),
], ids=['N1', 'N2', 'not-found'])
def test_aws_answer_judged_by_its_code(exc):
    assert not is_credential_error(exc)


def test_handle_check_error_contains_a_named_invalid_parameter():
    """N2: the check goes on (the error recorded), it is not stopped as a credentials error."""
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error
    with collect_contained_errors('aws-ec2-001', 'us-east-1') as collector:
        handle_check_error(_client_error('InvalidParameterValue', N2_MESSAGE))
    assert len(collector.messages) == 1 and 'ExpiredTokenCleanup' in collector.messages[0]


def test_handle_check_error_still_stops_on_expired_credentials():
    from kosty.providers.aws.error_utils import collect_contained_errors, handle_check_error
    with collect_contained_errors('aws-ec2-001', 'us-east-1'):
        with pytest.raises(ClientError):
            handle_check_error(_client_error('ExpiredToken', 'The security token included in the request is expired'))


def _recorded(exc, contained=True):
    from kosty.providers.aws.error_utils import CONTAINED_SUFFIX, describe_error
    return f"aws-ec2-001 [us-east-1]: {describe_error(exc)}" + (f" {CONTAINED_SUFFIX}" if contained else '')


@pytest.mark.parametrize('message, code', [
    # N1: a denial naming ExpiredTokenGuard: permission denied
    (_recorded(_client_error('UnauthorizedOperation', N1_MESSAGE)), 4),
    (_recorded(_client_error('UnauthorizedOperation', N1_MESSAGE), contained=False), 4),
    # N2: a contained error, whatever the name it quotes
    (_recorded(_client_error('InvalidParameterValue', N2_MESSAGE)), 0),
    (_recorded(_client_error('InvalidParameterValue', N2_MESSAGE), contained=False), 1),
    # the retries note between the operation and the message
    ('aws-ec2-001 [us-east-1]: ClientError: An error occurred (InvalidParameterValue) when calling the'
     ' DescribeInstances operation (reached max retries: 4): ' + N2_MESSAGE, 1),
], ids=['N1', 'N1-failed', 'N2', 'N2-failed', 'retries'])
def test_exit_code_of_a_named_aws_answer(message, code):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) == code


@pytest.mark.parametrize('message', [
    _recorded(_client_error('ExpiredToken', 'The security token included in the request is expired')),
    _recorded(_client_error('ExpiredTokenException', 'expired'), contained=False),
    _recorded(_client_error('RequestExpired', 'Request has expired.')),
    _recorded(_client_error('SignatureDoesNotMatch', 'The request signature we calculated does not match')),
    'aws-ec2-001 [us-east-1]: ClientError: An error occurred (ExpiredToken) when calling the DescribeInstances'
    ' operation (reached max retries: 4): expired',
    'organization: access validation failed: ClientError: An error occurred (ExpiredTokenException) when calling'
    ' the DescribeOrganization operation: The security token included in the request is expired',
    'aws-ec2-001 [us-east-1]: NoCredentialsError: Unable to locate credentials',
    'aws-ec2-001 [us-east-1]: SSOTokenLoadError: Error loading SSO Token: Token for x does not exist',
    # a credential error type wrapping an AWS answer of another code: its type decides
    'aws-ec2-001 [us-east-1]: CredentialRetrievalError: Error when retrieving credentials from custom-process:'
    ' An error occurred (AccessDenied) when calling the GetSecretValue operation: denied',
    # an AWS answer listed after the credentials error that stopped the check
    '222222222222: account not scanned: ExpiredToken; ClientError: An error occurred (AccessDenied) when calling'
    ' the AssumeRole operation: denied',
], ids=range(10))
def test_credentials_still_exit_3(message):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([message]) == 3


def test_permission_text_matching_unchanged():
    """N3 (an InvalidParameterValue quoting AccessDeniedAlerts) stays a permission error (4):
    permission codes are still matched in the text (WAF, lot 129)."""
    from kosty.core.exit_codes import exit_code_for_errors
    message = _recorded(_client_error('InvalidParameterValue', 'Value (AccessDeniedAlerts) for parameter tag-value'))
    assert exit_code_for_errors([message]) == 4


def _ec2_fake(status, body):
    """EC2 on 127.0.0.1 answering every call with *body*."""
    import http.server
    import threading

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def do_POST(self):
            self.rfile.read(int(self.headers.get('Content-Length') or 0))
            data = body.encode()
            self.send_response(status)
            self.send_header('Content-Type', 'text/xml')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)
        do_GET = do_POST

    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server


@posix
@pytest.mark.parametrize('status, code, message, expected', [
    (403, 'UnauthorizedOperation', N1_MESSAGE, 4),
    (400, 'InvalidParameterValue', N2_MESSAGE, 0),
    (400, 'RequestExpired', 'Request has expired.', 3),
], ids=['N1', 'N2', 'expired'])
def test_subprocess_named_aws_answers(kosty, status, code, message, expected):
    """End to end (python -m kosty ec2 audit, EC2 answering every call with the error)."""
    server = _ec2_fake(status, f'<Response><Errors><Error><Code>{code}</Code><Message>{message}</Message></Error>'
                               f'</Errors><RequestID>r</RequestID></Response>')
    try:
        result = kosty(['ec2', 'audit'], AWS_ENDPOINT_URL_EC2=f'http://127.0.0.1:{server.server_address[1]}')
    finally:
        server.shutdown()
        server.server_close()
    assert result.returncode == expected, result.stderr[-2000:]


TWO_ANSWERS = ('222222222222: account not scanned: ClientError: An error occurred ({first}) when calling the'
               ' AssumeRole operation: {message}; ClientError: An error occurred ({second}) when calling the'
               ' ListAccounts operation: denied')


@pytest.mark.parametrize('first, message, second, code', [
    # lot 182: only the first answer counts, the second is quoted in its message (as
    # is_credential_error judges an AWS answer by its own code)
    ('AccessDenied', 'denied', 'ExpiredToken', 4),
    ('ExpiredToken', 'expired', 'AccessDenied', 3),
    # the first answer's message is an AWS message: the names it quotes do not count
    ('AccessDenied', 'explicit deny (policy ExpiredTokenGuard)', 'AccessDenied', 4),
])
def test_message_recording_two_answers(first, message, second, code):
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([TWO_ANSWERS.format(first=first, message=message, second=second)]) == code


# --------------------------------------------------------------------------
# 5. Review of lot 180 (round 2): an AWS answer wrapped in another error's text
# --------------------------------------------------------------------------
# `--profiles` with organization: true: an organization scan that cannot start fails its
# profile with RuntimeError("organization: access validation failed: ClientError: An error
# occurred (AccessDenied) ... (policy ExpiredTokenGuard)"), read by its whole text: exit 3
# where the single run exits 4 (Z1_org_deny_named_M).

ORG_DENIED = ('organization: access validation failed: ClientError: An error occurred (AccessDenied) when'
              ' calling the DescribeOrganization operation: User: arn:aws:iam::123456789012:user/audit is not'
              ' authorized to perform: organizations:DescribeOrganization with an explicit deny in a service'
              ' control policy (policy ExpiredTokenGuard)')


@pytest.mark.parametrize('text, credentials', [
    (ORG_DENIED, False),
    (ORG_DENIED.replace('(AccessDenied)', '(ExpiredTokenException)'), True),
    ('organization: access validation failed: NoCredentialsError: Unable to locate credentials', True),
    ('organization: access validation failed: ExpiredToken', True),
], ids=['named-denial', 'expired', 'no-credentials', 'bare-code'])
def test_wrapped_aws_answer_judged_by_its_code(text, credentials):
    assert is_credential_error(RuntimeError(text)) is credentials


def test_profile_whose_organization_scan_was_denied_is_not_a_credentials_failure(tmp_path, monkeypatch):
    """The --profiles worker's classification of the aborted organization scan: exit 4 by its
    errors (scan_errors), not 3."""
    runner = _runner(tmp_path, monkeypatch, names=('x',))
    result = runner._run_profile_audit('x', {}, prepared=RuntimeError(ORG_DENIED))
    assert (result['credentials'], result['unavailable']) == (False, False)
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors([result['error']]) == 4
