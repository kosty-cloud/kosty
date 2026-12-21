"""Regression tests of lot 191 (audit 51, security).

1. A character outside printable ASCII in the credentials themselves (a Latin-1 .env file: the byte
   0xE9 read as the lone surrogate U+DCE9; an accented letter; a DEL) was found by no check: botocore's
   SigV4 signer raised AttributeError "'Header' object has no attribute 'split'" (session token) or
   UnicodeEncodeError "surrogates not allowed" (secret key; kosty's own account-id cache for the
   access key), or the request left with the character; the startup STS check swallowed it, every
   check failed, exit 1, no hint. Lot 188 promised exit 3 and the credentials hint for "a line break or
   invalid character". The resolved credentials (access key, secret key, session token, of every
   provider) are now checked before the scan and before every signed request (a mid-scan refresh):
   exit 3 with the hint, the value never printed.
"""
# Offline: botocore Stubber, fake endpoints on 127.0.0.1, network guard.
import os
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.test_regress_lot132_core import fake_aws, kosty  # noqa: F401 (fixtures)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEAD = 'http://127.0.0.1:9'
# a Latin-1 'é' read from a non-UTF-8 .env file (os.environ: surrogateescape), and other values
# botocore cannot sign or AWS never issues
SURROGATE = '\udce9'
BAD_CHARACTERS = [SURROGATE, '\xe9', '\u20ac', '\x7f', '\t', '\r', '\n', '\x00', '\x1f']
SECRET = 'SECRETVALUE'


# --------------------------------------------------------------------------------------------------
# 1. Invalid characters in the credentials
# --------------------------------------------------------------------------------------------------
def _kosty_session(**creds):
    """A session as kosty builds it (its request guards registered), with *creds*."""
    import boto3
    from kosty.providers.aws.error_utils import session_refuses_html_pages
    values = {'aws_access_key_id': 'AKIAFAKEFAKEFAKEFAKE', 'aws_secret_access_key': 'fake', **creds}
    return session_refuses_html_pages(boto3.Session(region_name='us-east-1', **values))


def _call_error(session, service='sts', call='get_caller_identity', **kwargs):
    from botocore.config import Config
    client = session.client(service, endpoint_url=DEAD, config=Config(retries={'max_attempts': 0}))
    try:
        getattr(client, call)(**kwargs)
    except Exception as exc:   # noqa: BLE001
        return exc
    raise AssertionError('no error')


@pytest.mark.parametrize('character', BAD_CHARACTERS, ids=ascii)
@pytest.mark.parametrize('part', ['aws_access_key_id', 'aws_secret_access_key', 'aws_session_token'])
def test_invalid_credential_character_refused_before_signing(part, character):
    """The request is never signed nor sent: a credentials error naming the part, never the value."""
    from kosty.providers.aws.error_utils import (InvalidCredentialCharacterError, describe_error,
                                                 is_credential_error, is_unavailable_error)
    from kosty.core.exit_codes import exit_code_for_errors
    exc = _call_error(_kosty_session(**{part: SECRET + character + SECRET}))
    assert isinstance(exc, InvalidCredentialCharacterError), repr(exc)
    assert SECRET not in str(exc) and is_credential_error(exc) and not is_unavailable_error(exc)
    named = {'aws_access_key_id': 'access key', 'aws_secret_access_key': 'secret key',
             'aws_session_token': 'session token'}[part]
    assert named in str(exc)
    record = describe_error(exc)
    assert SECRET not in record and exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {record}']) == 3


@pytest.mark.parametrize('creds', [{}, {'aws_session_token': 'IQoJb3JpZ2luX2VjEN//////////+a/b=='},
                                   {'aws_secret_access_key': 'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY'},
                                   {'aws_session_token': 'with space ~!'}], ids=['plain', 'token', 'secret', 'space'])
def test_printable_ascii_credentials_are_sent(creds):
    """Printable ASCII (what AWS issues, a space included): signed and sent as before."""
    exc = _call_error(_kosty_session(**creds))
    assert type(exc).__name__ == 'EndpointConnectionError', repr(exc)


def test_every_part_named_never_the_value():
    from kosty.providers.aws.error_utils import InvalidCredentialCharacterError
    exc = _call_error(_kosty_session(aws_access_key_id='AKIA' + SURROGATE, aws_session_token=SECRET + '\n'))
    assert isinstance(exc, InvalidCredentialCharacterError)
    assert str(exc) == ('the access key and session token of the AWS credentials hold a character outside'
                        ' printable ASCII (the request was not sent)')
    exc = _call_error(_kosty_session(aws_secret_access_key=SECRET + SURROGATE))
    assert str(exc) == ('the secret key of the AWS credentials holds a character outside printable ASCII'
                        ' (the request was not sent)')


class _Signer:
    def __init__(self, credentials):
        self._credentials = credentials


def _frozen(**values):
    from botocore.credentials import ReadOnlyCredentials
    return ReadOnlyCredentials(**{'access_key': 'AKIAFAKEFAKEFAKEFAKE', 'secret_key': 'fake', 'token': None, **values})


def test_handler_reads_the_credentials_botocore_signs_with():
    """As RequestSigner.get_auth_instance: the request's own credentials first, else the signer's;
    unsigned, bearer-token and S3 Express requests use none of them."""
    from types import SimpleNamespace
    import botocore
    import botocore.credentials as bc
    from kosty.providers.aws.error_utils import InvalidCredentialCharacterError, refuse_invalid_credentials
    good, bad = bc.Credentials('AKIAFAKEFAKEFAKEFAKE', 'fake'), bc.Credentials('AKIAFAKEFAKEFAKEFAKE', 'f' + SURROGATE)
    plain = SimpleNamespace(context={})
    with pytest.raises(InvalidCredentialCharacterError):
        refuse_invalid_credentials(request=plain, request_signer=_Signer(bad), signature_version='v4')
    refuse_invalid_credentials(request=plain, request_signer=_Signer(good), signature_version='v4')
    with_own = SimpleNamespace(context={'signing': {'request_credentials': bad}})
    with pytest.raises(InvalidCredentialCharacterError):
        refuse_invalid_credentials(request=with_own, request_signer=_Signer(good), signature_version='v4')
    frozen = SimpleNamespace(context={'signing': {'request_credentials': _frozen(token='t' + SURROGATE)}})
    with pytest.raises(InvalidCredentialCharacterError):   # already frozen (no get_frozen_credentials)
        refuse_invalid_credentials(request=frozen, request_signer=_Signer(good), signature_version='s3v4')
    for version in (botocore.UNSIGNED, 'bearer', 'v4-s3express', 'v4-s3express-query'):
        refuse_invalid_credentials(request=plain, request_signer=_Signer(bad), signature_version=version)
    refuse_invalid_credentials(request=None, request_signer=_Signer(None), signature_version='v4')


def test_clients_of_other_sessions_refuse_them_too():
    """A client registered by refuse_html_pages (session_utils' STS client of a session kosty did not
    build) refuses them as well."""
    import boto3
    from kosty.providers.aws import session_utils
    from kosty.providers.aws.error_utils import InvalidCredentialCharacterError
    session = boto3.Session(region_name='us-east-1', aws_access_key_id='AKIAFAKEFAKEFAKEFAKE',
                            aws_secret_access_key='fake', aws_session_token=SECRET + SURROGATE)
    with patch.dict(os.environ, {'AWS_ENDPOINT_URL': DEAD, 'AWS_MAX_ATTEMPTS': '1'}):
        with pytest.raises(InvalidCredentialCharacterError):
            session_utils._sts(session).get_caller_identity()


def test_rejected_credentials_without_credentials_goes_on():
    from kosty.providers.aws import session_utils

    class NoCredentials:
        region_name = 'us-east-1'

        def get_credentials(self):
            return None
    with patch.object(session_utils, 'get_account_id', return_value='111111111111') as called:
        assert session_utils.rejected_credentials(NoCredentials()) == ''
    assert called.called


def test_unsigned_requests_not_judged():
    """An unsigned request (AssumeRoleWithWebIdentity, SSO GetRoleCredentials) uses no credentials."""
    exc = _call_error(_kosty_session(aws_session_token=SECRET + SURROGATE), call='assume_role_with_web_identity',
                      RoleArn='arn:aws:iam::111111111111:role/r', RoleSessionName='ss', WebIdentityToken='t' * 8)
    assert type(exc).__name__ == 'EndpointConnectionError', repr(exc)


def test_unrelated_attribute_and_encode_errors_are_not_credentials():
    """The same types and texts raised elsewhere (a check, a plugin) are no credentials error."""
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import describe_error, is_credential_error
    errors = [AttributeError("'Header' object has no attribute 'split'"),
              UnicodeEncodeError('utf-8', SURROGATE, 0, 1, 'surrogates not allowed')]
    for exc in errors:
        try:
            raise exc
        except Exception as raised:   # noqa: BLE001
            assert not is_credential_error(raised)
            record = describe_error(raised)
            assert 'invalid character' not in record
            assert exit_code_for_errors([f'aws-ec2-001 [us-east-1]: {record}']) == 1


def test_handle_check_error_stops_the_check_and_exits_3():
    from kosty.core.exit_codes import exit_code_for_errors
    from kosty.providers.aws.error_utils import (InvalidCredentialCharacterError, handle_check_error,
                                                 record_check_error)
    exc = _call_error(_kosty_session(aws_session_token=SECRET + SURROGATE))
    with collect_contained_errors('aws-ec2-001', 'us-east-1') as collector:
        with pytest.raises(InvalidCredentialCharacterError):
            handle_check_error(exc)
        record_check_error(exc)
    assert exit_code_for_errors(collector.messages) == 3


def test_account_id_cache_key_takes_any_access_key():
    """kosty's account-id cache hashed the access key as UTF-8: UnicodeEncodeError for a surrogate."""
    from kosty.providers.aws import session_utils
    session = _kosty_session(aws_access_key_id='AKIA' + SURROGATE)
    assert session_utils._session_key(session)


def test_rejected_credentials_checks_the_values_first():
    """Startup: no STS call, the hint (all three parts named), never the value."""
    from kosty.providers.aws import session_utils
    for part in ('aws_access_key_id', 'aws_secret_access_key', 'aws_session_token'):
        session = _kosty_session(**{part: SECRET + SURROGATE})
        with patch.object(session_utils, 'get_account_id', side_effect=AssertionError('STS called')):
            problem = session_utils.rejected_credentials(session)
        assert problem == session_utils.INVALID_CREDENTIAL_CHARACTER
        message = session_utils.credentials_problem_message(problem)
        assert 'access key, secret key or session token' in message and SECRET not in message


@pytest.mark.parametrize('env', [{'AWS_SESSION_TOKEN': SECRET + SURROGATE},
                                 {'AWS_ACCESS_KEY_ID': 'AKIA' + SECRET + SURROGATE},
                                 {'AWS_SECRET_ACCESS_KEY': SECRET + SURROGATE},
                                 {'AWS_SESSION_TOKEN': SECRET + '\xe9'},
                                 {'AWS_SESSION_TOKEN': SECRET + '\r'}],
                         ids=['token', 'key', 'secret', 'token latin1', 'token CR'])
@pytest.mark.parametrize('args', [['ec2', 'audit', '--region', 'us-east-1'],
                                  ['audit', '--profiles', '--output', 'console']], ids=' '.join)
def test_invalid_credentials_at_startup_exit_3(tmp_path, monkeypatch, env, args):
    """3.13.0 and 737934c: every check failed (AttributeError / UnicodeEncodeError), exit 1."""
    from click.testing import CliRunner
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    monkeypatch.setenv('AWS_ENDPOINT_URL', DEAD)
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    with patch('kosty.core.engine_scanner.EngineScanner', side_effect=AssertionError('the scan started')), \
            patch('kosty.core.multi_profile_runner.EngineScanner', side_effect=AssertionError('the scan started')):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', *args])
    assert outcome.exit_code == 3, outcome.output
    assert 'line break or an invalid character' in outcome.output and SECRET not in outcome.output
    assert 'could not be reached' not in outcome.output and 'scan started' not in outcome.output


def test_invalid_source_credentials_of_role_arn_exit_3_with_the_hint(tmp_path, monkeypatch, capsys):
    """kosty.yaml role_arn: the AssumeRole of bad source credentials is refused before signing."""
    from click.testing import CliRunner
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('default:\n  role_arn: arn:aws:iam::111111111111:role/r\n',
                                         encoding='utf-8')
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    monkeypatch.setenv('AWS_SESSION_TOKEN', SECRET + SURROGATE)
    monkeypatch.setenv('AWS_ENDPOINT_URL', DEAD)
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')
    outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'ec2', 'audit', '--region', 'us-east-1'])
    assert outcome.exit_code == 3, outcome.output
    assert 'invalid character' in outcome.output and SECRET not in outcome.output
    assert 'AttributeError' not in outcome.output


def _refreshing_session(refreshed):
    """A kosty session whose credentials are refreshed (expired) to *refreshed* at first use."""
    import datetime
    import boto3
    import botocore.credentials as bc
    import botocore.session
    from kosty.providers.aws.error_utils import session_refuses_html_pages
    past = (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(hours=1)).isoformat()
    future = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)).isoformat()
    metadata = {'access_key': 'AKIAFAKEFAKEFAKEFAKE', 'secret_key': 'fake', 'token': 'tok', 'expiry_time': past}
    credentials = bc.RefreshableCredentials.create_from_metadata(
        metadata=metadata, refresh_using=lambda: {**metadata, **refreshed, 'expiry_time': future}, method='custom')
    core = botocore.session.get_session()
    core._credentials = credentials
    return session_refuses_html_pages(boto3.Session(botocore_session=core, region_name='us-east-1'))


@pytest.mark.parametrize('refreshed', [{'token': SECRET + SURROGATE}, {'access_key': 'AKIA' + SECRET + SURROGATE},
                                       {'secret_key': SECRET + SURROGATE}, {'token': SECRET + '\xe9'}],
                         ids=['token', 'key', 'secret', 'token latin1'])
def test_mid_scan_refresh_with_an_invalid_character_exits_3(monkeypatch, refreshed):
    """A refresh (credential_process, container, an assumed role) handing back such a value: every check
    failed with AttributeError / UnicodeEncodeError, exit 1."""
    from kosty.core.engine import ScanEngine
    from kosty.core.exit_codes import exit_code_for_errors
    from tests.test_regress_lot127_core import _entry
    monkeypatch.setenv('AWS_ENDPOINT_URL', DEAD)
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')

    def check(session, region, **kwargs):
        from kosty.providers.aws.error_utils import handle_check_error
        from kosty.providers.aws.session_utils import get_account_id
        try:
            get_account_id(session)
            session.client('ec2', region_name=region).describe_volumes()
        except Exception as exc:   # noqa: BLE001 - the check convention
            handle_check_error(exc)
        return []
    _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', check), 'us-east-1')],
                                                             _refreshing_session(refreshed), debug=True)
    assert len(errors) == 1 and SECRET not in errors[0], errors
    assert 'InvalidCredentialCharacterError' in errors[0] and exit_code_for_errors(errors) == 3


def test_mid_scan_refresh_with_good_values_goes_on(monkeypatch):
    from kosty.core.engine import ScanEngine
    from tests.test_regress_lot127_core import _entry
    monkeypatch.setenv('AWS_ENDPOINT_URL', DEAD)
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '1')

    def check(session, region, **kwargs):
        from kosty.providers.aws.error_utils import handle_check_error
        try:
            session.client('ec2', region_name=region).describe_volumes()
        except Exception as exc:   # noqa: BLE001 - the check convention
            handle_check_error(exc)
        return []
    _findings, errors = ScanEngine(max_workers=1)._run_tasks([(_entry('aws-test-001', check), 'us-east-1')],
                                                             _refreshing_session({'token': 'NEWTOKEN'}), debug=True)
    assert len(errors) == 1 and 'EndpointConnectionError' in errors[0], errors


def test_auth_summary_hint_for_an_invalid_character():
    from kosty.core.config import _summarize_auth_error
    exc = _call_error(_kosty_session(aws_session_token=SECRET + SURROGATE))
    text = _summarize_auth_error(exc)
    assert SECRET not in text and 'secret key or session token' in text


@pytest.mark.skipif(os.name != 'posix', reason='POSIX (bytes in the environment)')
def test_latin1_env_value_e2e(kosty):
    """The auditor's case, end to end: AWS_SESSION_TOKEN holding the byte 0xE9."""
    result = kosty(['sg', 'audit'], AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE', AWS_SECRET_ACCESS_KEY='fake',
                   AWS_SESSION_TOKEN=os.fsdecode(SECRET.encode() + b'\xe9'))
    assert result.returncode == 3, result.stdout + result.stderr
    assert 'line break or an invalid character' in result.stderr and SECRET not in result.stdout + result.stderr


# --------------------------------------------------------------------------------------------------
# 2. The global STS proxy target derived from botocore, not from region prefixes
# --------------------------------------------------------------------------------------------------
LEAK = 'http://alice:S3/cr3t@127.0.0.1:9'
MASKED_PROBLEM = ("HTTPS_PROXY is 'http://***': not a proxy URL botocore can use; write http://host:port"
                  " (percent-encode special characters of the user name / password: %2F, %23, %40), or unset it")


@pytest.fixture
def proxied(tmp_path, monkeypatch):
    """HTTPS_PROXY=LEAK with *no_proxy*; returns proxy_settings_problems of a profile session in *region*."""
    for name in list(os.environ):
        # Also scrub the region / profile env: the session's region must come from the profile
        # below (its partition decides whether a global STS is probed), not from an ambient
        # AWS_DEFAULT_REGION (CI sets it to us-east-1), which would make every session us-east-1.
        if (name.lower().endswith('_proxy') or name.startswith('AWS_ENDPOINT_URL')
                or name in ('AWS_REGION', 'AWS_DEFAULT_REGION', 'AWS_PROFILE', 'AWS_DEFAULT_PROFILE')):
            monkeypatch.delenv(name)
    monkeypatch.setenv('AWS_EC2_METADATA_DISABLED', 'true')

    def run(region, no_proxy, regions=None, config='', **env):
        import boto3
        from kosty.providers.aws.boto_session import proxy_settings_problems
        (tmp_path / 'awsconfig').write_text(f'[profile p]\nregion = {region}\n{config}', encoding='utf-8')
        (tmp_path / 'awscreds').write_text('[p]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\n'
                                           'aws_secret_access_key = fake\n', encoding='utf-8')
        monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'awsconfig'))
        monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'awscreds'))
        monkeypatch.setenv('HTTPS_PROXY', LEAK)
        monkeypatch.setenv('NO_PROXY', no_proxy)
        for name, value in env.items():
            monkeypatch.setenv(name, value)
        return proxy_settings_problems(boto3.Session(profile_name='p'), regions or [region])
    return run


@pytest.mark.parametrize('region, no_proxy', [
    ('eu-isoe-west-1', '.cloud.adc-e.uk'),        # aws-iso-e: 737934c probed sts.amazonaws.com
    ('eusc-de-east-1', '.amazonaws.eu'),           # aws-eusc: the same
    ('us-isof-south-1', '.csp.hci.ic.gov'),        # neighbours (refused neither before nor now)
    ('us-isob-east-1', '.sc2s.sgov.gov'),
    ('cn-north-1', '.amazonaws.com.cn'),
    ('us-gov-west-1', '.amazonaws.com'),
], ids=str)
def test_partitions_without_a_global_sts_not_refused(proxied, region, no_proxy):
    assert proxied(region, no_proxy) == []


@pytest.mark.parametrize('region, no_proxy', [
    ('eu-isoe-west-1', '.amazonaws.com'), ('eusc-de-east-1', '.amazonaws.com'),
    ('eusc-de-east-1', 'sts.eusc-de-east-1.amazonaws.eu'),      # EC2, S3, IAM still through the proxy
    ('us-east-1', '.us-east-1.amazonaws.com,iam.amazonaws.com,s3.amazonaws.com'),   # global STS (lot 188)
], ids=str)
def test_hosts_not_bypassed_still_refused(proxied, region, no_proxy):
    assert proxied(region, no_proxy) == [MASKED_PROBLEM]


@pytest.mark.parametrize('env', [{'AWS_ENDPOINT_URL': DEAD}, {'AWS_ENDPOINT_URL_STS': DEAD}], ids=str)
def test_endpoint_url_replaces_the_global_sts(proxied, env):
    """Every STS client sent to an endpoint URL: botocore never calls sts.amazonaws.com."""
    no_proxy = '127.0.0.1' if 'AWS_ENDPOINT_URL' in env else '127.0.0.1,.us-east-1.amazonaws.com,iam.amazonaws.com,s3.amazonaws.com'
    assert proxied('us-east-1', no_proxy, **env) == []


def test_profile_endpoint_url_replaces_the_global_sts(proxied):
    assert proxied('us-east-1', '127.0.0.1', config=f'endpoint_url = {DEAD}\n') == []


def test_endpoint_url_of_another_service_keeps_the_global_sts(proxied):
    assert proxied('us-east-1', '127.0.0.1,.us-east-1.amazonaws.com,iam.amazonaws.com,s3.amazonaws.com',
                   AWS_ENDPOINT_URL_EC2=DEAD) == [MASKED_PROBLEM]


def test_global_sts_target_when_the_client_fails():
    import boto3
    from kosty.providers.aws.boto_session import _global_sts

    class Failing:
        _loader = boto3.Session()._loader

        def client(self, *args, **kwargs):
            raise ValueError('no client')
    assert _global_sts(Failing(), 'us-east-1') is None


def test_global_sts_target_from_botocore(monkeypatch):
    import boto3
    from kosty.providers.aws.boto_session import _global_sts
    for name in list(os.environ):
        if name.startswith('AWS_ENDPOINT_URL'):
            monkeypatch.delenv(name)
    session = boto3.Session(region_name='us-east-1')
    assert _global_sts(session, 'us-east-1') == 'https://sts.amazonaws.com'
    assert _global_sts(session, 'eu-west-3') == 'https://sts.amazonaws.com'
    for region in ('eu-isoe-west-1', 'eusc-de-east-1', 'cn-north-1', 'us-gov-west-1', 'us-iso-east-1'):
        assert _global_sts(session, region) is None, region
    monkeypatch.setenv('AWS_ENDPOINT_URL_STS', DEAD)
    assert _global_sts(boto3.Session(region_name='us-east-1'), 'us-east-1') == DEAD


# --------------------------------------------------------------------------------------------------
# 3. Region names of every botocore partition; partitions of iso / eusc regions
# --------------------------------------------------------------------------------------------------
def _partition_regions():
    from botocore.loaders import create_loader
    return [(partition['id'], region) for partition in create_loader().load_data('partitions')['partitions']
            for region in partition['regions'] if not region.endswith('-global')]


def test_every_botocore_region_is_valid():
    """eusc-de-east-1 (aws-eusc) was refused: "Invalid region" (CONFIGURATION.md: "new AWS regions
    are accepted")."""
    from kosty.core.config import is_valid_region_name
    regions = _partition_regions()
    assert ('aws-eusc', 'eusc-de-east-1') in regions
    assert [r for _p, r in regions if not is_valid_region_name(r)] == []


@pytest.mark.parametrize('region', ['eusc-de-east-1', 'eusc-de-west-1', 'eusc-de-south-12', 'us-east-1',
                                    'ap-southeast-7', 'mx-central-1', 'us-isof-east-1'])
def test_regions_accepted(region):
    from kosty.core.config import is_valid_region_name
    assert is_valid_region_name(region)


@pytest.mark.parametrize('region', ['nowhere-1', '12', 'us-east-x', 'us-east-1;eu-west-1', 'US-EAST-1', 'us-East-1',
                                    'us-east-1 ', ' us-east-1', 'us_east-1', 'us-\xe9ast-1', 'eusc-fr-east-1',
                                    'eusc-de-east', 'eusc-de-east-1\n', 'z' * 200, '', None, 12,
                                    # review of lot 191: the aws partition's regionRegex (\\w+, \\d+) let these
                                    # typos through, 3.13.0 refused them
                                    'eu-central-100', 'us-east1-1', 'us-eas7-1', 'us-1-1', 'us-east-1\n'])
def test_typos_still_refused(region):
    from kosty.core.config import is_valid_region_name
    assert not is_valid_region_name(region)


def test_partition_region_takes_any_value():
    from kosty.providers.aws.arn_utils import is_partition_region
    assert [is_partition_region(v) for v in (None, 12, b'us-east-1', 'eusc-de-east-1')] == [False, False, False, True]


def test_proxy_targets_have_no_empty_entry(monkeypatch):
    import boto3
    from kosty.providers.aws.boto_session import _proxy_targets
    monkeypatch.setenv('AWS_EC2_METADATA_DISABLED', 'true')
    for name in list(os.environ):
        if name.startswith('AWS_ENDPOINT_URL'):
            monkeypatch.delenv(name)
    targets = _proxy_targets(boto3.Session(region_name='eusc-de-east-1'), ['eusc-de-east-1'])
    assert targets and all(isinstance(t, str) and t.startswith('https://') for t in targets), targets
    assert 'https://sts.amazonaws.com' not in targets


def test_eusc_region_in_kosty_yaml_and_cli(tmp_path):
    from kosty.core.config import ConfigManager, resolve_run_settings
    (tmp_path / 'kosty.yaml').write_text('default:\n  regions: [eusc-de-east-1]\n', encoding='utf-8')
    manager = ConfigManager(config_file=str(tmp_path / 'kosty.yaml'))
    assert resolve_run_settings(manager)['regions'] == ['eusc-de-east-1']
    assert resolve_run_settings(manager, {'regions': 'eusc-de-east-1,us-east-1'})['regions'] == [
        'eusc-de-east-1', 'us-east-1']


@pytest.mark.parametrize('region, partition', [
    ('us-east-1', 'aws'), ('eu-west-3', 'aws'), ('cn-north-1', 'aws-cn'), ('us-gov-west-1', 'aws-us-gov'),
    ('us-iso-east-1', 'aws-iso'), ('us-isob-east-1', 'aws-iso-b'), ('eu-isoe-west-1', 'aws-iso-e'),
    ('us-isof-south-1', 'aws-iso-f'), ('eusc-de-east-1', 'aws-eusc'), ('global', 'aws'), ('', 'aws'), (None, 'aws'),
])
def test_partition_of_from_botocore(region, partition):
    from kosty.providers.aws.arn_utils import partition_of
    assert partition_of(region) == partition


def test_arns_of_iso_and_eusc_regions():
    """exclude.arns compares these ARNs: arn:aws:... never matched an aws-iso-e bucket's ARN."""
    from types import SimpleNamespace
    from kosty.providers.aws.arn_utils import derived_arn, exposure_arn
    bucket = SimpleNamespace(service='S3', resource_id='b1', region='eu-isoe-west-1', account_id='111111111111')
    assert derived_arn(bucket) == 'arn:aws-iso-e:s3:::b1'
    volume = SimpleNamespace(service='EBS', resource_id='vol-1', region='eusc-de-east-1', account_id='111111111111')
    assert derived_arn(volume) == 'arn:aws-eusc:ec2:eusc-de-east-1:111111111111:volume/vol-1'
    assert exposure_arn('API Gateway', 'api', 'us-isob-east-1', '111111111111', {'ApiId': 'a1'}) == \
        'arn:aws-iso-b:apigateway:us-isob-east-1::/restapis/a1'


def test_apigateway009_arn_in_an_iso_region():
    from tests.aws_stubs import StubbedAWS
    from kosty.providers.aws.services.apigateway.check_missing_request_validation import check_missing_request_validation
    aws = StubbedAWS(region='us-iso-east-1')
    apigw = aws.stub('apigateway')
    apigw.add_response('get_rest_apis', {'items': [{'id': 'a1', 'name': 'orders'}]})
    apigw.add_response('get_request_validators', {'items': []}, {'restApiId': 'a1'})
    apigw.add_response('get_resources', {'items': [
        {'id': 'r1', 'path': '/orders', 'resourceMethods': {'POST': {'requestModels': {'application/json': 'Order'}}}}]},
        {'restApiId': 'a1', 'embed': ['methods']})
    with aws, collect_contained_errors('aws-apigateway-009', 'us-iso-east-1') as contained:
        findings = check_missing_request_validation(session=aws.session, region='us-iso-east-1')
    assert contained.messages == []
    assert [f.arn for f in findings] == ['arn:aws-iso:apigateway:us-iso-east-1::/restapis/a1']


# --------------------------------------------------------------------------------------------------
# 4. sg-004: a database port open only through several rules is named next to single-rule ports
# --------------------------------------------------------------------------------------------------
def _sg004(rules):
    from tests.aws_stubs import StubbedAWS
    from kosty.providers.aws.services.sg.check_sg_advanced import check_database_ports_open
    aws = StubbedAWS(region='eu-west-1')
    aws.stub('ec2').add_response('describe_security_groups', {'SecurityGroups': [
        {'GroupId': 'sg-1', 'GroupName': 'g', 'OwnerId': '123456789012', 'Description': 'd', 'VpcId': 'vpc-1',
         'IpPermissions': list(rules), 'IpPermissionsEgress': []}]})
    with aws, collect_contained_errors('aws-sg-004', 'eu-west-1') as contained:
        findings = check_database_ports_open(session=aws.session, region='eu-west-1')
    assert contained.messages == []
    return [f.issue for f in findings]


def _rule(lo, hi, v4=(), v6=(), proto='tcp'):
    return {'IpProtocol': proto, 'FromPort': lo, 'ToPort': hi, 'IpRanges': [{'CidrIp': c} for c in v4],
            'Ipv6Ranges': [{'CidrIpv6': c} for c in v6]}


HALVES_V4 = ['0.0.0.0/1', '128.0.0.0/1']
HALVES_V6 = ['::/1', '8000::/1']


def test_sg004_port_open_through_several_rules_named_next_to_a_single_rule():
    """The auditor's repro (t/test_sg.py): 3306 open to 0.0.0.0/0 by one rule, 5432 by two /1 halves:
    737934c said "ports 3306" only (the several-rules branch ran only when no rule alone was open)."""
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0']), _rule(5432, 5432, [HALVES_V4[0]]),
                   _rule(5432, 5432, [HALVES_V4[1]])]) == [
        'Database ports open to 0.0.0.0/0 (ports 3306; several rules together: ports 5432)']


def test_sg004_each_source_says_how():
    # 3306 to 0.0.0.0/0 by one rule, 5432 to ::/0 through two halves
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0']), _rule(5432, 5432, v6=[HALVES_V6[0]]),
                   _rule(5432, 5432, v6=[HALVES_V6[1]])]) == [
        'Database ports open to 0.0.0.0/0 (ports 3306) and ::/0 (several rules together) (ports 5432)']
    # the same port: alone to one source, together to the other
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0']), _rule(3306, 3306, v6=[HALVES_V6[0]]),
                   _rule(3306, 3306, v6=[HALVES_V6[1]])]) == [
        'Database ports open to 0.0.0.0/0 (ports 3306) and ::/0 (several rules together) (ports 3306)']
    # several ports through halves on both sources
    assert _sg004([_rule(1433, 1433, HALVES_V4[:1], HALVES_V6[:1]), _rule(1433, 1433, HALVES_V4[1:], HALVES_V6[1:]),
                   _rule(27017, 27017, HALVES_V4[:1]), _rule(27017, 27017, HALVES_V4[1:])]) == [
        'Database ports open to 0.0.0.0/0 (several rules together) (ports 1433, 27017)'
        ' and ::/0 (several rules together) (ports 1433)']


def test_sg004_port_inside_a_single_rule_range_not_repeated():
    """A port one rule opens is not named again as "several rules together"."""
    assert _sg004([_rule(3000, 3400, ['0.0.0.0/0']), _rule(3306, 3306, [HALVES_V4[0]]),
                   _rule(3306, 3306, [HALVES_V4[1]])]) == ['Database ports open to 0.0.0.0/0 (ports 3000-3400)']
    assert _sg004([_rule(3306, 3306, ['0.0.0.0/0'], ['::/0'])]) == ['Database ports open to 0.0.0.0/0 and ::/0 (ports 3306)']
    assert _sg004([_rule(3306, 3306, HALVES_V4[:1], HALVES_V6[:1]), _rule(3306, 3306, HALVES_V4[1:], HALVES_V6[1:])]) == [
        'Database ports open to 0.0.0.0/0 and ::/0 (several rules together) (ports 3306)']


def test_sg004_not_open_not_reported():
    assert _sg004([_rule(3306, 3306, ['10.0.0.0/8']), _rule(5432, 5432, [HALVES_V4[0]])]) == []
    assert _sg004([_rule(5432, 5432, HALVES_V4, proto='udp')]) == []


# --------------------------------------------------------------------------------------------------
# 5. iam-009: an Allow NotAction rated like the wildcard action on the same resources
# --------------------------------------------------------------------------------------------------
ROLE_ARN = 'arn:aws:iam::123456789012:role/app'


def _iam009(*statements):
    from kosty.providers.aws.services.iam.check_wildcard_policies import _wildcard_finding
    return _wildcard_finding({'Version': '2012-10-17', 'Statement': list(statements)})


NOT_ACTION = 'uses NotAction (every action except those listed)'


@pytest.mark.parametrize('resource', ['*', 'arn:aws:s3:::*', 'arn:aws:iam::*:role/*', 'arn:aws:secretsmanager:*:*:secret:*'])
def test_iam009_not_action_on_every_resource_still_high(resource):
    assert _iam009({'Effect': 'Allow', 'NotAction': ['iam:*'], 'Resource': resource}) == ('high', NOT_ACTION)
    assert _iam009({'Effect': 'Allow', 'NotAction': 's3:*', 'NotResource': ROLE_ARN}) == ('high', NOT_ACTION)


@pytest.mark.parametrize('resource', ['arn:aws:s3:::reports', ['arn:aws:s3:::reports', 'arn:aws:s3:::reports/*'],
                                      'arn:aws:sqs:eu-west-1:123456789012:orders',
                                      'arn:aws:lambda:eu-west-1:123456789012:function:f'])
def test_iam009_not_action_on_specific_resources_is_medium(resource):
    """737934c: HIGH "uses NotAction" whatever the Resource; `*` on the same resources is MEDIUM."""
    statement = {'Effect': 'Allow', 'NotAction': ['iam:*', 'organizations:*'], 'Resource': resource}
    assert _iam009(statement) == ('medium', NOT_ACTION + ' on specific resources')
    assert _iam009({**{k: v for k, v in statement.items() if k != 'NotAction'}, 'Action': '*'}) == (
        'medium', 'uses Action:* on specific resources')


@pytest.mark.parametrize('resource, kinds', [
    (ROLE_ARN, 'roles'), ('arn:aws:iam::123456789012:user/alice', 'users'),
    ('arn:aws:iam::123456789012:group/admins', 'groups'), ('arn:aws:iam::123456789012:policy/app', 'policies'),
    ('arn:aws:iam::123456789012:role/app-*', 'roles'), ('arn:aws:iam::123456789012:r*', 'roles'),
    ([ROLE_ARN, 'arn:aws:iam::123456789012:user/alice'], 'roles and users'),
])
def test_iam009_wildcards_on_iam_principals_are_high(resource, kinds):
    """A wildcard on an IAM role / user / group / policy ARN allows the writes that escalate on it (its
    trust policy, its policies, its keys, passing the role: iam-018's paths): HIGH, NotAction too."""
    escalation = f' on IAM {kinds} (privilege escalation)'
    assert _iam009({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': resource}) == ('high', NOT_ACTION + escalation)
    assert _iam009({'Effect': 'Allow', 'Action': '*', 'Resource': resource}) == ('high', 'uses Action:*' + escalation)
    assert _iam009({'Effect': 'Allow', 'Action': 'iam:*', 'Resource': resource}) == (
        'high', 'uses a service-wide action (iam:*)' + escalation)


@pytest.mark.parametrize('statement', [
    {'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': ROLE_ARN},          # no IAM action left
    {'Effect': 'Allow', 'NotAction': ['iam:Pass*', 'iam:Update*', 'iam:Put*', 'iam:Attach*'], 'Resource': ROLE_ARN},
    {'Effect': 'Allow', 'Action': 's3:*', 'Resource': ROLE_ARN},              # no IAM action at all
    {'Effect': 'Allow', 'Action': '*', 'Resource': 'arn:aws:iam::123456789012:instance-profile/p'},
    {'Effect': 'Allow', 'Action': '*', 'Resource': 'arn:aws:iam::123456789012:oidc-provider/x'},
    {'Effect': 'Allow', 'Action': '*', 'Resource': 'arn:aws:iam:::role/app'},  # no account: matches nothing
    {'Effect': 'Allow', 'Action': '*', 'Resource': 'arn:aws:iam::123456789012:Role/app'},   # case-sensitive type
    {'Effect': 'Allow', 'Action': '*', 'Resource': 'arn:aws:memorydb:us-east-1:123456789012:user/alice'},  # no IAM
], ids=str)
def test_iam009_no_escalation_left_stays_medium(statement):
    assert _iam009(statement)[0] == 'medium'


# The IAM writes escalating on one resource of each type (aws-iam-018's patterns of one IAM action),
# written out here: a test reading the code's own table would lose a removed action's case.
ESCALATING = {
    ('role', 'roles'): ('iam:passrole', 'iam:updateassumerolepolicy', 'iam:putrolepolicy', 'iam:attachrolepolicy'),
    ('user', 'users'): ('iam:createaccesskey', 'iam:createloginprofile', 'iam:updateloginprofile',
                        'iam:putuserpolicy', 'iam:attachuserpolicy'),
    ('group', 'groups'): ('iam:addusertogroup', 'iam:putgrouppolicy', 'iam:attachgrouppolicy'),
    ('policy', 'policies'): ('iam:createpolicyversion', 'iam:setdefaultpolicyversion'),
}
WRITES = [(kind, label, action, writes) for (kind, label), writes in ESCALATING.items() for action in writes]


@pytest.mark.parametrize('kind, label, action, writes', WRITES, ids=[w[2] for w in WRITES])
def test_iam009_each_escalating_write_counts(kind, label, action, writes):
    """A NotAction leaving only *action* of the type's escalating writes is HIGH; leaving none, MEDIUM."""
    resource = f'arn:aws:iam::123456789012:{kind}/x'
    others = [w for w in writes if w != action]
    assert _iam009({'Effect': 'Allow', 'NotAction': others, 'Resource': resource}) == (
        'high', f'{NOT_ACTION} on IAM {label} (privilege escalation)')
    assert _iam009({'Effect': 'Allow', 'NotAction': list(writes), 'Resource': resource})[0] == 'medium'
    assert _iam009({'Effect': 'Allow', 'Action': ['s3:*', action], 'Resource': resource})[0] == 'high'


def test_iam009_wildcard_types_named_once_in_order():
    assert _iam009({'Effect': 'Allow', 'Action': '*', 'Resource': [
        'arn:aws:iam::123456789012:policy/p', 'arn:aws:iam::123456789012:group/g', 'arn:aws:iam::123456789012:user/u',
        'arn:aws:iam::123456789012:role/a', 'arn:aws:iam::123456789012:role/b']}) == (
        'high', 'uses Action:* on IAM roles, users, groups and policies (privilege escalation)')
    assert _iam009({'Effect': 'Allow', 'Action': '*', 'Resource': 'arn::iam::123456789012:role/app'})[0] == 'medium'


def test_iam009_not_action_escalation_by_what_is_left():
    """NotAction leaving one escalating write on the role (iam:PassRole) is HIGH."""
    assert _iam009({'Effect': 'Allow', 'NotAction': ['iam:Update*', 'iam:Put*', 'iam:Attach*'], 'Resource': ROLE_ARN}) == (
        'high', NOT_ACTION + ' on IAM roles (privilege escalation)')
    assert _iam009({'Effect': 'Allow', 'NotAction': 'iam:CreatePolicyVersion',
                    'Resource': 'arn:aws:iam::123456789012:policy/app'})[0] == 'high'   # SetDefaultPolicyVersion
    assert _iam009({'Effect': 'Allow', 'NotAction': ['iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'],
                    'Resource': 'arn:aws:iam::123456789012:policy/app'})[0] == 'medium'


def test_iam009_escalation_beats_an_earlier_medium():
    assert _iam009({'Effect': 'Allow', 'Action': 's3:*', 'Resource': 'arn:aws:s3:::b'},
                   {'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': ROLE_ARN})[0] == 'high'
    assert _iam009({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': 'arn:aws:s3:::b'},
                   {'Effect': 'Allow', 'Action': 'ec2:Describe*', 'Resource': '*'}) == (
        'medium', NOT_ACTION + ' on specific resources')
    assert _iam009({'Effect': 'Deny', 'NotAction': 's3:*', 'Resource': '*'}) == (None, None)


def test_iam009_finding_severity_through_the_check():
    from tests.test_regress_lot25_iam import _snapshot
    from tests.test_regress_lot20_security_high import _managed
    from kosty.providers.aws.services.iam.check_wildcard_policies import check_wildcard_policies
    aws = _snapshot(policies=[_managed('scoped', {'Effect': 'Allow', 'NotAction': 'iam:*',
                                                  'Resource': 'arn:aws:s3:::reports/*'}),
                              _managed('roles', {'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': ROLE_ARN})])
    with aws, collect_contained_errors('aws-iam-009', 'us-east-1') as contained:
        findings = check_wildcard_policies(session=aws.session, region=aws.region)
    assert contained.messages == []
    assert sorted((f.resource_id, f.severity.name, f.risk) for f in findings) == [
        ('roles', 'HIGH', 'Privilege escalation risk'),
        ('scoped', 'MEDIUM', 'Every action of a service on specific resources')]


def test_escalation_checks_independent_of_iam009():
    """iam-014 / iam-015 still report a NotAction on every resource (they read the policy themselves)."""
    from tests.test_regress_lot25_iam import _iam_014_015
    statement = {'Effect': 'Allow', 'NotAction': ['s3:*'], 'Resource': '*'}
    assert _iam_014_015('check_passrole_permissions', statement) == ['iam:PassRole with wildcard resource']
    assert _iam_014_015('check_wildcard_assume_role', statement) == ['sts:AssumeRole with wildcard resource']


# --------------------------------------------------------------------------------------------------
# 6. Wording: iam-014 PassRole limited to the pattern "*"
# --------------------------------------------------------------------------------------------------
def _iam014_risks(*statements):
    from tests.test_regress_lot25_iam import _snapshot
    from tests.test_regress_lot20_security_high import _managed
    from kosty.providers.aws.services.iam.check_escalation_policies import check_passrole_permissions
    aws = _snapshot(policies=[_managed('p', *statements)])
    with aws:
        return [f.risk for f in check_passrole_permissions(session=aws.session, region=aws.region)]


def _pass(operator, values):
    return {'Effect': 'Allow', 'Action': 'iam:PassRole', 'Resource': '*',
            'Condition': {operator: {'iam:PassedToService': values}}}


def test_iam014_passed_to_any_service():
    """737934c: "Can pass any role to * — privilege escalation"."""
    assert _iam014_risks(_pass('StringLike', '*')) == ['Can pass any role to any service — privilege escalation']
    assert _iam014_risks(_pass('StringLike', '**')) == ['Can pass any role to any service — privilege escalation']
    assert _iam014_risks(_pass('StringLike', ['ec2.amazonaws.com', '*'])) == [
        'Can pass any role to any service — privilege escalation']


def test_iam014_passed_to_named_services_unchanged():
    assert _iam014_risks(_pass('StringEquals', ['lambda.amazonaws.com', 'ec2.amazonaws.com'])) == [
        'Can pass any role to ec2.amazonaws.com, lambda.amazonaws.com — privilege escalation']
    assert _iam014_risks(_pass('StringLike', 'ec2.*')) == ['Can pass any role to ec2.* — privilege escalation']
    assert _iam014_risks({'Effect': 'Allow', 'Action': 'iam:PassRole', 'Resource': '*'}) == [
        'Can pass any role to any service — privilege escalation']


@pytest.mark.parametrize('statement', [
    {'Effect': 'Allow', 'NotAction': 'iam:*', 'Resource': 'arn:aws:s3:::b/*'},
    {'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': [ROLE_ARN, 'arn:aws:iam::123456789012:policy/p']},
    {'Effect': 'Allow', 'Action': 'iam:*', 'Resource': 'arn:aws:iam::123456789012:group/g'},
    {'Effect': 'Allow', 'Action': '*', 'Resource': ['arn:aws:iam::123456789012:policy/p', ROLE_ARN,
                                                    'arn:aws:iam::123456789012:user/u', 'arn:aws:iam::1:group/g']},
], ids=str)
def test_iam009_new_texts_match_the_demo_templates(statement):
    """The dashboard demo texts are checked against templates of iam-009's real texts (lot 149)."""
    import re
    from kosty.providers.aws.services.iam.check_wildcard_policies import _LEVELS
    from tests.test_regress_lot99_cost import _templates
    level, predicate = _iam009(statement)
    assert any(re.match(t, f"Managed policy 'demo' {predicate}") for t in _templates('aws-iam-009', 'issue'))
    assert any(re.match(t, _LEVELS[level][1]) for t in _templates('aws-iam-009', 'risk'))


# --------------------------------------------------------------------------------------------------
# 2 (docs auditor of audit 51): an unusable HTTPS proxy that no request would use (every endpoint
# sent to an http:// endpoint URL) is not refused; one some request would use still is
# --------------------------------------------------------------------------------------------------
UNUSABLE = ['http://:3128', 'socks5://h:1080', 'HTTP://p:3128', LEAK, 'http://[bad']


@pytest.mark.parametrize('proxy', UNUSABLE)
@pytest.mark.parametrize('how', ['AWS_ENDPOINT_URL', 'profile endpoint_url'])
def test_https_proxy_unused_with_an_http_endpoint_url(proxied, proxy, how):
    """737934c: refused (exit 1) through the global sts.amazonaws.com it never calls; 3.13.0 ran (exit 0)."""
    env = {'AWS_ENDPOINT_URL': DEAD} if how == 'AWS_ENDPOINT_URL' else {}
    config = f'endpoint_url = {DEAD}\n' if how != 'AWS_ENDPOINT_URL' else ''
    assert proxied('us-east-1', '', ['us-east-1', 'eu-west-1'], config=config, HTTPS_PROXY=proxy, **env) == []


@pytest.mark.parametrize('env, config', [
    ({'AWS_ENDPOINT_URL_STS': DEAD}, ''),                            # STS only: EC2, S3, IAM still https
    ({'AWS_ENDPOINT_URL_STS': DEAD, 'AWS_ENDPOINT_URL_EC2': DEAD}, ''),
    ({}, 'services = local\n[services local]\nsts =\n  endpoint_url = ' + DEAD + '\n'),
], ids=['sts', 'sts+ec2', 'profile services sts'])
def test_https_proxy_still_refused_when_some_endpoint_uses_it(proxied, env, config):
    assert proxied('us-east-1', '', config=config, **env) == [MASKED_PROBLEM]


def test_service_endpoint_urls_for_every_probed_service(proxied):
    """Every probed client sent to http:// (STS, EC2, S3, IAM): no https target left."""
    env = {f'AWS_ENDPOINT_URL_{s}': DEAD for s in ('STS', 'EC2', 'S3', 'IAM')}
    assert proxied('us-east-1', '', **env) == []


@pytest.mark.skipif(os.name != 'posix', reason='POSIX (subprocess guard)')
@pytest.mark.parametrize('proxy', ['http://:3128', 'socks5://h:1080'])
def test_endpoint_url_scan_with_an_unused_https_proxy_runs(kosty, fake_aws, proxy):
    """The docs auditor's case, end to end: a LocalStack-like http:// endpoint URL and an HTTPS_PROXY
    it never uses: the scan runs (3.13.0: exit 0; 737934c: exit 1 before the scan)."""
    result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'], AWS_ENDPOINT_URL_STS=fake_aws['sts'], HTTPS_PROXY=proxy)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'not a proxy URL' not in result.stderr



# --------------------------------------------------------------------------------------------------
# Review of lot 191
# --------------------------------------------------------------------------------------------------
@pytest.mark.parametrize('resource', [
    'arn:aws:iam::*:role/aws-service-role/*',                                      # service-linked roles
    'arn:aws:iam::123456789012:role/aws-service-role/elasticbeanstalk.amazonaws.com/AWSServiceRoleForElasticBeanstalk',
    'arn:aws:iam::aws:policy/AdministratorAccess',                                 # AWS-managed policies
    'arn:aws:iam::aws:policy/service-role/*',
    ['arn:aws:iam::aws:policy/ReadOnlyAccess', 'arn:aws:iam::*:role/aws-service-role/*'],
], ids=str)
@pytest.mark.parametrize('action', ['*', 'iam:*'])
def test_iam009_resources_no_one_can_change_stay_medium(resource, action):
    """Review of lot 191: an AWS service owns a service-linked role, AWS its managed policies (no
    CreatePolicyVersion on them): 237487c rated `*` / `iam:*` on them HIGH "privilege escalation"
    (3.13.0: MEDIUM)."""
    assert _iam009({'Effect': 'Allow', 'Action': action, 'Resource': resource})[0] == 'medium'
    assert _iam009({'Effect': 'Allow', 'NotAction': 's3:*', 'Resource': resource})[0] == 'medium'


@pytest.mark.parametrize('resource, label', [
    ('arn:aws:iam::123456789012:role/service-role/app', 'roles'),       # a customer role path
    ('arn:aws:iam::123456789012:role/aws-service-roles-app', 'roles'),  # not the service-linked path
    ('arn:aws:iam::*:policy/app', 'policies'),                          # customer-managed (any account)
    ('arn:aws:iam::123456789012:policy/aws/app', 'policies'),
    ('arn:aws:iam::123456789012:*admin*', 'roles, users, groups and policies'),   # leading wildcard
    ('arn:aws:iam::123456789012:*/admin', 'roles, users, groups and policies'),
    ('arn:aws:iam::123456789012:?ole/app', 'roles'),
], ids=str)
def test_iam009_customer_resources_and_wildcard_names_still_high(resource, label):
    assert _iam009({'Effect': 'Allow', 'Action': '*', 'Resource': resource}) == (
        'high', f'uses Action:* on IAM {label} (privilege escalation)')


@pytest.mark.parametrize('excluded', ['*', ['*'], '*:*', ['s3:*', '??*:*']], ids=str)
@pytest.mark.parametrize('resource', ['*', ROLE_ARN, 'arn:aws:s3:::b'])
def test_iam009_not_action_excluding_everything_allows_nothing(excluded, resource):
    """Review of lot 191: an Allow NotAction "*" allows no action: no finding (237487c: MEDIUM on named
    resources; 3.13.0 and 237487c: HIGH on every resource)."""
    assert _iam009({'Effect': 'Allow', 'NotAction': excluded, 'Resource': resource}) == (None, None)
    assert _iam009({'Effect': 'Allow', 'NotAction': excluded, 'Resource': resource},
                   {'Effect': 'Allow', 'Action': 'ec2:Describe*', 'Resource': '*'}) == (
        'low', 'grants read-only actions on Resource:*')


def test_iam009_not_action_of_wildcards_that_leave_actions_still_rated():
    assert _iam009({'Effect': 'Allow', 'NotAction': '*s*', 'Resource': '*'}) == ('high', NOT_ACTION)
    assert _iam009({'Effect': 'Allow', 'NotAction': '?:*', 'Resource': '*'}) == ('high', NOT_ACTION)
    assert _iam009({'Effect': 'Allow', 'NotAction': '??:*', 'Resource': '*'}) == ('high', NOT_ACTION)   # 2-letter only
    assert _iam009({'Effect': 'Allow', 'NotAction': '*b*', 'Resource': '*'}) == ('high', NOT_ACTION)    # not wildcards only


def test_region_pattern_is_a_whole_match():
    from kosty.core.config import REGION_PATTERN, is_valid_region_name
    assert REGION_PATTERN.fullmatch('us-east-1') and not is_valid_region_name('us-east-1\n')
    assert is_valid_region_name('us-isob-east-1') and is_valid_region_name('eu-isoe-west-1')
