"""Regression tests for lot 183 (3.13.1, 48th audit, core): kosty run from a zip (zipapp,
pex) loaded no check and said "No issues found", exit 0; a scan that loaded no check is
never clean; an unreadable plugin file stopped every command with a traceback; a throttled
STS at startup was left to the scan, which asked it again for every check (a full audit
exited 5 after about 10 minutes); the Docker docs promised `aws login` profiles."""

import errno
import hashlib
import http.server
import os
import shutil
import sys
import threading
import zipfile
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError, EndpointConnectionError
from click.testing import CliRunner

from tests.test_regress_lot132_core import GUARD, ROOT, STS_OK, fake_aws, kosty  # noqa: F401 (fixtures)

_CHECK = ("from kosty.core.registry import register_check\n"
          "@register_check(check_id='aws-{sid}-001', service='{service}', provider='aws', finding_type=None,"
          " description='x')\n"
          "def c(session, region, **kw):\n    return []\n")


@pytest.fixture(autouse=True)
def _forget_test_packages():
    """The plugin packages of these tests (svc, other) are imported once per process: a later
    test's same-named module would be skipped as already loaded."""
    def forget():
        for name in [m for m in sys.modules if m.split('.')[0] in ('svc', 'other')]:
            del sys.modules[name]
    forget()
    yield
    forget()


def _plugins(tmp_path, files):
    """A plugin directory with *files* and their plugins.sha256."""
    lines = []
    for rel, text in files.items():
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text(text)
        lines.append(f"{hashlib.sha256(text.encode()).hexdigest()}  {rel}")
    (tmp_path / "plugins.sha256").write_text("\n".join(lines) + "\n")
    return tmp_path


def _kosty_tree(dest):
    """A copy of the kosty package (no __pycache__)."""
    shutil.copytree(os.path.join(ROOT, 'kosty'), dest / 'kosty', ignore=shutil.ignore_patterns('__pycache__'))
    return dest


def _kosty_zip(tmp_path):
    """kosty as a zip archive, imported by zipimport (a zipapp / pex does the same)."""
    archive = tmp_path / 'kosty.pyz'
    source = os.path.join(ROOT, 'kosty')
    with zipfile.ZipFile(archive, 'w') as zf:
        for root, dirs, files in os.walk(source):
            dirs[:] = [d for d in dirs if d != '__pycache__']
            for name in files:
                path = os.path.join(root, name)
                zf.write(path, os.path.relpath(path, ROOT))
    return archive


def _only(path, tmp_path):
    """PYTHONPATH of the lot 132 runner with *path* instead of the source tree."""
    return os.pathsep.join([str(tmp_path / 'guard'), str(path)])


# --------------------------------------------------------------------------
# 1. kosty run from a zip, and scans that loaded no check
# --------------------------------------------------------------------------

def test_loader_names_the_archive(tmp_path):
    """Bug: a plugins directory inside a zip was skipped silently (the CLI) or "Directory
    not found" (the loader): a scan of 0 checks said "No issues found"."""
    from kosty.core.loader import PluginLoader
    archive = tmp_path / 'kosty.pyz'
    with zipfile.ZipFile(archive, 'w') as zf:
        zf.writestr('kosty/providers/aws/services/plugins.sha256', '')
    loader = PluginLoader()
    assert loader.load_directory(str(archive / 'kosty' / 'providers' / 'aws' / 'services')) == 0
    assert len(loader.errors) == 1
    error = loader.errors[0]
    assert error.startswith(f"kosty cannot load its checks from {archive}{os.sep}kosty")
    assert f"inside the file {archive} (kosty run from a zip archive, zipapp or pex)" in error
    assert "install kosty as a directory (pip install kosty)" in error


def test_a_missing_directory_is_still_not_found(tmp_path):
    from kosty.core.loader import PluginLoader
    loader = PluginLoader()
    loader.load_directory(str(tmp_path / 'gone' / 'services'))
    assert loader.errors == [f"Directory not found: {tmp_path / 'gone' / 'services'}"]


def test_archive_holding(tmp_path):
    from kosty.core.loader import _archive_holding
    archive = tmp_path / 'k.zip'
    archive.write_bytes(b'PK')
    assert _archive_holding(str(archive / 'a' / 'b')) == str(archive)
    assert _archive_holding(str(archive / 'a')) == str(archive)
    assert _archive_holding(str(tmp_path / 'none' / 'a')) is None       # its first existing ancestor is a dir
    assert _archive_holding(str(tmp_path / 'a')) is None


def test_native_plugins_dir():
    from kosty.core.loader import native_plugins_dir
    from tests.conftest import _services_dir
    assert native_plugins_dir() == _services_dir()


def test_require_checks_without_any_check(tmp_path, clean_registry):
    """An empty plugins directory (no manifest) loaded nothing, without an error."""
    from kosty.core.loader import PluginLoader
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert loader.errors == []
    loader.require_checks(str(tmp_path))
    assert loader.errors == [f"No check loaded from {tmp_path}: kosty cannot scan anything; reinstall kosty"]


def test_require_checks_is_quiet_when_checks_exist_or_the_loader_said_why(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    plugins = _plugins(tmp_path / 'p', {'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A')})
    loader = PluginLoader()
    loader.load_directory(str(plugins))
    loader.require_checks(str(plugins))
    assert loader.errors == [] and clean_registry.get_check('aws-a-001')
    clean_registry._checks.clear()
    loader = PluginLoader()
    loader.load_directory(str(tmp_path / 'gone'))
    loader.require_checks(str(tmp_path / 'gone'))
    assert len(loader.errors) == 1 and loader.errors[0].startswith('Directory not found')
    # another provider's checks only: no aws check
    from kosty.core.registry import registry
    registry.register(check_id='gcp-x-001', service='X', provider='gcp', finding_type=None, description='x')(
        lambda session, region, **kw: [])
    loader = PluginLoader()
    loader.require_checks(str(tmp_path))
    assert loader.errors and loader.errors[0].startswith('No check loaded')
    loader = PluginLoader()
    loader.require_checks(str(tmp_path), provider='gcp')
    assert loader.errors == []


def test_engine_scanner_records_no_check_loaded(tmp_path, clean_registry):
    from kosty.core import loader
    from kosty.core.engine_scanner import EngineScanner
    with patch.object(loader, 'native_plugins_dir', return_value=str(tmp_path)):
        scanner = EngineScanner(False, ['us-east-1'], 1, None, None, session=MagicMock())
    assert scanner.loader_errors == [f"No check loaded from {tmp_path}: kosty cannot scan anything; reinstall kosty"]


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['audit'], ['ai', 'audit']], ids=' '.join)
def test_kosty_from_a_zip_exits_1(kosty, fake_aws, tmp_path, command):
    """Bug (the audit's reproduction): `kosty ec2 audit` / `kosty audit` imported from a zip
    said "No issues found" / "0 checks", exit 0 (as in 3.13.0)."""
    archive = _kosty_zip(tmp_path)
    result = kosty(command, endpoint=fake_aws['ok'], PYTHONPATH=_only(archive, tmp_path))
    assert result.returncode == 1, result.stdout[-1500:] + result.stderr[-1500:]
    assert f"kosty cannot load its checks from {archive}" in result.stderr
    assert 'No issues found' not in result.stdout and 'scan completed!' not in result.stdout
    assert 'Traceback' not in result.stderr


def test_kosty_from_a_directory_still_scans(kosty, fake_aws, tmp_path):
    """The same run from a copied tree (not a zip) scans, exit 0."""
    tree = _kosty_tree(tmp_path / 'tree')
    result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'], PYTHONPATH=_only(tree, tmp_path))
    assert result.returncode == 0, result.stderr[-2000:]
    assert 'plugin loader' not in result.stderr and 'No issues found' in result.stdout


def _cli(tmp_path, monkeypatch, args, config="default:\n  regions: [us-east-1]\n"):
    """A command with the loader loading nothing (the registry holds what the test registered)."""
    from kosty.cli import cli, utils
    from kosty.core.loader import PluginLoader
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(utils, '_PLUGIN_LOAD_ERRORS', None)
    (tmp_path / "kosty.yaml").write_text(config)
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch.object(PluginLoader, 'load_directory', return_value=0), \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(session_utils, "get_account_id", return_value="111111111111"):
        return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)


def _register(service):
    from kosty.core.models import FindingType
    from kosty.core.registry import registry
    registry.register(check_id=f'aws-{service.lower()}-901', service=service, provider='aws',
                      finding_type=FindingType.SECURITY, description='x')(lambda session, region, **kw: [])


@pytest.mark.parametrize('args', [['sns', 'audit'], ['audit'], ['audit', '--profiles'], ['ai', 'audit']],
                         ids=' '.join)
def test_no_check_loaded_is_not_a_clean_scan(tmp_path, monkeypatch, clean_registry, args):
    """Bug: with no check loaded every command said "No issues found" / "scan completed!", exit 0."""
    config = "default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n" if '--profiles' in args else None
    result = _cli(tmp_path, monkeypatch, args, **({'config': config} if config else {}))
    assert result.exit_code == 1, result.output
    assert 'No check loaded from' in result.output
    assert 'No issues found' not in result.output and 'scan completed!' not in result.output


def test_a_service_without_checks_exits_1(tmp_path, monkeypatch, clean_registry):
    """Bug: `kosty sns audit` with every SNS check gone (no manifest to name them) said
    "No issues found", exit 0, while other services loaded."""
    _register('EC2')
    result = _cli(tmp_path, monkeypatch, ['sns', 'audit'])
    assert result.exit_code == 1, result.output
    assert 'No SNS check is available' in result.output and 'No issues found' not in result.output


def test_a_service_with_checks_still_runs(tmp_path, monkeypatch, clean_registry):
    _register('SNS')
    result = _cli(tmp_path, monkeypatch, ['sns', 'audit'])
    assert 'is available' not in result.output and 'No issues found' in result.output, result.output
    # a cost filter leaving no check of a loaded service is not "no check loaded"
    result = _cli(tmp_path, monkeypatch, ['sns', 'cost-audit'])
    assert 'is available' not in result.output, result.output


def test_ai_audit_needs_both_services_unless_excluded(tmp_path, monkeypatch, clean_registry):
    _register('Bedrock')
    result = _cli(tmp_path, monkeypatch, ['ai', 'audit'])
    assert result.exit_code == 1 and 'No SageMaker check is available' in result.output, result.output
    result = _cli(tmp_path, monkeypatch, ['ai', 'audit'],
                  config="default:\n  regions: [us-east-1]\nexclude:\n  services: [sagemaker]\n")
    assert 'is available' not in result.output, result.output
    _register('SageMaker')
    result = _cli(tmp_path, monkeypatch, ['ai', 'audit'])
    assert 'is available' not in result.output, result.output


def test_an_excluded_service_is_still_skipped_first(tmp_path, monkeypatch, clean_registry):
    _register('EC2')
    result = _cli(tmp_path, monkeypatch, ['sns', 'audit'],
                  config="default:\n  regions: [us-east-1]\nexclude:\n  services: [sns]\n")
    assert result.exit_code == 0 and 'excluded by kosty.yaml' in result.output, result.output


# --------------------------------------------------------------------------
# 2. An unreadable plugin file
# --------------------------------------------------------------------------

_ROOT_USER = hasattr(os, 'geteuid') and os.geteuid() == 0


@pytest.mark.skipif(_ROOT_USER or sys.platform == 'win32', reason='needs file permissions that apply')
def test_unreadable_plugin_is_a_loader_error(tmp_path, clean_registry):
    """Bug: PermissionError traceback from _verify_plugin (every command, the scan included)."""
    from kosty.core.loader import PluginLoader
    plugins = _plugins(tmp_path, {'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A'),
                                  'svc/check_b.py': _CHECK.format(sid='b', service='B')})
    (plugins / 'svc' / 'check_a.py').chmod(0)
    try:
        loader = PluginLoader()
        loader.load_directory(str(plugins))
    finally:
        (plugins / 'svc' / 'check_a.py').chmod(0o644)
    assert loader.errors == ["Unreadable plugin: svc/check_a.py (Permission denied): its checks are not loaded;"
                             " fix its permissions or reinstall kosty"]
    assert clean_registry.get_check('aws-a-001') is None and clean_registry.get_check('aws-b-001')


def _failing_open(target, err=errno.EIO):
    real_open = open

    def fake(path, *args, **kwargs):
        if str(path).endswith(target):
            raise OSError(err, os.strerror(err), str(path))
        return real_open(path, *args, **kwargs)
    return fake


def test_an_io_error_is_a_loader_error_too(tmp_path, clean_registry):
    from kosty.core import loader as loader_module
    plugins = _plugins(tmp_path, {'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A'),
                                  'svc/check_b.py': _CHECK.format(sid='b', service='B')})
    with patch('builtins.open', _failing_open('check_a.py')):
        loader = loader_module.PluginLoader()
        loader.load_directory(str(plugins))
    assert loader.errors == [f"Unreadable plugin: svc/check_a.py ({os.strerror(errno.EIO)}): its checks are not"
                             " loaded; fix its permissions or reinstall kosty"]
    assert clean_registry.get_check('aws-b-001')


def test_an_oserror_without_strerror_is_named(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    plugins = _plugins(tmp_path, {'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A')})
    real_open = open

    def fake(path, *args, **kwargs):
        if str(path).endswith('check_a.py'):
            raise IsADirectoryError()
        return real_open(path, *args, **kwargs)
    with patch('builtins.open', fake):
        loader = PluginLoader()
        loader.load_directory(str(plugins))
    assert loader.errors and loader.errors[0].startswith('Unreadable plugin: svc/check_a.py (IsADirectoryError)')


def test_an_unreadable_package_init_refuses_its_package(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    plugins = _plugins(tmp_path, {'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A'),
                                  'other/__init__.py': '', 'other/check_b.py': _CHECK.format(sid='b', service='B')})
    with patch('builtins.open', _failing_open(os.path.join('svc', '__init__.py'), errno.EACCES)):
        loader = PluginLoader()
        loader.load_directory(str(plugins))
    assert any(e.startswith('Unreadable plugin: svc/__init__.py') for e in loader.errors)
    assert clean_registry.get_check('aws-a-001') is None and clean_registry.get_check('aws-b-001')


@pytest.mark.skipif(_ROOT_USER or sys.platform == 'win32', reason='needs file permissions that apply')
def test_unreadable_plugin_command_exits_1_without_traceback(kosty, fake_aws, tmp_path):
    """The audit's reproduction: chmod 000 on one EC2 check, `kosty ec2 audit`."""
    tree = _kosty_tree(tmp_path / 'tree')
    target = tree / 'kosty' / 'providers' / 'aws' / 'services' / 'ec2' / 'check_old_ami.py'
    target.chmod(0)
    try:
        result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'], PYTHONPATH=_only(tree, tmp_path))
    finally:
        target.chmod(0o644)
    assert result.returncode == 1, result.stderr[-2000:]
    assert 'Traceback' not in result.stderr
    assert 'Unreadable plugin: ec2/check_old_ami.py (Permission denied)' in result.stderr


# --------------------------------------------------------------------------
# 4. STS throttled / unreachable at startup: exit 5 at once
# --------------------------------------------------------------------------

def _throttle(code='Throttling'):
    return ClientError({'Error': {'Code': code, 'Message': 'Rate exceeded'},
                        'ResponseMetadata': {'HTTPStatusCode': 400}}, 'GetCallerIdentity')


@pytest.mark.parametrize('exc', [
    _throttle(), _throttle('RequestLimitExceeded'),
    ClientError({'Error': {'Code': 'InternalFailure', 'Message': 'x'}, 'ResponseMetadata': {'HTTPStatusCode': 500}},
                'GetCallerIdentity'),
    EndpointConnectionError(endpoint_url='https://sts.us-east-1.amazonaws.com'),
], ids=['Throttling', 'RequestLimitExceeded', 'InternalFailure', 'EndpointConnectionError'])
def test_rejected_credentials_raises_when_sts_is_unavailable(exc):
    from kosty.core.exceptions import AWSUnavailableError
    from kosty.providers.aws import session_utils
    with patch.object(session_utils, 'get_account_id', side_effect=exc):
        with pytest.raises(AWSUnavailableError) as raised:
            session_utils.rejected_credentials(MagicMock())
    assert str(raised.value).startswith('AWS STS could not be reached or is throttling (')
    assert str(raised.value).endswith('; retry later.')
    assert raised.value.__cause__ is exc


@pytest.mark.parametrize('exc, expected', [
    (ClientError({'Error': {'Code': 'InvalidClientTokenId', 'Message': 'x'}}, 'GetCallerIdentity'),
     'InvalidClientTokenId'),
    (ClientError({'Error': {'Code': 'ExpiredToken', 'Message': 'x'}}, 'GetCallerIdentity'), 'ExpiredToken'),
    # not a credential nor an availability problem: still left to the scan
    (ClientError({'Error': {'Code': 'AccessDenied', 'Message': 'x'}}, 'GetCallerIdentity'), ''),
    (KeyError('GetCallerIdentityResult'), ''),
])
def test_rejected_credentials_other_answers_unchanged(exc, expected):
    from kosty.providers.aws import session_utils
    with patch.object(session_utils, 'get_account_id', side_effect=exc):
        assert session_utils.rejected_credentials(MagicMock()) == expected


class _StsThrottled(http.server.BaseHTTPRequestHandler):
    """STS answering Throttling (to the first *burst* calls, every call when None); counts the calls."""
    calls = []
    burst = None

    def log_message(self, *args):
        pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get('Content-Length') or 0)).decode('utf-8', 'replace')
        type(self).calls.append(body)
        if self.burst is not None and len(self.calls) > self.burst:
            self.send_response(200)
            self.send_header('Content-Type', 'text/xml')
            self.send_header('Content-Length', str(len(STS_OK)))
            self.end_headers()
            self.wfile.write(STS_OK)
            return
        payload = (b'<ErrorResponse><Error><Type>Sender</Type><Code>Throttling</Code><Message>Rate exceeded'
                   b'</Message></Error><RequestId>r</RequestId></ErrorResponse>')
        self.send_response(400)
        self.send_header('Content-Type', 'text/xml')
        self.send_header('Content-Length', str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)


class _Recording(http.server.BaseHTTPRequestHandler):
    """Every other AWS endpoint: records the calls (none may come)."""
    calls = []

    def log_message(self, *args):
        pass

    def _any(self):
        self.rfile.read(int(self.headers.get('Content-Length') or 0))
        type(self).calls.append(self.path)
        self.send_response(500)
        self.send_header('Content-Length', '0')
        self.end_headers()
    do_GET = do_POST = do_PUT = do_HEAD = do_DELETE = _any


@pytest.fixture
def throttled_sts():
    servers = []
    _StsThrottled.burst = None
    for handler in (_StsThrottled, _Recording):
        handler.calls = []
        server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), handler)
        threading.Thread(target=server.serve_forever, kwargs={'poll_interval': 0.01}, daemon=True).start()
        servers.append(server)
    yield tuple(f"http://127.0.0.1:{server.server_address[1]}" for server in servers)
    for server in servers:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['audit'], ['audit', '--profiles']], ids=' '.join)
def test_throttled_sts_at_startup_exits_5_at_once(kosty, throttled_sts, command):
    """Bug: with default-chain / plain-key credentials, a throttled STS was left to the scan:
    every check asked GetCallerIdentity again with its retries (`kosty audit`: exit 5 after
    about 10 minutes), while a role_arn profile stopped at once."""
    sts, others = throttled_sts
    config = "default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n" if '--profiles' in command else None
    result = kosty(command, endpoint=others, config=config, AWS_ENDPOINT_URL_STS=sts, AWS_MAX_ATTEMPTS='2')
    assert result.returncode == 5, result.stderr[-2000:]
    assert 'AWS STS could not be reached or is throttling (ClientError: An error occurred (Throttling)' \
        in result.stderr
    # one GetCallerIdentity and its retry (per profile: default and a), no check started
    assert len(_StsThrottled.calls) == (4 if '--profiles' in command else 2)
    assert all('GetCallerIdentity' in c for c in _StsThrottled.calls)
    if '--profiles' in command:
        assert "[a] ✗ Failed: profile 'a': AWS STS could not be reached or is throttling" in result.stderr
    assert _Recording.calls == []
    assert 'Traceback' not in result.stderr


@pytest.mark.parametrize('attempts, code', [('2', 5), ('3', 0)])
def test_throttling_burst_beyond_the_configured_retries(kosty, fake_aws, throttled_sts, attempts, code):
    """Review: two throttled GetCallerIdentity calls with one retry configured now stop the run
    (exit 5; fea2347 / 3.13.0 scanned on, the checks' calls answered); a third attempt absorbs them."""
    sts, _others = throttled_sts
    _StsThrottled.burst = 2
    result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'], AWS_ENDPOINT_URL_STS=sts, AWS_MAX_ATTEMPTS=attempts)
    assert result.returncode == code, result.stderr[-2000:]
    assert ('AWS STS could not be reached or is throttling' in result.stderr) == (code == 5)
    if code == 0:
        assert 'No issues found' in result.stdout


@pytest.mark.skipif(sys.platform == 'win32', reason='POSIX paths')
def test_image_smoke_script_runs_the_checks_offline(tmp_path):
    """Review: the Docker smoke test's offline run stopped at STS (no check ran); the
    smoke script answers STS on 127.0.0.1 so `ec2 audit` loads and runs its checks, every
    other endpoint unreachable: exit 5, "could not complete". Run here from the source tree
    with every other endpoint on a closed local port (and the lot 132 socket guard)."""
    import subprocess
    (tmp_path / 'guard').mkdir()
    (tmp_path / 'guard' / 'sitecustomize.py').write_text(GUARD)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'KOSTY_', 'PYTHON'))}
    env.update(HOME=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / 'none'),
               AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'none'), AWS_EC2_METADATA_DISABLED='true',
               AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE', AWS_SECRET_ACCESS_KEY='fake',
               AWS_MAX_ATTEMPTS='1', AWS_ENDPOINT_URL='http://127.0.0.1:9',
               PYTHONPATH=os.pathsep.join([str(tmp_path / 'guard'), ROOT]),
               KOSTY_TEST_GUARD_LOG=str(tmp_path / 'blocked.log'))
    result = subprocess.run([sys.executable, os.path.join(ROOT, 'scripts', 'smoke_image_checks.py')],
                            cwd=str(tmp_path), env=env, capture_output=True, encoding="utf-8", errors="replace", timeout=240)
    output = result.stdout + result.stderr
    assert result.returncode == 5, output[-2000:]
    assert 'could not complete' in output and 'AWS STS could not be reached' not in output
    assert 'plugin loader' not in output and 'Refused' not in output
    assert not (tmp_path / 'blocked.log').exists()


def test_session_or_exit_exits_5(tmp_path, monkeypatch):
    from kosty.cli import cli
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "get_account_id", side_effect=_throttle()), \
            patch("kosty.cli.utils._run_scan") as scan:
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ec2", "audit"])
    assert result.exit_code == 5, result.output
    assert '❌ AWS STS could not be reached or is throttling' in result.output
    scan.assert_not_called()


def test_profiles_names_the_profile(tmp_path, monkeypatch):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from kosty.providers.aws import session_utils
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n")
    session = MagicMock()
    session.get_credentials.return_value = object()
    runner = MultiProfileRunner(config_file=str(tmp_path / "kosty.yaml"))
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "get_account_id", side_effect=_throttle()), \
            patch("kosty.core.multi_profile_runner.EngineScanner") as scanner:
        result = runner._run_profile_audit('a', {})
    scanner.assert_not_called()
    assert result['status'] == 'error' and result['unavailable'] is True and result['credentials'] is False
    assert result['error'].startswith("profile 'a': AWS STS could not be reached or is throttling (")


# --------------------------------------------------------------------------
# 3. Docker docs: `aws login` profiles need botocore[crt], which the image lacks
# --------------------------------------------------------------------------

def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def test_image_has_no_crt_and_the_readme_says_so():
    """Bug: README promised `aws login` tokens refreshed in the image: botocore's login
    provider raises MissingDependencyException without awscrt (botocore[crt])."""
    lock = _read('requirements-docker.txt')
    assert 'awscrt' not in lock   # if it is added one day, this note must go
    readme = _read('README.md')
    block = readme[readme.index('# Docker'):readme.index('# From source')]
    flat = ' '.join(block.replace('#', ' ').split())
    assert 'SSO / aws login tokens can be refreshed' not in flat and 'writable so SSO tokens can be refreshed' in flat
    assert 'needs botocore[crt], which the image does' in block
    assert 'aws configure export-credentials --profile <name> --format env' in block
    assert '-v ~/.aws:/tmp/.aws ' in block   # still writable (SSO token refresh)


# --------------------------------------------------------------------------
# 6. Warnings printed once per process are printed again in each test
# --------------------------------------------------------------------------

@pytest.mark.parametrize('run', [1, 2])
def test_duplicate_key_warning_in_every_test(tmp_path, monkeypatch, capsys, run):
    """Bug: config._DUPLICATES_WARNED (keyed by the config path as given) was never
    cleared: the second test reading the same relative kosty.yaml saw no warning."""
    from kosty.core.config import ConfigManager
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('default:\n  max_workers: 2\n  max_workers: 3\n')
    ConfigManager(config_file='kosty.yaml')
    assert "kosty.yaml: duplicate key 'max_workers' (line 3)" in capsys.readouterr().err


@pytest.mark.parametrize('run', [1, 2])
def test_clamp_warning_in_every_test(capsys, run):
    from kosty.providers.aws.cloudwatch_utils import metric_window_days
    assert metric_window_days(1830) == 455
    assert '1830 days: CloudWatch keeps hourly metric data 455 days' in capsys.readouterr().err


@pytest.mark.parametrize('run', [1, 2])
def test_loader_warnings_in_every_test(run):
    from kosty.core import engine_scanner
    assert '⚠️  plugin loader: lot 183' not in engine_scanner._PRINTED_WARNINGS
    engine_scanner._PRINTED_WARNINGS.add('⚠️  plugin loader: lot 183')


# --------------------------------------------------------------------------
# 5. The image's botocore reads Multi-AZ EBS volumes
# --------------------------------------------------------------------------

def _pins(text):
    import re
    return {m.group(1).lower(): tuple(int(x) for x in m.group(2).split('.'))
            for m in re.finditer(r'^([A-Za-z0-9_.-]+)==([0-9.]+) \\', text, re.M)}


def test_docker_lock_botocore_reads_multi_az_volumes():
    """Bug: the image pinned botocore 1.44.15, which drops DescribeVolumes'
    MultiAvailabilityZoneConfiguration (botocore 1.44.16): a 100 GiB Multi-AZ gp3 volume was
    $8.00/mo in the image, $16.00 elsewhere."""
    pins = _pins(_read('requirements-docker.txt'))
    assert pins['botocore'] >= (1, 44, 16) and pins['boto3'] == pins['botocore']   # released together
    assert 's3transfer' in pins
    assert 'botocore 1.44.16+ reads the field' in _read('kosty', 'providers', 'aws', 'services', '_pricing.py')


def test_multi_az_volume_priced_with_this_botocore():
    """The auditor's check (dock/maz.py), against the installed botocore when it is 1.44.16+."""
    import botocore
    import botocore.session
    from botocore.parsers import create_parser
    from kosty.providers.aws.services._pricing import ebs_volume_monthly
    if tuple(int(x) for x in botocore.__version__.split('.')[:3]) < (1, 44, 16):
        pytest.skip('botocore before 1.44.16 drops the field (documented lower bound)')
    model = botocore.session.get_session().get_service_model('ec2').operation_model('DescribeVolumes')
    body = (b'<DescribeVolumesResponse xmlns="http://ec2.amazonaws.com/doc/2016-11-15/"><requestId>r</requestId>'
            b'<volumeSet><item><volumeId>vol-1</volumeId><size>100</size><volumeType>gp3</volumeType><iops>3000'
            b'</iops><throughput>125</throughput><status>available</status><multiAvailabilityZoneConfiguration>'
            b'<configurationType>multi-az-1</configurationType></multiAvailabilityZoneConfiguration></item>'
            b'</volumeSet></DescribeVolumesResponse>')
    volume = create_parser('ec2').parse({'body': body, 'headers': {}, 'status_code': 200},
                                        model.output_shape)['Volumes'][0]
    assert ebs_volume_monthly(volume) == 16.0
