"""Regression tests for lot 127 (3.13.1, 31st audit, core): empty --profile /
--config-file / --cross-account-role and empty strings in kosty.yaml are
errors, not the defaults; a check raising a BaseException fails alone while a
real interrupt still stops the scan."""

import asyncio
import json
import os
import signal
import subprocess
import sys
import time
from unittest.mock import MagicMock, patch

import click
import pytest
from click.testing import CliRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EMPTY_CHECKED = ('profile', 'config_file', 'cross_account_role')


# --------------------------------------------------------------------------
# 1. --profile "" / --config-file "" / --cross-account-role "": exit 2
# --------------------------------------------------------------------------

@pytest.fixture
def reached(monkeypatch):
    """ConfigManager is never built: the run stops before any configuration
    (and long before AWS); with the bug it recorded what the run went on with."""
    seen = []

    def fake_init(self, config_file=None, profile='default'):
        seen.append((config_file, profile))
        raise RuntimeError("reached ConfigManager")
    monkeypatch.setattr("kosty.core.config.ConfigManager.__init__", fake_init)
    return seen


def _commands(group, path=()):
    """(path, command) for every command under *group*, groups included."""
    yield path, group
    for name, command in sorted(getattr(group, 'commands', {}).items()):
        yield from _commands(command, path + (name,))


def _empty_option_cases():
    from kosty.cli import cli
    cases = []
    for path, command in _commands(cli):
        for param in command.params:
            if param.name in EMPTY_CHECKED:
                args = list(path) + [param.opts[0], '']
                if isinstance(command, click.Group):
                    args.append('audit' if command is cli else sorted(command.commands)[0])
                cases.append(args)
    return cases


def test_every_command_has_the_options():
    """The walk below covers the group, `audit`, the ai and service commands."""
    cases = [' '.join(c) for c in _empty_option_cases()]
    assert len(cases) > 300
    for expected in ('--profile  audit', '--config-file  audit', '--cross-account-role  audit',
                     'audit --profile ', 'audit --cross-account-role ', 'ai audit --profile ',
                     'ai bedrock audit --cross-account-role ', 'ec2 audit --profile '):
        assert expected in cases


@pytest.mark.parametrize('args', _empty_option_cases(), ids=' '.join)
def test_empty_option_is_a_usage_error(args, reached):
    """Bug: `kosty --profile "$P" audit` with P unset audited the default profile."""
    from kosty.cli import cli
    result = CliRunner().invoke(cli, args)
    assert reached == [], f"the run went on with {reached}"
    assert result.exit_code == 2, result.output
    assert f"Invalid value for '{args[args.index('') - 1]}': is empty" in result.output


@pytest.mark.parametrize('args', [
    ['audit', '--profiles', '--profile', ''],
    ['--profile', '', 'audit', '--profiles'],
    ['--config-file', '', 'audit', '--profiles'],
    ['audit', '--profiles', '--cross-account-role', ''],
    ['--profile', ' ', 'ec2', 'audit'],
])
def test_profiles_and_blank_values(args, reached):
    """--profiles with --profile "" ran every profile (an empty --profile is falsy)."""
    from kosty.cli import cli
    result = CliRunner().invoke(cli, args)
    assert reached == [] and result.exit_code == 2 and 'is empty' in result.output, result.output


@pytest.mark.parametrize('args,expected', [
    (['--profile', 'prod', 'audit'], (None, 'prod')),
    (['audit', '--profile', 'prod'], (None, 'prod')),
    (['ec2', 'audit', '--profile', 'prod'], (None, 'prod')),
    (['ai', 'audit', '--profile', 'prod'], (None, 'prod')),
    (['--config-file', 'k.yaml', 'ec2', 'audit'], ('k.yaml', 'default')),
    (['--cross-account-role', 'Audit', 'ec2', 'audit'], (None, 'default')),
    (['audit', '--cross-account-role', 'Audit'], (None, 'default')),
    (['ec2', 'audit'], (None, 'default')),
])
def test_non_empty_values_still_reach_the_configuration(args, expected, reached):
    from kosty.cli import cli
    result = CliRunner().invoke(cli, args)
    assert reached == [expected], result.output
    assert 'is empty' not in result.output


def test_cross_account_role_value_is_used(tmp_path, monkeypatch):
    seen = {}

    def fake_settings(ctx, config_manager, cli_args, group_args):
        seen.update(cli=cli_args.get('cross_account_role'), group=group_args.get('cross_account_role'))
        ctx.exit(99)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("kosty.cli.utils.settings_or_exit", fake_settings)
    from kosty.cli import cli
    result = CliRunner().invoke(cli, ['--cross-account-role', 'G', 'ec2', 'audit', '--cross-account-role', 'C'])
    assert result.exit_code == 99 and seen == {'cli': 'C', 'group': 'G'}, result.output


def test_nonempty_option_values():
    from kosty.cli.utils import nonempty_option
    param = click.Option(['--cross-account-role'])
    assert nonempty_option(None, param, None) is None
    assert nonempty_option(None, param, 'Audit') == 'Audit'
    with pytest.raises(click.BadParameter) as info:
        nonempty_option(None, param, '\t')
    assert info.value.format_message() == "Invalid value for '--cross-account-role': is empty"


def test_config_manager_with_an_empty_config_file(tmp_path, monkeypatch):
    """ConfigManager(config_file="") read ./kosty.yaml instead (API callers)."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text("default:\n  regions: [eu-west-3]\n")
    for empty in ('', '  '):
        with pytest.raises(ConfigValidationError, match="config_file is empty"):
            ConfigManager(config_file=empty)
    assert ConfigManager(config_file=None).get('regions') == ['eu-west-3']
    assert ConfigManager(config_file='kosty.yaml').get('regions') == ['eu-west-3']


# --------------------------------------------------------------------------
# 2. role_arn: "" (and the other identity keys) in kosty.yaml: config error
# --------------------------------------------------------------------------

KEYS = ['role_arn', 'aws_profile', 'cross_account_role', 'external_id', 'mfa_serial']
ROLE = "arn:aws:iam::123456789012:role/Audit"


def _manager(tmp_path, text, profile='default'):
    from kosty.core.config import ConfigManager
    (tmp_path / 'kosty.yaml').write_text(text)
    return ConfigManager(config_file=str(tmp_path / 'kosty.yaml'), profile=profile)


@pytest.mark.parametrize('value', ['""', "'  '"])
@pytest.mark.parametrize('key', KEYS)
def test_empty_string_in_a_profile_is_refused(key, value, tmp_path):
    """Bug: `profiles: prod: role_arn: ""` scanned the ambient account."""
    from kosty.core.exceptions import ConfigValidationError
    text = f"default:\n  role_arn: {ROLE}\nprofiles:\n  prod:\n    {key}: {value}\n"
    with pytest.raises(ConfigValidationError, match=f"'{key}' is empty: set a value, or null / remove the key"):
        _manager(tmp_path, text, 'prod')


@pytest.mark.parametrize('key', KEYS)
def test_empty_string_in_the_default_block_is_refused(key, tmp_path):
    from kosty.core.exceptions import ConfigValidationError
    with pytest.raises(ConfigValidationError, match=f"'{key}' is empty"):
        _manager(tmp_path, f"default:\n  {key}: ''\n")


@pytest.mark.parametrize('key', KEYS)
def test_null_still_unsets_and_values_still_work(key, tmp_path):
    default = 'OrganizationAccountAccessRole' if key == 'cross_account_role' else None
    manager = _manager(tmp_path, f"default:\n  {key}: x\nprofiles:\n  prod:\n    {key}: null\n  qa:\n    {key}: y\n",
                       'prod')
    assert manager.get(key) is None
    assert _manager(tmp_path, f"profiles:\n  prod:\n    {key}: null\n", 'prod').get(key) is None
    assert _manager(tmp_path, f"default:\n  {key}: y\n").get(key) == 'y'
    assert _manager(tmp_path, "default: {}\n").get(key) == default


def test_empty_role_arn_through_the_cli(tmp_path, monkeypatch):
    from tests.test_regress_lot78_core import _cli
    result = _cli(tmp_path, monkeypatch, ['ec2', 'audit', '--profile', 'prod'],
                  config=f"default:\n  role_arn: {ROLE}\nprofiles:\n  prod:\n    role_arn: ''\n")
    assert result.exit_code == 1 and "'role_arn' is empty" in result.output, result.output


# --------------------------------------------------------------------------
# 3. A check raising a BaseException fails alone
# --------------------------------------------------------------------------

def _entry(check_id, func):
    from kosty.core.models import CheckMetadata, FindingType
    return {'func': func, 'metadata': CheckMetadata(check_id=check_id, service='TEST', provider='aws',
                                                    finding_type=FindingType.COST)}


def _finding():
    from kosty.core.models import Finding, FindingType, Severity
    return Finding(check_id='aws-test-002', service='TEST', resource_id='i-1', region='us-east-1',
                   account_id='123456789012', issue='x', severity=Severity.LOW, finding_type=FindingType.COST)


class _Odd(BaseException):
    pass


def _no_escape(run):
    """*run*(), failing the test (not ending the pytest session) on a BaseException."""
    try:
        return run()
    except BaseException as exc:   # noqa: BLE001 - a KeyboardInterrupt would stop pytest
        pytest.fail(f"{type(exc).__name__} escaped the scan")


@pytest.fixture
def no_wrap(monkeypatch):
    import kosty.providers.aws.boto_session as boto_session
    monkeypatch.setattr(boto_session, 'wrap_session', lambda session, config_manager=None: session)


@pytest.mark.parametrize('exc,message', [
    (GeneratorExit(), 'the check raised GeneratorExit'),
    (asyncio.CancelledError(), 'the check raised CancelledError'),
    (KeyboardInterrupt(), 'the check raised KeyboardInterrupt'),
    (BaseException('boom'), 'the check raised BaseException: boom'),
    (_Odd(), 'the check raised _Odd'),
])
def test_a_check_raising_a_base_exception_fails_alone(exc, message, no_wrap):
    """Bug: the exception left the engine: a traceback (or "Aborted!") and no report."""
    from kosty.core.engine import ScanEngine

    def bad(session, region, **kwargs):
        raise exc
    engine = ScanEngine(max_workers=2)
    findings, errors = _no_escape(lambda: engine._run_tasks(
        [(_entry('aws-test-001', bad), 'us-east-1'),
         (_entry('aws-test-002', lambda session, region, **kw: [_finding()]), 'us-east-1')], object()))
    assert [f.check_id for f in findings] == ['aws-test-002']
    assert errors == [f"aws-test-001 [us-east-1]: RuntimeError: {message}"]


def test_the_error_keeps_its_elapsed_time(no_wrap):
    from kosty.core.engine import ScanEngine

    def bad(session, region, **kwargs):
        time.sleep(0.05)
        raise GeneratorExit
    with pytest.raises(RuntimeError) as info:
        ScanEngine()._timed_check(_entry('aws-test-001', bad), object(), 'us-east-1')
    assert info.value._kosty_elapsed >= 0.04
    assert info.value.__cause__ is None and info.value.__suppress_context__


@pytest.mark.parametrize('exc', [KeyboardInterrupt, GeneratorExit, asyncio.CancelledError])
def test_a_cancelled_scan_still_propagates(exc, no_wrap):
    """A real interrupt cancels the engine: what the check raises then goes on."""
    from kosty.core.engine import ScanCancelled, ScanEngine
    engine = ScanEngine(max_workers=1)

    def interrupted(session, region, **kwargs):
        engine.cancel()
        raise exc
    with pytest.raises(exc):
        engine._timed_check(_entry('aws-test-001', interrupted), object(), 'us-east-1')
    engine = ScanEngine(max_workers=1)
    with pytest.raises(ScanCancelled):
        engine._run_tasks([(_entry('aws-test-001', interrupted), 'us-east-1')], object())


def test_an_interrupt_received_still_propagates(no_wrap, monkeypatch):
    """Ctrl-C recorded (kosty.cli.main) before the engine is cancelled."""
    from kosty.core import interrupts
    from kosty.core.engine import ScanEngine
    monkeypatch.setattr(interrupts, 'INTERRUPTED', [signal.SIGINT])

    def bad(session, region, **kwargs):
        raise KeyboardInterrupt
    with pytest.raises(KeyboardInterrupt):
        ScanEngine()._timed_check(_entry('aws-test-001', bad), object(), 'us-east-1')


@pytest.fixture
def one_fake_check(monkeypatch):
    """Only aws-ec2-004 is registered, its function replaced by *box['func']*;
    sessions and the account id are fakes (no AWS)."""
    import kosty.cli as cli_mod
    from kosty.cli import utils
    from kosty.core.engine_scanner import EngineScanner
    from kosty.core.registry import registry
    from kosty.providers.aws import session_utils
    utils._ensure_plugins_loaded()
    box = {}
    entry = dict(registry.get_check('aws-ec2-004'), func=lambda session, region, **kw: box['func']())
    monkeypatch.setattr(registry, '_checks', {'aws-ec2-004': entry})
    monkeypatch.setattr(EngineScanner, '_load_plugins', lambda self: None)
    session = MagicMock()
    session.region_name = 'us-east-1'
    for module in (utils, cli_mod):
        monkeypatch.setattr(module, 'session_or_exit', lambda ctx, cm, region=None: session)
    monkeypatch.setattr(session_utils, 'get_account_id', lambda s: '123456789012')
    monkeypatch.setattr(session_utils, 'rejected_credentials', lambda *a, **k: '')
    return box


@pytest.mark.parametrize('command', [['ec2', 'audit'], ['audit']])
@pytest.mark.parametrize('exc', [GeneratorExit, KeyboardInterrupt, asyncio.CancelledError])
def test_scan_reports_and_exits_1(command, exc, one_fake_check, tmp_path, monkeypatch):
    def raise_it():
        raise exc
    one_fake_check['func'] = raise_it
    from tests.test_regress_lot78_core import _cli
    result = _no_escape(lambda: _cli(tmp_path, monkeypatch, command + ['--output', 'json', '--save-to', 'out/']))
    assert result.exit_code == 1, result.output
    assert '1 check(s) could not complete' in result.output
    [report] = [p for p in (tmp_path / 'out').iterdir() if p.suffix == '.json']
    text = report.read_text(encoding='utf-8')
    assert f"the check raised {exc.__name__}" in text
    json.loads(text)


# --------------------------------------------------------------------------
# 4. Ctrl-C / SIGTERM during the scan still stops it (real entry point)
# --------------------------------------------------------------------------

DRIVER = r'''
import os, sys, time
from unittest import mock
import kosty.cli as cli_mod
from kosty.cli import utils
from kosty.core.engine_scanner import EngineScanner
from kosty.core.registry import registry
from kosty.providers.aws import session_utils

def check(session, region, **kwargs):
    open('started', 'w').close()
    end = time.monotonic() + float(os.environ['CHECK_SECONDS'])
    while time.monotonic() < end:
        time.sleep(0.02)
    raise KeyboardInterrupt   # without a signal: the check's own KeyboardInterrupt fails it alone
    # (with a signal, the scan stops at the signal before the sleep ends:
    # the guard on cancelled / INTERRUPTED is covered by the unit tests)

session = mock.MagicMock()
session.region_name = 'us-east-1'
utils._ensure_plugins_loaded()
registry._checks = {'aws-ec2-004': dict(registry.get_check('aws-ec2-004'), func=check)}
EngineScanner._load_plugins = lambda self: None
utils.session_or_exit = cli_mod.session_or_exit = lambda ctx, cm, region=None: session
session_utils.get_account_id = lambda s: '123456789012'
session_utils.rejected_credentials = lambda *a, **k: ''
sys.argv = ['kosty'] + sys.argv[1:]
cli_mod.main()
'''


def _start(tmp_path, args, seconds):
    (tmp_path / 'kosty.yaml').write_text("default:\n  regions: [us-east-1]\n")
    driver = tmp_path.parent / f"{tmp_path.name}_driver.py"
    driver.write_text(DRIVER)
    env = {k: v for k, v in os.environ.items() if not k.startswith('AWS_')}
    env.update(HOME=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / 'none'),
               AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'none'), AWS_EC2_METADATA_DISABLED='true',
               AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKE', AWS_SECRET_ACCESS_KEY='x', AWS_DEFAULT_REGION='us-east-1',
               AWS_ENDPOINT_URL='http://127.0.0.1:9', PYTHONPATH=ROOT, CHECK_SECONDS=str(seconds))
    return subprocess.Popen([sys.executable, str(driver), *args, '--output', 'json', '--save-to', 'out/'],
                            cwd=str(tmp_path), env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, preexec_fn=lambda: signal.signal(signal.SIGINT, signal.SIG_DFL))


def _reports(tmp_path):
    out = tmp_path / 'out'
    return sorted(p.name for p in out.iterdir()) if out.is_dir() else []


@pytest.mark.parametrize('args,sig,code', [
    (['ec2', 'audit'], signal.SIGINT, 1),
    (['ec2', 'audit'], signal.SIGTERM, 143),
    (['audit'], signal.SIGINT, 1),
    (['audit'], signal.SIGTERM, 143),
])
def test_interrupt_during_the_scan_still_stops_it(tmp_path, args, sig, code):
    proc = _start(tmp_path, args, seconds=3)
    try:
        deadline = time.monotonic() + 30
        while not (tmp_path / 'started').exists():
            assert proc.poll() is None and time.monotonic() < deadline, proc.communicate()
            time.sleep(0.05)
        sent = time.monotonic()
        proc.send_signal(sig)
        out, err = proc.communicate(timeout=15)
        assert time.monotonic() - sent < 2.5, "it waited for the check"
        assert proc.returncode == code, (out + err).decode(errors='replace')[-2000:]
        assert b'Traceback' not in err and b'could not complete' not in out + err
        assert _reports(tmp_path) == []
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()


@pytest.mark.parametrize('args', [['ec2', 'audit'], ['audit']])
def test_the_same_check_without_a_signal_fails_alone(tmp_path, args):
    proc = _start(tmp_path, args, seconds=0)
    out, err = proc.communicate(timeout=60)
    text = (out + err).decode(errors='replace')
    assert proc.returncode == 1, text[-2000:]
    assert '1 check(s) could not complete' in text and 'Traceback' not in text
    assert len([name for name in _reports(tmp_path) if name.endswith('.json')]) == 1
