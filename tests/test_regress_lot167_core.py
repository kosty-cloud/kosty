"""Regression tests of lot 167 (audit 42, core: kosty.yaml touched again after its timed
read, a profile name that is not UTF-8, an unreadable ~/.kosty).

1. (L1) get_aws_session() looked the config file up again only to print its "Config:" line:
   a share that stopped answering after the timed read gave a ConfigValidationError
   traceback (default chain, aws_profile, role_arn after the AssumeRole), and `--profiles`
   "[default] ✗ Failed: Config file ...". The path read (`loaded`) is printed now.
2. (L2) The de-duplication key of the "unknown key(s)" / "mfa_serial ... ignored" warnings
   called os.path.realpath / os.path.getmtime on the config path, untimed, each time a
   ConfigManager was built (per profile under --profiles, in the main thread): a hung share
   hung kosty. The key is the absolute path and the text read now.
3. (L3) A profile name that is not UTF-8 text (YAML "\\udcff", a lone surrogate) crashed
   `audit --profiles --output json|csv|all` after the whole scan (UnicodeEncodeError in the
   report file name), no report written. Refused at the config load now (exit 1, before the
   credentials), and the file name is built without a crash anyway.
4. (L4) ~/.kosty not searchable: Path.exists() raised PermissionError (a traceback, Python
   3.10-3.13) where the ./kosty.yaml lookups (os.path.exists) took the file for absent. ~/.kosty
   and --config-file that cannot be looked for are a config error (exit 1), not a scan with the
   default credentials (review); a current directory kosty cannot search still holds no
   kosty.yaml, as in 3.13.0, with a warning (review 2).
"""
import builtins
import os
import time
from unittest.mock import MagicMock, patch

import pytest

from kosty.core import config as config_module
from kosty.core.config import ConfigManager
from kosty.core.exceptions import AuthenticationError, ConfigValidationError
from kosty.core.multi_profile_runner import MultiProfileRunner
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot140_core import cli  # noqa: F401 (fixture)
from tests.test_regress_lot154_core import credentials_asked  # noqa: F401 (fixture)
from tests.test_regress_lot165_core import _hang, released, share, timeouts  # noqa: F401 (fixtures)

CONFIG = 'default:\n  regions: [eu-west-1]\nprofiles:\n  a:\n    regions: [us-east-1]\n'


# --------------------------------------------------------------------------
# 1. get_aws_session: the "Config:" line without another lookup
# --------------------------------------------------------------------------

def _on_share(share, text=CONFIG):
    path = os.path.join(share, 'k.yaml')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(text)
    return path


def _hang_share(monkeypatch, released, share):
    for owner, name in ((builtins, 'open'), (os.path, 'exists'), (os, 'stat'), (os, 'lstat')):
        _hang(monkeypatch, released, owner, name, share)


@pytest.fixture
def sessions(monkeypatch):
    """boto3.Session and the AssumeRole of get_aws_session, offline; set .fail to make them raise."""
    state = MagicMock(fail=None)

    def session(*args, **kwargs):
        if state.fail:
            raise state.fail
        return MagicMock()
    monkeypatch.setattr(config_module.boto3, 'Session', session)
    monkeypatch.setattr(config_module, 'session_refuses_html_pages', lambda s: s)
    monkeypatch.setattr('kosty.providers.aws.assume.assumed_session', lambda *a, **k: MagicMock())
    return state


@pytest.mark.parametrize('block, auth', [
    ('', 'default credential chain'),
    ('    aws_profile: ops\n', "AWS profile 'ops'"),
    ('    role_arn: arn:aws:iam::123456789012:role/audit\n', 'AssumeRole'),
])
def test_session_does_not_look_the_config_up_again(timeouts, released, share, monkeypatch, capsys, sessions,
                                                   block, auth):
    """Bug (audit 42): a share that stopped answering after the read: traceback (role_arn: 21 s)."""
    path = _on_share(share, CONFIG + block)
    manager = ConfigManager(config_file=path, profile='a')
    assert timeouts == [10, 10]   # exists, read
    _hang_share(monkeypatch, released, share)
    start = time.monotonic()
    assert manager.get_aws_session('us-east-1') is not None
    assert time.monotonic() - start < 2 and timeouts == [10, 10]
    err = capsys.readouterr().err
    assert f'Auth: {auth}' in err and f'   Config: {path} | Profile: a' in err


@pytest.mark.parametrize('block, header', [
    ('', None),
    ('    aws_profile: ops\n', 'Error: Failed to use AWS profile'),
    ('    role_arn: arn:aws:iam::123456789012:role/audit\n', 'Error: Failed to assume role'),
])
def test_session_error_block_names_the_file_read(timeouts, released, share, monkeypatch, capsys, sessions,
                                                block, header):
    path = _on_share(share, CONFIG + block)
    manager = ConfigManager(config_file=path, profile='a')
    _hang_share(monkeypatch, released, share)
    sessions.fail = ValueError('no such profile')
    start = time.monotonic()
    with pytest.raises(AuthenticationError):
        manager.get_aws_session('us-east-1')
    assert time.monotonic() - start < 2 and timeouts == [10, 10]
    if header:
        assert f'{header}\n  Profile: a\n  Config: {path}\n' in capsys.readouterr().err


@pytest.mark.parametrize('where', ['cwd', 'none'])
def test_session_config_line_found_or_none(tmp_path, monkeypatch, capsys, sessions, where):
    """./kosty.yaml found: named as found ('kosty.yaml'); no config file: said so, as before."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    if where == 'cwd':
        (tmp_path / 'kosty.yaml').write_text(CONFIG, encoding='utf-8')
    manager = ConfigManager()
    looked = []
    monkeypatch.setattr(os.path, 'exists', lambda name: looked.append(name))
    manager.get_aws_session('us-east-1')
    label = 'kosty.yaml' if where == 'cwd' else 'no config file'
    assert f'   Config: {label} | Profile: default' in capsys.readouterr().err and looked == []
    sessions.fail = ValueError('x')
    manager.config['aws_profile'] = 'ops'
    with pytest.raises(AuthenticationError):
        manager.get_aws_session('us-east-1')
    label = 'kosty.yaml' if where == 'cwd' else 'No config file'
    assert f'  Config: {label}\n' in capsys.readouterr().err and looked == []


def test_profiles_session_on_a_share_that_stops_answering(timeouts, released, share, monkeypatch, sessions):
    """--profiles: "[default] ✗ Failed: Config file ... does not answer" after the read (here
    the main thread's session of a profile asking an MFA code)."""
    path = _on_share(share, CONFIG + '    role_arn: arn:aws:iam::123456789012:role/audit\n'
                     '    mfa_serial: arn:aws:iam::123456789012:mfa/me\n')
    runner = MultiProfileRunner(config_file=path)
    _hang_share(monkeypatch, released, share)
    monkeypatch.setattr(builtins, 'input', lambda: '123456')
    start = time.monotonic()
    session = runner._prepare_session('a', {})
    assert session is not None and not isinstance(session, BaseException), session
    assert time.monotonic() - start < 2 and timeouts == [10, 10]


# --------------------------------------------------------------------------
# 2. The warnings' de-duplication key: no file system call
# --------------------------------------------------------------------------

WARNED = ('default:\n  max_worker: 3\n  mfa_serial: arn:aws:iam::123456789012:mfa/me\n'
          'profiles:\n  a:\n    regions: [us-east-1]\n')


def test_warnings_touch_no_file_after_the_read(timeouts, released, share, monkeypatch, capsys):
    """Bug (audit 42): realpath / getmtime of a kosty.yaml on a hung share, untimed, per ConfigManager."""
    path = _on_share(share, WARNED)
    manager = ConfigManager(config_file=path)
    err = capsys.readouterr().err
    assert "unknown key(s) ignored: 'max_worker' in default" in err and 'mfa_serial in default is ignored' in err
    _hang_share(monkeypatch, released, share)
    start = time.monotonic()
    for profile in ('a', 'default'):
        ConfigManager(config_file=path, profile=profile, loaded=manager.loaded)
    assert time.monotonic() - start < 2 and timeouts == [10, 10]
    assert capsys.readouterr().err == ''   # said once


@pytest.mark.parametrize('call', ['realpath', 'getmtime', 'stat', 'lstat'])
def test_warnings_key_calls_nothing_on_the_path(tmp_path, monkeypatch, capsys, call):
    (tmp_path / 'k.yaml').write_text(WARNED, encoding='utf-8')
    path = str(tmp_path / 'k.yaml')
    loaded = ConfigManager(config_file=path).loaded
    config_module._WARNED.clear()
    owner = os.path if call in ('realpath', 'getmtime') else os
    real = getattr(owner, call)

    def refused(name, *args, **kwargs):
        if str(name).startswith(str(tmp_path)):
            raise AssertionError(f'{call}({name})')
        return real(name, *args, **kwargs)
    monkeypatch.setattr(owner, call, refused)
    capsys.readouterr()
    ConfigManager(config_file=path, loaded=loaded)
    err = capsys.readouterr().err
    assert 'unknown key(s) ignored' in err and 'is ignored without role_arn' in err


def test_warnings_still_once_per_file_and_text(tmp_path, monkeypatch, capsys):
    """Once per file read (absolute path) and per text: an edited file is warned about again,
    two kosty.yaml of two directories each once (lot 38)."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(WARNED, encoding='utf-8')
    ConfigManager()
    ConfigManager()
    ConfigManager(config_file=str(tmp_path / 'kosty.yaml'))   # the same file, another spelling
    err = capsys.readouterr().err
    assert err.count('unknown key') == 2 and err.count('ignored without role_arn') == 2   # two spellings
    (tmp_path / 'kosty.yaml').write_text(WARNED + '# edited\n', encoding='utf-8')
    ConfigManager()
    ConfigManager()
    err = capsys.readouterr().err
    assert err.count('unknown key') == 1 and err.count('ignored without role_arn') == 1
    (tmp_path / 'b').mkdir()
    (tmp_path / 'b' / 'kosty.yaml').write_text(WARNED + '# edited\n', encoding='utf-8')
    monkeypatch.chdir(tmp_path / 'b')
    ConfigManager()
    err = capsys.readouterr().err
    assert err.count('unknown key') == 1 and err.count('ignored without role_arn') == 1


def test_warning_key_with_the_working_directory_gone(tmp_path, monkeypatch, capsys):
    """A relative path whose directory was removed: warned, no crash (no absolute path)."""
    (tmp_path / 'w').mkdir()
    monkeypatch.chdir(tmp_path / 'w')
    (tmp_path / 'w' / 'kosty.yaml').write_text(WARNED, encoding='utf-8')
    loaded = ConfigManager().loaded
    config_module._WARNED.clear()
    capsys.readouterr()
    monkeypatch.setattr(os, 'getcwd', MagicMock(side_effect=FileNotFoundError(2, 'gone')))
    ConfigManager(loaded=loaded)
    ConfigManager(loaded=loaded)
    assert capsys.readouterr().err.count('unknown key') == 1


# --------------------------------------------------------------------------
# 3. A profile name that is not UTF-8 text
# --------------------------------------------------------------------------

@pytest.mark.parametrize('name', ['"\\udcff"', '"prod\\udce9"', '"\\ud800"', '"\\udfff"'])
def test_non_utf8_profile_name_refused_at_load(tmp_path, name):
    (tmp_path / 'k.yaml').write_text(f'profiles:\n  ok: {{}}\n  {name}:\n    regions: [us-east-1]\n',
                                     encoding='utf-8')
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=str(tmp_path / 'k.yaml'))
    message = str(caught.value)
    assert message.startswith(f"{tmp_path / 'k.yaml'}: profile name ") and 'is not UTF-8 text' in message
    message.encode('ascii')   # printable on any console


@pytest.mark.parametrize('name, escape', [('"\\ud83d\\ude00"', '\\U0001F600'),
                                          ('"a\\udbff\\udfffb"', '\\U0010FFFF'),
                                          ('"\\ud800\\udc00"', '\\U00010000')])
def test_escaped_surrogate_pair_refused_with_the_character_to_write(tmp_path, name, escape):
    """Review: JSON's "\\ud83d\\ude00" for U+1F600 is two lone surrogates in YAML: still refused,
    the message says to write the character itself."""
    (tmp_path / 'k.yaml').write_text(f'profiles:\n  {name}: {{}}\n', encoding='utf-8')
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=str(tmp_path / 'k.yaml'))
    message = str(caught.value)
    assert 'YAML does not join the escape pair' in message
    assert message.endswith(f'write the character itself, or {escape}'), message
    message.encode('ascii')
    # the character itself (or its \U escape) is a name like any other
    (tmp_path / 'k.yaml').write_text(f'profiles:\n  "{escape}": {{}}\n', encoding='utf-8')
    assert ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile=escape.encode().decode('unicode_escape'))


def test_non_utf8_profile_name_from_the_command_line_refused(tmp_path):
    (tmp_path / 'k.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    with pytest.raises(ConfigValidationError, match='is not UTF-8 text'):
        ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile='a\udcff')
    with pytest.raises(ConfigValidationError, match='is not UTF-8 text'):
        ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile='\ud800', multi_profile=True)


def test_utf8_profile_names_still_accepted(tmp_path):
    (tmp_path / 'k.yaml').write_text('profiles:\n  "prod-é":\n    regions: [us-east-1]\n  "東京": {}\n'
                                     '  123456789012: {}\n', encoding='utf-8')
    manager = ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile='prod-é')
    assert manager.config['regions'] == ['us-east-1']
    assert sorted(manager.get_all_profiles()) == sorted(['default', 'prod-é', '東京', '123456789012'])


@pytest.mark.parametrize('args', [
    ['audit', '--profiles', '--output', 'json'],
    ['audit', '--profiles', '--output', 'all'],
    ['audit'],
    ['--profile', 'ok', 'ec2', 'audit'],
])
def test_non_utf8_profile_name_exits_1_before_credentials(cli, credentials_asked, args):
    result = cli(args, config='profiles:\n  ok: {}\n  "\\udcff":\n    regions: [us-east-1]\n')
    assert result.exit_code == 1, result.output
    assert "profile name '\\udcff' is not UTF-8 text" in result.output
    assert credentials_asked == []


def test_non_utf8_profile_name_no_traceback(kosty):
    """Bug (audit 42): `audit --profiles --output json` scanned, then UnicodeEncodeError, no report."""
    result = kosty(['audit', '--profiles', '--output', 'json'],
                   config='profiles:\n  "\\udcff":\n    regions: [us-east-1]\n', PYTHONIOENCODING='utf-8')
    assert result.returncode == 1, result.stdout + result.stderr
    assert 'is not UTF-8 text' in result.stderr and 'Traceback' not in result.stderr


@pytest.mark.parametrize('profile', ['\udcff', 'p\ud800', 'a\udce9b'])
def test_safe_filename_never_raises(profile):
    """The file name of any str: no UnicodeEncodeError (kosty refuses such names first)."""
    safe = MultiProfileRunner._safe_filename(profile, [profile, 'other'])
    safe.encode('ascii')
    # each its own file: the surrogates hash, they are not dropped or replaced
    lone = next(char for char in profile if '\ud800' <= char <= '\udfff')
    others = [profile.replace(lone, chr(ord(lone) ^ 1)), profile.replace(lone, '?'), profile.replace(lone, '')]
    assert all(safe != MultiProfileRunner._safe_filename(other, [other]) for other in others)


def test_safe_filename_unchanged_for_utf8_names():
    assert MultiProfileRunner._safe_filename('prod', ['prod']) == 'prod'
    assert MultiProfileRunner._safe_filename('prod é', ['prod é']) == 'prod_é_' + \
        __import__('hashlib').sha256('prod é'.encode('utf-8')).hexdigest()[:8]


# --------------------------------------------------------------------------
# 4. A config file that cannot be looked for
# --------------------------------------------------------------------------

posix_user = pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0,
                                reason='permissions: POSIX, not root')


@pytest.fixture
def locked(tmp_path):
    """Directories chmod'ed during a test, restored at teardown."""
    dirs = []
    yield dirs
    for path in dirs:
        os.chmod(path, 0o755)


@posix_user
def test_unsearchable_home_kosty_is_a_config_error(tmp_path, monkeypatch, locked):
    """Bug (pre-3.13.0): PermissionError traceback (Path.exists, Python 3.10-3.13). Review: taking
    it for absent scanned with the default credentials, without its role_arn / regions."""
    home, work = tmp_path / 'home', tmp_path / 'work'
    (home / '.kosty').mkdir(parents=True)
    work.mkdir()
    (home / '.kosty' / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.chdir(work)
    assert ConfigManager(profile='a').config['regions'] == ['us-east-1']
    os.chmod(home / '.kosty', 0)
    locked.append(home / '.kosty')
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager()
    assert str(caught.value) == (
        f"Config file {home / '.kosty' / 'config.yaml'}: cannot tell whether it exists "
        f"({home / '.kosty'} cannot be searched: permission denied); fix the permissions, "
        "or give --config-file")


@posix_user
def test_unsearchable_config_file_directory_is_a_config_error(tmp_path, monkeypatch, locked):
    """--config-file in a directory kosty cannot search: said so (it was "Config file not found")."""
    work = tmp_path / 'work'
    (work / 'sub').mkdir(parents=True)
    (work / 'kosty.yaml').write_text(CONFIG, encoding='utf-8')
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.chdir(work / 'sub')
    os.chmod(work, 0o200)
    locked.append(work)
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file='../kosty.yaml')
    assert str(caught.value) == ("Config file ../kosty.yaml: cannot tell whether it exists "
                                 "(.. cannot be searched: permission denied)")


@posix_user
def test_unsearchable_cwd_is_absent_with_a_warning(tmp_path, monkeypatch, capsys, locked):
    """As in 3.13.0, a current directory kosty cannot search holds no kosty.yaml (cron, `sudo -u`
    from another user's directory still run), now said once on stderr; ~/.kosty is still read."""
    home, work = tmp_path / 'home', tmp_path / 'work'
    home.mkdir()
    work.mkdir()
    (work / 'kosty.yaml').write_text(CONFIG, encoding='utf-8')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.chdir(work)
    os.chmod(work, 0o200)
    locked.append(work)
    assert ConfigManager().loaded is None
    assert ConfigManager().loaded is None
    err = capsys.readouterr().err
    assert err == ("⚠️  kosty.yaml: cannot search the current directory (permission denied): "
                   "no config file read from it\n")
    (home / '.kosty').mkdir()
    (home / '.kosty' / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    assert ConfigManager(profile='a').config['regions'] == ['us-east-1']


@posix_user
def test_unsearchable_cwd_cli_runs_with_the_warning(tmp_path, monkeypatch, locked, credentials_asked):
    """`kosty audit` from such a directory goes on to the credentials (exit 3 here), not exit 1."""
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    work = tmp_path / 'work'
    work.mkdir()
    monkeypatch.setenv('HOME', str(tmp_path))
    monkeypatch.chdir(work)
    os.chmod(work, 0o200)
    locked.append(work)
    result = CliRunner().invoke(kosty_cli, ['audit', '--regions', 'us-east-1'])
    assert result.exit_code == 3 and credentials_asked == ['default'], result.output
    assert 'cannot search the current directory (permission denied)' in result.output


def test_absent_config_files_still_absent(tmp_path, monkeypatch):
    """No ~/.kosty, ~/.kosty a file (NotADirectoryError), a dangling link: no config, as before."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    assert ConfigManager().loaded is None
    (tmp_path / 'home').mkdir()
    (tmp_path / 'home' / '.kosty').write_text('not a directory', encoding='utf-8')
    assert ConfigManager().loaded is None
    (tmp_path / 'home' / '.kosty').unlink()
    (tmp_path / 'home' / '.kosty').mkdir()
    (tmp_path / 'home' / '.kosty' / 'config.yaml').symlink_to(tmp_path / 'none.yaml')
    (tmp_path / 'kosty.yml').symlink_to(tmp_path / 'none.yaml')
    assert ConfigManager().loaded is None
    from kosty.core.exceptions import ConfigNotFoundError
    with pytest.raises(ConfigNotFoundError, match='Config file not found: x\\.yaml'):
        ConfigManager(config_file='x.yaml')
    with pytest.raises(ConfigNotFoundError, match='Config file not found'):
        ConfigManager(config_file='k\0.yaml')   # os.stat: ValueError, as os.path.exists: absent


@posix_user
def test_unreadable_home_config_still_a_config_error(tmp_path, monkeypatch, locked):
    """~/.kosty searchable, config.yaml unreadable: a config error (exit 1), as ./kosty.yaml."""
    home = tmp_path / 'home'
    (home / '.kosty').mkdir(parents=True)
    (home / '.kosty' / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    os.chmod(home / '.kosty' / 'config.yaml', 0)
    locked.append(home / '.kosty' / 'config.yaml')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigValidationError, match='Failed to load config file .*Permission denied'):
        ConfigManager()


@posix_user
def test_unsearchable_home_kosty_cli_exits_1(tmp_path, kosty, locked):
    """`kosty audit` with ~/.kosty locked: exit 1 and the message, no traceback, no scan."""
    (tmp_path / '.kosty').mkdir()
    (tmp_path / '.kosty' / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    os.chmod(tmp_path / '.kosty', 0)
    locked.append(tmp_path / '.kosty')
    result = kosty(['ec2', 'audit'])
    assert result.returncode == 1, result.stdout + result.stderr
    assert 'Traceback' not in result.stderr and 'cannot be searched: permission denied' in result.stderr
    assert 'Auth:' not in result.stderr


def test_home_lookup_on_a_share_still_timed(timeouts, share, monkeypatch, tmp_path):
    """~/.kosty/config.yaml with HOME on a share: the lookup stays under the timeout (lot 165)."""
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', share)
    os.makedirs(os.path.join(share, '.kosty'))
    with open(os.path.join(share, '.kosty', 'config.yaml'), 'w', encoding='utf-8') as handle:
        handle.write(CONFIG)
    assert ConfigManager(profile='a').config['regions'] == ['us-east-1'] and timeouts == [10, 10]
