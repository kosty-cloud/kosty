"""Regression tests of lot 165 (audit 41, core: save_to rules the same on every Python,
non-UTF-8 save_to, network shares behind `~` and kosty.yaml on a share, the partial-file hint).

1. (L1) The save_to path-segment rule asked unicodedata two things (is this character a
   format control, is the character before a ZWJ a virama): Unicode 13 on Python 3.10, 15.1 on
   3.13, while its other tables are Unicode 17.0. A Kawi conjoiner or a Tagalog pamudpod + ZWJ
   was refused on 3.10 and accepted on 3.13, an Egyptian hieroglyph format control the other
   way round, the Unicode 16 viramas refused on both. Unicode 17.0 tables now.
2. (L2) Bytes that are not UTF-8 in --save-to (`$'out\\xff/'`, a lone surrogate in Python)
   crashed `kosty audit` with a UnicodeEncodeError traceback after the credentials ("Validating
   save location: ..."); a "\\udcff" escape in kosty.yaml did the same. Refused now as the other
   save_to rules (exit 2 --save-to, 1 kosty.yaml, before the credentials), and a UTF-8 console
   prints any path with such bytes as \\udcff instead of a traceback.
3. (L3) Network-share detection ran on the save_to as written: `save_to: "~/reports"` with HOME
   on a share was taken for a local path, resolve / mkdir / write untimed: a hung share hung
   kosty. `~` is expanded before the detection.
4. (L4) kosty.yaml / --config-file on a network share was read with plain blocking calls (no
   timeout; --profiles re-read it per profile): a hung share hung kosty before anything was
   printed. Read under the 10 s timeout now (a config error, exit 1), once under --profiles.
5. (L5) A single run's "JSON report not saved: operation timed out after 30s" lacked the
   partial-file hint of --profiles ("a report being written may be incomplete or lack its
   .sha256").
"""
import builtins
import io
import os
import pathlib
import subprocess
import sys
import threading
import time
import unicodedata
from unittest.mock import MagicMock, patch

import pytest

from kosty.core import config as config_module
from kosty.core.config import ConfigManager, config_save_to_problem, save_to_problem
from kosty.core.exceptions import ConfigValidationError
from kosty.core.multi_profile_runner import MultiProfileRunner
from kosty.core.storage import StorageManager
from tests.test_regress_lot140_core import cli  # noqa: F401 (fixture)
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot154_core import credentials_asked  # noqa: F401 (fixture)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HINT = '; a report being written may be incomplete or lack its .sha256'


@pytest.fixture
def timeouts(monkeypatch):
    """The timeouts asked of StorageManager._run_with_timeout, each cut to 0.3 s."""
    asked = []
    real = StorageManager.__dict__['_run_with_timeout'].__func__

    async def capped(func, timeout):
        asked.append(timeout)
        return await real(func, min(timeout, 0.3))
    monkeypatch.setattr(StorageManager, '_run_with_timeout', staticmethod(capped))
    return asked


@pytest.fixture
def released():
    """Set at teardown: every simulated hung call returns (8 s at most anyway)."""
    event = threading.Event()
    yield event
    event.set()


@pytest.fixture
def share(tmp_path, monkeypatch):
    """tmp_path/share (created), taken for a network share (as /Volumes/... or //server/... are)."""
    root = str(tmp_path / 'share')
    os.makedirs(root)
    real = StorageManager._is_network_path
    monkeypatch.setattr(StorageManager, '_is_network_path',
                        lambda self, path: str(path).startswith(root) or real(self, path))
    return root


def _hang(monkeypatch, released, owner, name, prefix):
    """owner.name(path, ...) blocks (a hung hard mount) for a path under *prefix*."""
    real = getattr(owner, name)

    def hung(path, *args, **kwargs):
        if isinstance(path, (str, os.PathLike)) and os.path.abspath(path).startswith(prefix):
            released.wait(8)
        return real(path, *args, **kwargs)
    monkeypatch.setattr(owner, name, hung)


# --------------------------------------------------------------------------
# 1. Unicode 17.0 tables, the same on every Python
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value', [
    'out/\U00011F12\U00011F42\u200d/',   # Kawi KA + KAWI CONJOINER (Unicode 15) + ZWJ
    'out/\u1703\u1715\u200d/',           # Tagalog KA + PAMUDPOD (virama since Unicode 14) + ZWJ
    'out/\U00011392\U000113CE\u200d/',   # Tulu-Tigalari KA + VIRAMA (Unicode 16) + ZWJ
    'out/\U00011392\U000113CF\u200c/',   # ... + LOOPED VIRAMA + ZWNJ
    'out/\U00011392\U000113D0\u200d/',   # ... + CONJOINER
    'out/\U00016101\U0001612F\u200d/',   # Gurung Khema KA + THOLHOMA (Unicode 16) + ZWJ
    's3://bkt/\U00011F12\U00011F42\u200d',
    'out/\u0915\u094d\u200d/',           # Devanagari KA + VIRAMA + ZWJ (accepted before too)
    'out/\u0d28\u0d4d\u200d/',           # Malayalam chillu
], ids=repr)
def test_zwj_after_a_newer_virama_accepted(value):
    """Bug: refused on Python 3.10 (Unicode 13) or on every Python (Unicode 16 viramas)."""
    assert save_to_problem(value) == ''


@pytest.mark.parametrize('value', [
    'out/\U00013000\U00013439/',         # hieroglyph + INSERT AT MIDDLE (Cf, Unicode 15)
    'out/\U00013000\U0001343D/',         # hieroglyph + END ENCLOSURE
    'out/x\U0001343F/',
    'out/\U0001343Fx/',
    's3://bkt/\U00013439r/',
], ids=repr)
def test_egyptian_format_control_around_a_segment_refused(value):
    """Bug: accepted on Python 3.10 (Unicode 13 has no U+13439..1343F)."""
    assert 'invisible characters around a path segment' in save_to_problem(value)


def test_egyptian_format_control_before_s3_is_a_mistyped_url():
    assert 'is not an S3 URL' in save_to_problem('\U00013439s3://bkt/')


@pytest.mark.parametrize('value', [
    'out/\u0915\u093f\u200d/',           # Devanagari KA + VOWEL SIGN I (not a virama) + ZWJ
    'out/\U00011F12\u200d/',             # Kawi KA + ZWJ
    'out/\U00011392\U000113C2\u200d/',   # Tulu-Tigalari KA + a vowel sign + ZWJ
    'out/x\u200c/',
    'out/\u094d\u200d/x',                # a virama at the start of a segment: still a mark before ZWJ
], ids=repr)
def test_other_zwj_still_refused(value):
    problem = save_to_problem(value)
    if value == 'out/\u094d\u200d/x':
        assert problem == ''             # the virama + ZWJ rule, unchanged (no letter needed)
    else:
        assert 'invisible characters around a path segment' in problem


@pytest.mark.parametrize('value', [
    'out/\u00e9t\u00e9/', 'out/\u2764\ufe0f/', 'r\u00e9ports/2026/', 'out/\u0600\u0662/',
    's3://bkt/\U0001F3F4\U000E0067\U000E0062\U000E0073\U000E0063\U000E0074\U000E007F/',
], ids=repr)
def test_visible_values_still_accepted(value):
    assert save_to_problem(value) == ''


@pytest.mark.parametrize('value', ['\u200bout/', 'out\u00a0/', 'out/\u2028', '\ufeffout/', 'out/\u180e/',
                                   'out/\u0085x/', 'out/\u3000/', 'out/\U000E0001/'], ids=repr)
def test_invisible_around_a_segment_still_refused(value):
    assert save_to_problem(value), value


def test_tables_agree_with_this_python_where_unicode_did_not_change():
    """The tables are the UCD 17.0 properties: on every code point this Python's unicodedata
    knows, the same answer (none of them changed category or class since; only the newer
    ones differ)."""
    cf = config_module._FORMAT
    spaces = config_module._SPACE_CONTROL
    viramas = config_module._VIRAMA
    for code in range(0x110000):
        if 0xD800 <= code <= 0xDFFF:
            continue
        char = chr(code)
        category = unicodedata.category(char)
        if category == 'Cn':
            continue   # unassigned in this Python's Unicode: newer characters
        assert config_module._within(char, cf) is (category == 'Cf'), hex(code)
        assert config_module._within(char, spaces) is (category in ('Zs', 'Zl', 'Zp', 'Cc')), hex(code)
        assert config_module._within(char, viramas) is (unicodedata.combining(char) == 9), hex(code)


def test_tables_hold_the_newer_characters():
    """Unicode 15..17 characters no Python 3.10 knows (and some no 3.13 knows)."""
    for code in (0x13439, 0x1343A, 0x1343F):
        assert config_module._within(chr(code), config_module._FORMAT)
    for code in (0x11F41, 0x11F42, 0x113CE, 0x113CF, 0x113D0, 0x1612F, 0x1715):
        assert config_module._within(chr(code), config_module._VIRAMA)
    assert not config_module._within('\u1714', config_module._FORMAT)


def test_save_to_rule_asks_no_unicodedata():
    """unicodedata is the running Python's Unicode version: the rule would differ by Python."""
    with open(config_module.__file__, encoding='utf-8') as source:
        code = [line.split('#')[0] for line in source]
    assert not [line for line in code if 'import unicodedata' in line or 'unicodedata.' in line]


# --------------------------------------------------------------------------
# 2. save_to with bytes that are not UTF-8 (lone surrogates)
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value', ['out\udcff/', 'out/r\udce9ports/', 's3://bkt/\udcff/', '\ud800',
                                   'out/x.json\udcff', 'S3://bkt/\udcff'], ids=repr)
def test_non_utf8_save_to_refused(value):
    problem = save_to_problem(value)
    assert 'not UTF-8' in problem, problem
    problem.encode('ascii')   # printable on any console
    assert config_save_to_problem(value).startswith("'save_to' ")


@pytest.mark.parametrize('args', [
    ['audit', '--save-to', 'out\udcff/'],
    ['audit', '--profiles', '--save-to', 'out\udcff/'],
    ['ec2', 'audit', '--save-to', 'out/r\udce9/', '--output', 'csv'],
], ids=lambda a: ' '.join(a).encode('ascii', 'backslashreplace').decode())
def test_non_utf8_save_to_option_exits_2_before_credentials(cli, credentials_asked, args):
    result = cli(args)
    assert result.exit_code == 2, result.output
    assert "Invalid value for '--save-to'" in result.output and 'not UTF-8' in result.output
    assert credentials_asked == []


@pytest.mark.parametrize('config, args', [
    ('default:\n  regions: [us-east-1]\n  save_to: "out\\udcff/"\n', ['audit']),
    ('default:\n  regions: [us-east-1]\n  save_to: "out\\udcff/"\n', ['audit', '--profiles']),
    ('profiles:\n  b:\n    save_to: "out\\udcff/"\n', ['--profile', 'b', 'audit']),
])
def test_non_utf8_save_to_in_kosty_yaml_exits_1_before_credentials(cli, credentials_asked, config, args):
    result = cli(args, config=config)
    assert result.exit_code == 1, result.output
    assert "'save_to' 'out\\udcff/' is not UTF-8" in result.output
    assert credentials_asked == []


def test_non_utf8_save_to_from_the_shell_no_traceback(kosty, tmp_path):
    """The real argv bytes (b'out\\xff/'): exit 2 and a message, not a traceback (exit 1)."""
    result = kosty(['audit', '--save-to', 'out\udcff/'], PYTHONIOENCODING='utf-8')
    assert result.returncode == 2, result.stdout + result.stderr
    assert 'not UTF-8' in result.stderr and 'Traceback' not in result.stderr
    assert not [name for name in os.listdir(tmp_path) if name.startswith('out')]


def test_non_utf8_kosty_yaml_save_to_no_traceback(kosty):
    result = kosty(['audit'], config='default:\n  save_to: "out\\udcff/"\n', PYTHONIOENCODING='utf-8')
    assert result.returncode == 1, result.stdout + result.stderr
    assert 'not UTF-8' in result.stderr and 'Traceback' not in result.stderr


def _stream(encoding, errors):
    return io.TextIOWrapper(io.BytesIO(), encoding=encoding, errors=errors)


def test_utf8_console_prints_a_lone_surrogate(monkeypatch):
    """A path with bytes that are not UTF-8 (a Linux directory, HOME, the current directory)
    printed by kosty: \\udcff on a strict UTF-8 console, not a UnicodeEncodeError."""
    from kosty.cli import _tolerate_narrow_encodings
    out, err = _stream('utf-8', 'strict'), _stream('UTF-8', 'strict')
    monkeypatch.setattr(sys, 'stdout', out)
    monkeypatch.setattr(sys, 'stderr', err)
    _tolerate_narrow_encodings()
    assert (out.errors, err.errors) == ('backslashreplace', 'backslashreplace')
    print('saved: out\udcff/r.json \u2705')
    out.flush()
    assert out.buffer.getvalue() == 'saved: out\\udcff/r.json \u2705\n'.encode('utf-8')


@pytest.mark.parametrize('encoding, errors, after', [
    ('cp1252', 'strict', 'replace'),               # unchanged: a narrow console replaces
    ('utf-8', 'surrogateescape', 'surrogateescape'),   # unchanged: the original bytes back
    ('utf-8', 'replace', 'replace'),
])
def test_other_consoles_unchanged(monkeypatch, encoding, errors, after):
    from kosty.cli import _tolerate_narrow_encodings
    stream = _stream(encoding, errors)
    monkeypatch.setattr(sys, 'stdout', stream)
    _tolerate_narrow_encodings()
    assert stream.errors == after


def test_kosty_main_prints_a_lone_surrogate(tmp_path):
    """The console entry point sets it up: a printed path with such bytes, no traceback."""
    script = tmp_path / 'printing.py'
    script.write_text(
        "import sys\nsys.path.insert(0, sys.argv[1])\nimport kosty.cli as c\n"
        "c.version.callback = lambda: print('report saved: out\\udcff/r.json')\n"
        "sys.argv = ['kosty', 'version']\nc.main()\n", encoding='utf-8')
    env = dict(os.environ, PYTHONIOENCODING='utf-8')
    result = subprocess.run([sys.executable, str(script), ROOT], capture_output=True, env=env, timeout=60)
    assert result.returncode == 0, result.stderr.decode('utf-8', 'replace')
    assert result.stdout == b'report saved: out\\udcff/r.json\n'


# --------------------------------------------------------------------------
# 3. `~` expanded before the network-share detection
# --------------------------------------------------------------------------

@pytest.fixture
def share_home(share, monkeypatch):
    """HOME on the share."""
    home = os.path.join(share, 'home')
    os.makedirs(home)
    monkeypatch.setenv('HOME', home)
    return home


def test_tilde_save_to_on_a_share_is_validated_under_the_timeout(timeouts, share_home):
    assert StorageManager()._on_network_share('~/reports')
    assert StorageManager()._on_network_share('~')
    from kosty.core.interrupts import run_async
    assert run_async(StorageManager().validate_save_location('~/reports', allow_outside_cwd=True))
    assert timeouts == [10, 10, 10, 10]   # resolve, mkdir, write and unlink of the probe
    assert os.path.isdir(os.path.join(share_home, 'reports'))


def test_tilde_save_to_on_a_share_is_written_under_the_timeout(timeouts, share_home):
    from kosty.core.interrupts import run_async
    saved = run_async(StorageManager().save_file('{}', 'r.json', '~/reports/', 'json', allow_outside_cwd=True))
    assert timeouts == [30, 10, 30]   # resolve, mkdir, the write
    assert saved == str(pathlib.Path(share_home, 'reports', 'r.json').resolve())


def test_tilde_save_to_on_a_hung_share_times_out(timeouts, released, share_home, monkeypatch, capsys):
    """Bug: resolve() of ~/reports ran untimed: kosty hung for ever."""
    _hang(monkeypatch, released, pathlib.Path, 'resolve', share_home)
    from kosty.core.interrupts import run_async
    start = time.monotonic()
    assert run_async(StorageManager().validate_save_location('~/reports', allow_outside_cwd=True)) is False
    assert time.monotonic() - start < 4
    assert "Network path '~/reports' is not accessible" in capsys.readouterr().err
    with pytest.raises(TimeoutError):
        run_async(StorageManager().save_file('{}', 'r.json', '~/reports/', 'json', allow_outside_cwd=True))


@pytest.mark.parametrize('error, advice', [
    (PermissionError(13, 'Permission denied'), 'Check network share permissions and credentials'),
    (OSError(5, 'Input/output error'), 'Ensure network share is mounted and accessible'),
])
def test_tilde_share_errors_give_the_share_advice(timeouts, share_home, monkeypatch, capsys, error, advice):
    def mkdir(self, *args, **kwargs):
        raise error
    monkeypatch.setattr(pathlib.Path, 'mkdir', mkdir)
    from kosty.core.interrupts import run_async
    assert run_async(StorageManager().validate_save_location('~/reports', allow_outside_cwd=True)) is False
    assert advice in capsys.readouterr().err


def test_tilde_run_blocking_on_a_share_is_timed(timeouts, share_home):
    assert StorageManager().run_blocking(lambda: 'done', '~/reports', 30) == 'done'
    assert timeouts == [30]


@pytest.mark.parametrize('value', ['~backup/reports', 'reports/~/x', '~'])
def test_local_tilde_paths_not_timed(timeouts, tmp_path, monkeypatch, value):
    """A local HOME, and `~backup/` (a folder name, not expanded): written as before."""
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.chdir(tmp_path)
    assert not StorageManager()._on_network_share(value)
    assert StorageManager().run_blocking(lambda: 'done', value, 30) == 'done'
    assert timeouts == []


def test_tilde_on_a_share_detected_for_unc_and_mounts(monkeypatch):
    for home, network in (('/Volumes/h', True), ('//server/h', True), ('/mnt/h', True), ('/home/u', False)):
        monkeypatch.setenv('HOME', home)
        assert StorageManager()._on_network_share('~/reports') is network, home
        assert StorageManager()._is_network_path('~/reports') is False   # the raw predicate is unchanged


def _audit_cli(tmp_path, monkeypatch, args, config, scan=None):
    """`kosty audit` in process: no credentials (a mock session), a scan returning *scan*."""
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    from kosty.core import engine_scanner
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(config, encoding='utf-8')
    reporter = scan or CostOptimizationReporter()

    class Scanner:
        def __init__(self, *args, **kwargs):
            self.errors, self.loader_errors = [], []

        async def run_comprehensive_scan(self):
            return reporter
    monkeypatch.setattr(engine_scanner, 'EngineScanner', Scanner)
    with patch('kosty.cli.session_or_exit', lambda *a, **k: MagicMock()):
        return CliRunner().invoke(kosty_cli, ['--config-file', 'kosty.yaml'] + args)


def test_cli_tilde_save_to_on_a_hung_share_exits_1(timeouts, released, share_home, tmp_path, monkeypatch):
    _hang(monkeypatch, released, pathlib.Path, 'resolve', share_home)
    start = time.monotonic()
    result = _audit_cli(tmp_path, monkeypatch, ['audit', '--output', 'json'],
                        'default:\n  save_to: "~/reports"\n  save_to_allow_outside: true\n')
    assert time.monotonic() - start < 6
    assert result.exit_code == 1, result.output
    assert 'Network path access timeout' in result.output and 'validation failed' in result.output


def test_cli_profiles_tilde_save_to_on_a_hung_share_exits_1(timeouts, released, share_home, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    _hang(monkeypatch, released, pathlib.Path, 'resolve', share_home)
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(
        'default:\n  save_to: "~/reports"\n  save_to_allow_outside: true\nprofiles:\n  a: {}\n', encoding='utf-8')
    start = time.monotonic()
    with patch.object(MultiProfileRunner, 'run_parallel', side_effect=AssertionError('scanned')):
        result = CliRunner().invoke(kosty_cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles',
                                                '--output', 'json'])
    assert time.monotonic() - start < 6
    assert result.exit_code == 1, result.output
    assert 'Network path access timeout' in result.output


# --------------------------------------------------------------------------
# 4. kosty.yaml / --config-file on a network share
# --------------------------------------------------------------------------

CONFIG = 'default:\n  regions: [eu-west-1]\nprofiles:\n  a:\n    regions: [us-east-1]\n'


def test_config_on_a_reachable_share_is_read_under_the_timeout(timeouts, share):
    path = os.path.join(share, 'k.yaml')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(CONFIG)
    manager = ConfigManager(config_file=path, profile='a')
    assert manager.config['regions'] == ['us-east-1']
    assert timeouts == [10, 10]   # exists, read
    assert manager.loaded == (path, CONFIG)


@pytest.mark.parametrize('hung', ['open', 'exists'])
def test_config_on_a_hung_share_is_a_config_error(timeouts, released, share, monkeypatch, hung):
    """Bug: open() / os.path.exists() of a kosty.yaml on a hung share blocked for ever."""
    path = os.path.join(share, 'k.yaml')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(CONFIG)
    if hung == 'open':
        _hang(monkeypatch, released, builtins, 'open', share)
    else:
        _hang(monkeypatch, released, os.path, 'exists', share)
    start = time.monotonic()
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=path)
    assert time.monotonic() - start < 4
    assert str(caught.value) == (f"Config file {path}: not read, the network share does not answer "
                                 "(operation timed out after 0.3s)")


@pytest.mark.parametrize('where', ['cwd', 'home'])
def test_found_config_on_a_hung_share_is_a_config_error(timeouts, released, share, monkeypatch, tmp_path, where):
    """./kosty.yaml with the current directory on a share, ~/.kosty/config.yaml with HOME there."""
    if where == 'cwd':
        monkeypatch.chdir(share)
        (pathlib.Path(share) / 'kosty.yaml').write_text(CONFIG, encoding='utf-8')
    else:
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv('HOME', share)
        (pathlib.Path(share) / '.kosty').mkdir()
        (pathlib.Path(share) / '.kosty' / 'config.yaml').write_text(CONFIG, encoding='utf-8')
    manager = ConfigManager(profile='a')
    assert manager.config['regions'] == ['us-east-1'] and timeouts == [10, 10]   # exists, read
    _hang(monkeypatch, released, builtins, 'open', share)
    with pytest.raises(ConfigValidationError, match='the network share does not answer'):
        ConfigManager()


def test_unreadable_config_on_a_share_keeps_its_message(timeouts, share, monkeypatch):
    """An error that is no timeout crosses the timed read unchanged."""
    path = os.path.join(share, 'k.yaml')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(CONFIG)
    real = builtins.open

    def refused(file, *args, **kwargs):
        if str(file) == path:
            raise PermissionError(13, 'Permission denied', path)
        return real(file, *args, **kwargs)
    monkeypatch.setattr(builtins, 'open', refused)
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=path)
    assert str(caught.value) == f"Failed to load config file {path}: [Errno 13] Permission denied: '{path}'"
    assert timeouts == [10, 10]


def test_local_config_not_timed(timeouts, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(CONFIG, encoding='utf-8')
    assert ConfigManager(profile='a').config['regions'] == ['us-east-1']
    assert ConfigManager(config_file=str(tmp_path / 'kosty.yaml')).config['regions'] == ['eu-west-1']
    assert timeouts == []


def test_config_errors_unchanged(tmp_path, monkeypatch):
    """The YAML error names the file as before; a missing file, a bad encoding: same messages."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'bad.yaml').write_text('default:\n  regions: [us-east-1\n', encoding='utf-8')
    with pytest.raises(ConfigValidationError, match=r'(?s)Invalid YAML syntax in bad.yaml: .*in "bad.yaml", line'):
        ConfigManager(config_file='bad.yaml')
    (tmp_path / 'latin.yaml').write_bytes(b'default:\n  tag: caf\xe9\n')
    with pytest.raises(ConfigValidationError, match="Failed to load config file latin.yaml: 'utf-8' codec"):
        ConfigManager(config_file='latin.yaml')
    from kosty.core.exceptions import ConfigNotFoundError
    with pytest.raises(ConfigNotFoundError, match='Config file not found: none.yaml'):
        ConfigManager(config_file='none.yaml')
    (tmp_path / 'dup.yaml').write_text('default:\n  regions: [us-east-1]\n  regions: [eu-west-1]\n', encoding='utf-8')
    assert ConfigManager(config_file='dup.yaml').config['regions'] == ['eu-west-1']


def test_cli_config_file_on_a_hung_share_exits_1(timeouts, released, share, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    path = os.path.join(share, 'k.yaml')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(CONFIG)
    _hang(monkeypatch, released, builtins, 'open', share)
    for args in (['audit'], ['audit', '--profiles'], ['ec2', 'audit']):
        start = time.monotonic()
        result = CliRunner().invoke(kosty_cli, ['--config-file', path] + args)
        assert time.monotonic() - start < 4
        assert result.exit_code == 1, result.output
        assert 'the network share does not answer (operation timed out after 0.3s)' in result.output


def test_profiles_read_the_config_once(share, tmp_path, monkeypatch):
    """--profiles built a ConfigManager per profile (MFA check, session, scan), each reading
    the file again: in the main thread, without a timeout."""
    path = os.path.join(share, 'k.yaml')
    with open(path, 'w', encoding='utf-8') as handle:
        handle.write(CONFIG)
    opened, looked = [], []
    real, real_exists = builtins.open, os.path.exists
    monkeypatch.setattr(builtins, 'open', lambda file, *a, **k: (opened.append(str(file)) if str(file) == path
                                                                 else None) or real(file, *a, **k))
    monkeypatch.setattr(os.path, 'exists', lambda name: (looked.append(name) if str(name) == path
                                                         else None) or real_exists(name))
    runner = MultiProfileRunner(config_file=path)
    assert opened == [path] and looked == [path]
    built = []
    real_init = ConfigManager.__init__

    def init(self, *args, **kwargs):
        real_init(self, *args, **kwargs)
        built.append(self)
    monkeypatch.setattr(ConfigManager, '__init__', init)
    assert runner._may_ask_mfa('a', {}) is False
    assert runner._prepare_session('a', {}) is None
    result = runner._run_profile_audit('a', {}, prepared=RuntimeError('stop here'))
    assert result['status'] == 'error' and result['error'] == 'stop here'
    assert opened == [path] and looked == [path]   # once
    assert len(built) == 3 and all(m.profile == 'a' and m.config['regions'] == ['us-east-1'] for m in built)
    assert all(m.loaded == (path, CONFIG) for m in built)


def test_profiles_without_a_config_file_unchanged(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    runner = MultiProfileRunner()
    assert runner.base_config.loaded is None and runner.profiles == ['default']
    assert runner._may_ask_mfa('default', {}) is False


# --------------------------------------------------------------------------
# 5. Single run: the partial-file hint on a timeout
# --------------------------------------------------------------------------

def _reporter():
    from kosty.core.reporter import CostOptimizationReporter
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'audit', [{'Issue': 'x', 'severity': 'low', 'type': 'cost'}], '123456789012')
    return reporter


@pytest.mark.parametrize('output', ['json', 'all'])
def test_audit_hung_share_write_says_the_report_may_be_partial(timeouts, released, share, tmp_path, monkeypatch,
                                                               output):
    from kosty.core import reporter as reporter_module
    real = reporter_module._write_with_hash

    def write(content, filename, **kwargs):
        if str(filename).startswith(share):
            released.wait(8)
        return real(content, filename, **kwargs)
    monkeypatch.setattr(reporter_module, '_write_with_hash', write)
    result = _audit_cli(tmp_path, monkeypatch, ['audit', '--output', output, '--save-to', share + '/r/',
                                                '--allow-outside-cwd'], 'default: {}\n', scan=_reporter())
    assert result.exit_code == 1, result.output
    assert f'JSON report not saved: operation timed out after 0.3s{HINT}' in result.output
    if output == 'all':
        assert f'CSV report not saved: operation timed out after 0.3s{HINT}' in result.output


def test_audit_other_write_error_unchanged(tmp_path, monkeypatch):
    from kosty.core import reporter as reporter_module

    def full(content, filename, **kwargs):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(reporter_module, '_write_with_hash', full)
    result = _audit_cli(tmp_path, monkeypatch, ['audit', '--output', 'all', '--save-to', 'r/'], 'default: {}\n',
                        scan=_reporter())
    assert result.exit_code == 1, result.output
    assert 'JSON report not saved: [Errno 28] No space left on device\n' in result.output
    assert 'CSV report not saved: [Errno 28] No space left on device\n' in result.output
    assert 'may be incomplete' not in result.output


@pytest.mark.parametrize('error, hint', [
    (TimeoutError('operation timed out after 30s'), True),
    (OSError(28, 'No space left on device'), False),
    (PermissionError(13, 'Permission denied'), False),
])
def test_service_and_ai_reports_say_it_too(capsys, monkeypatch, error, hint):
    from kosty.cli import utils

    def failing(*args, **kwargs):
        raise error
    monkeypatch.setattr(utils, '_persist_report', failing)
    assert utils._output_findings([], 'ec2', 'all', save_to='r/') is False
    err = capsys.readouterr().err
    for kind in ('JSON', 'CSV'):
        assert f'❌ {kind} report not saved: {error}' + (HINT if hint else '\n') in err
    assert utils.not_saved_line('JSON', error) == f'\n❌ JSON report not saved: {error}' + (HINT if hint else '')


def test_ai_report_uses_the_same_line():
    with open(os.path.join(ROOT, 'kosty', 'cli', 'ai_commands.py'), encoding='utf-8') as source:
        code = source.read()
    # JSON, CSV, (lot 194) JUnit and (lot 196) SARIF all report save failures through not_saved_line().
    assert 'report not saved: {e}' not in code and code.count("not_saved_line(") == 4


# --------------------------------------------------------------------------
# docs
# --------------------------------------------------------------------------

def test_docs_say_the_new_rules():
    with open(os.path.join(ROOT, 'docs', 'RELEASE_NOTES.md'), encoding='utf-8') as handle:
        notes = handle.read().split('## Version 3.13.0')[0]
    for words in ('Kawi conjoiner', 'U+13439', 'not UTF-8', '"~/reports"', 'kosty.yaml on a network share',
                  'may be incomplete or lack its .sha256'):
        assert words in notes, words


@pytest.mark.skipif(sys.platform == 'win32', reason='a removed current directory')
def test_removed_current_directory_still_finds_no_config(tmp_path, monkeypatch):
    """os.path.abspath raises in a removed current directory: no config found, as before."""
    gone = tmp_path / 'gone'
    gone.mkdir()
    monkeypatch.chdir(gone)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    gone.rmdir()
    manager = ConfigManager()
    assert manager.loaded is None and manager.raw_config == {'default': {}}
