"""Regression tests of lot 186 (audit 49, core).

1. kosty.yaml with nested YAML aliases (a "billion laughs": nine lists of nine aliases of the
   list before) made kosty print every expanded value in its validation errors: 304 bytes gave
   4.3 MB of errors, nine levels under exclude.arns 8.3 GB of memory and 3.16 GB of stderr.
   Aliases that expand beyond a bound (or contain themselves) are refused while the file is
   read, a value that should be a text is named by its type ("expected a string, got a list of
   9 items"), every value shown is cut at 200 characters and each kind of error is listed 20
   times at most ("… and N more").
2. (docs) "exit 5 in a few seconds" when STS is unavailable at startup: not for an STS that
   accepts the connection and never answers (read_timeout x attempts). Checked in
   test_regress_lot137_docs and below.
3. A plugin directory kosty cannot list (chmod 000) was skipped by os.walk without a word: its
   files were said "Missing plugin ... (deleted, or in a symlinked directory)", or nothing at
   all without a manifest. It is "Unreadable plugin directory: <dir> (Permission denied)".
4. A malformed HTTP(S)_PROXY (`http://[bad`) passed the startup STS check (an HTTPClientError
   is no credentials problem) and every check then failed with "Invalid IPv6 URL", exit 1 and
   no hint. It is a configuration error naming the variable, before any AWS call (exit 1).

The tests that could use much memory on a regression (nine levels of aliases) run kosty in a
subprocess killed beyond 400 MB of memory, 5 MB of output or 60 s.
"""
import os
import subprocess
import sys
import time
from unittest.mock import patch

import pytest

from kosty.core.exceptions import ConfigValidationError
from tests.test_regress_lot132_core import GUARD, fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot177_core import _aws_profile, _cli, _manager
from tests.test_regress_lot183_core import _CHECK, _forget_test_packages, _kosty_tree, _plugins  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
posix = pytest.mark.skipif(os.name != 'posix', reason='POSIX (ps, subprocess guard)')


def _config(tmp_path, text, profile='default'):
    from kosty.core.config import ConfigManager
    path = tmp_path / 'kosty.yaml'
    path.write_text(text, encoding='utf-8')
    return ConfigManager(config_file=str(path), profile=profile)


def _config_error(tmp_path, text, profile='default') -> str:
    with pytest.raises(ConfigValidationError) as caught:
        _config(tmp_path, text, profile)
    return str(caught.value)


def _laughs(levels, under='exclude:\n  arns:\n', indent='    '):
    """*levels* nested lists, each of nine aliases of the one before (the auditor's file)."""
    names = 'abcdefghijklmnop'
    lines = [f'{indent}- &a ["lol","lol","lol","lol","lol","lol","lol","lol","lol"]']
    for i in range(1, levels):
        alias = f'*{names[i - 1]}'
        lines.append(f'{indent}- &{names[i]} [{",".join([alias] * 9)}]')
    return 'default:\n  regions: [us-east-1]\n' + under + '\n'.join(lines) + '\n'


def _rss_kb(pid):
    out = subprocess.run(['ps', '-o', 'rss=', '-p', str(pid)], capture_output=True, text=True).stdout.strip()
    return int(out) if out.isdigit() else 0


def _limits():   # pragma: no cover - runs in the child
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (60, 60))
    if sys.platform.startswith('linux'):   # macOS does not enforce RLIMIT_AS
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))


def _kosty_guarded(tmp_path, args, max_mb=400, max_output=5_000_000, timeout=60):
    """(exit code, stdout, stderr, peak RSS in MB) of `python -m kosty *args*` in *tmp_path*,
    offline (fake keys, scratch AWS files, the lot 132 socket guard), killed beyond *max_mb* of
    memory, *max_output* bytes of output or *timeout* seconds: a regression fails the test
    instead of filling the machine's memory (3.13.0: 8.3 GB)."""
    guard = tmp_path / 'guard'
    guard.mkdir(exist_ok=True)
    (guard / 'sitecustomize.py').write_text(GUARD)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'KOSTY_', 'PYTHON'))}
    env.update(HOME=str(tmp_path), AWS_CONFIG_FILE=str(tmp_path / 'none'),
               AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / 'none'), AWS_EC2_METADATA_DISABLED='true',
               AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE', AWS_SECRET_ACCESS_KEY='fake',
               AWS_MAX_ATTEMPTS='1', AWS_ENDPOINT_URL='http://127.0.0.1:9',
               PYTHONPATH=os.pathsep.join([str(guard), ROOT]), PYTHONDONTWRITEBYTECODE='1',
               KOSTY_TEST_GUARD_LOG=str(tmp_path / 'blocked.log'))
    out_path, err_path = tmp_path / 'out.txt', tmp_path / 'err.txt'
    peak, killed = 0, ''
    with open(out_path, 'wb') as out, open(err_path, 'wb') as err:
        proc = subprocess.Popen([sys.executable, '-m', 'kosty', *args], cwd=str(tmp_path), env=env,
                                stdout=out, stderr=err, preexec_fn=_limits)
        start = time.monotonic()
        while proc.poll() is None:
            peak = max(peak, _rss_kb(proc.pid) // 1024)
            size = out_path.stat().st_size + err_path.stat().st_size
            if peak > max_mb or size > max_output or time.monotonic() - start > timeout:
                killed = f'killed: {peak} MB, {size} bytes of output, {time.monotonic() - start:.0f} s'
                proc.kill()
                proc.wait()
                break
            time.sleep(0.05)
    assert not killed, killed
    assert not (tmp_path / 'blocked.log').exists()
    return (proc.returncode, out_path.read_text(encoding='utf-8', errors='replace'),
            err_path.read_text(encoding='utf-8', errors='replace'), peak)


def test_every_test_starts_with_the_checks_registered():
    """5 (tests): the registry is loaded for the whole session (tests/conftest.py), not by
    whichever earlier test happened to load it (first in this file on purpose: run alone,
    nothing else loaded it)."""
    from kosty.core.registry import registry
    assert registry.get_checks_by_service('Bedrock') and registry.get_checks_by_service('SageMaker')


# --------------------------------------------------------------------------
# 1. YAML aliases, values shown in errors
# --------------------------------------------------------------------------

HINT = ("write the values out, or reuse fewer aliases; exclusions shared by every profile can go in the "
        "top-level `exclude:` (added to each profile's)")


@posix
def test_billion_laughs_under_exclude_arns_is_refused(tmp_path):
    """Audit 49: nine levels under exclude.arns, 8.3 GB of memory and 3.16 GB of stderr in
    3.13.0. Refused while kosty.yaml is read: exit 1, a few lines."""
    (tmp_path / 'kosty.yaml').write_text(_laughs(9))
    code, out, err, peak = _kosty_guarded(tmp_path, ['ec2', 'audit', '--regions', 'us-east-1'])
    assert code == 1, err[-2000:]
    assert len(out + err) < 2000, len(out + err)
    # the alias that crossed the bound: *f, line 11 (seventh level)
    assert 'kosty.yaml uses YAML aliases (*f ...) that expand to more than 1000000 values (line 11)' in err
    assert 'Invalid ARN' not in err and peak < 400


@posix
def test_billion_laughs_through_regions_is_refused(tmp_path):
    """The aliases defined under unknown keys and used by `regions:` (audit 49's
    laughs_regions): refused too, before the unknown keys' warning."""
    text = 'x: &a ["us-east-1"]\n'
    for prev, name in zip('abcdefgh', 'bcdefghi'):
        text += f'x{name}: &{name} [{",".join([f"*{prev}"] * 9)}]\n'
    (tmp_path / 'kosty.yaml').write_text(text + 'default:\n  regions: *i\n')
    code, out, err, _peak = _kosty_guarded(tmp_path, ['ec2', 'audit'])
    assert code == 1 and 'that expand to more than 1000000 values' in err, err[-2000:]
    assert 'Invalid region' not in err and len(out + err) < 2000


def test_seven_levels_are_refused(tmp_path):
    """Seven levels: 6 million values once expanded."""
    message = _config_error(tmp_path, _laughs(7))
    assert message == (f"{tmp_path / 'kosty.yaml'} uses YAML aliases (*f ...) that expand to more than "
                       f"1000000 values (line 11): {HINT}")


@pytest.mark.parametrize('levels', [5, 6])
def test_five_and_six_levels_are_read_and_named_by_type(tmp_path, levels):
    """Six levels (the auditor's 304-byte file, 4.3 MB of "Invalid ARN" lines in 3.13.0:
    672,588 values added by aliases) are within the bound: the lists where ARNs are expected
    are named by their type and size, not printed."""
    message = _config_error(tmp_path, _laughs(levels))
    assert message.splitlines() == ['Invalid ARN: expected a string, got a list of 9 items'] * levels


def test_seven_levels_under_regions_are_refused(tmp_path):
    text = 'x: &a ["us-east-1"]\n'
    for prev, name in zip('abcdef', 'bcdefg'):
        text += f'x{name}: &{name} [{",".join([f"*{prev}"] * 9)}]\n'
    message = _config_error(tmp_path, text + 'default:\n  regions: *g\n')
    assert 'expand to more than 1000000 values' in message and len(message) < 400


def test_other_file_is_named(tmp_path, monkeypatch):
    """The file read is named (--config-file, ~/.kosty/config.yaml), not always kosty.yaml."""
    from kosty.core.config import ConfigManager
    path = tmp_path / 'team.yml'
    path.write_text(_laughs(7), encoding='utf-8')
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=str(path))
    assert str(caught.value).startswith(f'{path} uses YAML aliases (*f ...)')
    home = tmp_path / 'home'
    (home / '.kosty').mkdir(parents=True)
    (home / '.kosty' / 'config.yaml').write_text('default:\n  regions: &r [us-east-1, *r]\n', encoding='utf-8')
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.chdir(tmp_path)
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager()
    assert str(caught.value).startswith(f"{home / '.kosty' / 'config.yaml'}: line 2: the YAML alias *r")


def _flat_aliases(anchor_items, aliases, extra=''):
    """An anchored list of *anchor_items* one-letter scalars, then *aliases* aliases of it
    (under an unknown key: no validation error), then *extra*."""
    items = ', '.join(['x'] * anchor_items)
    return (f"default:\n  regions: [us-east-1]\nx:\n  - &a [{items}]\n  - [{', '.join(['*a'] * aliases)}]\n"
            + extra)


@pytest.mark.parametrize('extra, refused', [('', False), ('y: &s z\nw: *s\n', True)])
def test_values_bound_is_exact(tmp_path, capsys, extra, refused):
    """1,000 aliases of a list of 999 values add exactly 1,000,000 values: read (with the
    unknown key's warning); one value more is refused."""
    text = _flat_aliases(999, 1000, extra)
    if refused:
        assert 'expand to more than 1000000 values' in _config_error(tmp_path, text)
    else:
        assert _config(tmp_path, text).get('regions') == ['us-east-1']
        assert "unknown key(s) ignored: 'x'" in capsys.readouterr().err


@pytest.mark.parametrize('extra, refused', [('', False), ("  - &t 'y'\n  - *t\n", True)])
def test_characters_bound_is_exact(tmp_path, extra, refused):
    """100 aliases of a text of 1,000,000 characters add exactly 100,000,000 characters (and
    100 values): read; one character more is refused."""
    text = (f"default:\n  regions: [us-east-1]\nx:\n  - &s '{'x' * 1_000_000}'\n  - [{', '.join(['*s'] * 100)}]\n"
            + extra)
    if refused:
        message = _config_error(tmp_path, text)
        assert message.endswith('kosty.yaml uses YAML aliases (*t ...) that expand to more than 100000000 '
                                f'characters of text (line 7): {HINT}')
    else:
        assert _config(tmp_path, text).get('regions') == ['us-east-1']


@pytest.mark.parametrize('extra, refused', [('', False), ("  - &t 'y'\n  - *t\n", True)])
def test_characters_inside_aliased_lists_count(tmp_path, extra, refused):
    """The text of an aliased list counts too: 100 aliases of a list holding a text of
    1,000,000 characters add exactly 100,000,000."""
    text = (f"default:\n  regions: [us-east-1]\nx:\n  - &s ['{'x' * 1_000_000}']\n  - [{', '.join(['*s'] * 100)}]\n"
            + extra)
    if refused:
        assert 'expand to more than 100000000 characters of text' in _config_error(tmp_path, text)
    else:
        assert _config(tmp_path, text).get('regions') == ['us-east-1']


@pytest.mark.parametrize('extra, refused', [('', False), ('y: &s z\nw: *s\n', True)])
def test_mapping_keys_count(tmp_path, capsys, extra, refused):
    """An aliased mapping counts its keys and its values: 1,600 aliases of a mapping of 312 keys
    (625 values) add exactly 1,000,000 values."""
    mapping = ', '.join(f'k{i}: 1' for i in range(312))
    text = (f"default:\n  regions: [us-east-1]\nx:\n  - &m {{{mapping}}}\n  - [{', '.join(['*m'] * 1600)}]\n"
            + extra)
    if refused:
        assert 'expand to more than 1000000 values' in _config_error(tmp_path, text)
    else:
        assert _config(tmp_path, text).get('regions') == ['us-east-1']


def _shared_arns(profiles, merge=False):
    """*profiles* profiles sharing a list of 500 ARNs: by alias (`arns: *arns`, 501 values each),
    or by merging a base block that holds it (`<<: *base`)."""
    arns = ', '.join(f'"arn:aws:s3:::bucket-{i}"' for i in range(500))
    if merge:
        head = f"default:\n  regions: [us-east-1]\nprofiles:\n  base: &base\n    exclude: {{arns: [{arns}]}}\n"
        body = ''.join(f'  p{i}:\n    <<: *base\n    regions: [eu-west-1]\n' for i in range(profiles))
    else:
        head = f"default:\n  regions: [us-east-1]\nshared: &arns [{arns}]\nprofiles:\n"
        body = ''.join(f'  p{i}:\n    exclude:\n      arns: *arns\n' for i in range(profiles))
    return head + body


@pytest.mark.parametrize('profiles, merge', [(200, False), (200, True), (1996, False)])
def test_real_configs_sharing_arns_are_read(tmp_path, capsys, profiles, merge):
    """Review: 200 profiles sharing a 500-ARN list (100,200 values added by aliases) were
    refused with a bound of 100,000; 3.13.0 read them. 1,996 profiles (999,996) still are."""
    manager = _config(tmp_path, _shared_arns(profiles, merge), profile=f'p{profiles - 1}')
    assert len(manager.get_exclusions()['arns']) == 500
    assert manager.should_exclude_arn('arn:aws:s3:::bucket-499')


def test_2000_profiles_sharing_arns_are_refused_with_the_hint(tmp_path):
    """2,000 x 501 = 1,002,000: beyond the bound; the hint says where shared exclusions go."""
    message = _config_error(tmp_path, _shared_arns(2000))
    assert 'expand to more than 1000000 values' in message and message.endswith(HINT)


def test_composition_memo_is_released(tmp_path):
    from kosty.core import config
    loader = config._DuplicateKeyLoader('a: &a [x]\nb: *a\n')
    try:
        loader.get_single_data()
        assert loader._expanded == {}
    finally:
        loader.dispose()


def test_legitimate_aliases_are_read(tmp_path):
    """Neighbour: a list of ARNs anchored once and reused by 20 profiles, a merged profile
    (`<<: *base`) and a profile that is an alias of another work as in 3.13.0."""
    arns = ', '.join(f'"arn:aws:s3:::bucket-{i}"' for i in range(100))
    profiles = ''.join(f'  p{i}:\n    exclude:\n      arns: *arns\n' for i in range(20))
    text = (f"default:\n  regions: [us-east-1]\nexclude:\n  arns: &arns [{arns}]\nprofiles:\n{profiles}"
            "  base: &base\n    regions: [eu-west-1]\n    max_workers: 7\n"
            "  merged:\n    <<: *base\n    regions: [eu-west-3]\n  same: *base\n")
    manager = _config(tmp_path, text, profile='p7')
    assert len(manager.get_exclusions()['arns']) == 200
    assert manager.should_exclude_arn('arn:aws:s3:::bucket-42')
    merged = _config(tmp_path, text, profile='merged')
    assert merged.get('regions') == ['eu-west-3'] and merged.get('max_workers') == 7
    assert _config(tmp_path, text, profile='same').get('regions') == ['eu-west-1']


@pytest.mark.parametrize('text, line, anchor', [
    ('default:\n  regions: &r [us-east-1, *r]\n', 2, 'r'),
    ('default:\n  regions: [us-east-1]\nexclude: &e\n  arns: [*e]\n', 4, 'e'),
    ('default: &d\n  regions: [us-east-1]\n  self: *d\n', 3, 'd'),   # ran in 3.13.0 (an unknown key)
])
def test_recursive_alias_is_refused(tmp_path, text, line, anchor):
    """A recursive alias expands without end: 3.13.0 printed "Invalid region: ['us-east-1',
    [...]]", or ran with it under an unknown key."""
    assert _config_error(tmp_path, text) == (
        f"{tmp_path / 'kosty.yaml'}: line {line}: the YAML alias *{anchor} is inside the block it names "
        "(a recursive alias): a configuration value cannot contain itself")


def test_alias_after_its_block_is_not_recursive(tmp_path):
    """Neighbour: an alias of a block that is complete (a sibling) is no recursion."""
    manager = _config(tmp_path, 'default:\n  regions: &r [us-east-1]\n  region: us-east-1\n'
                                'profiles:\n  p:\n    regions: *r\n', profile='p')
    assert manager.get('regions') == ['us-east-1']


def test_undefined_alias_is_still_yaml_error(tmp_path):
    message = _config_error(tmp_path, 'default:\n  regions: *nowhere\n')
    assert 'Invalid YAML syntax' in message and "found undefined alias 'nowhere'" in message


@pytest.mark.parametrize('text, expected', [
    ('default:\n  regions: [[us-east-1, eu-west-1]]\n', 'Invalid region: expected a string, got a list of 2 items'),
    ('default:\n  regions: [{a: 1}]\n', 'Invalid region: expected a string, got a mapping of 1 item'),
    ('default:\n  regions: [us-east-1]\n  region: [us-east-1]\n',
     'Invalid region: expected a string, got a list of 1 item'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  regions: [[eu-west-1]]\n',
     'Invalid excluded region: expected a string, got a list of 1 item'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  services: [[ec2, s3]]\n',
     'Unknown service: expected a string, got a list of 2 items'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  arns: [[a, b, c]]\n',
     'Invalid ARN: expected a string, got a list of 3 items'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  arns: [!!set {a, b}]\n',
     'Invalid ARN: expected a string, got a list of 2 items'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  accounts: [[123456789012]]\n',
     'exclude.accounts: expected a 12-digit account id, got a list of 1 item'),
    ('default:\n  regions: [us-east-1]\nthresholds:\n  idle_days: [1, 2]\n',
     "Invalid threshold 'idle_days': a list of 2 items"),
    ('default:\n  regions: [us-east-1]\n  output: [json]\n',
     "'output' must be one of console, json, csv, all, junit, sarif, html (got a list of 1 item)"),
])
def test_value_named_by_type(tmp_path, text, expected):
    assert _config_error(tmp_path, text) == expected


@pytest.mark.parametrize('text, expected', [
    # neighbours: scalars are shown as in 3.13.0
    ('default:\n  regions: [nowhere-1]\n', 'Invalid region: nowhere-1'),
    ('default:\n  regions: [12]\n', 'Invalid region: 12'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  services: [nope]\n', 'Unknown service: nope'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  arns: [123]\n', 'Invalid ARN: 123'),
    ('default:\n  regions: [us-east-1]\nthresholds:\n  idle_days: abc\n', "Invalid threshold 'idle_days': abc"),
    ('default:\n  regions: [us-east-1]\n  output: xml\n', "'output' must be one of console, json, csv, all, junit, sarif, html (got 'xml')"),
    ('default:\n  regions: [us-east-1]\n  output: 5\n', "'output' must be one of console, json, csv, all, junit, sarif, html (got 5)"),
    ('default:\n  regions: [us-east-1]\nexclude:\n  accounts: ["12345"]\n',
     "exclude.accounts: '12345' is not a 12-digit AWS account id (quote it in kosty.yaml)"),
])
def test_scalar_values_unchanged(tmp_path, text, expected):
    assert _config_error(tmp_path, text) == expected


def test_valid_values_pass(tmp_path):
    manager = _config(tmp_path, 'default:\n  regions: [us-east-1]\nexclude:\n  services: [ec2]\n'
                                '  arns: ["arn:aws:s3:::b"]\n  accounts: ["123456789012"]\n  regions: [eu-west-1]\n')
    assert manager.should_exclude_service('ec2') and manager.should_exclude_account('123456789012')


LONG = 'z' * 5000


@pytest.mark.parametrize('text, expected', [
    (f'default:\n  regions: [{LONG}]\n', f'Invalid region: {"z" * 200}… (5000 characters)'),
    (f'default:\n  regions: [us-east-1]\n  region: {LONG}\n', f'Invalid region: {"z" * 200}… (5000 characters)'),
    (f'default:\n  regions: [us-east-1]\nexclude:\n  regions: [{LONG}]\n',
     f'Invalid excluded region: {"z" * 200}… (5000 characters)'),
    (f'default:\n  regions: [us-east-1]\nexclude:\n  services: [{LONG}]\n',
     f'Unknown service: {"z" * 200}… (5000 characters)'),
    (f'default:\n  regions: [us-east-1]\nexclude:\n  arns: [{LONG}]\n', f'Invalid ARN: {"z" * 200}… (5000 characters)'),
    (f'default:\n  regions: [us-east-1]\nthresholds:\n  idle_days: {LONG}\n',
     f"Invalid threshold 'idle_days': {'z' * 200}… (5000 characters)"),
    (f'default:\n  regions: [us-east-1]\n  output: {LONG}\n',
     f"'output' must be one of console, json, csv, all, junit, sarif, html (got '{'z' * 200}'… (5000 characters))"),
    (f'default:\n  regions: [us-east-1]\nexclude:\n  accounts: ["{LONG}"]\n',
     f"exclude.accounts: '{'z' * 200}'… (5000 characters) is not a 12-digit AWS account id (quote it in kosty.yaml)"),
    (f'default:\n  regions: [us-east-1]\nexclude:\n  tags: [{{key: {LONG}, value: [a]}}]\n',
     f"Tag exclusion value of '{'z' * 200}… (5000 characters)' must be one text: one rule per value"),
    (f'default:\n  regions: [us-east-1]\nexclude:\n  tags: [{{key: k, ? {LONG} : v}}]\n',
     f"Tag exclusion has unknown field(s) {'z' * 200}… (5000 characters): only 'key' and 'value'"),
])
def test_long_values_are_cut(tmp_path, text, expected):
    assert _config_error(tmp_path, text) == expected


@pytest.mark.parametrize('length', [199, 200])
def test_values_up_to_200_characters_are_whole(tmp_path, length):
    value = 'q' * length
    assert _config_error(tmp_path, f'default:\n  regions: [{value}]\n') == f'Invalid region: {value}'


def test_threshold_name_cut(tmp_path):
    message = _config_error(tmp_path, f'default:\n  regions: [us-east-1]\nthresholds:\n  ? {LONG}\n  : abc\n')
    assert message == f"Invalid threshold '{'z' * 200}… (5000 characters)': abc"


def test_unknown_keys_are_cut(tmp_path, capsys):
    # (explicit keys `? key`: a plain key is at most 1024 characters)
    _config(tmp_path, f'default:\n  regions: [us-east-1]\n  ? {LONG}\n  : 1\nexclude:\n  ? {LONG}y\n  : 1\n'
                      f'thresholds:\n  ? {LONG}x\n  : 1\n? {LONG}w\n: 1\n')
    err = capsys.readouterr().err
    assert f"'{'z' * 200}… (5000 characters)' in default" in err
    assert f"'exclude.{'z' * 200}… (5001 characters)'" in err
    assert f"'thresholds.{'z' * 200}… (5001 characters)'" in err
    assert f"unknown key(s) ignored: '{'z' * 200}… (5001 characters)'" in err
    assert len(err) < 2000


@pytest.mark.parametrize('block, item, what', [
    ('default:\n  regions: [{items}]\n', 'nowhere-{i}', 'invalid regions'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  regions: [{items}]\n', 'nowhere-{i}', 'invalid excluded regions'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  services: [{items}]\n', 'nope{i}', 'unknown services'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  arns: [{items}]\n', 'bad{i}', 'invalid ARNs'),
    ('default:\n  regions: [us-east-1]\nexclude:\n  tags: [{items}]\n', '{{v{i}: 1}}', 'tag exclusion errors'),
    ('default:\n  regions: [us-east-1]\nthresholds: {{{items}}}\n', 't{i}: x', 'invalid thresholds'),
])
@pytest.mark.parametrize('count', [20, 21, 45])
def test_repeated_errors_are_capped(tmp_path, block, item, what, count):
    """Each kind of error is listed 20 times at most, then how many more."""
    items = ', '.join(item.format(i=i) for i in range(count))
    lines = _config_error(tmp_path, block.format(items=items)).splitlines()
    if count <= 20:
        assert len(lines) == count and not any('more' in line for line in lines)
    else:
        assert len(lines) == 21 and lines[-1] == f'… and {count - 20} more {what}'


def test_caps_are_per_kind(tmp_path):
    """Neighbour: the cap of one kind hides no other kind (one pass fixes everything)."""
    arns = ', '.join(f'bad{i}' for i in range(30))
    lines = _config_error(tmp_path, f'default:\n  regions: [nowhere-1]\n  max_workers: 0\n'
                                    f'exclude:\n  arns: [{arns}]\n  services: [nope]\n').splitlines()
    assert lines[0] == 'Invalid region: nowhere-1' and 'Unknown service: nope' in lines
    assert '… and 10 more invalid ARNs' in lines and "'max_workers' must be positive integer" in lines


def test_cli_prints_the_alias_error_once(tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(_laughs(7))
    result = CliRunner().invoke(cli, ['ec2', 'audit'])
    assert result.exit_code == 1
    assert result.output.count('expand to more than 1000000 values') == 1 and len(result.output) < 1000


# --------------------------------------------------------------------------
# 3. A plugin directory that cannot be listed
# --------------------------------------------------------------------------

_ROOT_USER = hasattr(os, 'geteuid') and os.geteuid() == 0
permissions = pytest.mark.skipif(_ROOT_USER or sys.platform == 'win32', reason='needs file permissions that apply')


def _two_packages(tmp_path, manifest=True):
    plugins = _plugins(tmp_path / 'plugins', {
        'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A'),
        'other/__init__.py': '', 'other/check_b.py': _CHECK.format(sid='b', service='B')})
    if not manifest:
        (plugins / 'plugins.sha256').unlink()
    return plugins


def _load_with_mode(plugins, directory, mode=0):
    from kosty.core.loader import PluginLoader
    directory.chmod(mode)
    try:
        loader = PluginLoader()
        loader.load_directory(str(plugins))
    finally:
        directory.chmod(0o755)
    return loader


UNREADABLE_SVC = ("Unreadable plugin directory: svc (Permission denied): its checks are not loaded;"
                  " fix its permissions or reinstall kosty")


@permissions
def test_unlistable_directory_is_named(tmp_path, clean_registry):
    """Audit 49: "Missing plugin: svc/... is listed in plugins.sha256 but was not found
    (deleted, or in a symlinked directory)", twice, for a directory that exists."""
    plugins = _two_packages(tmp_path)
    loader = _load_with_mode(plugins, plugins / 'svc')
    assert loader.errors == [UNREADABLE_SVC]
    assert clean_registry.get_check('aws-a-001') is None and clean_registry.get_check('aws-b-001')


@permissions
def test_unlistable_directory_without_manifest_is_named(tmp_path, clean_registry):
    """Without plugins.sha256 the directory's checks vanished without a word."""
    plugins = _two_packages(tmp_path, manifest=False)
    loader = _load_with_mode(plugins, plugins / 'svc')
    assert loader.errors == [UNREADABLE_SVC]
    assert clean_registry.get_check('aws-b-001')


@permissions
def test_missing_file_elsewhere_is_still_missing(tmp_path, clean_registry):
    """Neighbour: a file deleted from another directory is still a "Missing plugin"."""
    plugins = _two_packages(tmp_path)
    (plugins / 'other' / 'check_b.py').unlink()
    loader = _load_with_mode(plugins, plugins / 'svc')
    assert loader.errors[0] == UNREADABLE_SVC
    assert loader.errors[1].startswith('Missing plugin: other/check_b.py is listed in plugins.sha256')
    assert len(loader.errors) == 2


@permissions
def test_readable_but_unsearchable_directory_is_not_unlistable(tmp_path, clean_registry):
    """Neighbour: a directory that can be listed (r, no x) is no "unreadable directory": its
    files are named (they cannot be read), as in 3.13.0 (lot 183)."""
    plugins = _two_packages(tmp_path)
    loader = _load_with_mode(plugins, plugins / 'svc', 0o444)
    assert not any(e.startswith('Unreadable plugin directory') for e in loader.errors)
    assert loader.errors


@permissions
def test_unlistable_root_is_named_by_its_path(tmp_path, clean_registry):
    plugins = _two_packages(tmp_path)
    loader = _load_with_mode(plugins, plugins)
    assert (f"Unreadable plugin directory: {plugins} (Permission denied): its checks are not loaded;"
            " fix its permissions or reinstall kosty") in loader.errors


def test_listing_error_without_strerror_is_named(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    plugins = _two_packages(tmp_path)
    real = os.scandir

    def scandir(path='.'):
        if str(path).endswith('svc'):
            raise OSError(None, None, str(path))
        return real(path)
    with patch.object(os, 'scandir', scandir):
        loader = PluginLoader()
        loader.load_directory(str(plugins))
    assert loader.errors == ["Unreadable plugin directory: svc (OSError): its checks are not loaded;"
                             " fix its permissions or reinstall kosty"]


@permissions
@posix
def test_unlistable_service_directory_command_exits_1(kosty, fake_aws, tmp_path):
    """The audit's reproduction: chmod 000 on services/ec2, `kosty ec2 audit`."""
    tree = _kosty_tree(tmp_path / 'tree')
    target = tree / 'kosty' / 'providers' / 'aws' / 'services' / 'ec2'
    target.chmod(0)
    try:
        result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'],
                       PYTHONPATH=os.pathsep.join([str(tmp_path / 'guard'), str(tree)]))
    finally:
        target.chmod(0o755)
    assert result.returncode == 1, result.stderr[-2000:]
    assert 'Unreadable plugin directory: ec2 (Permission denied)' in result.stderr
    assert 'Missing plugin' not in result.stderr and 'Traceback' not in result.stderr


# --------------------------------------------------------------------------
# 4. A proxy variable botocore cannot parse
# --------------------------------------------------------------------------

@pytest.fixture
def proxies(monkeypatch):
    """Set proxy variables (none from the test's own environment)."""
    for name in list(os.environ):
        if name.lower().endswith('_proxy'):
            monkeypatch.delenv(name)

    def set_(**values):
        for name, value in values.items():
            monkeypatch.setenv(name, value)
    return set_


BAD = 'http://[bad'
BAD_HTTPS = (f"HTTPS_PROXY is '{BAD}': not a proxy URL botocore can use (Invalid IPv6 URL); write"
             " http://host:port, or unset it")


@pytest.mark.parametrize('config', ['default: {}\n', 'default:\n  aws_profile: p\n',
                                    'default:\n  aws_profile: p\n  role_arn: arn:aws:iam::111111111111:role/r\n'],
                         ids=['default chain', 'aws_profile', 'role_arn'])
def test_bad_proxy_is_a_config_error(tmp_path, monkeypatch, capsys, proxies, config):
    """Audit 49: every check failed with HTTPClientError "Invalid IPv6 URL" (role_arn: "Failed
    to assume role", exit 3). Said before any AWS call."""
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, config)
    proxies(HTTPS_PROXY=BAD)
    with patch('kosty.providers.aws.assume.assumed_session') as assume, \
            pytest.raises(ConfigValidationError) as caught:
        manager.get_aws_session(region='us-east-1')
    assert str(caught.value) == BAD_HTTPS
    assert not assume.called and 'Failed' not in capsys.readouterr().err


@pytest.mark.parametrize('value, reason', [
    ('http://[::1', 'Invalid IPv6 URL'),
    ('[bad', 'Invalid IPv6 URL'),
    ('http://host:99999', 'Failed to parse: http://host:99999'),
    ('http://host:abc', "Failed to parse: 'host:abc' is not a valid host or port"),
])
def test_other_unparsable_proxies(tmp_path, monkeypatch, proxies, value, reason):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(https_proxy=value)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == [
        f"https_proxy is {value!r}: not a proxy URL botocore can use ({reason}); write http://host:port, or unset it"]


@pytest.mark.parametrize('env', [
    {},
    {'HTTPS_PROXY': 'http://127.0.0.1:3128'},
    {'HTTPS_PROXY': 'http://user:pw@proxy.example:8080'},
    {'HTTPS_PROXY': 'proxy.example:8080'},                       # botocore adds http://
    # (an HTTP_PROXY with https endpoints, or a proxy NO_PROXY bypasses, are refused since lot 188:
    # test_regress_lot188_security.test_every_proxy_variable_is_checked)
    {'HTTPS_PROXY': BAD, 'https_proxy': 'http://127.0.0.1:3128'},   # urllib reads the lower case one
    {'HTTPS_PROXY': ''},
    {'ALL_PROXY': BAD, 'FTP_PROXY': BAD},                        # botocore reads http / https only
], ids=str)
def test_usable_or_unused_proxies_pass(tmp_path, monkeypatch, proxies, env):
    """Neighbours: a valid proxy, or a bad one botocore never uses, is no problem (3.13.0 ran)."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(**env)
    session = _aws_profile(tmp_path, monkeypatch)
    assert proxy_settings_problems(session) == []
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n')
    assert manager.get_aws_session(region='us-east-1') is not None


def test_lower_case_variable_is_named_when_it_is_used(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(https_proxy=BAD, HTTPS_PROXY='http://127.0.0.1:3128')
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch))[0].startswith(f"https_proxy is '{BAD}'")


def test_lower_case_variable_named_when_both_are_bad(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=BAD, https_proxy=BAD)
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch))[0].startswith(f"https_proxy is '{BAD}'")


def test_long_reason_is_cut(tmp_path, monkeypatch, proxies):
    """urllib3 quotes the whole value in its reason ("Failed to parse: ..."): cut too."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY='http://host:' + '9' * 5000)
    [problem] = proxy_settings_problems(_aws_profile(tmp_path, monkeypatch))
    assert len(problem) < 600 and problem.count('… (') == 2, problem


def test_http_proxy_named_for_an_http_endpoint(tmp_path, monkeypatch, proxies):
    """An http:// endpoint (AWS_ENDPOINT_URL) goes through HTTP_PROXY: that one is checked."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTP_PROXY=BAD, HTTPS_PROXY='http://127.0.0.1:3128')
    monkeypatch.setenv('AWS_ENDPOINT_URL', 'http://127.0.0.1:9')
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch))[0].startswith(f"HTTP_PROXY is '{BAD}'")


def test_long_proxy_value_is_cut(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY='http://[' + 'b' * 5000)
    [problem] = proxy_settings_problems(_aws_profile(tmp_path, monkeypatch))
    assert len(problem) < 400 and '… (5008 characters)' in problem


def test_no_proxy_variable_makes_no_client(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    session = _aws_profile(tmp_path, monkeypatch)
    with patch.object(type(session), 'client') as client:
        assert proxy_settings_problems(session) == []
    assert not client.called


def test_session_without_client_is_left_alone(proxies):
    """Not a boto3 Session (a test double, a session that cannot make clients): no problem said here."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=BAD)

    class Broken:
        region_name = 'us-east-1'

        def client(self, *a, **k):
            raise RuntimeError('no client')
    assert proxy_settings_problems(Broken()) == []


@pytest.mark.parametrize('region', ['us-east-1', None])
def test_session_region_is_the_endpoints(tmp_path, monkeypatch, proxies, region):
    """Whatever the session's region, and whatever NO_PROXY says of its STS endpoint: the other
    services still go through the proxy (lot 188; lot 186 checked the STS endpoint only)."""
    import boto3
    from kosty.providers.aws.boto_session import proxy_settings_problems
    _aws_profile(tmp_path, monkeypatch)
    monkeypatch.delenv('AWS_DEFAULT_REGION', raising=False)
    monkeypatch.delenv('AWS_REGION', raising=False)
    proxies(HTTPS_PROXY=BAD, NO_PROXY='sts.us-east-1.amazonaws.com')
    session = boto3.Session(region_name=region, aws_access_key_id='AKIAFAKEFAKEFAKEFAKE', aws_secret_access_key='x')
    assert proxy_settings_problems(session) == [BAD_HTTPS]


def test_mfa_code_not_asked_for_a_bad_proxy(tmp_path, monkeypatch, proxies):
    """role_arn with mfa_serial: the proxy is checked before the code is asked."""
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n  role_arn: arn:aws:iam::111111111111:role/r\n'
                                              '  mfa_serial: arn:aws:iam::111111111111:mfa/u\n')
    proxies(HTTPS_PROXY=BAD)
    with patch.object(type(manager), 'read_mfa_token', return_value='123456') as read, \
            pytest.raises(ConfigValidationError, match=r'^HTTPS_PROXY is'):
        manager.get_aws_session(region='us-east-1')
    assert not read.called


def test_retry_problem_said_first(tmp_path, monkeypatch, proxies):
    """Both wrong: the retry setting is said (botocore refuses the client before any proxy)."""
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n')
    proxies(HTTPS_PROXY=BAD)
    monkeypatch.setenv('AWS_RETRY_MODE', 'bogus')
    with pytest.raises(ConfigValidationError, match="^AWS_RETRY_MODE is 'bogus'"):
        manager.get_aws_session(region='us-east-1')


@pytest.mark.parametrize('args', [['audit', '--region', 'us-east-1'], ['ec2', 'audit', '--region', 'us-east-1']],
                         ids=' '.join)
def test_cli_exits_1_before_the_scan(tmp_path, monkeypatch, proxies, args):
    proxies(HTTPS_PROXY=BAD)
    outcome, scans = _cli(tmp_path, monkeypatch, args)
    assert outcome.exit_code == 1, outcome.output
    assert 'Configuration validation failed' in outcome.output and BAD_HTTPS in outcome.output
    assert scans == []


def test_profiles_fail_with_exit_1(tmp_path, monkeypatch, proxies):
    proxies(HTTPS_PROXY=BAD)
    outcome, scans = _cli(tmp_path, monkeypatch, ['audit', '--profiles', '--output', 'console'],
                          config='profiles:\n  a:\n    aws_profile: p\n  b: {}\n')
    assert outcome.exit_code == 1, outcome.output
    for name in ('a', 'b'):
        assert f"[{name}] ✗ Failed: HTTPS_PROXY is '{BAD}'" in outcome.output
    assert scans == []


@posix
def test_subprocess_exit_code(kosty, fake_aws):
    """The audit's reproduction (python -m kosty, endpoints on http://127.0.0.1: HTTP_PROXY):
    3.13.0 failed every check with "HTTPClientError: ... Invalid IPv6 URL", exit 1."""
    result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'], HTTP_PROXY=BAD)
    assert result.returncode == 1, result.stderr[-2000:]
    assert f"HTTP_PROXY is '{BAD}': not a proxy URL botocore can use (Invalid IPv6 URL)" in result.stderr
    assert 'HTTPClientError' not in result.stderr and 'could not complete' not in result.stderr


# --------------------------------------------------------------------------
# 2, 6, 7. Docs
# --------------------------------------------------------------------------

def _doc(*parts):
    import re
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return re.sub(r'\s+', ' ', fh.read())


def _section_3131():
    return _doc('docs', 'RELEASE_NOTES.md').split('## Version 3.13.1 ', 1)[1].split('## Version 3.13.0', 1)[0]


def test_startup_sts_timing_is_not_a_few_seconds():
    """Audit 49: "exit 5 in a few seconds" is false for an STS that accepts the connection and
    never answers (60 s x 4 attempts with the defaults)."""
    notes = _section_3131()
    assert 'exit 5 in a few seconds' not in notes and '(a few seconds)' not in notes
    assert notes.count('a few seconds') == 1   # quoted by the lot 186 bullet
    assert ("up to `read_timeout` × attempts when it accepts the connection and never answers: 4 minutes "
            "with kosty's defaults, 60 s × 4 attempts") in notes
    assert 'exit 5 (after the startup call\'s own retries and timeouts, see lot 186)' in notes
    assert 'holds it for up to `read_timeout` × attempts (4 minutes with the defaults: 60 s × 4)' in _doc(
        'docs', 'CONFIGURATION.md')


def test_click_80_ascii_locale_documented():
    for doc in (_doc('README.md'), _doc('docs', 'DOCUMENTATION.md')):
        assert 'click 8.0.x' in doc and 'LC_ALL=C.UTF-8' in doc and 'PYTHONUTF8=1' in doc
    assert 'Known limit: click 8.0 in an ASCII locale (lot 186)' in _section_3131()
    with open(os.path.join(ROOT, 'pyproject.toml'), encoding='utf-8') as fh:
        assert '"click>=8.0.0"' in fh.read()   # the floor is kept (coordinator's decision)


def test_exit_code_1_names_the_loader_cases():
    exit_1 = _doc('docs', 'CLI_REFERENCE.md').split('- `1` - General error:', 1)[1].split('- `2` -', 1)[0]
    for words in ('a plugin file or directory kosty cannot read', 'kosty run from a zip archive',
                  'a scan that loaded no check at all', 'a proxy variable botocore cannot parse'):
        assert words in exit_1, words
    integrity = _doc('docs', 'CONFIGURATION.md').split('### Plugin integrity', 1)[1].split('## boto3', 1)[0]
    for words in ('Unreadable plugin: <file>', 'Unreadable plugin directory: <dir>', 'run from a zip archive',
                  'A scan that loaded no check at all'):
        assert words in integrity, words


# --------------------------------------------------------------------------
# Review of lot 186
# --------------------------------------------------------------------------

SECRET = 'S3cr3t'
LEAKY = f'http://alice:{SECRET}/pw@127.0.0.1:3128'   # a '/' in the password: urllib3 cannot parse it


@pytest.mark.parametrize('value, shown', [
    (LEAKY, 'http://***'),
    (f'http://alice:{SECRET}@[bad', 'http://***'),
    (f'http://{SECRET}@[bad', 'http://***'),
    (f'alice:{SECRET}@[bad', '***'),
    (f'http://alice:{SECRET}@host:99999', 'http://***'),
    (f'http://alice:pa@{SECRET}H[bad', 'http://***'),   # '@' in the password: nothing after the scheme shown
])
def test_proxy_credentials_never_echoed(tmp_path, monkeypatch, proxies, value, shown):
    """Review: the value and urllib3's reason ("Failed to parse: 'alice:S3cr3t' is not a valid
    host or port") printed the proxy password. Masked as botocore does, no reason quoted."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY=value)
    [problem] = proxy_settings_problems(_aws_profile(tmp_path, monkeypatch))
    assert SECRET not in problem and 'alice' not in problem
    assert problem == (f"HTTPS_PROXY is {shown!r}: not a proxy URL botocore can use; write http://host:port"
                       " (percent-encode special characters of the user name / password: %2F, %23, %40),"
                       " or unset it")


def test_proxy_without_credentials_keeps_its_reason(tmp_path, monkeypatch, proxies):
    """Neighbour: no user info, nothing to hide: the value and the reason as before."""
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY='http://host:99999')
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == [
        "HTTPS_PROXY is 'http://host:99999': not a proxy URL botocore can use (Failed to parse: "
        "http://host:99999); write http://host:port, or unset it"]


def test_valid_proxy_with_credentials_passes(tmp_path, monkeypatch, proxies):
    from kosty.providers.aws.boto_session import proxy_settings_problems
    proxies(HTTPS_PROXY='http://alice:p%2Fw@127.0.0.1:3128')   # percent-encoded: usable
    assert proxy_settings_problems(_aws_profile(tmp_path, monkeypatch)) == []


@pytest.mark.parametrize('args', [['audit', '--region', 'us-east-1'], ['ec2', 'audit', '--region', 'us-east-1'],
                                  ['audit', '--profiles', '--output', 'json'],
                                  ['audit', '--profiles', '--output', 'all']], ids=' '.join)
def test_proxy_secret_in_no_output(tmp_path, monkeypatch, proxies, args):
    """The reviewer's reproduction: `audit --profiles --output json` wrote the password to stdout
    and output/kosty_summary_*.json. Nowhere now (stdout, stderr, every file written)."""
    proxies(HTTPS_PROXY=LEAKY)
    outcome, scans = _cli(tmp_path, monkeypatch, args, config='profiles:\n  a:\n    aws_profile: p\n  b: {}\n')
    assert outcome.exit_code == 1, outcome.output
    assert "'http://***'" in outcome.output
    assert SECRET not in outcome.output and scans == []
    written = [p for p in tmp_path.rglob('*') if p.is_file() and 'output' in p.parts]
    if '--profiles' in args:
        assert any(p.name.startswith('kosty_summary_') for p in written)
    for path in written:
        assert SECRET not in path.read_text(encoding='utf-8', errors='replace'), path


@posix
def test_proxy_secret_not_printed_by_kosty(kosty, fake_aws):
    result = kosty(['ec2', 'audit'], endpoint=fake_aws['ok'], HTTP_PROXY=f'http://alice:{SECRET}/pw@127.0.0.1:3128')
    assert result.returncode == 1, result.stderr[-2000:]
    assert "HTTP_PROXY is 'http://***'" in result.stderr
    assert SECRET not in result.stderr + result.stdout


CUT = f"{'z' * 200}… (5000 characters)"


@pytest.mark.parametrize('save_to, start', [
    ('S3://' + 'z' * 4995, "'save_to' 'S3://"),
    ('s3://' + 'z' * 4994 + '!', "'save_to' 's3://"),
    ('out​/' + 'z' * 4995, "'save_to' 'out"),
])
def test_save_to_value_cut(tmp_path, save_to, start):
    import json
    message = _config_error(tmp_path, f'default:\n  regions: [us-east-1]\n  save_to: {json.dumps(save_to)}\n')
    assert message.startswith(start) and '… (5000 characters)' in message and len(message) < 700, message


def test_save_to_option_cut():
    from kosty.core.config import save_to_problem
    problem = save_to_problem('s3:/' + 'z' * 4996)
    assert problem.startswith("'s3:/") and '… (5000 characters) is not an S3 URL' in problem


def test_short_save_to_value_whole():
    from kosty.core.config import save_to_problem
    assert save_to_problem('S3://bkt/') == ("'S3://bkt/' is not an S3 URL: write s3://bucket/path (lowercase s3, "
                                            "two slashes, no spaces around)")


def test_duplicate_key_cut(tmp_path, capsys):
    _config(tmp_path, f"default:\n  regions: [us-east-1]\n? {'z' * 5000}\n: 1\n? {'z' * 5000}\n: 2\n")
    err = capsys.readouterr().err
    assert f"duplicate key '{CUT}' (line 5)" in err and len(err) < 1500


def test_profile_names_cut(tmp_path):
    long = 'z' * 5000
    assert _config_error(tmp_path, f"profiles:\n  ? {long}\n  : [a]\n") == (
        f"{tmp_path / 'kosty.yaml'}: profile '{CUT}' must be a mapping")
    assert _config_error(tmp_path, f"profiles:\n  ? {long}\n  : {{exclude: [a]}}\n") == (
        f"{tmp_path / 'kosty.yaml'}: 'exclude' of profile '{CUT}' must be a mapping")
    message = _config_error(tmp_path, f"profiles:\n  ? {long}\n  : {{}}\n", profile='y' * 5000)
    assert message == (f"Profile '{'y' * 200}… (5000 characters)' not found ({tmp_path / 'kosty.yaml'})."
                       f" Known profiles: default, {CUT}")
    message = _config_error(tmp_path, f'profiles:\n  ? "{long}\\udcff"\n  : {{}}\n')
    assert message.startswith(f"{tmp_path / 'kosty.yaml'}: profile name '{'z' * 200}'… (5001 characters) is not")


def test_unknown_key_of_long_profile_cut(tmp_path, capsys):
    _config(tmp_path, f"default:\n  regions: [us-east-1]\nprofiles:\n  ? {'z' * 5000}\n  : {{typo: 1}}\n")
    err = capsys.readouterr().err
    assert f"'typo' in profile '{CUT}'" in err and len(err) < 1000


def test_notes_say_what_3130_did_with_an_unlistable_directory():
    """Review: 3.13.0 had no missing-file check: `chmod 000 services/sns; kosty sns audit` said
    "SNS: No issues found", exit 0 (the notes said "Missing plugin", exit 1)."""
    notes = _section_3131()
    assert 'each of its files a "Missing plugin", exit 1' not in notes
    assert ('"Unreadable plugin directory: <dir>": 3.13.0 silently did not run its checks (`chmod 000 '
            'services/sns; kosty sns audit`: "SNS: No issues found", exit 0)') in notes
    assert '3.13.0 did not run its checks and said "No issues found", exit 0' in notes


def test_notes_state_the_bounds_and_the_masking():
    notes = _section_3131()
    assert 'more than 1,000,000 values or 100,000,000' in notes and '100,000 values or 10,000,000' not in notes
    assert "HTTPS_PROXY is 'http://***'" in notes
    config = _doc('docs', 'CONFIGURATION.md')
    assert 'more than 1,000,000 values or 100,000,000 characters' in config
    assert 'the top-level `exclude:` is added to each profile\'s' in config and '`%2F`, `%23`, `%40`' in config


def test_mfa_warning_of_long_profile_cut(tmp_path, capsys):
    _config(tmp_path, f"default:\n  regions: [us-east-1]\nprofiles:\n  ? {'z' * 5000}\n"
                      f"  : {{mfa_serial: 'arn:aws:iam::111111111111:mfa/u'}}\n")
    err = capsys.readouterr().err
    assert f"mfa_serial in profile '{CUT}' is ignored without role_arn" in err and len(err) < 1000


@pytest.mark.parametrize('value, expected', [
    ('s3:///' + 'z' * 4994, f"'s3:///{'z' * 194}'… (5000 characters) has no bucket name: write s3://bucket/path"),
    ('z' * 4999 + '\udcff', f"'{'z' * 200}'… (5000 characters) is not UTF-8 text"),
    ('out/' + 'z' * 4995 + '​', f"'out/{'z' * 196}'… (5000 characters) has invisible characters around a path"
                                    f" segment ('{'z' * 200}'… (4996 characters))"),
])
def test_other_save_to_messages_cut(value, expected):
    from kosty.core.config import save_to_problem
    assert save_to_problem(value).startswith(expected)
