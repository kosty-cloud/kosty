"""Regression tests of lot 154 (audit 38, core: save_to values, network-share timeouts,
client timeouts outside the engine).

1. (M1) `save_to: ~` in kosty.yaml (an unquoted `~`: YAML null) was taken as unset: the report
   went to the current directory, "saved", exit 0, while the docs say `~` is the home
   directory. A save_to key with a null value (`~`, `null`, nothing after the colon) is a
   config error now (exit 1, before the credentials): quote "~" or remove the key.
2. (M2) The 10 s network-share timeout did not cover a hung mount: Path.resolve() (in
   confine_local_path) and is_dir() ran outside it, before the timed mkdir / write: a hung
   NFS / SMB mount blocked kosty forever. They run inside the same timeout now (10 s
   validation, 30 s write).
3. (L1) kosty.yaml read_timeout / connect_timeout / max_retries did not reach the
   `--save-to s3://` client, the startup STS client nor the AssumeRole STS client of
   role_arn: an S3 that never answers took 180 s with `read_timeout: 2, max_retries: 0`.
4. (L2) A profile's `save_to: 123` was refused with `--profile b` even when `--save-to`
   replaced it (an empty or invisible one replaced was accepted): a profile's save_to of any
   type is validated only where it is used.
5. (L3) Under `--profiles`, a profile's `save_to_allow_outside` (ignored there) was not said
   ignored, and an invalid one ("yes") failed the profile.
6. (L4) The path-segment rule refused visible values (an Arabic number sign or end of ayah
   starting a segment, an Arabic letter + ZWJ) and
   accepted U+1D159 MUSICAL SYMBOL NULL NOTEHEAD (drawn empty, as U+2800).
7. (L5) `--save-to s3://` / `s3:///x/` (no bucket) passed the argument check and failed after
   the credentials ("Parameter validation failed", exit 1, or 3).
"""
import asyncio
import os
import pathlib
import subprocess
import sys
import threading
import time

import pytest

from kosty.core.config import ConfigManager, blank, save_to_problem
from kosty.core.exceptions import AuthenticationError, ConfigValidationError
from kosty.core.storage import StorageManager
from tests.test_regress_lot140_core import cli  # noqa: F401 (fixture)
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)

ROOT = os.path.join(os.path.dirname(__file__), '..')


@pytest.fixture
def credentials_asked(monkeypatch):
    """Record each credentials lookup and fail it (exit 3): a config error must come first."""
    asked = []

    def get_aws_session(self, region=None):
        asked.append(self.profile)
        raise AuthenticationError('test: no credentials')
    monkeypatch.setattr(ConfigManager, 'get_aws_session', get_aws_session)
    return asked


def _manager(tmp_path, text, **kwargs):
    (tmp_path / 'k.yaml').write_text(text, encoding='utf-8')
    return ConfigManager(config_file=str(tmp_path / 'k.yaml'), **kwargs)


def _reports(tmp_path):
    return sorted(str(p.relative_to(tmp_path)) for p in tmp_path.rglob('kosty_*') if p.suffix in ('.json', '.csv'))


# --------------------------------------------------------------------------
# 1. save_to: ~ (YAML null)
# --------------------------------------------------------------------------

NULLS = ['~', 'null', 'Null', 'NULL', '', '~   # home']


@pytest.mark.parametrize('value', NULLS)
def test_null_save_to_in_default_block_is_a_config_error(tmp_path, value):
    with pytest.raises(ConfigValidationError, match="'save_to' is null") as error:
        _manager(tmp_path, f'default:\n  save_to: {value}\n')
    assert 'save_to: "~"' in str(error.value) and 'remove the key' in str(error.value)


def test_null_save_to_in_profiles_default_block_is_a_config_error(tmp_path):
    with pytest.raises(ConfigValidationError, match="'save_to' is null"):
        _manager(tmp_path, 'profiles:\n  default:\n    save_to: ~\n  a: {}\n', profile='a')
    with pytest.raises(ConfigValidationError, match="'save_to' is null"):   # --profiles: base config
        _manager(tmp_path, 'default:\n  save_to: ~\nprofiles:\n  a: {}\n', profile='default')


@pytest.mark.parametrize('text', ['default:\n  save_to: "~"\n', "default:\n  save_to: '~/r/'\n",
                                  'default:\n  output: json\n', 'default: {}\n',
                                  'default:\n  role_arn: ~\n  output: ~\n  max_accounts: ~\n',
                                  'default:\n  save_to: r/\nprofiles:\n  b:\n    role_arn: null\n'])
def test_quoted_tilde_and_other_null_keys_are_accepted(tmp_path, text):
    """No over-correction: a quoted "~", no save_to, and null for the keys whose null is
    documented as "unset" (role_arn ..., output, max_accounts) stay valid."""
    _manager(tmp_path, text)
    if 'profiles' in text:
        _manager(tmp_path, text, profile='b')


def test_profile_null_save_to_is_checked_where_used(tmp_path):
    text = 'default:\n  save_to: r/\nprofiles:\n  b:\n    save_to: ~\n'
    _manager(tmp_path, text, profile='b')                       # --save-to may replace it
    _manager(tmp_path, text, profile='b', multi_profile=True)   # --profiles ignores it


@pytest.mark.parametrize('args', [['sqs', 'audit'], ['audit'], ['ai', 'audit'], ['iam', 'check-root-mfa']],
                         ids=' '.join)
def test_null_save_to_exits_1_before_credentials(cli, credentials_asked, tmp_path, args):
    result = cli(args, 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: ~\n')
    assert result.exit_code == 1 and "'save_to' is null" in result.output, result.output
    assert credentials_asked == []


@pytest.mark.parametrize('args', [['sqs', 'audit', '--profile', 'b'], ['audit', '--profile', 'b'],
                                  ['ai', 'audit', '--profile', 'b'], ['--profile', 'b', 'sqs', 'audit']],
                         ids=' '.join)
def test_profile_null_save_to_exits_1_where_used(cli, credentials_asked, args):
    config = 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: r/\nprofiles:\n  b:\n    save_to: ~\n'
    result = cli(args, config)
    assert result.exit_code == 1 and "'save_to' is null" in result.output, result.output
    # how to get the old "unset" (the report in the current directory) back
    assert '"." for the current directory' in result.output
    assert credentials_asked == []
    # replaced by --save-to: not used, not validated (the credentials are asked next)
    result = cli(args + ['--save-to', 'ok/'], config)
    assert result.exit_code == 3 and credentials_asked == ['b'], result.output


def test_null_save_to_writes_nothing(kosty, tmp_path):
    """End to end: the report went to the current directory, "saved", exit 0."""
    for config in ('default:\n  output: json\n  save_to: ~\n',
                   'default:\n  output: json\n  save_to: ~\n  save_to_allow_outside: true\n'):
        result = kosty(['sqs', 'audit'], config=config)
        assert result.returncode == 1, result.stderr[-2000:]
        assert 'save_to: "~"' in result.stderr
        assert _reports(tmp_path) == []


def test_profiles_ignore_a_profile_null_save_to(kosty, tmp_path):
    result = kosty(['audit', '--profiles'], config='default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n'
                                                   '  b:\n    save_to: ~\n')
    assert "profile 'b': save_to ignored by --profiles" in result.stderr
    assert 'Failed: 0' in result.stdout and result.returncode == 0, result.stderr[-2000:]
    result = kosty(['audit', '--profiles'], config='default:\n  save_to: ~\nprofiles:\n  a: {}\n')
    assert result.returncode == 1 and "'save_to' is null" in result.stderr, result.stderr[-2000:]


# --------------------------------------------------------------------------
# 4. A profile's save_to of any type: validated only where it is used
# --------------------------------------------------------------------------

PROFILE_VALUES = {'int': ('123', "must be a path"), 'list': ('[a, b]', "must be a path"),
                  'bool': ('true', "must be a path"), 'mapping': ('{x: 1}', "must be a path"),
                  'null': ('~', "'save_to' is null"), 'empty': ('""', "'save_to' is empty"),
                  'invisible segment': ('"x\\u200b/"', 'invisible characters'),
                  'mistyped s3': ('"S3://bkt/"', 'is not an S3 URL')}


@pytest.mark.parametrize('name', PROFILE_VALUES)
def test_profile_save_to_is_not_validated_by_the_config_loader(tmp_path, name):
    value, _message = PROFILE_VALUES[name]
    _manager(tmp_path, f'profiles:\n  b:\n    save_to: {value}\n', profile='b')
    _manager(tmp_path, f'profiles:\n  b:\n    save_to: {value}\n', profile='b', multi_profile=True)


@pytest.mark.parametrize('args', [['sqs', 'audit', '--profile', 'b'], ['audit', '--profile', 'b'],
                                  ['ai', 'audit', '--profile', 'b']], ids=' '.join)
@pytest.mark.parametrize('name', PROFILE_VALUES)
def test_profile_save_to_replaced_by_the_option_is_not_validated(cli, credentials_asked, args, name):
    """Bug: `save_to: 123` with `--profile b --save-to ok/` exited 1, while `save_to: ""`
    replaced by --save-to was accepted (docs/MULTI_PROFILE_GUIDE.md: validated "when no
    `--save-to` replaces it")."""
    value, message = PROFILE_VALUES[name]
    config = f'default:\n  regions: [us-east-1]\n  output: json\nprofiles:\n  b:\n    save_to: {value}\n'
    result = cli(args + ['--save-to', 'ok/'], config)
    assert result.exit_code == 3 and credentials_asked == ['b'], result.output
    result = cli(args, config)
    assert result.exit_code == 1 and message in result.output, result.output
    assert credentials_asked == ['b']   # (the first run's only)


def test_replaced_profile_save_to_writes_to_the_option(kosty, tmp_path):
    result = kosty(['sqs', 'audit', '--profile', 'b', '--output', 'json', '--save-to', 'ok/'],
                   config='profiles:\n  b:\n    save_to: 123\n')
    assert result.returncode == 0, result.stderr[-2000:]
    assert [p.split(os.sep)[0] for p in _reports(tmp_path)] == ['ok']


@pytest.mark.parametrize('args', [['sqs', 'audit'], ['audit']], ids=' '.join)
def test_valid_kosty_yaml_save_to_is_used(kosty, tmp_path, args):
    """Unchanged: a valid save_to of kosty.yaml (default block, or the profile's) is where the
    report goes."""
    config = 'default:\n  output: json\n  save_to: rep/\nprofiles:\n  b:\n    save_to: prof/\n'
    result = kosty(args, config=config)
    assert result.returncode == 0, result.stderr[-2000:]
    result = kosty(args + ['--profile', 'b'], config=config)
    assert result.returncode == 0, result.stderr[-2000:]
    assert sorted({p.split(os.sep)[0] for p in _reports(tmp_path)}) == ['prof', 'rep']


def test_default_block_save_to_is_still_validated_when_replaced(cli, credentials_asked):
    """Unchanged: the default block is validated whatever the command line says."""
    for value in ('123', '~', '""'):
        result = cli(['sqs', 'audit', '--save-to', 'ok/'], f'default:\n  save_to: {value}\n')
        assert result.exit_code == 1, result.output
    assert credentials_asked == []


# --------------------------------------------------------------------------
# 5. --profiles and a profile's save_to_allow_outside
# --------------------------------------------------------------------------

def test_profile_save_to_allow_outside_not_validated_under_profiles(tmp_path):
    text = 'profiles:\n  b:\n    save_to_allow_outside: "yes"\n'
    _manager(tmp_path, text, profile='b', multi_profile=True)
    with pytest.raises(ConfigValidationError, match="'save_to_allow_outside' must be boolean"):
        _manager(tmp_path, text, profile='b')   # used alone: validated
    with pytest.raises(ConfigValidationError, match="'save_to_allow_outside' must be boolean"):
        _manager(tmp_path, 'default:\n  save_to_allow_outside: "yes"\nprofiles:\n  b: {}\n',
                 profile='b', multi_profile=True)   # the default block's is used: validated


def test_profiles_say_save_to_allow_outside_is_ignored(tmp_path, capsys):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    (tmp_path / 'k.yaml').write_text('profiles:\n  a:\n    save_to_allow_outside: true\n'
                                     '  b:\n    output: json\n    save_to: r/\n    save_to_allow_outside: false\n'
                                     '  c:\n    output: csv\n  d: {}\n'
                                     '  e:\n    output: csv\n    save_to_allow_outside: true\n', encoding='utf-8')
    MultiProfileRunner(config_file=str(tmp_path / 'k.yaml'))
    err = capsys.readouterr().err
    assert "profile 'a': save_to_allow_outside ignored by --profiles" in err
    assert "profile 'b': output, save_to and save_to_allow_outside ignored by --profiles" in err
    assert "profile 'c': output ignored by --profiles" in err
    assert "profile 'd'" not in err
    assert "profile 'e': output and save_to_allow_outside ignored by --profiles" in err


def test_profiles_scan_a_profile_with_an_invalid_save_to_allow_outside(kosty):
    """Bug: "[b] ✗ Failed: 'save_to_allow_outside' must be boolean", b not scanned, exit 1."""
    result = kosty(['audit', '--profiles'], config='default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n'
                                                   '  b:\n    save_to_allow_outside: "yes"\n')
    assert "profile 'b': save_to_allow_outside ignored by --profiles" in result.stderr
    assert 'must be boolean' not in result.stderr + result.stdout
    assert 'Failed: 0' in result.stdout and result.returncode == 0, result.stderr[-2000:]


# --------------------------------------------------------------------------
# 6. The path-segment rule: visible characters accepted, U+1D159 refused
# --------------------------------------------------------------------------

VISIBLE = {
    # Prepended_Concatenation_Mark (PropList.txt): drawn, spanning the digits after them
    'Arabic number sign + digits': 'out/\u0600\u0661\u0662/',
    'Arabic sign sanah + year': 'out/\u0601\u0662\u0660\u0662\u0666/',
    'Arabic footnote marker': 'out/\u0602\u0661/',
    'Arabic sign safha': 'out/\u0603\u0661/',
    'Arabic sign samvat': 'out/\u0604\u0661/',
    'Arabic number mark above': 'out/\u0605\u0661/',
    'end of ayah + digit': 'out/\u06dd\u0661/',
    'Syriac abbreviation mark': 'out/\u070f\u0710\u0712/',
    'Arabic pound mark above': 'out/\u0890\u0661/',
    'Arabic piastre mark above': 'out/\u0891\u0661/',
    'disputed end of ayah': 'out/\u08e2\u0661/',
    'Kaithi number sign': 'out/\U000110bd\u0967/',
    'Kaithi number sign above': 'out/\U000110cd\u0967/',
    'end of ayah alone (drawn)': 'out/\u06dd/',
    'number sign in S3': 's3://bkt/\u0600\u0661/',
    # ZWJ after a letter that joins to the next one (ArabicShaping.txt: D / L): its joining form
    'heh + ZWJ (initial form)': 'out/\u0647\u200d/',
    'beh + ZWJ': 'out/\u0628\u200d/x',
    'lam + ZWJ in S3': 's3://bkt/\u0644\u200d',
    'farsi yeh + ZWJ': 'out/\u06cc\u200d/',
    'Syriac beth + ZWJ': 'out/\u0712\u200d/',
    'NKo letter + ZWJ': 'out/\u07ca\u200d/',
    'Mongolian a + ZWJ': 'out/\u1820\u200d/',
    'Phags-pa ka + ZWJ': 'out/\ua840\u200d/',
    'Manichaean (left-joining) + ZWJ': 'out/\U00010acd\u200d/',
    'Adlam letter + ZWJ': 'out/\U0001e900\u200d/',
    # lot 151, unchanged
    'virama + ZWJ': 'out/\u0928\u094d\u200d/x',
    'emoji + VS16': 'out/\u2764\ufe0f/',
    'Persian ZWNJ inside': 'out/\u06af\u0632\u0627\u0631\u0634\u200c\u0647\u0627/',
}

INVISIBLE = {
    'null notehead alone': 'out/\U0001d159/',
    'null notehead after a letter': 'out/x\U0001d159',
    'null notehead before a letter': 'out/\U0001d159x/',
    'null notehead in S3': 's3://bkt/\U0001d159/',
    # ZWJ after a letter that does not join to the next one, or anywhere else
    'alef + ZWJ (right-joining)': 'out/\u0627\u200d/',
    'teh marbuta + ZWJ': 'out/\u0629\u200d/',
    'dal + ZWJ': 'out/\u062f\u0630\u200d/',
    'Arabic digit + ZWJ': 'out/\u0661\u200d/',
    'hamza (non-joining) + ZWJ': 'out/\u0621\u200d/',
    'tatweel + ZWJ (join-causing)': 'out/\u0640\u200d/',
    'heh + ZWNJ': 'out/\u0647\u200c/',
    'heh + two ZWJ': 'out/\u0647\u200d\u200d/',
    'Latin + ZWJ': 'out/a\u200d/',
    'ZWJ before heh': 'out/\u200d\u0647/',
    'ZWJ alone': 'out/\u200d/',
    # Hangul fillers: refused even with the jamo of their syllable block (review of lot 154):
    # U+1100 U+1160 displays as U+1100, a folder that looks like `out/\u1100/`
    'leading jamo + vowel filler': 'out/\u1100\u1160/',
    'extended-A leading jamo + vowel filler': 'out/\ua960\u1160/',
    'choseong filler + vowel': 'out/\u115f\u1161/',
    'choseong filler + extended-B vowel': 'out/\u115f\ud7b0/',
    'both fillers + trailing jamo': 'out/\u115f\u1160\u11a8/',
    'filler syllable in S3': 's3://bkt/\u115f\u1161',
    'vowel filler alone': 'out/\u1160/',
    'choseong filler alone': 'out/\u115f/',
    'both fillers': 'out/\u115f\u1160/',
    'vowel filler after a Latin letter': 'out/a\u1160/',
    'vowel filler after a vowel': 'out/\u1161\u1160/',
    'vowel filler after a syllable': 'out/\uac00\u1160/',
    'two vowel fillers': 'out/\u1100\u1160\u1160/',
    'choseong filler before a Latin letter': 'out/\u115fa/',
    'choseong filler before a leading jamo': 'out/\u115f\u1100/',
    'both fillers + Latin': 'out/\u115f\u1160a/',
    'both fillers after a letter': 'out/x\u115f\u1160/',
    'vowel filler first': 'out/\u1160\u1161/',
    'Hangul filler': 'out/\u3164/',
    'halfwidth Hangul filler': 'out/\uffa0x/',
    # a prepended concatenation mark does not make a character after it visible
    'number sign + ZWSP': 'out/\u0600\u200b/',
    'ZWSP + number sign': 'out/\u200b\u0600/',
    # lot 151, unchanged
    'ZWSP': 'out/\u200b/', 'NBSP': 'out/x\u00a0', 'braille blank': 'out/\u2800/',
    'Mongolian vowel separator': 'out/x\u180e', 'CGJ': 'out/x\u034f', 'ALM': 'out/x\u061c',
    'soft hyphen': 'out/\u00ad', 'BOM': '\ufeffreports', 'RLO': 'out/\u202e/',
    'bare tag': 'x/\U000e0020', 'truncated ZWJ sequence': 'out/\u2764\u200d',
    'Hangul jungseong filler': 'out/x\u1160',
}


@pytest.mark.parametrize('name', VISIBLE)
def test_visible_segment_accepted(name):
    assert save_to_problem(VISIBLE[name]) == ''


@pytest.mark.parametrize('name', INVISIBLE)
def test_invisible_segment_refused(name):
    problem = save_to_problem(INVISIBLE[name])
    assert 'invisible characters' in problem or 'is not an S3 URL' in problem, problem


@pytest.mark.parametrize('value', ['\U0001d159', '\u115f\u1160', '\u200d\u1160', '\u1160'])
def test_blank_values(value):
    assert blank(value)


@pytest.mark.parametrize('value', ['\u0600', '\u06dd', '\u115f\u1161', '\u1100\u1160', '\u0647\u200d'])
def test_not_blank_values(value):
    assert not blank(value)


def test_heh_zwj_save_to_reaches_the_save_location_check(cli, credentials_asked):
    """End to end: exit 2 ("invisible characters") before, the credentials are asked now."""
    result = cli(['sqs', 'audit', '--save-to', 'out/\u0647\u200d/'])
    assert result.exit_code == 3 and credentials_asked == ['default'], result.output
    result = cli(['sqs', 'audit', '--save-to', 'out/\U0001d159/'])
    assert result.exit_code == 2 and 'invisible characters' in result.output


# --------------------------------------------------------------------------
# 7. s3:// without a bucket
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value', ['s3://', 's3:///', 's3:///x/', 's3:////', 's3:///report.json',
                                   's3://\u0600/x', 's3://\u06dd/', 's3://\u200b/x', 's3:// /x'])
def test_s3_url_without_a_bucket(value):
    """Review: a bucket of a prepended concatenation mark only (drawn, so no longer an
    invisible segment) failed after the credentials."""
    assert 'no bucket name' in save_to_problem(value)


@pytest.mark.parametrize('value', ['s3://\u0600bkt/x', 's3://bkt\u06dd/', 's3://\u200bbkt/'])
def test_s3_bucket_with_a_format_character_around_it(value):
    assert 'invisible characters around its bucket name' in save_to_problem(value)


@pytest.mark.parametrize('value', ['\u0600s3://bkt/', '\u06dds3://bkt/', '\u070fS3://bkt/', '\U000110bds3:/bkt',
                                   '\u0600\u200bs3://bkt/'])
def test_format_character_before_s3_is_a_mistyped_s3_url(value):
    """Review: a prepended concatenation mark (drawn, kept in a path segment) before `s3:` let
    `$'\\u0600s3://bkt/'` be written to a local ./<U+0600>s3:/bkt/ directory, exit 0 (2 at
    972a899)."""
    assert 'is not an S3 URL' in save_to_problem(value)


def test_format_character_before_s3_exits_2_and_1(cli, credentials_asked, tmp_path):
    result = cli(['sqs', 'audit', '--output', 'json', '--save-to', '\u0600s3://bkt/'])
    assert result.exit_code == 2 and 'is not an S3 URL' in result.output, result.output
    result = cli(['sqs', 'audit'], 'default:\n  output: json\n  save_to: "\\u06dds3://bkt/"\n')
    assert result.exit_code == 1 and 'is not an S3 URL' in result.output, result.output
    result = cli(['sqs', 'audit', '--save-to', 's3://\u0600/x'])
    assert result.exit_code == 2 and 'no bucket name' in result.output, result.output
    assert credentials_asked == [] and _reports(tmp_path) == []


@pytest.mark.parametrize('value', ['s3://bkt', 's3://bkt/', 's3://bkt//a//', 's3://bkt/x/report.json'])
def test_s3_url_with_a_bucket(value):
    assert save_to_problem(value) == ''


@pytest.mark.parametrize('args', [['sqs', 'audit'], ['audit'], ['ai', 'audit'], ['audit', '--profiles']],
                         ids=' '.join)
@pytest.mark.parametrize('value', ['s3://', 's3:///x/'])
def test_s3_url_without_a_bucket_exits_2_before_credentials(cli, credentials_asked, args, value):
    """Bug: "S3 access validation failed: Parameter validation failed", exit 1 after the
    credentials (3 when they are refused)."""
    result = cli(args + ['--save-to', value], 'default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n')
    assert result.exit_code == 2 and 'no bucket name' in result.output, result.output
    assert credentials_asked == []


def test_s3_url_without_a_bucket_in_kosty_yaml_exits_1(cli, credentials_asked):
    result = cli(['sqs', 'audit'], 'default:\n  output: json\n  save_to: "s3:///x/"\n')
    assert result.exit_code == 1 and 'no bucket name' in result.output, result.output
    assert credentials_asked == []


# --------------------------------------------------------------------------
# 2. A hung network mount: resolve() / is_dir() inside the timeout
# --------------------------------------------------------------------------

HUNG = '/Volumes/kosty-lot154-hung'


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
def hang(monkeypatch):
    """hang('resolve' | 'is_dir'): that Path method blocks (8 s at most) under HUNG, as a stat()
    on a hung hard NFS / SMB mount does."""
    released = threading.Event()

    def install(name):
        real = getattr(pathlib.Path, name)

        def blocking(self, *args, **kwargs):
            if str(self).startswith(HUNG):
                released.wait(8)
            return real(self, *args, **kwargs)
        monkeypatch.setattr(pathlib.Path, name, blocking)
    yield install
    released.set()


@pytest.mark.parametrize('method', ['resolve', 'is_dir'])
def test_hung_mount_validation_times_out(timeouts, hang, capsys, method):
    hang(method)
    start = time.monotonic()
    ok = asyncio.run(StorageManager().validate_save_location(HUNG + '/reports/', allow_outside_cwd=True))
    assert time.monotonic() - start < 4   # blocked 8 s (forever on a real mount)
    assert ok is False
    assert 'Network path access timeout' in capsys.readouterr().err
    assert timeouts == [10]   # the documented validation timeout


@pytest.mark.parametrize('method', ['resolve', 'is_dir'])
def test_hung_mount_write_times_out(timeouts, hang, method):
    hang(method)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        asyncio.run(StorageManager().save_file('{}', 'kosty_x.json', HUNG + '/reports/', 'json',
                                               allow_outside_cwd=True))
    assert time.monotonic() - start < 4
    assert timeouts == [30]   # the documented write timeout


def test_network_path_outside_the_cwd_still_refused(timeouts, capsys):
    """The confinement error crosses the timeout thread unchanged (not a timeout)."""
    ok = asyncio.run(StorageManager().validate_save_location(HUNG + '/reports/'))
    err = capsys.readouterr().err
    assert ok is False and 'Refusing to write outside the current directory' in err
    assert 'timeout' not in err and timeouts == [10]


def test_reachable_network_path_still_validated_and_written(timeouts, tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(StorageManager, '_is_network_path', lambda self, path: True)
    manager = StorageManager()
    assert asyncio.run(manager.validate_save_location('share/reports/')) is True
    assert timeouts == [10, 10, 10, 10]   # locate, mkdir, write and delete the probe
    del timeouts[:]
    path = asyncio.run(manager.save_file('{}', 'kosty_x.json', 'share/reports/', 'json'))
    assert path == str(tmp_path.resolve() / 'share' / 'reports' / 'kosty_x.json')
    assert timeouts == [30, 10, 30]       # locate, mkdir, write
    del timeouts[:]
    assert asyncio.run(manager.validate_save_location('share/r.json')) is True
    assert not (tmp_path / 'share' / 'r.json').exists()   # a file name: its folder is probed
    path = asyncio.run(manager.save_file('{}', 'kosty_x.json', 'share/r.json', 'csv'))
    assert path.endswith(os.path.join('share', 'r.csv')) and os.path.exists(path)


def test_local_path_not_timed(timeouts, tmp_path, monkeypatch):
    """Unchanged: a local (not network) path is written directly."""
    monkeypatch.chdir(tmp_path)
    assert asyncio.run(StorageManager().validate_save_location('reports/')) is True
    asyncio.run(StorageManager().save_file('{}', 'kosty_x.json', 'reports/', 'json'))
    assert timeouts == []


_HUNG_SCRIPT = r'''
import asyncio, pathlib, sys, time
sys.path.insert(0, sys.argv[1])
real = pathlib.Path.resolve
def resolve(self, strict=False):
    if str(self).startswith(sys.argv[2]):
        time.sleep(3600)   # a hung hard mount: never returns
    return real(self, strict)
pathlib.Path.resolve = resolve
from kosty.core.storage import StorageManager
inner = StorageManager.__dict__['_run_with_timeout'].__func__
async def short(func, timeout):
    return await inner(func, float(sys.argv[3]))
StorageManager._run_with_timeout = staticmethod(short)
print('start', flush=True)
ok = asyncio.run(StorageManager().validate_save_location(sys.argv[2] + '/r/', allow_outside_cwd=True))
print('validated', ok, flush=True)
'''


def test_hung_thread_does_not_keep_the_process_alive(tmp_path):
    script = tmp_path / 'hung.py'
    script.write_text(_HUNG_SCRIPT, encoding='utf-8')
    start = time.monotonic()
    result = subprocess.run([sys.executable, str(script), ROOT, HUNG, '0.5'], capture_output=True, text=True,
                            timeout=30)
    assert 'validated False' in result.stdout, result.stderr[-2000:]
    assert result.returncode == 0 and time.monotonic() - start < 30


@pytest.mark.skipif(sys.platform == 'win32', reason='SIGINT to a child process')
def test_ctrl_c_stops_a_hung_validation(tmp_path):
    import signal
    script = tmp_path / 'hung.py'
    script.write_text(_HUNG_SCRIPT, encoding='utf-8')
    with subprocess.Popen([sys.executable, str(script), ROOT, HUNG, '600'], stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, text=True) as child:
        try:
            assert child.stdout.readline().strip() == 'start'
            time.sleep(0.5)
            start = time.monotonic()
            child.send_signal(signal.SIGINT)
            _out, err = child.communicate(timeout=20)   # hung forever before the fix
            assert time.monotonic() - start < 10
            assert 'KeyboardInterrupt' in err and child.returncode != 0
        finally:
            if child.poll() is None:
                child.kill()
                child.communicate()


# --------------------------------------------------------------------------
# 3. kosty.yaml timeouts on the S3, startup STS and AssumeRole STS clients
# --------------------------------------------------------------------------

TUNED = 'default:\n  connect_timeout: 3\n  read_timeout: 2\n  max_retries: 0\n'


def _tuned(client, connect=3, read=2, attempts=1):
    config = client.meta.config
    return (config.connect_timeout, config.read_timeout, config.retries.get('total_max_attempts')) == \
        (connect, read, attempts)


@pytest.fixture
def keys(monkeypatch, tmp_path):
    monkeypatch.setenv('AWS_ACCESS_KEY_ID', 'AKIAFAKEFAKEFAKE')
    monkeypatch.setenv('AWS_SECRET_ACCESS_KEY', 'fake')
    (tmp_path / 'awsconfig').write_text('[profile p]\nregion = eu-west-1\n'
                                        '[profile q]\nregion = eu-west-1\nretry_mode = adaptive\n', encoding='utf-8')
    (tmp_path / 'awscreds').write_text('[p]\naws_access_key_id = AKIAFAKEP\naws_secret_access_key = x\n'
                                       '[q]\naws_access_key_id = AKIAFAKEQ\naws_secret_access_key = x\n',
                                       encoding='utf-8')
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'awsconfig'))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'awscreds'))


@pytest.mark.parametrize('auth', ['', '  aws_profile: p\n'], ids=['default chain', 'aws_profile'])
def test_storage_and_startup_sts_clients_use_kosty_yaml_timeouts(tmp_path, keys, auth):
    """Bug: botocore's own defaults whatever kosty.yaml said: an S3 that never answers took
    180 s (3 attempts of 60 s), an STS 183 s."""
    from kosty.providers.aws import session_utils
    session = _manager(tmp_path, TUNED + auth).get_aws_session(region='us-east-1')
    assert _tuned(StorageManager(session=session)._get_s3_client())
    assert _tuned(session_utils._sts(session))
    assert _tuned(session.client('sts'))   # any other client of the session, botocore's too


def test_assume_role_sts_client_uses_kosty_yaml_timeouts(tmp_path, keys, monkeypatch):
    import datetime
    from kosty.providers.aws import assume, session_utils
    stss = []

    def fetcher(sts, params):
        stss.append(sts)
        expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        return lambda: {'access_key': 'AKIAFAKEROLE', 'secret_key': 'x', 'token': 't',
                        'expiry_time': expiry.isoformat()}
    monkeypatch.setattr(assume, '_fetcher', fetcher)
    session = _manager(tmp_path, TUNED + '  role_arn: arn:aws:iam::222222222222:role/R\n').get_aws_session(
        region='us-east-1')
    assert len(stss) == 1 and _tuned(stss[0])   # the AssumeRole STS client
    assert _tuned(StorageManager(session=session)._get_s3_client())   # the role's session
    assert _tuned(session_utils._sts(session))


def test_check_clients_keep_the_same_config(tmp_path, keys):
    """The engine's explicit Config and the session's default agree (no double counting)."""
    from kosty.providers.aws.boto_session import wrap_session
    manager = _manager(tmp_path, TUNED)
    session = manager.get_aws_session(region='us-east-1')
    assert _tuned(wrap_session(session, manager).client('kms', region_name='us-east-1'))


def test_untuned_clients_keep_the_defaults(tmp_path, keys, monkeypatch):
    """No kosty.yaml timeouts: kosty's client defaults, as the check clients (60 s, `standard`
    retries, 4 attempts; botocore alone: 3 attempts in 1.44, `legacy` 5 in 1.43);
    AWS_MAX_ATTEMPTS still applies unless max_retries is set; the profile's retry_mode is kept."""
    session = _manager(tmp_path, 'default: {}\n').get_aws_session(region='us-east-1')
    s3 = StorageManager(session=session)._get_s3_client()
    assert _tuned(s3, 60, 60, 4) and s3.meta.config.retries['mode'] == 'standard'
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '7')
    session = _manager(tmp_path, 'default: {}\n').get_aws_session(region='us-east-1')
    assert _tuned(StorageManager(session=session)._get_s3_client(), 60, 60, 7)
    session = _manager(tmp_path, TUNED).get_aws_session(region='us-east-1')
    assert _tuned(StorageManager(session=session)._get_s3_client())
    session = _manager(tmp_path, 'default:\n  aws_profile: q\n').get_aws_session(region='us-east-1')
    assert StorageManager(session=session)._get_s3_client().meta.config.retries['mode'] == 'adaptive'


# --------------------------------------------------------------------------
# Docs
# --------------------------------------------------------------------------

def _doc(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return ' '.join(fh.read().split())


def test_docs_say_the_new_rules():
    configuration = _doc('docs', 'CONFIGURATION.md')
    assert 'every check\'s AWS clients are created with that `Config`' not in configuration
    assert '`--save-to s3://` upload' in configuration and 'startup STS' in configuration
    assert 'unquoted `save_to: ~`' in configuration
    guide = _doc('docs', 'MULTI_PROFILE_GUIDE.md')
    assert 'when no `--save-to` replaces it (exit 1)' not in guide
    assert 'whatever its type' in guide and '`save_to_allow_outside:`' in guide
    documentation = _doc('docs', 'DOCUMENTATION.md')
    assert 'resolving the path' in documentation
