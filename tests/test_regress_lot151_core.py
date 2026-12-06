"""Regression tests of lot 151 (audit 37, core: save_to / output values).

1. A variation selector or tag characters at the END of a value were kept whenever the
   character before them was visible (a letter, `/`): `s3://bkt/reports<VS16>`,
   `s3://bkt/<VS16>` and `s3://bkt/r<tags>` were accepted as save_to and the report was
   uploaded under an invisible key (`PUT /bkt/reports%EF%B8%8F/...`). They are kept now only
   as part of the glyph before them: VS15 / VS16 after an emoji (Extended_Pictographic), a
   flag's tags after U+1F3F4, an ideographic variation selector (or FE00..FE0D) after a CJK
   unified ideograph.
2. Mongolian free variation selectors after a Mongolian letter (`s3://bkt/<A><FVS1>`) are part
   of the text: they were refused (exit 2).
3. A save_to made only of invisible characters (a zero-width space) was not empty
   (`str.strip()` keeps it): `--save-to $'\\u200b'` wrote the report to `./<U+200B>/` and said
   "saved".
4. `audit --profiles` failed a profile over an `output:` it says it ignores ("'output' must
   be one of ..."): the profile was not scanned. As a profile's save_to, an ignored output
   is not validated under --profiles (still validated with --profile).
"""
import pytest

from kosty.core.config import mistyped_s3_url
from tests.test_regress_lot140_core import cli  # noqa: F401 (fixture)
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)

FLAG_SCOTLAND = '\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f'


# --------------------------------------------------------------------------
# 1. / 2. Selectors and tags at the end of an s3: value
# --------------------------------------------------------------------------

REFUSED = {
    'VS16 after a letter': 's3://bkt/reports\ufe0f',
    'VS16 after /': 's3://bkt/\ufe0f',
    'VS15 after a letter': 's3://bkt/r\ufe0e',
    'tags after a letter': 's3://bkt/r\U000e0041\U000e007f',
    'cancel tag alone': 's3://bkt/\U000e007f',
    'black flag + cancel tag, no tag': 's3://bkt/\U0001f3f4\U000e007f',
    'flag tags without cancel tag': 's3://bkt/\U0001f3f4\U000e0067\U000e0062',
    'flag tags after a letter': 's3://bkt/a\U000e0067\U000e0062\U000e007f',
    'tags after a white flag': 's3://bkt/\U0001f3f3\U000e0067\U000e0062\U000e007f',
    'flag with a language tag': 's3://bkt/\U0001f3f4\U000e0001\U000e007f',
    'flag tag below E0020': 's3://bkt/\U0001f3f4\U000e001f\U000e007f',
    'flag then invisible then tags': 's3://bkt/\U0001f3f4\u200b\U000e0067\U000e007f',
    'IVS after a letter': 's3://bkt/r\U000e0100',
    'IVS after /': 's3://bkt/\U000e0100',
    'IVS after an emoji': 's3://bkt/\u2764\U000e0100',
    'IVS after a compatibility ideograph': 's3://bkt/\uf900\U000e0100',
    'VS16 after a kanji': 's3://bkt/\u845b\ufe0f',
    'FE00 after a letter': 's3://bkt/r\ufe00',
    'FE0D after a letter': 's3://bkt/r\ufe0d',
    'FE03 after a kanji (no such sequence)': 's3://bkt/\u845b\ufe03',
    'FE0D after a kanji': 's3://bkt/\u845b\ufe0d',
    'two VS16 after an emoji': 's3://bkt/\u2764\ufe0f\ufe0f',
    'VS16 after a keycap base without U+20E3': 's3://bkt/1\ufe0f',
    'VS16 after a skin tone': 's3://bkt/\U0001f3fb\ufe0f',
    'VS16 after a regional indicator': 's3://bkt/\U0001f1eb\ufe0f',
    'FVS after a Latin letter': 's3://bkt/a\u180b',
    'FVS after /': 's3://bkt/\u180c',
    'FVS after a Mongolian digit': 's3://bkt/\u1810\u180b',
    'FVS after U+181F (before the letters)': 's3://bkt/\u181f\u180b',
    'FVS after U+1879 (unassigned)': 's3://bkt/\u1879\u180b',
    'FVS after U+18AB (after the letters)': 's3://bkt/\u18ab\u180b',
    'vowel separator after a letter': 's3://bkt/\u1820\u180e',
    'two FVS': 's3://bkt/\u1820\u180b\u180b',
    'VS16 after a Mongolian letter': 's3://bkt/\u1820\ufe0f',
    'FVS after an emoji': 's3://bkt/\u2764\u180b',
}

ACCEPTED = {
    'emoji + VS16': 's3://bkt/\u2764\ufe0f',
    'emoji + VS15': 's3://bkt/\u263a\ufe0e',
    'cloud + VS16': 's3://bkt/\u2601\ufe0f',
    'white flag + VS16': 's3://bkt/\U0001f3f3\ufe0f',
    'copyright + VS16 (first emoji code point)': 's3://bkt/\u00a9\ufe0f',
    'double exclamation (Po) + VS16': 's3://bkt/\u203c\ufe0f',
    'wavy dash (Pd) + VS16': 's3://bkt/\u3030\ufe0f',
    'left-right arrow (Sm) + VS16': 's3://bkt/\u2194\ufe0f',
    'emoji of Unicode 14 + VS16': 's3://bkt/\U0001fae0\ufe0f',
    'reserved pictographic code point + VS16': 's3://bkt/\U0001fffd\ufe0f',
    'ZWJ sequence ending in VS16': 's3://bkt/\U0001f3f3\ufe0f\u200d\u26a7\ufe0f',
    'ZWJ sequence (eye in speech bubble)': 's3://bkt/\U0001f441\ufe0f\u200d\U0001f5e8\ufe0f',
    'rainbow flag': 's3://bkt/\U0001f3f3\ufe0f\u200d\U0001f308',
    'keycap 1': 's3://bkt/1\ufe0f\u20e3',
    'keycap #': 's3://bkt/#\ufe0f\u20e3',
    'flag of Scotland': 's3://bkt/' + FLAG_SCOTLAND,
    'flag tag E0020 and E007E': 's3://bkt/\U0001f3f4\U000e0020\U000e007e\U000e007f',
    'kanji + IVS': 's3://bkt/\u845b\U000e0100',
    'kanji + last IVS': 's3://bkt/\u845b\U000e01ef',
    'extension A ideograph + IVS': 's3://bkt/\u3400\U000e0101',
    'last BMP unified ideograph + IVS': 's3://bkt/\u9fff\U000e0100',
    'first BMP unified ideograph + IVS': 's3://bkt/\u4e00\U000e0100',
    'first BMP unified ideograph + FE00': 's3://bkt/\u4e00\ufe00',
    'extension B ideograph + IVS': 's3://bkt/\U00020b9f\U000e0100',
    'unified ideograph of the compatibility block + IVS': 's3://bkt/\ufa0e\U000e0100',
    'extension H ideograph + IVS': 's3://bkt/\U00031350\U000e0100',
    'CJK compatibility variation sequence': 's3://bkt/\u8c48\ufe00',
    'ideograph + FE02': 's3://bkt/\u349e\ufe02',
    'Mongolian letter + FVS1': 's3://bkt/\u1820\u180b',
    'Mongolian letter + FVS2': 's3://bkt/\u1820\u180c',
    'Mongolian letter + FVS3': 's3://bkt/\u1820\u180d',
    'Mongolian letter + FVS4': 's3://bkt/\u1820\u180f',
    'last Mongolian letter + FVS': 's3://bkt/\u1878\u180b',
    'Mongolian extended letter + FVS': 's3://bkt/\u1880\u180b',
    'last Mongolian extended letter + FVS': 's3://bkt/\u18aa\u180b',
    'combining accent': 's3://bkt/e\u0301',
    'plain key': 's3://bkt/reports/',
    'local path with VS16': 'reports\ufe0f/',   # not an s3: value: never a mistyped URL
}


@pytest.mark.parametrize('value', REFUSED.values(), ids=REFUSED.keys())
def test_selectors_and_tags_without_their_base_are_invisible(value):
    """Bug: accepted, the report was uploaded under an invisible key."""
    assert 'is not an S3 URL' in mistyped_s3_url(value)


@pytest.mark.parametrize('value', ACCEPTED.values(), ids=ACCEPTED.keys())
def test_selectors_and_tags_of_their_glyph_are_text(value):
    """Mongolian free variation selectors were refused; every other one stays accepted."""
    assert mistyped_s3_url(value) == ''


def test_the_pictographic_table_is_sorted_and_disjoint():
    from kosty.core.config import _EXTENDED_PICTOGRAPHIC
    assert all(low <= high for low, high in _EXTENDED_PICTOGRAPHIC)
    assert all(a[1] < b[0] for a, b in zip(_EXTENDED_PICTOGRAPHIC, _EXTENDED_PICTOGRAPHIC[1:]))
    assert len(_EXTENDED_PICTOGRAPHIC) == 156   # emoji-data.txt 17.0, ranges merged
    assert _EXTENDED_PICTOGRAPHIC[0] == (0x00A9, 0x00A9) and _EXTENDED_PICTOGRAPHIC[-1] == (0x1FC00, 0x1FFFD)


def test_vs16_after_a_letter_is_refused_on_the_command_line(cli, tmp_path):
    """Bug: `--save-to 's3://bkt/reports<VS16>'` uploaded to `reports%EF%B8%8F/`, exit 0 / 4."""
    result = cli(['sqs', 'audit', '--save-to', 's3://bkt/reports\ufe0f'])
    assert result.exit_code == 2 and 'is not an S3 URL' in result.output
    result = cli(['sqs', 'audit'], 'default:\n  regions: [us-east-1]\n  output: json\n'
                                   '  save_to: "s3://bkt/reports\\ufe0f"\n')
    assert result.exit_code == 1 and 'is not an S3 URL' in result.output


def test_mongolian_save_to_reaches_the_save_location_check(cli, monkeypatch):
    """Bug: exit 2 ("is not an S3 URL") for a Mongolian key ending in a free variation selector."""
    import kosty.cli.utils as utils
    seen = []

    def validate(ctx, save_to, *a, **k):
        seen.append(save_to)
        ctx.exit(7)
    monkeypatch.setattr(utils, 'session_or_exit', lambda *a, **k: object())
    monkeypatch.setattr(utils, 'validate_save_or_exit', validate)
    result = cli(['sqs', 'audit', '--save-to', 's3://bkt/\u1820\u180b'])
    assert seen == ['s3://bkt/\u1820\u180b'], result.output


# --------------------------------------------------------------------------
# 3. A save_to of invisible characters only is empty
# --------------------------------------------------------------------------

INVISIBLE_ONLY = ['\u200b', '\u2060\ufe0f', '\ufeff', '\u200d', '\ufe0f', '\U000e0100', ' \u200b ']


@pytest.mark.parametrize('value', INVISIBLE_ONLY, ids=[repr(v) for v in INVISIBLE_ONLY])
def test_blank(value):
    from kosty.core.config import blank
    assert blank(value)


@pytest.mark.parametrize('value', ['r', '\u2764\ufe0f', '\u200bx', '.', '\u0301'])
def test_not_blank(value):
    from kosty.core.config import blank
    assert not blank(value)


@pytest.mark.parametrize('args', [['sqs', 'audit'], ['ai', 'audit'], ['audit'], ['iam', 'check-root-mfa'],
                                  ['audit', '--profiles']], ids=' '.join)
def test_invisible_only_save_to_option_is_empty(cli, tmp_path, args):
    """Bug: `--save-to $'\\u200b'` wrote ./<U+200B>/kosty_...json and said "saved"."""
    result = cli(args + ['--save-to', '\u200b'])
    assert result.exit_code == 2 and "'--save-to': is empty" in result.output, result.output
    assert not [p for p in tmp_path.rglob('*') if p.suffix in ('.json', '.csv')]


@pytest.mark.parametrize('args', [['sqs', 'audit'], ['ai', 'audit'], ['audit'], ['audit', '--profiles']],
                         ids=' '.join)
def test_invisible_only_save_to_in_kosty_yaml_is_empty(cli, monkeypatch, args):
    """`save_to: "\\u200b"` under default: is a configuration error, as `save_to: ""` (exit 1)."""
    import kosty.cli.utils as utils

    def no_credentials(*a, **k):
        raise AssertionError('credentials looked up before the config error')
    monkeypatch.setattr(utils, 'session_or_exit', no_credentials)
    result = cli(args, 'default:\n  regions: [us-east-1]\n  output: json\n  save_to: "\\u200b"\n')
    assert result.exit_code == 1 and "'save_to' is empty" in result.output, result.output


@pytest.mark.parametrize('args', [['sqs', 'audit', '--profile', 'p'], ['ai', 'audit', '--profile', 'p'],
                                  ['iam', 'check-root-mfa', '--profile', 'p'], ['audit', '--profile', 'p']],
                         ids=lambda a: ' '.join(a[:2]))
def test_profile_invisible_only_save_to_is_empty_where_used(cli, monkeypatch, args):
    """A profile's save_to is checked where it is used (resolve_output, `kosty audit`)."""
    import kosty.cli.utils as utils
    import kosty.cli as cli_module

    def no_credentials(*a, **k):
        raise AssertionError('credentials looked up before the config error')
    monkeypatch.setattr(utils, 'session_or_exit', no_credentials)
    monkeypatch.setattr(cli_module, 'session_or_exit', no_credentials, raising=False)
    result = cli(args, 'default:\n  regions: [us-east-1]\n  output: json\nprofiles:\n  p:\n'
                       '    save_to: "\\u2060\\u200b"\n')
    assert result.exit_code == 1 and "'save_to' is empty" in result.output, result.output


def test_profile_invisible_only_save_to_is_ignored_by_profiles(tmp_path):
    """As an empty one: a profile's save_to is not used by --profiles (no error)."""
    from kosty.core.config import ConfigManager
    (tmp_path / 'k.yaml').write_text('profiles:\n  p:\n    regions: [us-east-1]\n    save_to: "\\u200b"\n')
    ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile='p')   # no ConfigValidationError


def test_emoji_save_to_is_not_empty(cli, monkeypatch):
    import kosty.cli.utils as utils
    seen = []

    def validate(ctx, save_to, *a, **k):
        seen.append(save_to)
        ctx.exit(7)
    monkeypatch.setattr(utils, 'session_or_exit', lambda *a, **k: object())
    monkeypatch.setattr(utils, 'validate_save_or_exit', validate)
    cli(['sqs', 'audit', '--save-to', '\u2764\ufe0f'])
    assert seen == ['\u2764\ufe0f']


# --------------------------------------------------------------------------
# 4. --profiles: a profile's ignored output is not validated
# --------------------------------------------------------------------------

PROFILE_BAD_OUTPUT = 'default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n  b:\n    output: xml\n'


def test_profile_output_is_not_validated_under_profiles(tmp_path):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / 'k.yaml').write_text(PROFILE_BAD_OUTPUT)
    ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile='b', multi_profile=True)
    with pytest.raises(ConfigValidationError, match="'output' must be one of"):
        ConfigManager(config_file=str(tmp_path / 'k.yaml'), profile='b')   # used alone: validated
    (tmp_path / 'd.yaml').write_text('default:\n  output: xml\nprofiles:\n  b: {}\n')
    with pytest.raises(ConfigValidationError, match="'output' must be one of"):
        # the default block's output is used by --profiles: validated
        ConfigManager(config_file=str(tmp_path / 'd.yaml'), profile='b', multi_profile=True)
    (tmp_path / 'e.yaml').write_text('default:\n  output: json\nprofiles:\n  b:\n    output: xml\n    max_workers: 0\n')
    with pytest.raises(ConfigValidationError) as error:
        # only the output is skipped: the profile's other keys are still validated
        ConfigManager(config_file=str(tmp_path / 'e.yaml'), profile='b', multi_profile=True)
    assert 'output' not in str(error.value)


def test_runner_builds_profile_configs_for_profiles(tmp_path, monkeypatch):
    """Every ConfigManager of a profile built by the runner (MFA probe, prepared session,
    the scan itself) skips the profile's ignored output."""
    from kosty.core import multi_profile_runner as mpr
    (tmp_path / 'k.yaml').write_text(PROFILE_BAD_OUTPUT)
    runner = mpr.MultiProfileRunner(config_file=str(tmp_path / 'k.yaml'))
    built = []
    real = mpr.ConfigManager

    def spy(*a, **k):
        built.append(k.get('multi_profile'))
        return real(*a, **k)
    monkeypatch.setattr(mpr, 'ConfigManager', spy)
    runner._may_ask_mfa('b', {})
    runner._prepare_session('b', {})
    result = runner._run_profile_audit('b', {}, prepared=RuntimeError('stop after the config'))
    assert built == [True, True, True]
    assert 'stop after the config' in result['error'] and 'output' not in result['error']


@pytest.mark.parametrize('args', [['audit', '--profile', 'b'], ['sqs', 'audit', '--profile', 'b'],
                                  ['ai', 'audit', '--profile', 'b']], ids=lambda a: ' '.join(a[:2]))
def test_profile_output_is_validated_with_profile(cli, args):
    result = cli(args, PROFILE_BAD_OUTPUT)
    assert result.exit_code == 1 and "'output' must be one of" in result.output


def test_profiles_scans_a_profile_with_an_ignored_output(kosty):
    """Bug: "profile 'b': output ignored by --profiles", then b failed ("'output' must be one
    of ...") and was not scanned (exit 1)."""
    result = kosty(['audit', '--profiles'], config=PROFILE_BAD_OUTPUT)
    assert "profile 'b': output ignored by --profiles" in result.stderr
    assert "must be one of" not in result.stderr + result.stdout
    assert '[b] Starting audit' in result.stderr and 'Failed: 0' in result.stdout
    assert result.returncode == 0, result.stderr[-2000:]
