"""Regression tests of lot 148 (audit 36, core / dependencies).

1. The minimum boto3 / botocore (1.41.2) had no SageMaker ProductionVariant.InstancePools:
   botocore drops a member its model does not have, so sagemaker-001 / -008 never saw a
   variant's instance pools on the minimum versions (their tests skipped there). The minimum
   is 1.43.1, the first botocore with it, everywhere it is pinned.
"""
import os
import re

import botocore
import botocore.session

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
MINIMUM = '1.43.1'   # botocore 1.43.1 added ProductionVariant.InstancePools (1.43.0 had it not)


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as fh:
        return fh.read()


def _version(text):
    return tuple(int(x) for x in text.split('.'))


def test_minimum_boto3_is_the_same_everywhere():
    assert re.search(r'"boto3>=([\d.]+)"', _read('pyproject.toml'))[1] == MINIMUM
    assert re.search(r'^boto3>=([\d.]+)$', _read('requirements.txt'), re.M)[1] == MINIMUM
    ci = _read('.github', 'workflows', 'tests.yml')
    assert f"'boto3=={MINIMUM}' 'botocore=={MINIMUM}'" in ci   # the minimum-versions job tests it


def test_installed_botocore_models_instance_pools():
    """The suite runs on the minimum versions too (CI minimum job): InstancePools must be in
    the model there, or sagemaker-001 / -008 silently miss instance pools."""
    assert _version(botocore.__version__) >= _version(MINIMUM)
    members = botocore.session.get_session().get_service_model('sagemaker').shape_for('ProductionVariant').members
    assert 'InstancePools' in members


def test_no_test_skips_for_an_old_botocore():
    """The InstancePools tests skipped on the minimum botocore and hid the gap."""
    for name in os.listdir(os.path.join(ROOT, 'tests')):
        if name.endswith('.py') and name != os.path.basename(__file__):
            assert 'botocore too old for InstancePools' not in _read('tests', name), name


# --------------------------------------------------------------------------
# 2. Every invisible character around an S3 URL (lot 142 listed ZWSP / BOM only)
# --------------------------------------------------------------------------
import pytest  # noqa: E402

from tests.test_regress_lot140_core import cli  # noqa: E402,F401 (fixture)

INVISIBLE = ['\u2060', '\u200c', '\u200d', '\u180e', '\xad', '\u200b', '\ufeff', '\xa0', '\u3000', '\u2028', '\x0b',
             '\x7f', '\x1f', ' ', '\t', '\n', '\u2009', '\u2029',
             # default-ignorable outside Cf / Z* / Cc (review of lot 148)
             '\u034f', '\ufe0f', '\U000e0100', '\u115f', '\u1160', '\u3164', '\uffa0', '\u17b4', '\u180b',
             '\u180f', '\U0001d173', '\U0001bca0', '\ufff9']   # U+FFF9: format (Cf), not default-ignorable


@pytest.mark.parametrize('char', INVISIBLE, ids=[f'U+{ord(c):04X}' for c in INVISIBLE])
@pytest.mark.parametrize('where', ['before', 'after'])
def test_invisible_characters_around_an_s3_url_are_mistyped(char, where):
    from kosty.core.config import mistyped_s3_url
    value = char + 's3://bkt/r/' if where == 'before' else 's3://bkt/r/' + char
    glyph_part = 0xFE00 <= ord(char) <= 0xFE0F or 0xE0100 <= ord(char) <= 0xE01EF
    if where == 'after' and glyph_part:
        # at the end, a variation selector belongs to the character before it (an emoji)
        assert mistyped_s3_url(value) == ''
    else:
        assert 'is not an S3 URL' in mistyped_s3_url(value)


@pytest.mark.parametrize('value', ['s3://bkt/', 's3://bkt/my report/', 'reports/', '\u2060reports/', 'a\u200bs3:/x',
                                   # an emoji ending the key (variation selector, flag tags): review of lot 148
                                   's3://bkt/\u2764\ufe0f', 's3://bkt/\u2601\ufe0f',
                                   's3://bkt/\U0001f3f4\U000e0067\U000e0062\U000e0073\U000e0063\U000e0074\U000e007f',
                                   's3://bkt/\u845b\U000e0100',
                                   's3://bkt/caf\u00e9/', 'r\u00e9sultats/'])
def test_legitimate_values_are_not_refused(value):
    from kosty.core.config import mistyped_s3_url
    assert mistyped_s3_url(value) == ''


@pytest.mark.parametrize('value', ['s3://bkt/ \ufe0f', 's3://bkt/\u200b\ufe0f', 's3://bkt/\u200b\U000e0067\U000e007f'])
def test_glyph_parts_after_an_invisible_character_are_invisible(value):
    """Review of lot 148: a selector / tags count as part of the key only after a visible character."""
    from kosty.core.config import mistyped_s3_url
    assert 'is not an S3 URL' in mistyped_s3_url(value)


def test_word_joiner_s3_url_writes_nothing_locally(cli, tmp_path):
    """Bug: --save-to '<U+2060>s3://bkt/r/' wrote ./<U+2060>s3:/bkt/r/kosty_...json, exit 0."""
    result = cli(['sqs', 'audit', '--save-to', '\u2060s3://bkt/r/'])
    assert result.exit_code == 2 and 'is not an S3 URL' in result.output
    assert not [p for p in tmp_path.rglob('*') if p.suffix in ('.json', '.csv')]


# --------------------------------------------------------------------------
# 3. Per-service and `kosty ai`: output / save_to config errors before the credentials
# --------------------------------------------------------------------------

PROFILE_BAD_SAVE_TO = 'default:\n  regions: [us-east-1]\n  output: json\nprofiles:\n  p:\n    save_to: " s3://bkt/"\n'
PROFILE_EMPTY_SAVE_TO = 'default:\n  regions: [us-east-1]\n  output: json\nprofiles:\n  p:\n    save_to: ""\n'


@pytest.mark.parametrize('args', [['sqs', 'audit', '--profile', 'p'], ['ai', 'audit', '--profile', 'p'],
                                  ['iam', 'check-root-mfa', '--profile', 'p'], ['audit', '--profile', 'p']],
                         ids=lambda a: ' '.join(a[:2]))
@pytest.mark.parametrize('config', [PROFILE_BAD_SAVE_TO, PROFILE_EMPTY_SAVE_TO], ids=['mistyped', 'empty'])
def test_output_config_errors_exit_1_before_the_credentials(cli, monkeypatch, args, config):
    """Bug: `sqs audit` and `ai audit` checked a profile's bad save_to only after the
    credentials (STS, an MFA code asked first), and exited 3 when they failed; `kosty audit`
    checked it first (exit 1)."""
    import kosty.cli.utils as utils

    def no_credentials(*a, **k):
        raise AssertionError('credentials looked up before the config error')
    monkeypatch.setattr(utils, 'session_or_exit', no_credentials)
    import kosty.cli as cli_module
    monkeypatch.setattr(cli_module, 'session_or_exit', no_credentials, raising=False)
    result = cli(args, config)
    assert result.exit_code == 1, result.output
    assert "'save_to'" in result.output and ('is not an S3 URL' in result.output or "'save_to' is empty" in result.output)


def test_ai_audit_profile_save_to_with_console_output_says_nothing_about_save_to(cli, monkeypatch):
    """The "--save-to is ignored" notice is about the OPTION: a profile's save_to with console
    output prints none (kosty ai passes the option, not the resolved value)."""
    import kosty.cli.utils as utils
    import kosty.cli.ai_commands as ai
    seen = []
    monkeypatch.setattr(utils, 'session_or_exit', lambda *a, **k: object())   # the credentials resolve

    def notice(save_to, output):
        seen.append((save_to, output))
        raise SystemExit(0)   # stop here: only the notice is under test
    monkeypatch.setattr(ai, 'save_to_notice', notice)
    result = cli(['ai', 'audit', '--profile', 'p'],
                 'default:\n  regions: [us-east-1]\nprofiles:\n  p:\n    output: console\n    save_to: reports/\n')
    assert seen == [(None, 'console')], (seen, result.output)
