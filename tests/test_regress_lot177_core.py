"""Regression tests of lot 177 (audit 46, core / CLI).

1. `audit --profiles`: the total was not the sum of the profile lines when no resource was
   shared across profiles. Whether a resource was "seen twice" was tested over every finding,
   so a key repeated inside one profile (an instance with a cost finding and a $0 security
   finding) re-rounded the total from the raw values: two accounts, $1.004 each, lines $1.00
   + $1.00 under "Total Savings: $2.01". Profiles that price no resource both are now simply
   added; profiles that do count it once, never above their lines added.
2. An invalid AWS_RETRY_MODE (botocore InvalidRetryModeError), AWS_MAX_ATTEMPTS or AWS profile
   max_attempts was a credentials failure (exit 3, "default credential chain unusable") or
   failed every check (exit 1 after a "completed" scan): exit 1, a configuration error naming
   the setting and the values allowed, before the scan. An invalid AWS profile retry_mode
   (which botocore never sees: kosty passes `standard` in its place) gets a warning only.
3. models.attributed_cents / the dashboard's attributedCents handed out at most one cent per
   row per pass: figures of ~1e25 $/month left ~1e16 cents to hand out (an endless loop).
   Beyond exact float cents, each row is rounded alone (as 3.13.0, and as for an infinite
   figure), in the CLI and the dashboard alike.
4. A symbolic link loop at ./output or a --save-to directory said "[Errno 17] File exists" on
   Python 3.13 and "Too many levels of symbolic links" on 3.10: the latter on every Python.
"""
import asyncio
import csv
import errno
import io
import json
import os
import random
import re
import sys
import time
from contextlib import redirect_stdout
from pathlib import Path
from unittest.mock import patch

import pytest

from kosty.core import models
from kosty.core.models import Finding, FindingType, Severity, total_savings_of
from kosty.core.multi_profile_runner import MultiProfileRunner, _cross_profile_totals
from kosty.core.reporter import CostOptimizationReporter
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)

A, B, C = '111111111111', '222222222222', '333333333333'
posix = pytest.mark.skipif(os.name != 'posix', reason='POSIX (symbolic links)')


# --------------------------------------------------------------------------
# 1. --profiles: the total is the sum of the lines when no resource is shared
# --------------------------------------------------------------------------

def _f(resource, savings, account=A, check='aws-ec2-002', kind=FindingType.COST, service='EC2'):
    return Finding(check_id=check, service=service, resource_id=resource, region='us-east-1', account_id=account,
                   issue='x', severity=Severity.MEDIUM, finding_type=kind, monthly_savings=savings).to_dict()


def _sec(resource, account=A):
    return _f(resource, 0, account, check='aws-ec2-005', kind=FindingType.SECURITY)


def _result(name, *items):
    reporter = CostOptimizationReporter()
    by_account = {}
    for item in items:
        by_account.setdefault(item['AccountId'], []).append(item)
    for account, group in by_account.items():
        reporter.add_results('ec2', 'audit', group, account)
    return {'profile': name, 'status': 'success', 'reporter': reporter, 'errors': [], 'total_issues': len(items),
            'total_savings': total_savings_of(items), 'timestamp': 't'}


def _runner(**profiles):
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    runner.profiles, runner.errors = list(profiles), {}
    runner.results = {name: _result(name, *items) for name, items in profiles.items()}
    return runner


def _cents(text):
    return round(float(text.replace('$', '').replace(',', '')) * 100)


def _views(runner, tmp_path):
    """(console total, console lines, summary JSON total, its lines, each profile's CSV rows) in cents."""
    out = io.StringIO()
    with redirect_stdout(out):
        runner.print_summary()
    text = out.getvalue()
    total = _cents(text.split('Total Savings: ')[1].split('/month')[0])
    lines = {match[0]: _cents(match[1]) for match in re.findall(r'^(\S+) +\d+ +\$ *([\d,.]+)/month$', text, re.M)}
    cwd = os.getcwd()
    os.chdir(tmp_path)
    try:
        files = runner.save_reports(output_format='csv', output_dir=str(tmp_path))
    finally:
        os.chdir(cwd)
    [summary_file] = [f for f in files if 'kosty_summary_' in f]
    summary = json.loads(Path(summary_file).read_text(encoding='utf-8'))
    rows = {}
    for name in runner.results:
        [csv_file] = [f for f in files if f'kosty_audit_{name}_' in f]
        rows[name] = [_cents(row[5]) for row in list(csv.reader(io.StringIO(Path(csv_file).read_text())))[1:]]
    return (total, lines, round(summary['total_savings'] * 100),
            {name: round(p['savings'] * 100) for name, p in summary['profiles'].items()}, rows)


def test_repro_security_finding_in_one_profile(tmp_path):
    """Bug (audit 46): two accounts, an idle $1.004 instance each, one with a $0 security finding
    too: "Total Savings: $2.01" over lines $1.00 + $1.00 (console and summary JSON)."""
    runner = _runner(a=[_f('i-1', 1.004), _sec('i-1')], b=[_f('i-2', 1.004, B)])
    total, lines, json_total, json_lines, rows = _views(runner, tmp_path)
    assert lines == json_lines == {'a': 100, 'b': 100}
    assert total == json_total == 200
    assert {name: sum(r) for name, r in rows.items()} == {'a': 100, 'b': 100}   # each CSV adds up to its line
    assert _cross_profile_totals(runner.results) == (3, 2.0)


def test_repro_two_checks_on_one_instance():
    """Bug (audit 46): ec2-002 and ec2-003 on one t3.nano ($3.796, $1.00) and another account's
    t3.nano: lines $3.80 + $3.80, total $7.59."""
    runner = _runner(a=[_f('i-1', 730 * 0.0052), _f('i-1', 1.0, check='aws-ec2-003')],
                     b=[_f('i-2', 730 * 0.0052, B)])
    summary = runner._generate_summary()
    assert [p['savings'] for p in summary['profiles'].values()] == [3.8, 3.8]
    assert summary['total_savings'] == 7.6


@pytest.mark.parametrize('a, b, total', [
    # a resource priced by one profile and seen without a saving by the other: nothing to deduplicate
    ([_f('i-1', 1.006)], [_sec('i-1'), _f('i-2', 1.006)], 2.02),
    # a resource both see without a saving (a security finding in two profiles of one account)
    ([_sec('i-1'), _f('i-2', 1.006)], [_sec('i-1'), _f('i-3', 1.006)], 2.02),
    # the same, $0 cost findings
    ([_f('i-1', 0), _f('i-2', 1.006)], [_f('i-1', 0), _f('i-3', 1.006)], 2.02),
])
def test_resources_not_priced_twice_are_simply_added(a, b, total):
    """Old: any key shared across profiles (even one priced by a single profile, or at $0) took
    the total from the raw values: $2.01 under lines $1.01 + $1.01."""
    assert _runner(a=a, b=b)._generate_summary()['total_savings'] == total


def test_shared_resource_counted_once_never_above_the_lines():
    """Profiles of one account sharing a $0.003 instance, each with $0.001 of its own: lines
    $0.00 + $0.00. The raw values ($0.005) made a total of $0.01 above them."""
    runner = _runner(a=[_f('i-1', 0.003), _f('i-2', 0.001)], b=[_f('i-1', 0.003), _f('i-3', 0.001)])
    summary = runner._generate_summary()
    assert [p['savings'] for p in summary['profiles'].values()] == [0.0, 0.0]
    assert summary['total_savings'] == 0.0


def test_shared_resource_still_counted_once():
    """Neighbours: two profiles of one account count the instance once ($1.00, lines $1.00 +
    $1.00); the larger saving of the resource is kept; issues counted once."""
    assert _cross_profile_totals(_runner(a=[_f('i-1', 1.004)], b=[_f('i-1', 1.004)]).results) == (1, 1.0)
    assert _cross_profile_totals(_runner(a=[_f('i-1', 70.08)], b=[_f('i-1', 80.0)]).results) == (1, 80.0)
    # 3 x $3.796 seen by both, one more in b: $11.39 + $15.18 lines, $15.18 in all
    third = 0.0104 * 730 * 0.5
    runner = _runner(a=[_f(f'i-{n}', third) for n in range(3)], b=[_f(f'i-{n}', third) for n in range(4)])
    assert _cross_profile_totals(runner.results) == (4, 15.18)


def test_profiles_of_other_accounts_added_to_the_shared_ones(tmp_path):
    """a and c scan one account (one shared $1.006 instance), b another: b's line is added as it
    is; the linked a, c count the instance once. Linked through a chain too (a-b, b-c)."""
    runner = _runner(a=[_f('i-1', 1.006), _f('i-2', 1.006)], b=[_f('i-9', 1.006, B)], c=[_f('i-1', 1.006)])
    total, lines, json_total, json_lines, rows = _views(runner, tmp_path)
    assert lines == json_lines == {'a': 201, 'b': 101, 'c': 101}
    assert total == json_total == 201 + 101
    chain = _runner(a=[_f('i-1', 1.0)], b=[_f('i-1', 1.0), _f('i-2', 2.0)], c=[_f('i-2', 2.0), _f('i-3', 4.0)],
                    d=[_f('i-4', 8.0, B)])
    assert _cross_profile_totals(chain.results) == (4, 15.0)
    # linked through a profile joined last: d -> a -> b (a, d share i-x; b, c i-y; c, d i-z)
    deep = _runner(a=[_f('i-x', 1.0)], b=[_f('i-y', 2.0)], c=[_f('i-y', 2.0), _f('i-z', 4.0)],
                   d=[_f('i-x', 1.0), _f('i-z', 4.0)])
    assert _cross_profile_totals(deep.results) == (3, 7.0)


# Profile lines whose sum() (compensated since Python 3.12) and left-to-right sum round to
# different cents: lines are whole cents, so the fold's error reaches half a cent only for
# figures of trillions of dollars (none below $1e9 in 1.2 million random draws of 3 to 8 lines).
BIG = [9676998828890.38, 9124777922969.71, 528009235128.19]


def test_big_lines_are_added_left_to_right_on_every_python():
    """Lot 174 rule kept: the lines added one after the other (the same cents on 3.10 and 3.13),
    for profiles standing alone and for profiles linked by a shared resource."""
    left = 0
    for value in BIG:
        left += value
    if sys.version_info >= (3, 12):
        assert round(sum(BIG), 2) != round(left, 2)
    apart = _runner(a=[_f('i-a', BIG[0])], b=[_f('i-b', BIG[1], B)], c=[_f('i-c', BIG[2], C)])
    assert _cross_profile_totals(apart.results)[1] == round(left, 2) == 19329785986988.29
    linked = _runner(**{name: [_f('i-0', 0.001), _f(f'i-{name}', value)] for name, value in zip('abc', BIG)})
    assert [r['total_savings'] for r in linked.results.values()] == BIG
    assert _cross_profile_totals(linked.results)[1] == 19329785986988.29


def test_results_without_reporter_are_added():
    runner = _runner(a=[_f('i-1', 1.004), _sec('i-1')], b=[_f('i-1', 1.004)])
    runner.results['c'] = {'status': 'success', 'reporter': None, 'errors': [], 'timestamp': 't',
                           'total_issues': 3, 'total_savings': 12.5}
    assert _cross_profile_totals(runner.results) == (2 + 3, 13.5)


def _random_profiles(rng):
    accounts = [A, B, C][:rng.randint(1, 3)]
    profiles = {}
    for n in range(rng.randint(1, 4)):
        own = rng.sample(accounts, rng.randint(1, len(accounts)))
        items = []
        for _ in range(rng.randint(1, 6)):
            value = rng.choice([0, 0.004, 0.005, 1.004, 1.006, 3.796, 10.045, 2.675, 1 / 3, rng.random() * 50])
            kind = rng.random()
            if kind < .2:
                items.append(_sec(f'i-{rng.randint(0, 4)}', rng.choice(own)))
            else:
                items.append(_f(f'i-{rng.randint(0, 4)}', value, rng.choice(own),
                                check=rng.choice(['aws-ec2-002', 'aws-ec2-003'])))
        profiles[f'p{n}'] = items
    return profiles


def test_fuzz_total_against_the_lines():
    """Random profiles over one to three accounts: the total is the lines' sum (in cents) when no
    resource is priced by two profiles, never above it otherwise; with disjoint accounts, the
    lines' sum always."""
    seen_shared = seen_alone = 0
    for seed in range(400):
        rng = random.Random(seed)
        profiles = _random_profiles(rng)
        runner = _runner(**profiles)
        summary = runner._generate_summary()
        lines = sum(round(p['savings'] * 100) for p in summary['profiles'].values())
        total = round(summary['total_savings'] * 100)
        priced = {}
        for name, items in profiles.items():
            for item in items:
                if item['monthly_savings'] > 0:
                    priced.setdefault((item['AccountId'], item['ResourceId']), set()).add(name)
        if all(len(owners) == 1 for owners in priced.values()):
            assert total == lines, (seed, profiles)
            seen_alone += 1
        else:
            assert total <= lines, (seed, profiles)
            seen_shared += 1
        assert summary['total_issues'] <= sum(p['issues'] for p in summary['profiles'].values())
        # the same profiles moved to accounts of their own are simply added
        apart = {name: [dict(item, AccountId=f'{n:012d}') for item in items]
                 for n, (name, items) in enumerate(profiles.items())}
        summary = _runner(**apart)._generate_summary()
        assert round(summary['total_savings'] * 100) == sum(
            round(p['savings'] * 100) for p in summary['profiles'].values()), seed
    assert seen_shared > 50 and seen_alone > 50


# --------------------------------------------------------------------------
# 2. Retry settings botocore refuses: a configuration error (exit 1) before the scan
# --------------------------------------------------------------------------

class _Manager:
    """The two things build_boto_config / retry_settings_problems read of a ConfigManager."""

    def __init__(self, max_retries=None):
        self.file_config = {} if max_retries is None else {'max_retries': max_retries}

    def get(self, key, default=None):
        return self.file_config.get(key, default)


def _aws_profile(tmp_path, monkeypatch, **settings):
    """A boto3 Session of AWS profile 'p' with *settings* in its AWS config file block."""
    import boto3
    lines = ''.join(f'{key} = {value}\n' for key, value in settings.items())
    (tmp_path / 'awsconfig').write_text(f'[profile p]\nregion = us-east-1\n{lines}', encoding='utf-8')
    (tmp_path / 'awscreds').write_text('[p]\naws_access_key_id = AKIAFAKEFAKEFAKEFAKE\n'
                                       'aws_secret_access_key = fake\n', encoding='utf-8')
    monkeypatch.setenv('AWS_CONFIG_FILE', str(tmp_path / 'awsconfig'))
    monkeypatch.setenv('AWS_SHARED_CREDENTIALS_FILE', str(tmp_path / 'awscreds'))
    return boto3.Session(profile_name='p')


def _botocore_refuses(session, manager):
    """True when botocore refuses the client kosty would make with *session* (no AWS call)."""
    from kosty.core.config import build_boto_config
    from kosty.providers.aws.boto_session import _aws_max_attempts_set, _profile_retry_mode
    try:
        session.client('sts', region_name='us-east-1', endpoint_url='http://127.0.0.1:9',
                       config=build_boto_config(manager, _profile_retry_mode(session),
                                                aws_max_attempts=_aws_max_attempts_set(session)))
    except Exception:  # noqa: BLE001 - InvalidRetryModeError, ValueError, InvalidMaxRetryAttemptsError
        return True
    return False


ENV_MODES = [None, '', 'standard', 'adaptive', 'Adaptive', 'bogus']
ENV_ATTEMPTS = [None, '', '1', '2', ' 3 ', 'abc', '0', '-1', '1.5']
PROFILE = [{}, {'retry_mode': 'legacy'}, {'retry_mode': 'Standard'}, {'retry_mode': ''}, {'max_attempts': '5'},
           {'max_attempts': 'x'}, {'max_attempts': '0'}, {'retry_mode': 'bogus', 'max_attempts': 'x'}]


@pytest.mark.parametrize('profile', PROFILE, ids=str)
def test_refused_exactly_when_botocore_refuses(tmp_path, monkeypatch, profile):
    """Every mix of AWS_RETRY_MODE, AWS_MAX_ATTEMPTS, the AWS profile's retry_mode / max_attempts
    and kosty.yaml max_retries: refused exactly when botocore refuses kosty's client; a warning
    exactly when the profile's retry_mode is read (no AWS_RETRY_MODE) and is no mode (kosty
    passes `standard` in its place, as 3.13.0 did silently)."""
    from kosty.providers.aws.boto_session import ignored_profile_retry_mode, retry_settings_problems
    session = _aws_profile(tmp_path, monkeypatch, **profile)
    refused = 0
    for mode in ENV_MODES:
        for attempts in ENV_ATTEMPTS:
            for manager in (_Manager(), _Manager(max_retries=2), None):
                for name, value in (('AWS_RETRY_MODE', mode), ('AWS_MAX_ATTEMPTS', attempts)):
                    if value is None:
                        monkeypatch.delenv(name, raising=False)
                    else:
                        monkeypatch.setenv(name, value)
                problems = retry_settings_problems(session, manager)
                assert bool(problems) == _botocore_refuses(session, manager), \
                    (mode, attempts, manager and manager.file_config, problems)
                ignored = not mode and profile.get('retry_mode') not in (None, '', 'legacy', 'standard', 'adaptive')
                assert bool(ignored_profile_retry_mode(session)) == ignored, (mode, profile)
                refused += bool(problems)
    assert refused


@pytest.mark.parametrize('env, profile, message', [
    ({'AWS_RETRY_MODE': 'bogus'}, {}, "AWS_RETRY_MODE is 'bogus': the retry modes are legacy, standard or adaptive"),
    ({'AWS_RETRY_MODE': 'Adaptive'}, {}, "AWS_RETRY_MODE is 'Adaptive'"),
    ({'AWS_MAX_ATTEMPTS': 'abc'}, {}, "AWS_MAX_ATTEMPTS is 'abc': it must be a whole number of attempts, 1 or more"),
    ({'AWS_MAX_ATTEMPTS': '-1'}, {}, "AWS_MAX_ATTEMPTS is '-1'"),
    ({}, {'max_attempts': 'x'}, "max_attempts in AWS profile 'p' (AWS config file) is 'x'"),
    # the environment first, even empty, as botocore reads it
    ({'AWS_MAX_ATTEMPTS': ''}, {'max_attempts': '5'}, "AWS_MAX_ATTEMPTS is ''"),
])
def test_messages_name_the_setting(tmp_path, monkeypatch, env, profile, message):
    from kosty.providers.aws.boto_session import retry_settings_problems
    session = _aws_profile(tmp_path, monkeypatch, **profile)
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    [problem] = retry_settings_problems(session, _Manager())
    assert problem.startswith(message), problem


def test_profile_retry_mode_as_a_section_is_not_a_mode(tmp_path, monkeypatch):
    """A `retry_mode` written as a nested section (a dict, not a mode): kosty never used it
    (_profile_retry_mode reads text only) and botocore accepts kosty's client: not refused."""
    from kosty.providers.aws.boto_session import retry_settings_problems
    session = _aws_profile(tmp_path, monkeypatch, retry_mode='\n  x = y')
    assert isinstance(session._session.get_scoped_config()['retry_mode'], dict)
    assert not _botocore_refuses(session, _Manager())
    assert retry_settings_problems(session, _Manager()) == []
    from kosty.providers.aws.boto_session import ignored_profile_retry_mode
    assert ignored_profile_retry_mode(session) is None


def test_profile_retry_mode_warning_text(tmp_path, monkeypatch):
    from kosty.providers.aws.boto_session import ignored_profile_retry_mode
    session = _aws_profile(tmp_path, monkeypatch, retry_mode='Adaptive')
    assert ignored_profile_retry_mode(session) == (
        "retry_mode in AWS profile 'p' (AWS config file) is 'Adaptive', not a retry mode (legacy, standard or"
        " adaptive, in lower case): kosty uses 'standard'")
    monkeypatch.setenv('AWS_RETRY_MODE', 'adaptive')   # the profile's is not read then
    assert ignored_profile_retry_mode(session) is None

def test_both_settings_said_at_once(tmp_path, monkeypatch):
    from kosty.providers.aws.boto_session import retry_settings_problems
    session = _aws_profile(tmp_path, monkeypatch)
    monkeypatch.setenv('AWS_RETRY_MODE', 'x')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', 'y')
    assert len(retry_settings_problems(session, _Manager())) == 2


def test_problems_of_an_unreadable_profile_left_to_the_credentials(monkeypatch):
    """A missing AWS profile is a credentials error (exit 3), said where the session is used."""
    from kosty.providers.aws.boto_session import retry_settings_problems

    class Broken:
        profile_name = 'gone'

        class _session:
            @staticmethod
            def get_scoped_config():
                raise RuntimeError('ProfileNotFound')
    assert retry_settings_problems(Broken(), _Manager()) == []
    monkeypatch.setenv('AWS_RETRY_MODE', 'bogus')
    assert retry_settings_problems(Broken(), _Manager())[0].startswith("AWS_RETRY_MODE is 'bogus'")


def _manager(tmp_path, monkeypatch, config):
    from kosty.core.config import ConfigManager
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(config, encoding='utf-8')
    return ConfigManager(config_file='kosty.yaml')


@pytest.mark.parametrize('config', ['default: {}\n', 'default:\n  aws_profile: p\n',
                                    'default:\n  aws_profile: p\n  role_arn: arn:aws:iam::111111111111:role/r\n'],
                         ids=['default chain', 'aws_profile', 'role_arn'])
def test_get_aws_session_raises_a_config_error(tmp_path, monkeypatch, capsys, config):
    """Bug: AuthenticationError ("default credential chain unusable", "AWS profile 'p' unusable",
    "failed to assume"): exit 3. Raised before any AWS call (AssumeRole included)."""
    from kosty.core.exceptions import ConfigValidationError
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, config)
    monkeypatch.setenv('AWS_RETRY_MODE', 'bogus')
    with patch('kosty.providers.aws.assume.assumed_session') as assume, \
            pytest.raises(ConfigValidationError, match="^AWS_RETRY_MODE is 'bogus'"):
        manager.get_aws_session(region='us-east-1')
    assert not assume.called
    assert 'Failed' not in capsys.readouterr().err   # no "Failed to assume role / use AWS profile" block


def test_valid_settings_still_applied(tmp_path, monkeypatch):
    """Neighbours: a valid mode and attempts reach the session's client config (lot 172)."""
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n')
    monkeypatch.setenv('AWS_RETRY_MODE', 'adaptive')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', '7')
    session = manager.get_aws_session(region='us-east-1')
    client = session.client('sts', endpoint_url='http://127.0.0.1:9')
    assert client.meta.config.retries == {'mode': 'adaptive', 'total_max_attempts': 7}


def test_explicit_max_retries_replaces_an_invalid_aws_max_attempts(tmp_path, monkeypatch):
    """botocore never reads AWS_MAX_ATTEMPTS when kosty.yaml sets max_retries: not refused."""
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n  max_retries: 1\n')
    monkeypatch.setenv('AWS_MAX_ATTEMPTS', 'abc')
    session = manager.get_aws_session(region='us-east-1')
    assert session.client('sts', endpoint_url='http://127.0.0.1:9').meta.config.retries['total_max_attempts'] == 2


def _cli(tmp_path, monkeypatch, args, config='default: {}\n', profile=None, **env):
    from click.testing import CliRunner
    from kosty.cli import cli
    _aws_profile(tmp_path, monkeypatch, **(profile or {}))
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(config, encoding='utf-8')
    # no real STS whatever regresses (a startup refusal that lets the --profiles path call STS: review
    # of lot 188; the scan itself is replaced below); STS only, so that the other endpoints, and the
    # proxies botocore would use for them, stay the real ones; a test may set its own
    monkeypatch.setenv('AWS_ENDPOINT_URL_STS', 'http://127.0.0.1:9')
    for name, value in env.items():
        monkeypatch.setenv(name, value)
    scans = []

    class Scanner:
        def __init__(self, *a, **k):
            scans.append(True)
            raise AssertionError('the scan started')
    with patch('kosty.core.engine_scanner.EngineScanner', Scanner), \
            patch('kosty.core.multi_profile_runner.EngineScanner', Scanner):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', *args])
    return outcome, scans


@pytest.mark.parametrize('env', [{'AWS_RETRY_MODE': 'bogus'}, {'AWS_MAX_ATTEMPTS': 'abc'},
                                 {'AWS_PROFILE': 'p', 'AWS_MAX_ATTEMPTS': '0'}],
                         ids=['AWS_RETRY_MODE', 'AWS_MAX_ATTEMPTS', 'with a profile retry_mode'])
@pytest.mark.parametrize('args', [['audit', '--region', 'us-east-1'], ['ec2', 'audit', '--region', 'us-east-1'],
                                  ['audit', '--organization', '--region', 'us-east-1']], ids=' '.join)
def test_cli_exits_1_before_the_scan(tmp_path, monkeypatch, env, args):
    """Bug: exit 3 "default credential chain unusable: InvalidRetryModeError" (AWS_RETRY_MODE);
    every check failed in a "completed" scan (AWS_MAX_ATTEMPTS)."""
    outcome, scans = _cli(tmp_path, monkeypatch, args, profile={'retry_mode': 'bogus'}, **env)
    assert outcome.exit_code == 1, outcome.output
    assert 'Configuration validation failed' in outcome.output
    said = {'AWS_RETRY_MODE': "AWS_RETRY_MODE is 'bogus'", 'AWS_MAX_ATTEMPTS': "AWS_MAX_ATTEMPTS is 'abc'",
            'AWS_PROFILE': "AWS_MAX_ATTEMPTS is '0'"}[next(iter(env))]
    assert said in outcome.output
    assert 'unusable' not in outcome.output
    assert scans == []


def test_invalid_profile_retry_mode_warns_and_scans(tmp_path, monkeypatch, capsys):
    """3.13.0 ran with `standard` in place of the profile's invalid retry_mode (botocore never
    sees it): the run goes on, the session's clients in `standard` mode, one warning (role_arn
    applies the client config to two sessions)."""
    from kosty.core import config
    _aws_profile(tmp_path, monkeypatch, retry_mode='bogus')
    monkeypatch.setattr(config, '_RETRY_MODE_WARNED', set())
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n')
    session = manager.get_aws_session(region='us-east-1')
    assert session.client('sts', endpoint_url='http://127.0.0.1:9').meta.config.retries['mode'] == 'standard'
    manager.get_aws_session(region='us-east-1')
    err = capsys.readouterr().err
    assert err.count("⚠️  retry_mode in AWS profile 'p' (AWS config file) is 'bogus'") == 1
    assert "kosty uses 'standard'" in err


@posix
def test_invalid_profile_retry_mode_exit_code_unchanged(kosty, tmp_path):
    """End to end: the same exit code as with a valid retry_mode, the warning on stderr."""
    codes = {}
    for mode in ('standard', 'bogus'):
        config = tmp_path / f'awsconfig-{mode}'
        config.write_text(f'[default]\nregion = us-east-1\nretry_mode = {mode}\n', encoding='utf-8')
        result = kosty(['ec2', 'audit'], AWS_CONFIG_FILE=str(config))
        codes[mode] = result.returncode
        warned = "retry_mode in AWS profile 'default' (AWS config file) is 'bogus'" in result.stderr
        assert warned == (mode == 'bogus'), result.stderr
        assert 'Configuration validation failed' not in result.stderr
    assert codes['bogus'] == codes['standard'], codes


@pytest.mark.parametrize('retry_mode, asked', [('bogus', False), ('adaptive', True)])
def test_mfa_code_not_asked_for_a_refused_setting(tmp_path, monkeypatch, retry_mode, asked):
    """Review of lot 177: role_arn with mfa_serial asked the MFA code, then said the retry setting
    is refused (exit 1): the setting is checked first. A valid setting: the code is asked."""
    from kosty.core.exceptions import ConfigValidationError
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: p\n  role_arn: arn:aws:iam::111111111111:role/r\n'
                                              '  mfa_serial: arn:aws:iam::111111111111:mfa/u\n')
    monkeypatch.setenv('AWS_RETRY_MODE', retry_mode)
    with patch.object(type(manager), 'read_mfa_token', return_value='123456') as read, \
            patch('kosty.providers.aws.assume.assumed_session', side_effect=RuntimeError('no AWS here')):
        if asked:
            from kosty.core.exceptions import AuthenticationError
            with pytest.raises(AuthenticationError):   # the AssumeRole stub fails
                manager.get_aws_session(region='us-east-1')
        else:
            with pytest.raises(ConfigValidationError, match="^AWS_RETRY_MODE is 'bogus'"):
                manager.get_aws_session(region='us-east-1')
    assert read.called == asked


def test_mfa_probe_of_a_missing_profile_is_left_to_the_session(tmp_path, monkeypatch):
    """The probe session cannot be built (aws_profile missing): the credentials error, as before."""
    from kosty.core.exceptions import AuthenticationError
    _aws_profile(tmp_path, monkeypatch)
    manager = _manager(tmp_path, monkeypatch, 'default:\n  aws_profile: gone\n  role_arn: arn:aws:iam::111111111111:role/r\n'
                                              '  mfa_serial: arn:aws:iam::111111111111:mfa/u\n')
    with patch.object(type(manager), 'read_mfa_token', return_value='123456'), \
            pytest.raises(AuthenticationError):
        manager.get_aws_session(region='us-east-1')


def test_profiles_fail_with_exit_1_not_3(tmp_path, monkeypatch):
    """Bug: each profile "unusable: InvalidRetryModeError ...", a credentials failure (exit 3)."""
    outcome, scans = _cli(tmp_path, monkeypatch, ['audit', '--profiles', '--output', 'console'],
                          config='profiles:\n  a:\n    aws_profile: p\n  b: {}\n', AWS_RETRY_MODE='bogus')
    assert outcome.exit_code == 1, outcome.output
    for name in ('a', 'b'):
        assert f"[{name}] ✗ Failed: AWS_RETRY_MODE is 'bogus'" in outcome.output
    assert scans == []


def test_profile_asking_mfa_fails_with_exit_1(tmp_path, monkeypatch):
    """A profile prepared in the main thread (MFA) gets the configuration error too, not exit 3."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from kosty.core.exceptions import ConfigValidationError
    _aws_profile(tmp_path, monkeypatch)
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(
        'profiles:\n  a:\n    role_arn: arn:aws:iam::111111111111:role/r\n'
        '    mfa_serial: arn:aws:iam::111111111111:mfa/u\n', encoding='utf-8')
    monkeypatch.setenv('AWS_RETRY_MODE', 'bogus')
    runner = MultiProfileRunner(config_file='kosty.yaml')
    with patch('kosty.core.config.ConfigManager.read_mfa_token', return_value='123456'):
        prepared = runner._prepare_session('a', {})
    assert isinstance(prepared, ConfigValidationError), prepared


@posix
def test_subprocess_exit_code(kosty):
    """End to end (python -m kosty): exit 1, the configuration error, no scan."""
    result = kosty(['audit'], AWS_RETRY_MODE='bogus')
    assert result.returncode == 1, result.stderr
    assert "AWS_RETRY_MODE is 'bogus': the retry modes are legacy, standard or adaptive" in result.stderr
    assert 'credential chain unusable' not in result.stderr and 'Scanning' not in result.stdout + result.stderr


# --------------------------------------------------------------------------
# 3. attributed_cents beyond exact cents: each row rounded alone, no endless loop
# --------------------------------------------------------------------------

def _within(seconds):
    from tests.test_regress_lot169_core import _within as within
    return within(seconds)


@pytest.mark.parametrize('magnitude', [1e16, 1e20, 1e25, 1e30, 1e300])
def test_huge_figures_do_not_loop(magnitude):
    """Bug (audit 46): ~1e25 $/month left ~1e16 cents to hand out, len(rows) per pass (1e30:
    more than 30 s); at 1e24 the rows no longer added up. Beyond exact cents: each row alone."""
    amounts = [magnitude / 3, magnitude / 7]
    total = models.deduplicated_savings(enumerate(amounts))
    with _within(10):
        assert models.attributed_cents(amounts, total) is None
        reporter = CostOptimizationReporter()
        reporter.add_results('ebs', 'audit', [_f('vol-1', amounts[0], service='EBS')], A)
        reporter.add_results('ec2', 'audit', [_f('i-1', amounts[1])], A)
        reporter.attribute_savings()
    assert [reporter.results[A][s]['audit']['monthly_savings'] for s in ('ebs', 'ec2')] == \
        [round(amount, 2) for amount in amounts]


@pytest.mark.parametrize('amounts, total, expected', [
    ([45035996273704.94], 45035996273704.94, [2 ** 52 - 2]),   # under 2 ** 52 cents
    ([45035996273704.96], 45035996273704.96, None),             # 2 ** 52 cents
    ([1e10, 1e10], 2e10, [10 ** 12, 10 ** 12]),
    ([1.0, 1.0], 2.02, [101, 101]), ([1.0, 1.0], 2.03, [102, 101]),  # several passes (lot 174)
    ([1.0, 1.0], 2.04, [102, 102]), ([0.004, 0.006, 0.0], 0.09, [3, 3, 3]), ([0.004, 0.006, 0.0], 0.10, [3, 4, 3]),
    ([1.0, 1.0], 1.98, [99, 99]), ([1.0, 1.0], 1.97, [99, 99]),
    ([1.0], 5.0, [500]), ([], 0.0, []), ([], 0.01, []), ([0.0] * 3, 1e13, [333333333333334, 333333333333333,
                                                                          333333333333333]),
    ([1.0], float('inf'), None), ([1.0], float('nan'), None),
    # the floors added row after row reach 2 ** 52 cents (a total far below its amounts)
    ([2e13, 2e13, 2e13], 1.0, None), ([2e13, 2e13], 1.0, [2 * 10 ** 15 - 1] * 2),   # one cent given back each
    ([45035996273704.96], 1.0, None), ([-45035996273704.96, 1.0], 1.0, None),
    ([45035996273704.94], 1.0, [2 ** 52 - 3]),
])
def test_bounds(amounts, total, expected):
    assert models.attributed_cents(amounts, total) == expected


def test_the_bound():
    assert 45035996273704.96 * 100 == 2 ** 52 == models.EXACT_CENTS


def test_below_the_bound_rows_still_add_up():
    """Neighbours: $15.18 in three rows ($7.59 + $3.80 + $3.79, lot 174); billions too."""
    third = 0.0104 * 730 * 0.5
    assert models.attributed_cents([third * 2, third, third], 15.18) == [759, 380, 379]
    amounts = [1e12 / 3, 1e12 / 7, 0.125]
    total = models.deduplicated_savings(enumerate(amounts))
    assert sum(models.attributed_cents(amounts, total)) == round(total * 100)


def _node(script, timeout=20):
    import shutil
    import subprocess
    import tempfile
    from tests.test_regress_lot24_docs_tests import ROOT
    if shutil.which('node') is None:
        pytest.skip('node not installed')
    text = Path(ROOT, 'dashboard', 'index.html').read_text(encoding='utf-8')
    start, end = text.index('// kosty:data-begin'), text.index('// kosty:data-end')
    # Pass the script through a file, not `node -e`: a large data blob (this module builds
    # ~29k-value arrays) exceeds Linux's 128 KiB single-argument limit (MAX_ARG_STRLEN) and
    # raises "Argument list too long"; macOS allows it, so `-e` passed there but failed in CI.
    with tempfile.NamedTemporaryFile('w', suffix='.js', delete=False, encoding='utf-8') as handle:
        handle.write(text[start:end] + script)
        path = handle.name
    try:
        out = subprocess.run(['node', path], capture_output=True, text=True, timeout=timeout)
    finally:
        Path(path).unlink()
    assert out.returncode == 0, out.stderr
    return json.loads(out.stdout)


@pytest.mark.parametrize('amounts, total', [
    ([1e25 / 3, 1e25 / 7], 1.4285714285714287e24), ([1e30], 1e30), ([45035996273704.94], 45035996273704.94),
    ([45035996273704.96], 45035996273704.96), ([1.0, 1.0], 2.02), ([1.0, 1.0], 2.03), ([1.0, 1.0], 1.98),
    ([1.0, 1.0], 1.97), ([1.0], 5.0), ([], 0.0), ([], 0.01), ([0.0] * 3, 1e13), ([0.004, 0.006, 0.0], 0.10),
    ([0.0], 1e12), ([0.0104 * 730, 0.0104 * 365, 3.796], 15.18),
    # total * 100 ending in .5: Python's round() to even, Math.round up (review of lot 177)
    ([41843122181720.55], 41843122181720.55), ([0.125], 0.125), ([0.0], 0.125), ([0.0, 0.0], 0.375),
    ([22517998136852.49], 22517998136852.49),
    ([2e13, 2e13, 2e13], 1.0), ([2e13, 2e13], 1.0), ([1e14, 1e14, 3e14], 265.125), ([-45035996273704.96, 1.0], 1.0),
    ([45035996273704.96], 1.0), ([45035996273704.94], 1.0),
])
def test_dashboard_mirrors_the_cli(amounts, total):
    """attributedCents: null where attributed_cents is None, the same cents otherwise; fast."""
    started = time.monotonic()
    assert _node(f"console.log(JSON.stringify(attributedCents({json.dumps(amounts)}, {total!r})))") == \
        models.attributed_cents(amounts, total)
    assert time.monotonic() - started < 15


def test_dashboard_nan_total_is_beyond_exact_cents():
    """NaN (not JSON): null, as attributed_cents gives None."""
    assert models.attributed_cents([1.0], float('nan')) is None
    assert _node("console.log(JSON.stringify(attributedCents([1.0], NaN)))") is None


@pytest.mark.parametrize('big', [1e25, float('inf')], ids=['1e25', 'inf'])
def test_dashboard_cards_are_the_cli_rows(big):
    """Beyond exact cents (or infinite), each card is its row rounded alone as the CLI rounds it:
    Python round(x, 2), $0.12 for 0.125 (Math.round(x * 100) / 100 said $0.13)."""
    items = [_f('vol-1', big, service='EBS'), _f('i-1', 0.125), _f('db-1', 2.675, service='RDS'),
             _f('lb-1', 74567129437223.83, service='LB'), _f('nat-1', 5e13 + 0.125, service='NAT')]
    reporter = CostOptimizationReporter()
    for item in items:
        reporter.add_results(item['Service'].lower(), 'audit', [item], A)
    reporter.attribute_savings()
    rows = {s.upper(): reporter.results[A][s]['audit']['monthly_savings'] for s in ('ebs', 'ec2', 'rds', 'lb', 'nat')}
    data = {'results': {A: items}}
    cards = _node(f"const s = attributedSavings({json.dumps(data['results'][A])}, serviceOf);"
                  " console.log(JSON.stringify(Object.entries(s).map(([k, v]) => [k, String(v)])));")
    assert {k: float(v) for k, v in cards} == rows
    assert rows['EC2'] == 0.12 and rows['RDS'] == 2.67 and rows['LB'] == 74567129437223.83


# --------------------------------------------------------------------------
# 4. A symbolic link loop says so on every Python
# --------------------------------------------------------------------------

@posix
@pytest.mark.parametrize('name', ['output', 'loop/', 'loop/sub', 'loop/r.json'])
def test_loop_is_eloop_on_every_python(tmp_path, monkeypatch, name):
    """Bug: on Python 3.13 resolve() returns a loop unresolved, the mkdir after said "[Errno 17]
    File exists"; 3.10 said "Too many levels of symbolic links"."""
    from kosty.core import storage
    monkeypatch.chdir(tmp_path)
    os.symlink('output', 'output')
    os.symlink('loop', 'loop')
    with pytest.raises(OSError) as caught:
        storage.confine_local_path(name)
    assert caught.value.errno == errno.ELOOP
    assert caught.value.filename == str(tmp_path / name.rstrip('/'))


@posix
def test_validation_and_profiles_say_the_loop(tmp_path, monkeypatch, capsys):
    from kosty.core.storage import StorageManager
    from tests.test_regress_lot174_core import _profiles
    monkeypatch.chdir(tmp_path)
    os.symlink('loop', 'loop')
    assert asyncio.run(StorageManager().validate_save_location('loop/')) is False
    err = capsys.readouterr().err
    assert 'Too many levels of symbolic links' in err and 'File exists' not in err
    os.symlink('output', 'output')
    outcome, scanned = _profiles(tmp_path, monkeypatch, '--output', 'json')
    assert outcome.exit_code == 1 and scanned == []
    assert f"Too many levels of symbolic links: '{tmp_path / 'output'}'" in outcome.output
    assert 'File exists' not in outcome.output


@posix
def test_paths_without_a_loop_unchanged(tmp_path, monkeypatch):
    """Neighbours: a link to a directory is followed, an absent path is resolved (created later),
    a file is resolved; a stat refused for another reason is left to the calls that follow."""
    from kosty.core import storage
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'real').mkdir()
    os.symlink('real', 'link')
    assert storage.confine_local_path('link') == (tmp_path / 'real').resolve()
    assert storage.confine_local_path('absent/r.json') == (tmp_path / 'absent' / 'r.json').resolve()
    (tmp_path / 'f.json').write_text('{}', encoding='utf-8')
    assert storage.confine_local_path('f.json') == (tmp_path / 'f.json').resolve()
    with patch('kosty.core.storage.os.stat', side_effect=PermissionError(errno.EACCES, 'denied')):
        assert storage.confine_local_path('real') == (tmp_path / 'real').resolve()


# --------------------------------------------------------------------------
# Review: every amount the dashboard writes is written as the CLI writes it
# --------------------------------------------------------------------------

MONEY = [0, 0.125, 0.375, 2.675, 10.045, 1.005, 26.125, 0.005, 0.015, 1 / 3, 7.59, 3.796, 0.0049999,
         45035996273704.96, 1e15 + 0.3, 1e20 + 0.5, 1e21, 1.5e22, 123456789.125, 1e300,
         # from ~$4.5e13 on, roundCents built its cents from x * 100, inexact (review of lot 177)
         74567129437223.83, 5e13 + 0.125, 5e13 + 0.375, 7e13 + 0.0078125, 1e15 + 0.125, 1.1e15 + 0.25,
         41843122181720.55, 22517998136852.49, -0.125, -2.675, -1e15 - 0.125]


def _money_values(rng, count):
    """*count* amounts over 1e-3 to 1e20: random doubles, cents, eighths (ties), three decimals."""
    values = []
    for _ in range(count):
        magnitude = 10 ** rng.uniform(-3, 20)
        kind = rng.random()
        if kind < .3:
            values.append(magnitude * rng.random())
        elif kind < .55:
            values.append(round(magnitude, 2))
        elif kind < .8:
            values.append(round(magnitude * 8) / 8)
        else:
            values.append(round(magnitude, 3))
    return values


def test_dashboard_money_is_the_clis():
    """Review (audit 46): a finding of $0.125 read "$0.13" on the dashboard (toFixed rounds the
    binary value, a tie up) and "$0.12" in the CLI (Python's f"{x:.2f}", round(x, 2))."""
    rng = random.Random(177)
    values = MONEY + [round(rng.random() * 10 ** rng.randint(0, 7), 3) for _ in range(3000)] + \
        [rng.randint(1, 10 ** 6) / 8 for _ in range(1000)] + _money_values(rng, 20000) + \
        [rng.uniform(5e13, 1.1e15) for _ in range(5000)]
    written, rounded = _node(f"const v = {json.dumps(values)};"
                             " console.log(JSON.stringify([v.map(money), v.map(roundCents)]))")
    differ = [(v, f'{v:.2f}', w) for v, w in zip(values, written) if f'{v:.2f}' != w]
    assert differ == []
    differ = [(v, round(v, 2), r) for v, r in zip(values, rounded) if round(v, 2) != float(r)]   # JSON: 1e18 as int
    assert differ == []
    # minus zero as Python writes and rounds it (f"{-0.0:.2f}" is '-0.00', round(-0.0, 2) is -0.0)
    assert _node("console.log(JSON.stringify([fixed2(-0), fixed2(-0.001), Object.is(roundCents(-0), -0),"
                 " Object.is(roundCents(-0.001), -0)]))") == [f'{-0.0:.2f}', f'{-0.001:.2f}', True, True]
    # an infinite figure (a corrupt price) is written as the CLI writes it, not a crash
    assert _node("console.log(JSON.stringify([money(Infinity), money(-Infinity), money('12.5'), money(null),"
                 " money('n/a')]))") == [f'{float("inf"):.2f}', '-inf', '12.50', '0.00', '0.00']


def test_dashboard_writes_every_amount_with_money():
    """No amount is written with toFixed(2) any more (only fixed2, without a tie, uses it); the
    issue cards, defined outside the data helpers, are given money."""
    root = Path(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    text = (root / 'dashboard' / 'index.html').read_text(encoding='utf-8')
    lines = [line for line in text.splitlines() if 'toFixed(2)' in line and not line.strip().startswith('//')]
    assert len(lines) == 1 and 'return sign + size.toFixed(2);   // no tie' in lines[0], lines
    assert 'severityColors, money }) => {' in text and 'severityColors={severityColors} money={money} />' in text
    for shown in ('${money(groupSavings)}/mo', '${money(item.monthly_savings)}/month', '${money(annualSavings)}',
                  '${money(selectedIssue.monthly_savings * 12)}', '${money(stats.totalMonthlySavings * 12)}',
                  '`$${money(c.parsed.x)}/mo`', '${money(data.total_savings)}/month in total'):
        assert shown in text, shown
