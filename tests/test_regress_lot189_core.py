"""Regression tests of lot 189 (audit 50, core).

1. Every account of an organization scan got a fresh botocore Session (assume.assumed_session),
   with its own data loader: each account parsed the service models of its clients again,
   about 150 MB per account scanned at once (--max-accounts 10: 2.2 GB, 20: past 3 GB). The
   assumed sessions now share the base session's loader (the model cache); credentials stay
   per session (each assumed session signs with its own keys, also from concurrent threads).
2. Two runs saving in the same second wrote the same default report name: the second silently
   replaced the first and its .sha256. A default-named report is now created exclusively
   (O_EXCL): a name taken by a regular file gets the next free `_2`, `_3` ... suffix. An
   explicit --save-to file name is still overwritten, as documented. Per-service JSON reports
   now record the regions scanned (`regions`).
3. The suite left an empty output/ directory in the source tree (test_regress_lot17_core's
   `kosty audit --profiles` report write error, run from the source root: --profiles creates
   its directory before the scan): it runs in its tmp_path, and a session guard of
   tests/conftest.py now fails the suite when the source tree gains a file or directory.
4. With the whole plugin directory unlistable (chmod 000), "no plugins.sha256 in <dir> — plugin
   integrity not verified" preceded "Unreadable plugin directory": the manifest is there, the
   directory cannot be read. The warning is no longer given then.
5. (docs) README.md / DOCUMENTATION.md said that an ASCII locale such as plain LC_ALL=C stops
   click 8.0 at start: Python turns UTF-8 mode on for the C / POSIX locale; only Python
   configured for ASCII (LC_ALL=C with PYTHONUTF8=0) fails, as the release notes say.
"""
import hashlib
import json
import os
import pathlib
import re
import sys
import threading
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import boto3
import botocore.session
import pytest
from botocore.awsrequest import AWSResponse

from tests.test_regress_lot183_core import _CHECK, _forget_test_packages, _plugins  # noqa: F401

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_ROOT_USER = hasattr(os, 'geteuid') and os.geteuid() == 0
permissions = pytest.mark.skipif(_ROOT_USER or sys.platform == 'win32', reason='needs file permissions that apply')


# --------------------------------------------------------------------------
# 1. Assumed sessions share one botocore data loader, never credentials
# --------------------------------------------------------------------------

class _Raw:
    def __init__(self, body: bytes):
        self._body = body

    def stream(self, **_kwargs):
        yield self._body


def _xml(body: str, status: int = 200) -> AWSResponse:
    return AWSResponse('https://sts.amazonaws.com/', status,
                       {'x-amzn-RequestId': 'r', 'Content-Type': 'text/xml'}, _Raw(body.encode()))


def _assume_answer(request, **_kwargs):
    """STS AssumeRole, answered offline: the access key names the role's account."""
    account = re.search(r'iam%3A%3A(\d{12})%3A', request.body.decode() if isinstance(request.body, bytes)
                        else str(request.body)).group(1)
    return _xml('<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>'
                f'<Credentials><AccessKeyId>ASIA{account}AAAA</AccessKeyId><SecretAccessKey>s{account}'
                '</SecretAccessKey><SessionToken>t</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration>'
                '</Credentials><AssumedRoleUser><AssumedRoleId>AROA:k</AssumedRoleId><Arn>arn:aws:sts::'
                f'{account}:assumed-role/r/k</Arn></AssumedRoleUser></AssumeRoleResult><ResponseMetadata>'
                '<RequestId>r</RequestId></ResponseMetadata></AssumeRoleResponse>')


def _identity_answer(request, **_kwargs):
    return _xml('<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">'
                '<GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/a</Arn><UserId>A</UserId>'
                '<Account>123456789012</Account></GetCallerIdentityResult><ResponseMetadata><RequestId>r'
                '</RequestId></ResponseMetadata></GetCallerIdentityResponse>')


def _base(**kwargs):
    base = boto3.Session(aws_access_key_id='AKIABASEBASEBASEBASE', aws_secret_access_key='b' * 40,
                         region_name='us-east-1', **kwargs)
    base.events.register('before-send.sts.AssumeRole', _assume_answer)
    return base


def _assumed(base, account, **kwargs):
    from kosty.providers.aws.assume import assumed_session
    return assumed_session(base, f'arn:aws:iam::{account}:role/r', 'kosty', 'us-east-1', **kwargs)


def _loader(session):
    return session._session.get_component('data_loader')


def test_assumed_sessions_share_the_base_loader():
    """Audit 50: a fresh loader per account, its service models parsed again (~150 MB each)."""
    base = _base()
    first, second = _assumed(base, '111111111111'), _assumed(base, '222222222222')
    assert _loader(first) is _loader(base) and _loader(second) is _loader(base)
    assert first._session is not second._session is not base._session


def test_mfa_assumed_session_shares_the_loader_too():
    base = _base()
    session = _assumed(base, '111111111111', serial_number='arn:aws:iam::1:mfa/u', token_code='123456')
    assert _loader(session) is _loader(base)
    assert session.get_credentials().access_key == 'ASIA111111111111AAAA'


def _signing_key(session, seen, lock):
    """The access key the session's STS client signs GetCallerIdentity with."""
    def capture(request, **_kwargs):
        key = re.search(r'Credential=([^/]+)/', request.headers['Authorization'].decode()
                        if isinstance(request.headers['Authorization'], bytes)
                        else request.headers['Authorization']).group(1)
        with lock:
            seen.append(key)
        return _identity_answer(request)
    return capture


def test_each_assumed_session_signs_with_its_own_credentials():
    """No credential bleed through the shared loader: concurrent threads, each session its key."""
    base = _base()
    sessions = {account: _assumed(base, account) for account in ('111111111111', '222222222222', '333333333333')}
    seen = {account: [] for account in sessions}
    lock = threading.Lock()
    for account, session in sessions.items():
        session.events.register('before-send.sts.GetCallerIdentity', _signing_key(session, seen[account], lock))
    base_seen = []
    base.events.register('before-send.sts.GetCallerIdentity', _signing_key(base, base_seen, lock))
    errors = []

    def work(session):
        try:
            for _ in range(5):
                session.client('sts', region_name='us-east-1').get_caller_identity()
                session.client('ec2', region_name='us-west-2')   # a model loaded concurrently
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)
    threads = [threading.Thread(target=work, args=(s,)) for s in list(sessions.values()) * 3 + [base]]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(60)
    assert not errors
    for account in sessions:
        assert seen[account] and set(seen[account]) == {f'ASIA{account}AAAA'}
    assert set(base_seen) == {'AKIABASEBASEBASEBASE'}


def test_assumed_session_keeps_its_own_config_and_events():
    """Only the loader is shared: region, profile and event handlers stay per session."""
    base = _base()
    session = _assumed(base, '111111111111')
    assert session._session.get_config_variable('region') == 'us-east-1'
    assert session.events is not base.events
    assert session._session.get_component('event_emitter') is not base._session.get_component('event_emitter')


def test_loader_not_shared_with_another_data_path(tmp_path):
    """A base session resolving another data_path (extra models) keeps the assumed one on its own."""
    core = botocore.session.Session()
    core.set_config_variable('data_path', str(tmp_path))
    base = boto3.Session(botocore_session=core, aws_access_key_id='AKIABASEBASEBASEBASE',
                         aws_secret_access_key='b' * 40, region_name='us-east-1')
    base.events.register('before-send.sts.AssumeRole', _assume_answer)
    session = _assumed(base, '111111111111')
    assert _loader(session) is not _loader(base)
    assert session.get_credentials().access_key == 'ASIA111111111111AAAA'


def test_loader_shared_with_the_same_extra_data_path(tmp_path, monkeypatch):
    """AWS_DATA_PATH (extra models) set for both: the same data_path, the loader is shared."""
    monkeypatch.setenv('AWS_DATA_PATH', str(tmp_path))
    base = _base()
    assert base._session.get_config_variable('data_path') == str(tmp_path)
    session = _assumed(base, '111111111111')
    assert _loader(session) is _loader(base)


def test_loader_shared_through_a_kosty_wrapper():
    """The engine's wrapper (boto_session.wrap_session) holds the boto3 session as _session."""
    from kosty.providers.aws.assume import _shared_data_loader
    from kosty.providers.aws.boto_session import wrap_session
    base = _base()
    assert _shared_data_loader(wrap_session(base), base._session.get_config_variable('data_path')) is _loader(base)


@pytest.mark.parametrize('base', [MagicMock(), object(), None])
def test_loader_not_taken_from_a_test_double(base):
    from kosty.providers.aws.assume import _shared_data_loader
    assert _shared_data_loader(base, botocore.session.Session().get_config_variable('data_path')) is None


def test_loader_not_taken_from_a_look_alike():
    """Only a botocore Session's loader is shared, not whatever a look-alike _session returns."""
    from kosty.providers.aws.assume import _shared_data_loader
    core = botocore.session.Session()
    look_alike = MagicMock()
    look_alike._session.get_config_variable.side_effect = core.get_config_variable
    look_alike._session.get_component.return_value = MagicMock(name='not a loader')
    assert _shared_data_loader(look_alike, core.get_config_variable('data_path')) is None


def test_loader_share_failure_keeps_the_own_loader():
    from kosty.providers.aws.assume import _shared_data_loader
    base = _base()
    data_path = base._session.get_config_variable('data_path')
    with patch.object(botocore.session.Session, 'get_component', side_effect=RuntimeError('x')):
        assert _shared_data_loader(base, data_path) is None   # no exception: the own loader is kept
    session = None
    with patch('kosty.providers.aws.assume._shared_data_loader', return_value=None):
        session = _assumed(base, '111111111111')
    assert _loader(session) is not _loader(base)


def test_org_scanner_assumed_sessions_share_the_loader():
    """Through the organization scanner's _assume_role, as `kosty audit --organization` runs it."""
    import asyncio
    from kosty.core.engine_scanner import EngineScanner
    base = _base()
    base.events.register('before-send.sts.GetCallerIdentity', _identity_answer)
    with patch.object(EngineScanner, '_load_plugins'):
        scanner = EngineScanner(True, ['us-east-1'], 1, session=base)
    first = asyncio.run(scanner._assume_role(base, '111111111111'))
    second = asyncio.run(scanner._assume_role(base, '222222222222'))
    assert _loader(first) is _loader(second) is _loader(base)
    assert first.get_credentials().access_key == 'ASIA111111111111AAAA'
    assert second.get_credentials().access_key == 'ASIA222222222222AAAA'


def test_cli_reference_memory_figures_are_measured():
    text = pathlib.Path(os.path.join(ROOT, 'docs', 'CLI_REFERENCE.md')).read_text(encoding='utf-8')
    section = ' '.join(text.split('### Memory Usage', 1)[1].split('---', 1)[0].split())
    assert '~100MB' not in section and '2GB+' not in section and '500MB-1GB' not in section
    assert '--max-accounts' in section and 'peak resident memory' in section.lower()
    assert 'whatever' not in section and 'per account scanned at once' in section
    assert 'up to about 1 GiB with 50' in section   # re-measured by lot 192 (audit 51: up to 895 MiB)


# --------------------------------------------------------------------------
# 2. Default report names are never overwritten by another run
# --------------------------------------------------------------------------

def _digest_line(path):
    data = pathlib.Path(path).read_bytes()
    return f'{hashlib.sha256(data).hexdigest()}  {os.path.basename(path)}\n'


def _sidecar_matches(path):
    return pathlib.Path(f'{path}.sha256').read_text(encoding='utf-8') == _digest_line(path)


def test_write_with_hash_new_name_takes_the_next_free_suffix(tmp_path, monkeypatch):
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    assert _write_with_hash('first', 'kosty_EC2_1_20261212_000000.json', new_name=True) \
        == 'kosty_EC2_1_20261212_000000.json'
    assert _write_with_hash('second', 'kosty_EC2_1_20261212_000000.json', new_name=True) \
        == 'kosty_EC2_1_20261212_000000_2.json'
    assert _write_with_hash('third', 'kosty_EC2_1_20261212_000000.json', new_name=True) \
        == 'kosty_EC2_1_20261212_000000_3.json'
    assert (tmp_path / 'kosty_EC2_1_20261212_000000.json').read_text() == 'first'
    assert (tmp_path / 'kosty_EC2_1_20261212_000000_2.json').read_text() == 'second'
    for name in ('kosty_EC2_1_20261212_000000.json', 'kosty_EC2_1_20261212_000000_2.json',
                 'kosty_EC2_1_20261212_000000_3.json'):
        assert _sidecar_matches(tmp_path / name)


def test_write_with_hash_explicit_name_is_overwritten(tmp_path, monkeypatch):
    """Neighbour: without new_name (an explicit --save-to name) the file is rewritten, as before."""
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    assert _write_with_hash('first', 'report.json') == 'report.json'
    assert _write_with_hash('second', 'report.json') == 'report.json'
    assert (tmp_path / 'report.json').read_text() == 'second' and _sidecar_matches(tmp_path / 'report.json')
    assert not (tmp_path / 'report_2.json').exists()


def test_new_name_in_a_directory(tmp_path, monkeypatch):
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    _write_with_hash('a', 'out/r.csv', new_name=True)
    assert _write_with_hash('b', 'out/r.csv', new_name=True) == 'out/r_2.csv'
    assert sorted(p.name for p in (tmp_path / 'out').iterdir()) == ['r.csv', 'r.csv.sha256', 'r_2.csv',
                                                                     'r_2.csv.sha256']


@permissions
def test_new_name_refuses_a_link_as_before(tmp_path, monkeypatch):
    """Neighbour: a symbolic link at the default name is still refused (not skipped)."""
    from kosty.core.exceptions import SaveLocationError
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'outside').write_text('keep')
    os.symlink(tmp_path / 'outside', tmp_path / 'r.json')
    with pytest.raises(SaveLocationError):
        _write_with_hash('x', 'r.json', new_name=True)
    assert (tmp_path / 'outside').read_text() == 'keep' and not (tmp_path / 'r_2.json').exists()


def test_new_name_directory_at_the_name_fails_as_before(tmp_path, monkeypatch):
    """Neighbour: a directory at the default name is no report of another run: the same error."""
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json').mkdir()
    with pytest.raises(OSError) as caught:
        _write_with_hash('x', 'r.json', new_name=True)
    with pytest.raises(OSError) as before:
        _write_with_hash('x', 'r.json')
    assert type(caught.value) is type(before.value) and str(caught.value) == str(before.value)
    assert not (tmp_path / 'r_2.json').exists()


def test_new_name_gives_up_after_many_suffixes(tmp_path, monkeypatch):
    from kosty.core.exceptions import SaveLocationError
    from kosty.core.reporter import _write_with_hash
    from kosty.core import storage
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(storage, '_NEW_NAME_TRIES', 3)
    for name in ('r.json', 'r_2.json', 'r_3.json'):
        (tmp_path / name).write_text('old')
    with pytest.raises(SaveLocationError, match=r"r\.json, r_2\.json \.\.\. r_3\.json are all taken"):
        _write_with_hash('x', 'r.json', new_name=True)
    assert all((tmp_path / n).read_text() == 'old' for n in ('r.json', 'r_2.json', 'r_3.json'))


def test_new_name_tries_up_to_the_last_suffix(tmp_path, monkeypatch):
    from kosty.core.reporter import _write_with_hash
    from kosty.core import storage
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(storage, '_NEW_NAME_TRIES', 3)
    for name in ('r.json', 'r_2.json'):
        (tmp_path / name).write_text('old')
    assert _write_with_hash('x', 'r.json', new_name=True) == 'r_3.json'


def test_new_name_on_a_network_share(tmp_path, monkeypatch):
    """--save-to DIR on a network share (written in a thread under a timeout): the same."""
    from kosty.core.storage import StorageManager
    from kosty.core.interrupts import run_async
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(StorageManager, '_on_network_share', lambda self, path: True)
    saved = [run_async(StorageManager().save_file('{}', 'kosty_full_1_20261212_023032.json', 'share/', 'json'))
             for _ in range(2)]
    assert [os.path.basename(s) for s in saved] == ['kosty_full_1_20261212_023032.json',
                                                    'kosty_full_1_20261212_023032_2.json']
    explicit = [run_async(StorageManager().save_file('{}', 'x.json', 'share/report.json', 'json')) for _ in range(2)]
    assert [os.path.basename(s) for s in explicit] == ['report.json', 'report.json']


def test_new_name_race_between_threads(tmp_path, monkeypatch):
    """Runs racing for one name: each report lands in a file of its own, none lost."""
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    names, lock = [], threading.Lock()

    def write(i):
        name = _write_with_hash(f'run {i}', 'r.json', new_name=True)
        with lock:
            names.append(name)
    threads = [threading.Thread(target=write, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert len(set(names)) == 8
    assert sorted((tmp_path / n).read_text() for n in names) == sorted(f'run {i}' for i in range(8))


class _Frozen(datetime):
    @classmethod
    def now(cls, tz=None):
        return datetime(2026, 12, 12, 2, 30, 54, tzinfo=timezone.utc)


def _service_reports(regions=('us-east-1',)):
    from kosty.cli.utils import _output_findings
    with patch('kosty.cli.utils.datetime', _Frozen), \
            patch('kosty.cli.utils._report_account', return_value='123456789012'):
        assert _output_findings([], 'ec2', 'all', regions=list(regions)) is True


def test_service_reports_of_the_same_second_do_not_collide(tmp_path, monkeypatch, capsys):
    """Audit 50 (repro/collision.sh): two `ec2 audit` in one second both said "saved: <name>"."""
    monkeypatch.chdir(tmp_path)
    _service_reports(['us-east-1'])
    _service_reports(['us-west-2'])
    out = capsys.readouterr().out
    first, second = 'kosty_ec2_123456789012_20261212_023054', 'kosty_ec2_123456789012_20261212_023054_2'
    assert f'JSON report saved: {first}.json' in out and f'JSON report saved: {second}.json' in out
    assert f'CSV report saved: {first}.csv' in out and f'CSV report saved: {second}.csv' in out
    assert json.loads((tmp_path / f'{first}.json').read_text())['regions'] == ['us-east-1']
    assert json.loads((tmp_path / f'{second}.json').read_text())['regions'] == ['us-west-2']
    for name in (f'{first}.json', f'{second}.json', f'{first}.csv', f'{second}.csv'):
        assert _sidecar_matches(tmp_path / name)


def test_service_report_into_a_directory_does_not_collide(tmp_path, monkeypatch):
    """--save-to DIR: the default name inside it is protected the same way."""
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    for _ in range(2):
        with patch('kosty.cli.utils.datetime', _Frozen), \
                patch('kosty.cli.utils._report_account', return_value='123456789012'):
            _output_findings([], 'ec2', 'json', save_to='reports/')
    assert sorted(p.name for p in (tmp_path / 'reports').glob('*.json')) == [
        'kosty_ec2_123456789012_20261212_023054.json', 'kosty_ec2_123456789012_20261212_023054_2.json']


def test_service_report_explicit_name_is_still_overwritten(tmp_path, monkeypatch, capsys):
    """Neighbour: `--save-to out/report.json` names the file: rewritten by the next run (documented)."""
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    for regions in (['us-east-1'], ['eu-west-1']):
        with patch('kosty.cli.utils._report_account', return_value='123456789012'):
            _output_findings([], 'ec2', 'json', save_to='out/report.json', regions=regions)
    assert sorted(p.name for p in (tmp_path / 'out').iterdir()) == ['report.json', 'report.json.sha256']
    assert json.loads((tmp_path / 'out' / 'report.json').read_text())['regions'] == ['eu-west-1']


def test_service_json_without_regions_keeps_its_shape():
    """Neighbour: a caller that does not know the regions writes no `regions` key."""
    from kosty.cli.utils import _serialize_findings_json
    report = json.loads(_serialize_findings_json([], 'ec2', 0))
    assert 'regions' not in report
    assert json.loads(_serialize_findings_json([], 'ec2', 0, regions=['us-east-1']))['regions'] == ['us-east-1']


def test_run_service_records_the_regions_scanned(tmp_path, monkeypatch):
    """`kosty ec2 audit --regions ...`: the JSON names the regions scanned (exclusions applied)."""
    from kosty.cli import utils
    seen = {}

    def output(*args, **kwargs):
        seen.update(kwargs)
        return True
    monkeypatch.chdir(tmp_path)
    result = MagicMock(findings=[], errors=[], accounts_scanned=None)
    with patch.object(utils, '_output_findings', side_effect=output), \
            patch.object(utils, '_run_scan', return_value=result), \
            patch.object(utils, '_ensure_plugins_loaded', return_value=[]), \
            patch.object(utils, 'service_checks_or_exit'), \
            patch.object(utils, 'validate_save_or_exit'), \
            patch.object(utils, '_resolve_scan_params',
                         return_value=(MagicMock(), ['us-east-1', 'eu-west-1'], 2, None,
                                       {'organization': False}, 'json', None)):
        from click.testing import CliRunner
        import click

        @click.command()
        @click.pass_context
        def command(ctx):
            ctx.obj = {}
            utils.execute_engine_command(ctx, 'ec2', 'audit', 'json', False, None, 2, None)
        CliRunner().invoke(command, [], catch_exceptions=False)
    assert seen.get('regions') == ['us-east-1', 'eu-west-1']


def test_full_reports_of_the_same_second_do_not_collide(tmp_path, monkeypatch):
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    stamp = datetime(2026, 12, 12, 2, 30, 32, tzinfo=timezone.utc)
    names = []
    for _ in range(2):
        reporter = CostOptimizationReporter()
        reporter.scan_timestamp = stamp
        reporter._report_scope = lambda: '123456789012'
        names.append((reporter.save_json_report(), reporter.save_csv_report()))
    assert names == [('kosty_full_123456789012_20261212_023032.json', 'kosty_full_123456789012_20261212_023032.csv'),
                     ('kosty_full_123456789012_20261212_023032_2.json',
                      'kosty_full_123456789012_20261212_023032_2.csv')]
    for pair in names:
        for name in pair:
            assert _sidecar_matches(tmp_path / name)


def test_full_report_explicit_filename_is_overwritten(tmp_path, monkeypatch):
    """Neighbour: a file name given to save_json_report / save_csv_report is rewritten."""
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    for _ in range(2):
        reporter = CostOptimizationReporter()
        assert reporter.save_json_report(filename='r.json') == 'r.json'
        assert reporter.save_csv_report(filename='r.csv') == 'r.csv'
    assert sorted(p.name for p in tmp_path.iterdir()) == ['r.csv', 'r.csv.sha256', 'r.json', 'r.json.sha256']


def test_full_report_into_a_directory_does_not_collide(tmp_path, monkeypatch):
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    stamp = datetime(2026, 12, 12, 2, 30, 32, tzinfo=timezone.utc)
    saved = []
    for _ in range(2):
        reporter = CostOptimizationReporter()
        reporter.scan_timestamp = stamp
        reporter._report_scope = lambda: '1'
        saved.append(reporter.save_json_report(save_to='out'))
    assert [os.path.basename(s) for s in saved] == ['kosty_full_1_20261212_023032.json',
                                                    'kosty_full_1_20261212_023032_2.json']


def test_persist_report_without_save_to_does_not_collide(tmp_path, monkeypatch):
    """`kosty ai audit` and the per-service commands write through _persist_report."""
    from kosty.cli.utils import _persist_report
    monkeypatch.chdir(tmp_path)
    assert [_persist_report('{}', 'kosty_ai_1_20261212_023054.json', None, 'json', False) for _ in range(2)] \
        == ['kosty_ai_1_20261212_023054.json', 'kosty_ai_1_20261212_023054_2.json']


def test_profiles_reports_of_the_same_second_do_not_collide(tmp_path, monkeypatch, capsys):
    from tests.test_regress_exclusions_multiprofile import MULTI, _fake_scanner, _session_or_exit
    from tests.test_regress_lot172_core import _save_reports
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(MULTI)
    saved = []
    for _ in range(2):
        with patch("kosty.core.config.ConfigManager.get_aws_session", _session_or_exit), \
                patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_fake_scanner):
            runner = MultiProfileRunner(config_file=str(tmp_path / 'kosty.yaml'))
            runner.run_parallel({}, max_parallel=1)
            saved.append(_save_reports(runner, output_format='json', output_dir=str(tmp_path / 'out')))
    first, second = saved
    assert not set(first) & set(second) and len(first) == len(second)
    assert any(name.endswith('kosty_summary_20261211_100000_2.json') for name in second)
    for name in first + second:
        assert _sidecar_matches(name)
    err = capsys.readouterr().err
    for name in second:   # the names said are the names written
        assert f': {name}' in err


# --------------------------------------------------------------------------
# 3. The suite leaves nothing in the source tree
# --------------------------------------------------------------------------

def test_source_tree_snapshot_sees_new_entries(tmp_path):
    from tests.conftest import _source_tree_entries
    (tmp_path / 'kosty').mkdir()
    (tmp_path / 'kosty' / 'a.py').write_text('')
    (tmp_path / '.hidden').mkdir()
    (tmp_path / 'kosty' / '__pycache__').mkdir()
    before = _source_tree_entries(str(tmp_path))
    (tmp_path / 'output').mkdir()
    (tmp_path / 'kosty' / 'b.json').write_text('')
    (tmp_path / '.hidden' / 'x').write_text('')                 # hidden: .pytest_cache, .claude
    (tmp_path / '.coverage').write_text('')                      # pytest-cov's data file
    (tmp_path / 'kosty' / '__pycache__' / 'a.pyc').write_text('')   # bytecode
    assert _source_tree_entries(str(tmp_path)) - before == {'output', os.path.join('kosty', 'b.json')}


# --------------------------------------------------------------------------
# 4. An unlistable plugin root: no "no plugins.sha256" warning before its error
# --------------------------------------------------------------------------

def _two_packages(tmp_path, manifest=True):
    plugins = _plugins(tmp_path / 'plugins', {
        'svc/__init__.py': '', 'svc/check_a.py': _CHECK.format(sid='a', service='A')})
    if not manifest:
        (plugins / 'plugins.sha256').unlink()
    return plugins


def _load(plugins, mode=None):
    from kosty.core.loader import PluginLoader
    if mode is not None:
        plugins.chmod(mode)
    try:
        loader = PluginLoader()
        loader.load_directory(str(plugins))
    finally:
        plugins.chmod(0o755)
    return loader


@permissions
def test_unlistable_root_has_no_missing_manifest_warning(tmp_path, clean_registry):
    """Audit 50: "no plugins.sha256 in <dir>" before "Unreadable plugin directory: <dir>"."""
    plugins = _two_packages(tmp_path)
    loader = _load(plugins, 0)
    assert loader.warnings == []
    assert loader.errors == [f"Unreadable plugin directory: {plugins} (Permission denied): its checks are"
                             " not loaded; fix its permissions or reinstall kosty"]


def test_missing_manifest_is_still_said(tmp_path, clean_registry):
    """Neighbour: a readable directory without plugins.sha256 still warns."""
    plugins = _two_packages(tmp_path, manifest=False)
    loader = _load(plugins)
    assert loader.warnings == [f"no plugins.sha256 in {plugins} — plugin integrity not verified"]
    assert clean_registry.get_check('aws-a-001')


@permissions
def test_unlistable_root_in_strict_mode_unchanged(tmp_path, clean_registry):
    """Neighbour: strict mode still refuses everything ("no readable plugins.sha256")."""
    from kosty.core.loader import PluginLoader
    plugins = _two_packages(tmp_path)
    plugins.chmod(0)
    try:
        loader = PluginLoader()
        loader.load_directory(str(plugins), strict=True)
    finally:
        plugins.chmod(0o755)
    assert loader.errors == [f"Refused all plugins in {plugins}: no readable plugins.sha256 (strict mode) — "
                             "run scripts/generate_manifest.py"]


# --------------------------------------------------------------------------
# 5. (docs) the click 8.0 locale limit
# --------------------------------------------------------------------------

def _read(*parts):
    return pathlib.Path(os.path.join(ROOT, *parts)).read_text(encoding='utf-8')


def test_locale_limit_docs_match_the_release_notes():
    readme = ' '.join(line.lstrip('# ') for line in _read('README.md').splitlines())
    documentation = ' '.join(_read('docs', 'DOCUMENTATION.md').split())
    notes = ' '.join(_read('docs', 'RELEASE_NOTES.md').split())
    assert 'Python configured for ASCII (`LC_ALL=C` with `PYTHONUTF8=0`' in notes
    assert 'Python configured for ASCII (LC_ALL=C with PYTHONUTF8=0)' in ' '.join(readme.split())
    assert 'Python configured for ASCII, `LC_ALL=C` with `PYTHONUTF8=0`' in documentation
    for text in (' '.join(readme.split()), documentation):
        assert 'in an ASCII locale (LC_ALL=C)' not in text and 'an ASCII locale such as `LC_ALL=C`' not in text
        assert 'LC_ALL=POSIX' in text and 'UTF-8 mode on' in text


# --------------------------------------------------------------------------
# Review of lot 189
# --------------------------------------------------------------------------

def _counting_parses(monkeypatch, delay=0.02):
    """Count botocore's JSON file parses per path; each parse made slow, as a cold
    model load under a busy CPU is, so that concurrent misses overlap."""
    import time
    from botocore.loaders import JSONFileLoader
    counts, lock = {}, threading.Lock()
    real = JSONFileLoader.load_file

    def load_file(self, file_path):
        result = real(self, file_path)
        if result is not None:
            time.sleep(delay)
            with lock:
                counts[file_path] = counts.get(file_path, 0) + 1
        return result
    monkeypatch.setattr(JSONFileLoader, 'load_file', load_file)
    return counts


def test_concurrent_assumed_sessions_parse_each_model_once(monkeypatch):
    """Review: the shared loader had no lock: 50 accounts x 50 threads parsed 122 files 549
    times (sagemaker's model 66 times), peaks up to 1.9 GB. Cold loads are serialized."""
    counts = _counting_parses(monkeypatch)
    base = _base()
    sessions = [_assumed(base, f'1111111111{i:02d}') for i in range(8)]
    barrier = threading.Barrier(24)
    errors = []

    def work(session):
        try:
            barrier.wait(30)
            for service in ('ec2', 'sagemaker', 's3', 'rds'):
                session.client(service, region_name='us-east-1')
        except Exception as exc:  # noqa: BLE001 - reported below
            errors.append(exc)
    threads = [threading.Thread(target=work, args=(s,), daemon=True) for s in sessions * 3]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert not errors and not any(thread.is_alive() for thread in threads)
    assert counts and max(counts.values()) == 1, {p: n for p, n in counts.items() if n > 1}


def test_shared_loader_is_wrapped_once():
    """Many accounts: one lock layer on the shared loader, not one per account."""
    base = _base()
    for i in range(5):
        _assumed(base, f'2222222222{i:02d}')
    loader = _loader(base)
    for name in ('load_service_model', 'load_data_with_path'):
        method = getattr(loader, name)
        assert method.__wrapped__.__func__ is getattr(type(loader), name)   # one layer
    # re-entrant: load_service_model calls load_data_with_path under the same lock
    done = []
    thread = threading.Thread(target=lambda: done.append(loader.load_service_model('sts', 'service-2')), daemon=True)
    thread.start()
    thread.join(30)
    assert done and done[0]['metadata']['endpointPrefix'] == 'sts'


def test_shared_loader_search_paths_do_not_grow():
    """boto3 appends its data directory to the loader of each Session it builds: with one
    shared loader that list grew by one entry per account."""
    base = _base()
    before = list(_loader(base).search_paths)
    for i in range(10):
        _assumed(base, f'3333333333{i:02d}')
    assert _loader(base).search_paths == before


def test_one_run_json_and_csv_share_their_suffix(tmp_path, monkeypatch):
    """Review: concurrent runs could cross suffixes (a run's `_4.json` with `_3.csv`): the
    CSV tries the JSON's suffix first."""
    monkeypatch.chdir(tmp_path)
    stem = 'kosty_ec2_123456789012_20261212_023054'
    (tmp_path / f'{stem}.json').write_text('other run')     # another run's JSON, its CSV not yet
    _service_reports(['us-east-1'])
    assert (tmp_path / f'{stem}_2.json').exists() and (tmp_path / f'{stem}_2.csv').exists()
    assert not (tmp_path / f'{stem}.csv').exists()


def test_full_report_csv_takes_the_json_suffix(tmp_path, monkeypatch):
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty_full_1_20261212_023032.json').write_text('other run')
    reporter = CostOptimizationReporter()
    reporter.scan_timestamp = datetime(2026, 12, 12, 2, 30, 32, tzinfo=timezone.utc)
    reporter._report_scope = lambda: '1'
    assert (reporter.save_json_report(), reporter.save_csv_report()) == (
        'kosty_full_1_20261212_023032_2.json', 'kosty_full_1_20261212_023032_2.csv')


def test_profiles_run_files_share_one_suffix(tmp_path, monkeypatch):
    from tests.test_regress_exclusions_multiprofile import MULTI, _fake_scanner, _session_or_exit
    from tests.test_regress_lot172_core import _save_reports
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(MULTI)
    (tmp_path / 'out').mkdir()
    with patch("kosty.core.config.ConfigManager.get_aws_session", _session_or_exit), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_fake_scanner):
        runner = MultiProfileRunner(config_file=str(tmp_path / 'kosty.yaml'))
        runner.run_parallel({}, max_parallel=1)
        first = _save_reports(runner, output_format='all', output_dir=str(tmp_path / 'out'))
        # the first run's summary moved away: its name is free for the second run
        summary = [n for n in first if 'kosty_summary_' in n][0]
        (tmp_path / 'out' / os.path.basename(summary)).rename(tmp_path / 'out' / 'kept.json')
        second = _save_reports(runner, output_format='all', output_dir=str(tmp_path / 'out'))
    # the second run's first file got _2: every file of the run takes _2, the summary too
    suffixes = {re.search(r'_\d{8}_\d{6}(_\d+)?\.(json|csv)$', os.path.basename(n)).group(1) for n in second}
    assert suffixes == {'_2'}


def test_new_name_vanished_name_is_retried_exclusively(tmp_path, monkeypatch):
    """Review: EEXIST then nothing at the name (removed between): the exclusive open is tried
    again, never the open that empties an existing file."""
    from kosty.core import storage
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    real, calls = storage.open_report_file, []

    def open_report_file(name, allow_outside_cwd=False, exclusive=False):
        calls.append((name, exclusive))
        if len(calls) == 1:
            raise FileExistsError(17, 'File exists', name)   # a file there, removed at once
        return real(name, allow_outside_cwd, exclusive=exclusive)
    monkeypatch.setattr(storage, 'open_report_file', open_report_file)
    assert _write_with_hash('x', 'r.json', new_name=True) == 'r.json'
    assert [c for c in calls if c[0] == 'r.json'] == [('r.json', True), ('r.json', True)]


def test_ai_run_json_and_csv_share_their_suffix(tmp_path, monkeypatch):
    """`kosty ai audit --output all`: the CSV tries the JSON's suffix first too."""
    from kosty.core.engine import ScanResult
    from kosty.providers.aws import session_utils
    from tests.test_regress_lot101_core import _cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty_ai_123456789012_20261212_023054.json').write_text('other run')
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch('kosty.cli.ai_commands._report_account', return_value='123456789012'), \
            patch('kosty.cli.ai_commands.datetime', _Frozen), \
            patch('kosty.core.config.ConfigManager.get_aws_session', return_value=session), \
            patch.object(session_utils, 'rejected_credentials', return_value=''), \
            patch('kosty.cli.ai_commands._run_scan', side_effect=lambda *a, **k: ScanResult()):
        _cli(tmp_path, monkeypatch, ['ai', 'audit', '--output', 'all'])
    assert sorted(p.name for p in tmp_path.glob('kosty_ai_*')) == [
        'kosty_ai_123456789012_20261212_023054.json',
        'kosty_ai_123456789012_20261212_023054_2.csv', 'kosty_ai_123456789012_20261212_023054_2.csv.sha256',
        'kosty_ai_123456789012_20261212_023054_2.json', 'kosty_ai_123456789012_20261212_023054_2.json.sha256']


def test_report_suffix():
    from kosty.core.storage import report_suffix
    assert report_suffix('r.json', 'r.json') == 1
    assert report_suffix('r.json', 'out/r_2.json') == 2
    assert report_suffix('out/r.json', 's3://b/k/r_13.csv') == 13
    assert report_suffix('r.json', 'r_x.json') == 1 and report_suffix('r.json', 'other_2.json') == 1


@pytest.mark.parametrize('first', [0, -1, 5000])
def test_new_name_first_out_of_range_starts_at_the_name(tmp_path, monkeypatch, first):
    from kosty.core.storage import open_new_report_file
    monkeypatch.chdir(tmp_path)
    name, handle = open_new_report_file('r.json', first=first)
    handle.close()
    assert name == 'r.json'


def test_new_name_unreadable_entry_is_never_emptied(tmp_path, monkeypatch):
    """EEXIST and lstat cannot say what is there: the next name, never the open that empties."""
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json').write_text('other run')
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if os.fspath(path).endswith('r.json') and not os.fspath(path).endswith('_2.json'):
            raise PermissionError(13, 'Permission denied', path)
        return real(path, *args, **kwargs)
    monkeypatch.setattr(os, 'lstat', lstat)
    assert _write_with_hash('x', 'r.json', new_name=True) == 'r_2.json'
    monkeypatch.setattr(os, 'lstat', real)
    assert (tmp_path / 'r.json').read_text() == 'other run'


def test_full_report_csv_in_a_directory_takes_the_json_suffix(tmp_path, monkeypatch):
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'kosty_full_1_20261212_023032.json').write_text('other run')
    reporter = CostOptimizationReporter()
    reporter.scan_timestamp = datetime(2026, 12, 12, 2, 30, 32, tzinfo=timezone.utc)
    reporter._report_scope = lambda: '1'
    written = [os.path.basename(reporter.save_json_report(save_to='out')),
               os.path.basename(reporter.save_csv_report(save_to='out'))]
    assert written == ['kosty_full_1_20261212_023032_2.json', 'kosty_full_1_20261212_023032_2.csv']


def test_service_csv_in_a_directory_takes_the_json_suffix(tmp_path, monkeypatch):
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'reports').mkdir()
    (tmp_path / 'reports' / 'kosty_ec2_123456789012_20261212_023054.json').write_text('other run')
    with patch('kosty.cli.utils.datetime', _Frozen), \
            patch('kosty.cli.utils._report_account', return_value='123456789012'):
        _output_findings([], 'ec2', 'all', save_to='reports/')
    assert sorted(p.name for p in (tmp_path / 'reports').glob('*_2.*')) == [
        'kosty_ec2_123456789012_20261212_023054_2.csv', 'kosty_ec2_123456789012_20261212_023054_2.csv.sha256',
        'kosty_ec2_123456789012_20261212_023054_2.json', 'kosty_ec2_123456789012_20261212_023054_2.json.sha256']


def test_network_share_save_tries_the_given_suffix_first(tmp_path, monkeypatch):
    from kosty.core.storage import StorageManager
    from kosty.core.interrupts import run_async
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(StorageManager, '_on_network_share', lambda self, path: True)
    saved = run_async(StorageManager().save_file('{}', 'r.csv', 'share/', 'csv', first=3))
    assert os.path.basename(saved) == 'r_3.csv'


def test_profiles_run_suffix_is_the_first_file_s(tmp_path, monkeypatch):
    """The run's suffix is its first file's: a later file that had to take another name does
    not change what the files after it try first."""
    from tests.test_regress_exclusions_multiprofile import MULTI, _fake_scanner, _session_or_exit
    from tests.test_regress_lot172_core import _save_reports
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text(MULTI)
    with patch("kosty.core.config.ConfigManager.get_aws_session", _session_or_exit), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_fake_scanner):
        runner = MultiProfileRunner(config_file=str(tmp_path / 'kosty.yaml'))
        runner.run_parallel({}, max_parallel=1)
        order = [os.path.basename(n) for n in
                 _save_reports(runner, output_format='all', output_dir=str(tmp_path / 'learn'))]
        (tmp_path / 'out').mkdir()
        first_json, first_csv = order[0], order[1]
        (tmp_path / 'out' / first_json).write_text('other run')                       # first file: _2
        (tmp_path / 'out' / first_csv.replace('.csv', '_2.csv')).write_text('other')  # its CSV: _2 taken
        written = [os.path.basename(n) for n in
                   _save_reports(runner, output_format='all', output_dir=str(tmp_path / 'out'))]
    assert written[1] == first_csv   # the next free name for it
    assert all(n.endswith(('_2.json', '_2.csv')) for i, n in enumerate(written) if i != 1), written


def test_serialize_model_loads_of_a_session():
    """The first account's checks (management account, single account) start together on the
    empty cache: its loader is serialized before they start, not only once an account is assumed."""
    from kosty.providers.aws.assume import serialize_model_loads
    from kosty.providers.aws.boto_session import wrap_session
    base = _base()
    serialize_model_loads(wrap_session(base))
    assert getattr(_loader(base), '_kosty_load_lock', None) is not None
    for double in (MagicMock(), None, object()):
        serialize_model_loads(double)   # nothing to serialize, no error
    double = MagicMock()
    serialize_model_loads(double)
    assert not double._session.get_component.called   # a test double's "loader" is left alone
    other = _base()
    with patch.object(botocore.session.Session, 'get_component', side_effect=RuntimeError('x')):
        serialize_model_loads(other)    # no error: the loads are only not serialized
    assert getattr(_loader(other), '_kosty_load_lock', None) is None


def test_engine_serializes_model_loads_before_the_checks(monkeypatch):
    from kosty.core.engine import ScanEngine
    base = _base()
    seen = []

    def run_tasks(self, tasks, session, **kwargs):
        seen.append(getattr(_loader(base), '_kosty_load_lock', None) is not None)
        return [], []
    monkeypatch.setattr(ScanEngine, '_run_tasks', run_tasks)
    check = {'metadata': MagicMock(region_scope='regional')}
    ScanEngine()._run_over_regions([check], base, ['us-east-1'])
    assert seen == [True]


def test_single_account_checks_parse_each_model_once(monkeypatch):
    """Concurrent clients of one session (the engine's thread pool) once serialized."""
    from kosty.providers.aws.assume import serialize_model_loads
    counts = _counting_parses(monkeypatch)
    base = _base()
    serialize_model_loads(base)
    barrier = threading.Barrier(12)

    def work():
        barrier.wait(30)
        for service in ('iam', 'ec2', 'lambda'):
            base.client(service, region_name='us-east-1')
    threads = [threading.Thread(target=work, daemon=True) for _ in range(12)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(120)
    assert counts and max(counts.values()) == 1, {p: n for p, n in counts.items() if n > 1}


def test_directory_swapped_for_a_report_is_not_emptied(tmp_path, monkeypatch):
    """Review round 2 (t/edge3.py): a directory at the default name, replaced by another run's
    report between the check and the open: the truncating open emptied that report. The
    error is raised without opening anything ("never the truncating open on a default name")."""
    from kosty.core import storage
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    real = storage._kind_at

    def swap(path):
        kind = real(path)
        if os.path.isdir(path):
            os.rmdir(path)
            (tmp_path / path).write_text('ANOTHER RUN REPORT')
        return kind
    monkeypatch.setattr(storage, '_kind_at', swap)
    (tmp_path / 'r.json').mkdir()
    with pytest.raises(IsADirectoryError, match=r"\[Errno 21\] Is a directory: 'r.json'"):
        _write_with_hash('new', 'r.json', new_name=True)
    assert (tmp_path / 'r.json').read_text() == 'ANOTHER RUN REPORT'


@pytest.mark.skipif(not hasattr(__import__('socket'), 'AF_UNIX'), reason='needs a Unix socket')
def test_socket_at_the_name_is_opened_exclusively_only(tmp_path, monkeypatch):
    """Anything else that is no regular file (a socket): an error, and every open of the
    default name is exclusive."""
    import socket
    from kosty.core import storage
    from kosty.core.reporter import _write_with_hash
    monkeypatch.chdir(tmp_path)
    server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    server.bind('r.json')
    real, calls = storage.open_report_file, []

    def open_report_file(name, allow_outside_cwd=False, exclusive=False):
        calls.append(exclusive)
        return real(name, allow_outside_cwd, exclusive=exclusive)
    monkeypatch.setattr(storage, 'open_report_file', open_report_file)
    try:
        with pytest.raises(OSError):
            _write_with_hash('x', 'r.json', new_name=True)
    finally:
        server.close()
    assert calls and all(calls)
