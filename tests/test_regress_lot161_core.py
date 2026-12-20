"""Regression tests of lot 161 (audit 40, core: --profiles report writes on a network share,
a ZWJ after an Arabic letter carrying a mark, the console's price-basis line).

1. (M1) `audit --profiles` wrote its reports to a network share with plain blocking calls
   (resolve, mkdir, each report and its .sha256 sidecar, the summary) on the main thread: a
   share that stopped answering after the 10 s validation hung kosty forever after the scan,
   Ctrl-C included on a hard NFS / SMB mount. A single run writes through
   StorageManager._run_with_timeout (30 s). The --profiles writes go through the same timeout
   now: "Report not saved ...: operation timed out after 30s", exit 1, Ctrl-C works.
2. (L1) A ZWJ after a joining Arabic letter was accepted only right after the letter: with a
   combining mark between them (fatha, shadda: Joining_Type T, transparent, ArabicShaping.txt)
   `out/<heh><fatha><ZWJ>/` was refused as "invisible characters around a path segment".
3. (L2) The per-service console printed the 'Pricing basis' line under findings with savings
   even when no dollar figure was printed (the savings show with --verbose only); `kosty ai`
   did not print it under a dollar figure shown without --verbose. The line goes with a
   dollar estimate actually printed now.
"""
import os
import pathlib
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest

from kosty.core.config import save_to_problem
from kosty.core.models import PRICING_BASIS_LINE, Finding, FindingType, ScanResult, Severity
from kosty.core.multi_profile_runner import MultiProfileRunner
from kosty.core.reporter import CostOptimizationReporter
from kosty.core.storage import StorageManager

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HUNG = '/Volumes/kosty-lot161-hung'


# --------------------------------------------------------------------------
# 1. audit --profiles: report writes on a network share under the timeout
# --------------------------------------------------------------------------

def _runner(profiles=('a',)):
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    runner.profiles = list(profiles)
    runner.results, runner.errors = {}, {}
    for name in profiles:
        reporter = CostOptimizationReporter()
        reporter.add_results('ec2', 'audit', [{'Issue': 'x', 'severity': 'low', 'type': 'cost'}], '123456789012')
        runner.results[name] = {'profile': name, 'status': 'success', 'reporter': reporter, 'errors': [],
                                'total_issues': 1, 'total_savings': 0.0, 'timestamp': '2026-01-01T00:00:00+00:00'}
    return runner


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
    """tmp_path/share, taken for a network share (as /Volumes/... or //server/... are)."""
    root = str(tmp_path / 'share')
    real = StorageManager._is_network_path
    monkeypatch.setattr(StorageManager, '_is_network_path',
                        lambda self, path: str(path).startswith(root) or real(self, path))
    return root


def test_hung_resolve_times_out(timeouts, released, monkeypatch):
    real = pathlib.Path.resolve

    def resolve(self, *args, **kwargs):
        if str(self).startswith(HUNG):
            released.wait(8)   # a hung hard mount: forever
        return real(self, *args, **kwargs)
    monkeypatch.setattr(pathlib.Path, 'resolve', resolve)
    start = time.monotonic()
    with pytest.raises(TimeoutError, match='timed out'):
        _runner().save_reports('json', HUNG + '/reports')
    assert time.monotonic() - start < 4
    assert timeouts == [30]   # the documented write timeout, as a single run's


def test_hung_mkdir_times_out(timeouts, released, share, monkeypatch):
    real = pathlib.Path.mkdir

    def mkdir(self, *args, **kwargs):
        if str(self).startswith(share):
            released.wait(8)
        return real(self, *args, **kwargs)
    monkeypatch.setattr(pathlib.Path, 'mkdir', mkdir)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        _runner().save_reports('json', share + '/reports', allow_outside_cwd=True)
    assert time.monotonic() - start < 4 and timeouts == [30, 10]


@pytest.mark.parametrize('stuck', ['kosty_audit_a_', 'kosty_summary_'])
def test_hung_report_write_times_out(timeouts, released, share, monkeypatch, capsys, stuck):
    from kosty.core import multi_profile_runner
    real = multi_profile_runner._write_with_hash

    def write(content, filename, **kwargs):
        if os.path.basename(filename).startswith(stuck):
            released.wait(8)
        return real(content, filename, **kwargs)
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash', write)
    start = time.monotonic()
    with pytest.raises(TimeoutError):
        _runner().save_reports('json', share + '/reports', allow_outside_cwd=True)
    assert time.monotonic() - start < 4
    assert timeouts == ([30, 10, 30] if stuck == 'kosty_audit_a_' else [30, 10, 30, 30])
    assert ('JSON report' in capsys.readouterr().err) is (stuck == 'kosty_summary_')   # said once written


def test_reachable_share_written_under_the_timeouts(timeouts, share):
    """Every write (each report + sidecar, the summary) is timed; the files are all there."""
    saved = _runner(('a', 'b')).save_reports('all', share + '/reports', allow_outside_cwd=True)
    assert timeouts == [30, 10] + [30] * 5   # resolve, mkdir, 2 JSON, 2 CSV, summary
    assert len(saved) == 5
    for name in saved:
        assert name.startswith(str(pathlib.Path(share).resolve()))
        assert os.path.isfile(name) and os.path.isfile(name + '.sha256')


def test_share_writes_run_off_the_main_thread(timeouts, share, tmp_path, monkeypatch):
    """Ctrl-C reaches the main thread while a share write blocks; a local write is unchanged."""
    from kosty.core import multi_profile_runner
    threads = []
    real = multi_profile_runner._write_with_hash
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash',
                        lambda content, filename, **kwargs: threads.append(threading.current_thread())
                        or real(content, filename, **kwargs))
    _runner().save_reports('json', share + '/reports', allow_outside_cwd=True)
    assert threads and threading.main_thread() not in threads
    del threads[:], timeouts[:]
    _runner().save_reports('json', str(tmp_path / 'local'), allow_outside_cwd=True)
    assert threads == [threading.main_thread()] * 2 and timeouts == []


def test_local_directory_not_timed(timeouts, tmp_path, monkeypatch):
    """Unchanged: a local directory (the default output/, a relative --save-to) is written directly."""
    monkeypatch.chdir(tmp_path)
    saved = _runner().save_reports('csv')
    assert timeouts == [] and len(saved) == 2
    assert all(name.startswith(str(tmp_path.resolve() / 'output')) for name in saved)


def test_write_error_crosses_the_timeout_unchanged(timeouts, share, monkeypatch):
    from kosty.core import multi_profile_runner

    def full(content, filename, **kwargs):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash', full)
    from kosty.core.exceptions import ReportsNotSaved
    with pytest.raises(ReportsNotSaved, match='No space left') as caught:   # every file tried (lot 172)
        _runner().save_reports('json', share + '/reports', allow_outside_cwd=True)
    assert not isinstance(caught.value, TimeoutError)


def test_cli_profiles_hung_share_not_saved_exit_1(timeouts, released, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli

    def run_parallel(self, *args, **kwargs):
        self.results = _runner().results
        return {}

    async def validated(self, save_to, allow_outside_cwd=False):
        return True

    real = pathlib.Path.resolve

    def resolve(self, *args, **kwargs):
        if str(self).startswith(HUNG):
            released.wait(8)
        return real(self, *args, **kwargs)

    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    monkeypatch.setattr(pathlib.Path, 'resolve', resolve)
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel), \
            patch.object(StorageManager, 'validate_save_location', validated):
        start = time.monotonic()
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output', 'json',
                                           '--save-to', HUNG + '/r/', '--allow-outside-cwd'])
    assert time.monotonic() - start < 6
    assert outcome.exit_code == 1, outcome.output
    assert f'Report not saved to {HUNG}/r/: operation timed out after' in outcome.output
    # nothing listed, and a report being written may be cut short (review of lot 161)
    assert 'may be incomplete or lack its .sha256' in outcome.output
    assert 'listed above' not in outcome.output
    assert not isinstance(outcome.exception, OSError)


def _profiles_cli(tmp_path, monkeypatch, save_to):
    from click.testing import CliRunner
    from kosty.cli import cli

    def run_parallel(self, *args, **kwargs):
        self.results = _runner().results
        return {}

    async def validated(self, save_to, allow_outside_cwd=False):
        return True

    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel), \
            patch.object(StorageManager, 'validate_save_location', validated):
        return CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output', 'json',
                                        '--save-to', save_to, '--allow-outside-cwd'])


def test_cli_hung_sidecar_says_the_report_may_lack_it(timeouts, released, share, tmp_path, monkeypatch):
    """The report is written, its .sha256 hangs: the message does not claim the listed reports are all."""
    import builtins
    real = builtins.open

    def opening(file, *args, **kwargs):
        # absolute: the file is opened by its path from the current directory (lot 172)
        if os.path.abspath(str(file)).startswith(share) and str(file).endswith('.json.sha256'):
            released.wait(8)
        return real(file, *args, **kwargs)
    monkeypatch.setattr(builtins, 'open', opening)
    outcome = _profiles_cli(tmp_path, monkeypatch, share + '/rep/')
    assert outcome.exit_code == 1, outcome.output
    assert 'operation timed out after 0.3s; a report being written may be incomplete or lack its .sha256' \
        in outcome.output
    [report] = [n for n in os.listdir(share + '/rep') if n.endswith('.json')]
    assert 'JSON report' not in outcome.output   # written, not listed: the message must not say otherwise
    assert not os.path.exists(os.path.join(share, 'rep', report + '.sha256'))


def test_cli_local_write_error_lists_each_failure(tmp_path, monkeypatch, timeouts):
    """A write error that is no timeout (local directory): its message, no timeout hint. Since
    lot 172 every file is tried and each failure listed (3.13.0: "Could not write the reports
    to rep/: [Errno 28] ...", the first one only)."""
    from kosty.core import multi_profile_runner

    def full(content, filename, **kwargs):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash', full)
    outcome = _profiles_cli(tmp_path, monkeypatch, 'rep/')
    assert outcome.exit_code == 1, outcome.output
    assert ('Reports in rep/ not all saved:\n   • [a] JSON report not saved: [Errno 28] No space left on device\n'
            '   • Summary report not saved: [Errno 28] No space left on device') in outcome.output
    assert 'Report not saved' not in outcome.output and 'may be incomplete' not in outcome.output
    assert timeouts == []


_HUNG_SCRIPT = r'''
import pathlib, signal, sys, time
sys.path.insert(0, sys.argv[1])
real = pathlib.Path.resolve
def resolve(self, *args, **kwargs):
    if str(self).startswith(sys.argv[2]):
        # A hard NFS / SMB mount that stopped answering: the calling thread sleeps in the
        # kernel and takes no signal (SIGINT blocked in it), whatever Python does.
        signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGINT})
        time.sleep(3600)
    return real(self, *args, **kwargs)
pathlib.Path.resolve = resolve
from kosty.core.storage import StorageManager
inner = StorageManager.__dict__['_run_with_timeout'].__func__
async def short(func, timeout):
    return await inner(func, float(sys.argv[3]))
StorageManager._run_with_timeout = staticmethod(short)
sys.path.insert(0, sys.argv[4])
from test_regress_lot161_core import _runner
print('start', flush=True)
try:
    _runner().save_reports('json', sys.argv[2] + '/r')
except TimeoutError as exc:
    print('timed out', exc, flush=True)
'''


@pytest.mark.skipif(sys.platform == 'win32', reason='pthread_sigmask, SIGINT to a child process')
def test_ctrl_c_stops_a_hung_profiles_write(tmp_path):
    import signal
    script = tmp_path / 'hung.py'
    script.write_text(_HUNG_SCRIPT, encoding='utf-8')
    with subprocess.Popen([sys.executable, str(script), ROOT, HUNG, '600', os.path.join(ROOT, 'tests')],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as child:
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


@pytest.mark.skipif(sys.platform == 'win32', reason='pthread_sigmask')
def test_hung_profiles_write_times_out_and_exits(tmp_path):
    script = tmp_path / 'hung.py'
    script.write_text(_HUNG_SCRIPT, encoding='utf-8')
    start = time.monotonic()
    result = subprocess.run([sys.executable, str(script), ROOT, HUNG, '0.5', os.path.join(ROOT, 'tests')],
                            capture_output=True, text=True, timeout=30)
    assert 'timed out operation timed out after 0.5s' in result.stdout, result.stderr[-2000:]
    assert result.returncode == 0 and time.monotonic() - start < 30   # the hung thread is abandoned


# --------------------------------------------------------------------------
# 2. ZWJ after a joining Arabic letter carrying combining marks
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value', [
    'out/\u0647\u064e\u200d/',          # heh + fatha + ZWJ
    'out/\u0628\u0651\u200d/',          # beh + shadda + ZWJ
    'out/\u0628\u0651\u064e\u200d/x',   # beh + shadda + fatha + ZWJ
    's3://bkt/\u0644\u0650\u200d',      # lam + kasra + ZWJ in S3
    'out/\u0712\u0730\u200d/',          # Syriac beth + pthaha + ZWJ
    'out/x\u0647\u064b\u200d/',         # a segment ending so
    'out/x\u0647\u064e\u0651\u0650\u200d/',   # three marks
    # marks newer than Python 3.10's Unicode 13 (the table is Unicode 17.0, as the module's)
    'out/\u0647\u0897\u200d/',          # Arabic pepet (Unicode 16)
    'out/\u0647\u0898\u200d/',          # Arabic small high word al-juz (Unicode 14)
    'out/\u0647\u08ca\u200d/',          # Arabic small high farsi yeh (Unicode 14)
    'out/\u0712\u0308\u200d/',          # Syriac beth + diaeresis (Script_Extensions Syriac)
    'out/\U0001e900\U0001e944\u200d/',  # Adlam letter + alif lengthener
    'out/\U0001e900\U0001e94b\u200d/',  # Adlam letter + nasalization mark (Lm, Joining_Type T)
    'out/\u1820\u18a9\u200d/',          # Mongolian a + dagalga
    # lot 154, unchanged
    'out/\u0647\u200d/', 'out/\u0928\u094d\u200d/x',
])
def test_zwj_after_a_marked_joining_letter_accepted(value):
    assert save_to_problem(value) == '', value


@pytest.mark.parametrize('value', [
    'out/\u064e\u200d/',                # a mark alone + ZWJ: no letter
    '\u064e\u200d',                     # the same, the whole value
    'out/\u0627\u064e\u200d/',          # alef (right-joining) + fatha + ZWJ
    'out/\u062f\u0651\u200d/',          # dal (right-joining) + shadda + ZWJ
    'out/a\u0301\u200d/',               # Latin + acute + ZWJ
    'out/\u0647\u034f\u200d/',          # heh + combining grapheme joiner (invisible) + ZWJ
    'out/\u0647\u180b\u200d/',          # heh + a free variation selector (invisible) + ZWJ
    'out/\u0647\u064e\u200b\u200d/',    # heh + fatha + zero-width space + ZWJ
    'out/\u0647\u0600\u200d/',          # heh + Arabic number sign (drawn format character) + ZWJ
    # marks of no Arabic-family script, among them marks that draw nothing (review of lot 161)
    'out/\u0647\U00016fe4\u200d/',      # Khitan small script filler
    'out/\u0647\U0001bc9d\u200d/',      # Duployan thick letter selector
    'out/\u0647\u17b4\u200d/',          # Khmer vowel inherent aq
    'out/\u0647\u20dd\u200d/',          # an enclosing circle
    'out/\u0647\u0951\u200d/',          # a Devanagari stress sign
    'out/\u0647\U000e0041\u200d/',      # a tag
    'out/\u0647\u064e\u200d\u200d/',    # heh + fatha + two ZWJ
    'out/\u0647\u0661\u200d/',          # heh + Arabic digit (not a mark) + ZWJ
    'out/\u0928\u093f\u200d/',          # Devanagari vowel sign (a spacing mark, Mc) + ZWJ
])
def test_other_zwj_still_refused(value):
    assert 'invisible characters around a path segment' in save_to_problem(value), value


def test_transparent_marks_table_is_marks_that_draw():
    """Every entry the running Python knows is a combining mark (or U+1E94B, Lm, listed T in
    ArabicShaping.txt) and none is an invisible character (a variation selector, a filler)."""
    import unicodedata
    from kosty.core.config import _JOINING_TRANSPARENT, _invisible
    count = 0
    for low, high in _JOINING_TRANSPARENT:
        for code in range(low, high + 1):
            char = chr(code)
            assert not _invisible(char), hex(code)
            if unicodedata.category(char) != 'Cn':
                count += 1
                assert unicodedata.category(char) in ('Mn', 'Me') or code == 0x1E94B, hex(code)
    assert count > 150
    assert sum(high - low + 1 for low, high in _JOINING_TRANSPARENT) == 208   # Unicode 17.0


def test_long_run_of_marks_is_judged_quickly():
    start = time.monotonic()
    assert save_to_problem('out/\u0647' + '\u064e' * 20000 + '\u200d/') == ''
    assert 'invisible' in save_to_problem('out/' + '\u064e' * 20000 + '\u200d/')
    assert time.monotonic() - start < 2


# --------------------------------------------------------------------------
# 3. The 'Pricing basis' line goes with a dollar estimate actually printed
# --------------------------------------------------------------------------

def _priced(risk='Idle for 30 days', issue='Idle endpoint', savings=83.95):
    return Finding(check_id='aws-sagemaker-001', service='SageMaker', resource_id='ep', region='eu-west-1',
                   account_id='123456789012', issue=issue, severity=Severity.HIGH,
                   finding_type=FindingType.COST, risk=risk, monthly_savings=savings)


def _unpriced():
    return Finding(check_id='aws-s3-001', service='S3', resource_id='b', region='eu-west-1',
                   account_id='123456789012', issue='Public bucket', severity=Severity.HIGH,
                   finding_type=FindingType.SECURITY, risk='Anyone can read it ($0 for them)')


@pytest.mark.parametrize('findings, verbose, shown', [
    ([_priced()], False, False),                              # savings hidden without --verbose
    ([_priced()], True, True),                                # "Savings: $83.95/mo"
    ([_priced(risk='$83.95/mo for nothing')], False, True),   # a dollar figure in the risk text
    ([_priced(issue='Secret unused for 90+ days ($0.40/mo)', savings=0.4)], False, True),
    ([_unpriced(), _priced(savings=0.0)], True, False),       # no estimate: no line
    ([_unpriced()], False, False),
    ([_priced(), _unpriced()], True, True),                   # the estimate before an unpriced finding
    ([_priced(issue='Function pinned to $LATEST')], False, False),   # a dollar sign, no amount
])
def test_service_console_pricing_line(capsys, findings, verbose, shown):
    from kosty.cli.utils import _output_findings
    _output_findings(findings, 'sagemaker', 'console', verbose=verbose)
    out = capsys.readouterr().out
    assert out.count(PRICING_BASIS_LINE) == (1 if shown else 0), out
    assert ('$8' in out or '$0.40' in out) is shown


@pytest.fixture
def ai(tmp_path, monkeypatch):
    from tests.test_regress_lot78_core import _cli
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()

    def run(findings, *args):
        with patch('kosty.core.config.ConfigManager.get_aws_session', return_value=session), \
                patch.object(session_utils, 'rejected_credentials', return_value=''), \
                patch('kosty.cli.ai_commands._run_scan', side_effect=lambda *a, **k: ScanResult(findings=findings)):
            return _cli(tmp_path, monkeypatch, ['ai', 'audit', '--output', 'console', *args]).output
    return run


@pytest.mark.parametrize('findings, args, shown', [
    ([_priced()], (), False),
    ([_priced()], ('--verbose',), True),
    ([_priced(risk='$83.95/mo for nothing')], (), False),   # the risk shows with --verbose only
    ([_priced(risk='$83.95/mo for nothing')], ('--verbose',), True),
    ([_priced(issue='Idle endpoint ($83.95/mo)')], (), True),   # the issue shows always
    ([_unpriced(), _priced(savings=0.0)], ('--verbose',), False),
    ([_priced(), _unpriced()], ('--verbose',), True),
])
def test_ai_console_pricing_line(ai, findings, args, shown):
    out = ai(findings, *args)
    assert out.count(PRICING_BASIS_LINE) == (1 if shown else 0), out
    if shown:
        assert out.index(PRICING_BASIS_LINE) > out.index('$83.95')   # under the findings


def test_audit_summary_line_unchanged():
    """Unchanged: `kosty audit` / --profiles print a dollar total with savings, and the line."""
    reporter = CostOptimizationReporter()
    reporter.add_results('sagemaker', 'audit', [_priced().to_dict()], '123456789012')
    text = reporter.generate_summary_report()
    assert 'Potential Monthly Savings: $83.95' in text and text.count(PRICING_BASIS_LINE) == 1
    reporter = CostOptimizationReporter()
    reporter.add_results('s3', 'audit', [_unpriced().to_dict()], '123456789012')
    assert PRICING_BASIS_LINE not in reporter.generate_summary_report()


def test_models_comment_says_where_the_line_is_printed():
    text = pathlib.Path(ROOT, 'kosty', 'core', 'models.py').read_text(encoding='utf-8')
    text = ' '.join(line.strip().lstrip('#').strip() for line in text.splitlines())
    assert 'Printed with the savings on the console' not in text
    assert 'where a dollar estimate is shown' in text


def test_docs_say_the_new_rules():
    notes = pathlib.Path(ROOT, 'docs', 'RELEASE_NOTES.md').read_text(encoding='utf-8')
    current = notes.split('## Version 3.13.0', 1)[0]
    assert '--profiles' in current and 'Report not saved to' in current
    assert 'combining mark' in current
    assert 'Pricing basis' in current and 'dollar figure' in current
    guide = pathlib.Path(ROOT, 'docs', 'DOCUMENTATION.md').read_text(encoding='utf-8')
    assert 'per-profile reports and summary of `audit --profiles`' in guide
    # review of lot 161
    flat = ' '.join(current.split())
    assert 'a report being written may be incomplete or lack its .sha256' in flat
    assert 'listed above were written' not in flat
    assert "3 / 4 / 5 still win when a profile's errors say more" in flat
    marked = '`\u0647\u064e\u200d`'
    # The exhaustive save-to character rules (with this example) live in CONFIGURATION.md;
    # CLI_REFERENCE.md now carries a short summary that links to that section.
    assert marked in pathlib.Path(ROOT, 'docs', 'CONFIGURATION.md').read_text(encoding='utf-8')
