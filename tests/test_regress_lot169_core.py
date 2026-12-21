"""Regression tests of lot 169 (audit 43, core).

1. (M1) Only the --save-to value was resolved and confined to the current directory: the CSV
   next to an explicit report name (out/report.csv for --save-to out/report.json) and every
   .sha256 sidecar were opened with open(..., 'wb'), which follows a symbolic link planted
   there (out/report.csv -> ../../outside/victim): a file outside the current directory was
   overwritten and kosty said "CSV report saved" (exit 0). Every file kosty writes is now
   confined (its resolved directory) and opened without following a symbolic link at its last
   component (SaveLocationError: "report not saved", exit 1), the --profiles reports too.
"""
import asyncio
import contextlib
import os
import signal
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from kosty.core.exceptions import SaveLocationError
from kosty.core.reporter import CostOptimizationReporter, _write_with_hash
from kosty.core import storage
from kosty.core.storage import StorageManager
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot154_core import credentials_asked  # noqa: F401 (fixture)
from tests.test_regress_lot161_core import _runner
from tests.test_regress_lot165_core import share, timeouts  # noqa: F401 (fixtures)

needs_symlinks = pytest.mark.skipif(os.name != 'posix', reason='symbolic links (POSIX)')


@pytest.fixture
def planted(tmp_path, monkeypatch):
    """cwd/ (the current directory, with out/) and outside/{a,b,c} holding ORIGINAL."""
    cwd, outside = tmp_path / 'cwd', tmp_path / 'outside'
    (cwd / 'out').mkdir(parents=True)
    outside.mkdir()
    for name in 'abc':
        (outside / name).write_text('ORIGINAL\n', encoding='utf-8')
    monkeypatch.chdir(cwd)
    return cwd, outside


def _untouched(outside):
    return all((outside / name).read_text(encoding='utf-8') == 'ORIGINAL\n' for name in 'abc')


def _save(*args, **kwargs):
    return asyncio.run(StorageManager().save_file(*args, **kwargs))


# --------------------------------------------------------------------------
# 1. M1: no file written through a symbolic link, every file confined
# --------------------------------------------------------------------------

@needs_symlinks
def test_csv_sibling_symlink_is_refused(planted):
    """Bug: `--output all --save-to out/report.json` wrote the CSV through out/report.csv ->
    outside/a, overwriting it."""
    cwd, outside = planted
    (cwd / 'out' / 'report.csv').symlink_to(outside / 'a')
    assert _save('{"x": 1}\n', 'unused', 'out/report.json', 'json') == str(cwd.resolve() / 'out' / 'report.json')
    with pytest.raises(SaveLocationError) as caught:
        _save('h\n', 'unused', 'out/report.json', 'csv')
    assert str(caught.value) == (f"Refusing to write through a symbolic link: {cwd.resolve() / 'out' / 'report.csv'}. "
                                 "Remove it, or save the report elsewhere.")
    assert _untouched(outside) and (cwd / 'out' / 'report.csv').is_symlink()


@needs_symlinks
def test_sidecar_symlink_is_refused(planted):
    """Bug: the .sha256 of out/report.json was written through out/report.json.sha256 -> outside/b."""
    cwd, outside = planted
    (cwd / 'out' / 'report.json.sha256').symlink_to(outside / 'b')
    with pytest.raises(SaveLocationError, match='symbolic link: .*report.json.sha256'):
        _save('{}', 'unused', 'out/report.json', 'json')
    assert _untouched(outside)


@needs_symlinks
def test_default_name_in_the_current_directory_is_not_followed(planted):
    """No --save-to: the report and its sidecar in the current directory, never through a link."""
    cwd, outside = planted
    (cwd / 'kosty_r.json').symlink_to(outside / 'a')
    (cwd / 'kosty_s.json.sha256').symlink_to(outside / 'b')
    with pytest.raises(SaveLocationError):
        _save('{}', 'kosty_r.json', '', 'json')
    with pytest.raises(SaveLocationError):
        _save('{}', 'kosty_s.json', '', 'json')
    assert _untouched(outside)
    reporter = CostOptimizationReporter()
    (cwd / 'kosty_t.csv').symlink_to(outside / 'c')
    with pytest.raises(SaveLocationError):
        reporter.save_csv_report(filename='kosty_t.csv')
    assert _untouched(outside)


@needs_symlinks
def test_link_inside_the_current_directory_is_refused_too(planted):
    """O_NOFOLLOW: a link at the name of a file kosty derives is refused wherever it points,
    --allow-outside-cwd included (a link planted in a shared directory is not where the user
    asked the report to go)."""
    cwd, outside = planted
    (cwd / 'real.csv').write_text('KEEP', encoding='utf-8')
    (cwd / 'out' / 'report.csv').symlink_to(cwd / 'real.csv')
    for allow in (False, True):
        with pytest.raises(SaveLocationError, match='symbolic link'):
            _save('h\n', 'unused', 'out/report.json', 'csv', allow_outside_cwd=allow)
    assert (cwd / 'real.csv').read_text(encoding='utf-8') == 'KEEP'


@needs_symlinks
def test_save_to_value_itself_still_resolved_and_confined(planted):
    """Unchanged: the --save-to value is the user's own path, resolved then confined (lot 4):
    a link to a file in the current directory is written through, one outside is refused."""
    cwd, outside = planted
    (cwd / 'real.json').write_text('OLD', encoding='utf-8')
    (cwd / 'out' / 'link.json').symlink_to(cwd / 'real.json')
    assert _save('{}', 'unused', 'out/link.json', 'json') == str(cwd.resolve() / 'real.json')
    assert (cwd / 'real.json').read_text(encoding='utf-8') == '{}'
    (cwd / 'out' / 'away.json').symlink_to(outside / 'c')
    with pytest.raises(SaveLocationError, match='outside the current directory'):
        _save('{}', 'unused', 'out/away.json', 'json')
    assert _untouched(outside)


@needs_symlinks
def test_without_o_nofollow_the_lstat_check_refuses(planted, monkeypatch):
    """Windows has no O_NOFOLLOW: the lstat (os.path.islink) check refuses the link instead."""
    cwd, outside = planted
    monkeypatch.delattr(os, 'O_NOFOLLOW', raising=False)
    (cwd / 'out' / 'report.csv').symlink_to(outside / 'a')
    with pytest.raises(SaveLocationError, match='symbolic link'):
        _save('h\n', 'unused', 'out/report.json', 'csv')
    assert _untouched(outside)
    _save('{}', 'unused', 'out/report.json', 'json')   # a plain file still written
    assert (cwd / 'out' / 'report.json').read_text(encoding='utf-8') == '{}'


@needs_symlinks
def test_hard_link_at_a_derived_name_is_refused(planted):
    """Review: O_NOFOLLOW stops symbolic links only: a hard link to a file outside
    (out/report.csv) was emptied and rewritten."""
    cwd, outside = planted
    os.link(outside / 'a', cwd / 'out' / 'report.csv')
    with pytest.raises(SaveLocationError) as caught:
        _save('h\n', 'unused', 'out/report.json', 'csv')
    assert str(caught.value) == (
        f"Refusing to write to {cwd.resolve() / 'out' / 'report.csv'}: it has other hard links (the same file "
        "under another name). Remove it, or save the report elsewhere.")
    assert _untouched(outside)


@contextlib.contextmanager
def _within(seconds):
    """Fail (not hang) when the block takes longer than *seconds*: a write that blocks on a FIFO
    (a regression of O_NONBLOCK) is interrupted by SIGALRM (lot 172)."""
    from tests.test_regress_lot101_core import _keeping_outer_alarm

    def expired(signum, frame):
        raise AssertionError(f'blocked for more than {seconds}s')
    with _keeping_outer_alarm():   # an alarm set around pytest is kept (lot 174)
        signal.signal(signal.SIGALRM, expired)
        signal.alarm(seconds)
        yield


@needs_symlinks
def test_fifo_at_a_derived_name_is_refused_without_blocking(planted):
    """Review: a FIFO planted at out/report.csv blocked the write forever (no reader), or
    received the report (a reader)."""
    cwd, _outside = planted
    fifo = cwd / 'out' / 'report.csv'
    os.mkfifo(fifo)
    message = (f"Refusing to write to {cwd.resolve() / 'out' / 'report.csv'}: not a regular file. Remove it, "
               "or save the report elsewhere.")
    with pytest.raises(SaveLocationError) as caught, _within(10):
        _save('h\n', 'unused', 'out/report.json', 'csv')
    assert str(caught.value) == message
    reader = os.open(fifo, os.O_RDONLY | os.O_NONBLOCK)
    try:
        with pytest.raises(SaveLocationError) as caught, _within(10):
            _save('h\n', 'unused', 'out/report.json', 'csv')
        assert str(caught.value) == message
        assert os.read(reader, 10) == b''   # nothing was written to it (the writer closed)
    finally:
        os.close(reader)


@needs_symlinks
def test_refused_sidecar_says_the_report_was_saved(planted):
    """Review: the report written, its .sha256 refused: "JSON report not saved" was false."""
    from kosty.cli.utils import not_saved_line
    from kosty.core.exceptions import SidecarNotSaved
    cwd, outside = planted
    (cwd / 'out' / 'report.json.sha256').symlink_to(outside / 'b')
    with pytest.raises(SidecarNotSaved) as caught:
        _save('{}', 'unused', 'out/report.json', 'json')
    report = cwd.resolve() / 'out' / 'report.json'
    assert report.read_text(encoding='utf-8') == '{}' and caught.value.report == str(report)
    assert not_saved_line('JSON', caught.value) == (
        f"\n❌ JSON report {report} saved without its .sha256: Refusing to write through a symbolic link: "
        f"{report}.sha256. Remove it, or save the report elsewhere.")
    assert not_saved_line('JSON', SaveLocationError('x')) == "\n❌ JSON report not saved: x"
    assert _untouched(outside)


@needs_symlinks
def test_directory_swapped_after_the_check_is_refused(planted):
    """Review (TOCTOU): the file is created relative to the confined directory, opened once
    (dir_fd); a path that no longer leads to it (a component now a link) is refused."""
    from pathlib import Path
    cwd, outside = planted
    (outside / 'b_dir').mkdir()
    (cwd / 'swapped').symlink_to(outside, target_is_directory=True)
    lexical = Path(str(cwd.resolve())) / 'swapped' / 'b_dir'   # as if resolved before the swap
    # lot 172: opened one component at a time, the link on the way named
    with pytest.raises(SaveLocationError, match=f"symbolic link: {cwd.resolve() / 'swapped'}\\. "):
        storage._open_directory(lexical, os.O_NOFOLLOW)
    fd = storage._open_directory(cwd.resolve() / 'out', os.O_NOFOLLOW)
    assert fd is not None
    os.close(fd)


def test_directory_replaced_by_another_inode_is_refused(planted, monkeypatch):
    cwd, _outside = planted
    real = os.fstat
    monkeypatch.setattr(storage.os, 'fstat', lambda fd: os.stat_result((0, 1, 2) + tuple(real(fd))[3:]))
    with pytest.raises(SaveLocationError, match='it changed while being written'):
        storage._open_directory(cwd.resolve() / 'out', getattr(os, 'O_NOFOLLOW', 0))


def test_file_created_relative_to_the_directory(planted, monkeypatch):
    """dir_fd is used where the platform has it; without it (Windows) or with a directory that
    cannot be read (search permission only), the full path, as before."""
    cwd, _outside = planted
    real, calls = os.open, []

    def recording(path, flags, mode=0o777, *, dir_fd=None):
        calls.append((str(path), dir_fd is not None))
        return real(path, flags, mode, dir_fd=dir_fd)
    monkeypatch.setattr(storage.os, 'open', recording)
    monkeypatch.setattr(storage.os, 'supports_dir_fd', {recording} | set(os.supports_dir_fd))
    _save('{}', 'unused', 'out/report.json', 'json')
    assert ('report.json', True) in calls and ('report.json.sha256', True) in calls
    del calls[:]
    monkeypatch.setattr(storage.os, 'supports_dir_fd', set())
    _save('{"b": 2}', 'unused', 'out/report.json', 'json')
    # its path from the current directory (lot 172: an absolute one can exceed PATH_MAX)
    assert [c for c in calls if c[0].endswith('report.json')] == [(os.path.join('out', 'report.json'), False)]
    assert (cwd / 'out' / 'report.json').read_text(encoding='utf-8') == '{"b": 2}'


@pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='permissions: POSIX, not root')
def test_directory_without_read_permission_still_written(planted):
    cwd, _outside = planted
    os.chmod(cwd / 'out', 0o300)   # write + search, no read
    try:
        _save('{}', 'unused', 'out/report.json', 'json')
    finally:
        os.chmod(cwd / 'out', 0o755)
    assert (cwd / 'out' / 'report.json').read_text(encoding='utf-8') == '{}'


@pytest.mark.skipif(not hasattr(os, 'O_NONBLOCK'), reason='POSIX')
def test_report_file_left_in_blocking_mode(planted):
    """O_NONBLOCK only guards the open (a FIFO): the file written is back in blocking mode."""
    import fcntl
    with storage.open_report_file('plain.json') as handle:
        assert not fcntl.fcntl(handle.fileno(), fcntl.F_GETFL) & os.O_NONBLOCK
        handle.write(b'x')


def test_other_open_errors_stay_os_errors(planted):
    """A directory at the report name: the OSError (IsADirectoryError), not "a symbolic link"."""
    cwd, _outside = planted
    (cwd / 'out' / 'report.csv').mkdir()
    with pytest.raises(OSError) as caught:
        _save('h\n', 'unused', 'out/report.json', 'csv')
    assert not isinstance(caught.value, SaveLocationError)


@needs_symlinks
def test_write_with_hash_confines_each_file(planted):
    """The helper itself: a file whose resolved directory is outside the current directory is
    refused before anything is created; allowed with allow_outside_cwd."""
    cwd, outside = planted
    (cwd / 'away').symlink_to(outside, target_is_directory=True)
    with pytest.raises(SaveLocationError, match='Refusing to write outside the current directory: '):
        _write_with_hash('{}', 'away/new.json')
    assert not (outside / 'new.json').exists()
    with pytest.raises(SaveLocationError, match='outside the current directory'):
        _write_with_hash('{}', str(outside / 'new.json'))
    _write_with_hash('{}', str(outside / 'new.json'), allow_outside_cwd=True)
    assert (outside / 'new.json').read_text(encoding='utf-8') == '{}'
    assert (outside / 'new.json.sha256').read_text(encoding='utf-8').endswith('  new.json\n')


def test_regular_files_still_written_and_overwritten(planted):
    """Neighbour: a new file, an existing report overwritten (truncated), bytes and sidecar exact."""
    cwd, _outside = planted
    (cwd / 'out' / 'report.json').write_text('x' * 100, encoding='utf-8')
    _save('{"a": 1}', 'unused', 'out/report.json', 'json')
    _save('h\n', 'unused', 'out/report.json', 'csv')
    assert (cwd / 'out' / 'report.json').read_bytes() == b'{"a": 1}'
    assert (cwd / 'out' / 'report.csv').read_bytes() == b'h\n'
    import hashlib
    assert (cwd / 'out' / 'report.json.sha256').read_text(encoding='utf-8') == (
        hashlib.sha256(b'{"a": 1}').hexdigest() + '  report.json\n')
    with storage.open_report_file('plain.txt') as handle:
        handle.write(b'p')
    assert (cwd / 'plain.txt').exists()


@needs_symlinks
def test_network_share_write_refuses_the_link_under_the_timeout(planted, share, timeouts):
    """The same rule on a network share (the write runs in the timed thread)."""
    _cwd, outside = planted
    os.makedirs(os.path.join(share, 'out'))
    os.symlink(outside / 'a', os.path.join(share, 'out', 'report.csv'))
    _save('{}', 'unused', share + '/out/report.json', 'json', allow_outside_cwd=True)
    with pytest.raises(SaveLocationError, match='symbolic link'):
        _save('h\n', 'unused', share + '/out/report.json', 'csv', allow_outside_cwd=True)
    assert _untouched(outside) and timeouts == [30, 10, 30, 30, 10, 30]


# --- --profiles ------------------------------------------------------------

FIXED = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)


class _Clock(datetime):
    @classmethod
    def now(cls, tz=None):
        return FIXED


@needs_symlinks
def test_profiles_summary_symlink_is_refused(planted):
    cwd, outside = planted
    (cwd / 'output').mkdir()
    (cwd / 'output' / 'kosty_summary_20261211_100000.json.sha256').symlink_to(outside / 'a')
    with patch('kosty.core.multi_profile_runner.datetime', _Clock):
        with pytest.raises(SaveLocationError, match='symbolic link'):
            _runner().save_reports('all')
    assert _untouched(outside)


@needs_symlinks
def test_profiles_output_directory_is_confined(planted):
    """`audit --profiles` without --save-to writes to ./output: a link to a directory outside
    the current directory is refused (nothing written there); allowed with --allow-outside-cwd."""
    cwd, outside = planted
    (cwd / 'output').symlink_to(outside, target_is_directory=True)
    with pytest.raises(SaveLocationError, match='outside the current directory'):
        _runner().save_reports('json')
    assert sorted(p.name for p in outside.iterdir()) == ['a', 'b', 'c']
    saved = _runner().save_reports('json', allow_outside_cwd=True)
    assert len(saved) == 2 and all(path.startswith(str(outside.resolve())) for path in saved)


@needs_symlinks
def test_profiles_output_directory_outside_is_not_created(planted):
    """./output -> a directory outside that does not exist yet: refused before the mkdir."""
    cwd, outside = planted
    (cwd / 'output').symlink_to(outside / 'made', target_is_directory=True)
    with pytest.raises(SaveLocationError, match='outside the current directory'):
        _runner().save_reports('json')
    assert not (outside / 'made').exists()


def test_local_save_outside_with_allow_outside_cwd(planted):
    """Neighbour: --allow-outside-cwd still writes a local report (and its CSV, sidecars) outside."""
    _cwd, outside = planted
    target = str(outside / 'rep' / 'report.json')
    assert _save('{}', 'unused', target, 'json', allow_outside_cwd=True) == str((outside / 'rep' / 'report.json').resolve())
    _save('h\n', 'unused', target, 'csv', allow_outside_cwd=True)
    assert sorted(p.name for p in (outside / 'rep').iterdir()) == [
        'report.csv', 'report.csv.sha256', 'report.json', 'report.json.sha256']
    with pytest.raises(SaveLocationError):
        _save('{}', 'unused', target, 'json')


def _profiles_cli_outside(tmp_path, monkeypatch, args, config='profiles:\n  a: {}\n'):
    """`audit --profiles --output json --save-to <a directory outside the current one>` (scan stubbed)."""
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    from kosty.core.multi_profile_runner import MultiProfileRunner

    def run_parallel(self, *a, **k):
        self.results = _runner().results
        return {}
    work, away = tmp_path / 'work', tmp_path / 'away'
    work.mkdir()
    monkeypatch.chdir(work)
    (work / 'kosty.yaml').write_text(config, encoding='utf-8')
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel):
        result = CliRunner().invoke(kosty_cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output',
                                                'json', '--save-to', f'{away}/'] + args)
    return result, away


@pytest.mark.parametrize('args, config', [
    (['--allow-outside-cwd'], 'profiles:\n  a: {}\n'),
    ([], 'default:\n  save_to_allow_outside: true\nprofiles:\n  a: {}\n')], ids=['flag', 'kosty.yaml'])
def test_cli_profiles_outside_allowed_still_saved(tmp_path, monkeypatch, args, config):
    result, away = _profiles_cli_outside(tmp_path, monkeypatch, args, config)
    assert result.exit_code == 0, result.output
    assert len([p for p in away.iterdir() if p.suffix == '.json']) == 2


def test_cli_profiles_outside_refused_without_the_opt_out(tmp_path, monkeypatch):
    result, away = _profiles_cli_outside(tmp_path, monkeypatch, [])
    assert result.exit_code == 1 and 'Refusing to write outside the current directory' in result.output
    assert not away.exists()


def _profiles_default_output(tmp_path, monkeypatch, config, args=()):
    """`audit --profiles --output json` with ./output -> a directory outside (scan stubbed)."""
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    from kosty.core.multi_profile_runner import MultiProfileRunner
    scanned = []

    def run_parallel(self, *a, **k):
        scanned.append(True)
        self.results = _runner().results
        return {}
    work, away = tmp_path / 'work', tmp_path / 'away'
    work.mkdir()
    away.mkdir()
    (work / 'output').symlink_to(away, target_is_directory=True)
    monkeypatch.chdir(work)
    (work / 'kosty.yaml').write_text(config, encoding='utf-8')
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel):
        result = CliRunner().invoke(kosty_cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output',
                                                'json'] + list(args))
    return result, away, scanned


@needs_symlinks
@pytest.mark.parametrize('config, args', [
    ('default:\n  save_to_allow_outside: true\nprofiles:\n  a: {}\n', []),
    ('profiles:\n  a: {}\n', ['--allow-outside-cwd'])], ids=['kosty.yaml', 'flag'])
def test_cli_profiles_default_output_honours_the_opt_out(tmp_path, monkeypatch, config, args):
    """Review: save_to_allow_outside was read only with a save_to: ./output -> outside exited 1
    after the whole scan, telling to set the option already set (3.13.0: exit 0, reports there)."""
    result, away, scanned = _profiles_default_output(tmp_path, monkeypatch, config, args)
    assert result.exit_code == 0, result.output
    assert scanned and len([p for p in away.iterdir() if p.suffix == '.json']) == 2


@needs_symlinks
def test_cli_profiles_default_output_refused_before_the_scan(tmp_path, monkeypatch):
    result, away, scanned = _profiles_default_output(tmp_path, monkeypatch, 'profiles:\n  a: {}\n')
    assert result.exit_code == 1, result.output
    assert '🛑 Save location validation failed. Aborting scan.' in result.output
    assert scanned == [] and list(away.iterdir()) == []


def test_cli_profiles_console_output_checks_no_directory(tmp_path, monkeypatch):
    """Neighbour: --output console writes nothing, ./output is not looked at."""
    result, away, scanned = _profiles_default_output(tmp_path, monkeypatch, 'profiles:\n  a: {}\n',
                                                     ['--output', 'console'])
    assert result.exit_code == 0 and scanned, result.output


def test_profiles_reports_still_written(planted):
    cwd, _outside = planted
    saved = _runner().save_reports('all', 'reports')
    assert sorted(os.path.basename(p).split('_')[1] for p in saved) == ['audit', 'audit', 'summary']
    assert all(os.path.exists(p + '.sha256') for p in saved)


# --- end to end ------------------------------------------------------------

@needs_symlinks
def test_cli_csv_through_a_link_is_not_saved(kosty, tmp_path):
    """Bug: exit 0 and "CSV report saved", the file outside the current directory overwritten."""
    (tmp_path / 'out').mkdir()
    victim = tmp_path.parent / f'{tmp_path.name}_victim'
    victim.write_text('ORIGINAL\n', encoding='utf-8')
    try:
        (tmp_path / 'out' / 'report.csv').symlink_to(victim)
        result = kosty(['sqs', 'audit', '--output', 'all', '--save-to', 'out/report.json'])
        assert result.returncode == 1, result.stdout + result.stderr
        # lot 172: refused before the scan (nothing written), no longer after it
        assert ('Path access validation failed:\n   • Refusing to write through a symbolic link: '
                f"{tmp_path.resolve() / 'out' / 'report.csv'}") in result.stderr
        assert 'Aborting before the scan' in result.stderr
        assert victim.read_text(encoding='utf-8') == 'ORIGINAL\n'
        assert not (tmp_path / 'out' / 'report.json').exists() and 'Traceback' not in result.stderr
    finally:
        victim.unlink()


@needs_symlinks
def test_cli_profiles_output_link_outside_is_not_saved(kosty, tmp_path):
    """`audit --profiles --output json`: ./output -> a directory outside: exit 1, nothing there."""
    away = tmp_path.parent / f'{tmp_path.name}_away'
    away.mkdir()
    try:
        (tmp_path / 'output').symlink_to(away, target_is_directory=True)
        result = kosty(['audit', '--profiles', '--output', 'json'], config='profiles:\n  a: {}\n')
        assert result.returncode == 1, result.stdout + result.stderr
        # review: refused before the scan (it was after the whole scan)
        assert ('Path access validation failed:\n   • Refusing to write outside the current directory'
                in result.stderr and 'Aborting scan' in result.stderr)
        assert 'Completed' not in result.stderr and 'Auth:' not in result.stderr
        assert list(away.iterdir()) == [] and 'Traceback' not in result.stderr
    finally:
        for path in away.iterdir():
            path.unlink()
        away.rmdir()


# --------------------------------------------------------------------------
# 2. M2 / L1: a kosty.yaml that is there but cannot be followed; the directory named
# --------------------------------------------------------------------------

posix_user = pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='permissions: POSIX, not root')
CONFIG = 'default:\n  regions: [eu-west-1]\n  role_arn: arn:aws:iam::123456789012:role/r\n'


@pytest.fixture
def locked():
    """Directories chmod'ed during a test, restored at teardown."""
    dirs = []
    yield dirs
    for path in dirs:
        os.chmod(path, 0o755)


@pytest.fixture
def linked(tmp_path, monkeypatch, locked):
    """cwd/kosty.yaml -> ../private/k.yaml, private/ not searchable (cwd is)."""
    from kosty.core import config as config_module
    monkeypatch.setattr(config_module, '_WARNED', set())
    private, cwd = tmp_path / 'private', tmp_path / 'cwd'
    private.mkdir()
    cwd.mkdir()
    (tmp_path / 'home').mkdir()
    (private / 'k.yaml').write_text(CONFIG, encoding='utf-8')
    (cwd / 'kosty.yaml').symlink_to('../private/k.yaml')
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    monkeypatch.chdir(cwd)
    os.chmod(private, 0o600)
    locked.append(private)
    return cwd


@posix_user
def test_unfollowable_kosty_yaml_is_a_config_error(linked, capsys):
    """Bug: skipped with the false warning "cannot search the current directory", the run went on
    without its role_arn / regions (the default credentials' account scanned, exit 0)."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager()
    assert str(caught.value) == "Config file kosty.yaml: a symbolic link kosty cannot follow (Permission denied)"
    assert capsys.readouterr().err == ''
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file='kosty.yaml')   # it named the current directory
    assert str(caught.value) == "Config file kosty.yaml: a symbolic link kosty cannot follow (Permission denied)"


@posix_user
def test_symlink_loop_is_a_config_error(tmp_path, monkeypatch):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    (tmp_path / 'kosty.yml').symlink_to('kosty.yml')
    with pytest.raises(ConfigValidationError, match=r'^Config file kosty\.yml: a symbolic link kosty cannot '
                                                    r'follow \(Too many levels of symbolic links\)$'):
        ConfigManager()


def test_followable_and_dangling_links_unchanged(tmp_path, monkeypatch):
    """Neighbours: a link that resolves is read; a dangling one is absent (3.13.0)."""
    from kosty.core.config import ConfigManager
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path / 'home'))
    (tmp_path / 'real.yaml').write_text(CONFIG, encoding='utf-8')
    (tmp_path / '.kosty.yml').symlink_to(tmp_path / 'none.yaml')
    assert ConfigManager().loaded is None
    (tmp_path / 'kosty.yaml').symlink_to('real.yaml')
    manager = ConfigManager()
    assert manager.loaded[0] == 'kosty.yaml' and manager.config['regions'] == ['eu-west-1']


@posix_user
def test_unfollowable_link_cli_exits_1_before_the_credentials(linked, credentials_asked):
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    result = CliRunner().invoke(kosty_cli, ['audit', '--regions', 'us-east-1'])
    assert result.exit_code == 1, result.output
    assert 'Config file kosty.yaml: a symbolic link kosty cannot follow (Permission denied)' in result.output
    assert 'cannot search the current directory' not in result.output and credentials_asked == []


@posix_user
def test_unsearchable_home_is_named(tmp_path, monkeypatch, locked):
    """L1: HOME without search permission: HOME is named, not ~/.kosty (which is fine)."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    home = tmp_path / 'home'
    (home / '.kosty').mkdir(parents=True)
    monkeypatch.setenv('HOME', str(home))
    monkeypatch.chdir(tmp_path)
    os.chmod(home, 0o600)
    locked.append(home)
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager()
    assert str(caught.value) == (
        f"Config file {home / '.kosty' / 'config.yaml'}: cannot tell whether it exists ({home} cannot be "
        "searched: permission denied); fix the permissions, or give --config-file")


@posix_user
@pytest.mark.parametrize('absolute', [False, True], ids=['relative', 'absolute'])
def test_unsearchable_grandparent_of_config_file_is_named(tmp_path, monkeypatch, locked, absolute):
    """L1: --config-file a/b/kosty.yaml with a/ unsearchable names a, not a/b."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / 'a' / 'b').mkdir(parents=True)
    (tmp_path / 'a' / 'b' / 'kosty.yaml').write_text(CONFIG, encoding='utf-8')
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv('HOME', str(tmp_path))
    os.chmod(tmp_path / 'a', 0o600)
    locked.append(tmp_path / 'a')
    prefix = f'{tmp_path}/' if absolute else ''
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=f'{prefix}a/b/kosty.yaml')
    assert str(caught.value) == (f"Config file {prefix}a/b/kosty.yaml: cannot tell whether it exists "
                                 f"({prefix}a cannot be searched: permission denied)")


def test_unsearchable_directory_unknown_names_the_parent(tmp_path, monkeypatch):
    """The walk finding nothing (a race): the path's own directory is named, as before."""
    from kosty.core import config as config_module
    from kosty.core.exceptions import ConfigValidationError
    monkeypatch.setattr(config_module, '_unsearchable_directory', lambda path: None)
    real = os.lstat

    def lstat(path, *args, **kwargs):
        if str(path).endswith('k.yaml'):
            raise PermissionError(13, 'Permission denied')
        return real(path, *args, **kwargs)
    monkeypatch.setattr(config_module.os, 'lstat', lstat)
    with pytest.raises(ConfigValidationError, match=r'\(d cannot be searched'):
        config_module._config_present('d/k.yaml', searched=False)
    with pytest.raises(ConfigValidationError, match=r'\(the current directory cannot be searched'):
        config_module._config_present('k.yaml', searched=False)


def test_unsearchable_directory_walk(tmp_path, monkeypatch):
    """The walk itself: the holder of the first entry refused; None when every entry answers or
    one is missing (no permission problem); relative paths walked from the current directory."""
    from kosty.core import config as config_module
    monkeypatch.chdir(tmp_path)
    refused = {str(tmp_path / 'x' / 'y'), 'r/s'}

    def lstat(path):
        if str(path) in refused:
            raise PermissionError(13, 'Permission denied')
        return os.stat(tmp_path)
    monkeypatch.setattr(config_module.os, 'lstat', lstat)
    assert config_module._unsearchable_directory(str(tmp_path / 'x' / 'y' / 'z' / 'k.yaml')) == str(tmp_path / 'x')
    assert config_module._unsearchable_directory('r/s/k.yaml') == 'r'
    assert config_module._unsearchable_directory('k.yaml') is None
    refused.add('k.yaml')
    assert config_module._unsearchable_directory('k.yaml') == ''
    assert config_module._unsearchable_directory('/k.yaml') is None
    refused.add('/k.yaml')
    assert config_module._unsearchable_directory('/k.yaml') == '/'


# --------------------------------------------------------------------------
# 3. L2: full-width formula prefixes (OWASP CSV Injection)
# --------------------------------------------------------------------------

@pytest.mark.parametrize('value', ['＝HYPERLINK("http://x")', '＋1', '－1+2', '＠SUM(A1)'])
def test_full_width_formula_prefixes_are_neutralized(value):
    """Bug: ＝ ＋ － ＠ ("may be interpreted as formulas in some locales (e.g., Japanese
    environments)", OWASP) were written as is."""
    from kosty.core.reporter import sanitize_csv_field
    assert sanitize_csv_field(value) == "'" + value


@pytest.mark.parametrize('value', ['=1', '+1', '-1', '@x', '\tx', '\rx', '\nx'])
def test_ascii_formula_prefixes_still_neutralized(value):
    from kosty.core.reporter import sanitize_csv_field
    assert sanitize_csv_field(value) == "'" + value


@pytest.mark.parametrize('value', ['i-123', 'ＡBC', 'テスト', 'a＝b', '', 5])
def test_other_values_untouched(value):
    """Neighbours: other full-width letters, Japanese text, ＝ not first, empty, a number."""
    from kosty.core.reporter import sanitize_csv_field
    assert sanitize_csv_field(value) == str(value)


def test_full_width_prefix_neutralized_in_every_csv(tmp_path, monkeypatch):
    """The audit CSV report (the --profiles and per-service CSVs share sanitize_csv_field)."""
    monkeypatch.chdir(tmp_path)
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'audit', [{'ResourceId': '＝cmd|x', 'type': 'cost'}], '123456789012')
    reporter.save_csv_report(filename='r.csv')
    assert "'＝cmd|x" in (tmp_path / 'r.csv').read_text(encoding='utf-8')


# --------------------------------------------------------------------------
# 4. L3: a maximum on every --days option (and the kosty.yaml day thresholds)
# --------------------------------------------------------------------------

def _days_options():
    """(command path, --days option) of every command of the CLI."""
    import click
    from kosty.cli import cli as kosty_cli

    def walk(command, path):
        if isinstance(command, click.Group):
            for name, sub in command.commands.items():
                yield from walk(sub, path + [name])
        for param in command.params:
            if '--days' in getattr(param, 'opts', ()):
                yield ' '.join(path), param
    return list(walk(kosty_cli, []))


# metric windows (CloudWatch: hourly data points kept 455 days); the others are ages
METRIC_COMMANDS = {'ec2 cost-audit', 'ec2 audit', 'ec2 check-oversized-instances', 'ec2 check-idle-instances',
                   'rds check-idle-instances', 'rds check-oversized-instances', 'ai audit', 'ai cost-audit',
                   'ai sagemaker audit', 'ai sagemaker cost-audit', 'ai sagemaker check-idle-endpoints'}
AGE_COMMANDS = {'ec2 security-audit', 'ec2 check-stopped-instances', 'ec2 check-old-ami',
                'ec2 check-no-recent-backup', 'snapshots check-old-snapshots', 'ai bedrock check-model-sizing',
                'ai bedrock check-batch-eligible'}


def test_every_days_option_has_its_maximum():
    """Bug: click.IntRange(min=1) without a maximum: `--days 99999999` reached timedelta's
    OverflowError, the check "could not run", exit 0. Review: every --days accepts 1-36500 (a
    CloudWatch window above 455 days is clamped by the check, not refused: exit 0 in 3.13.0)."""
    options = _days_options()
    assert {path for path, _ in options} == METRIC_COMMANDS | AGE_COMMANDS
    for path, option in options:
        assert (option.type.min, option.type.max) == (1, 36500), path
        if path in ('ec2 audit', 'ec2 cost-audit'):
            assert '1-36500, the idle window at most 455: CloudWatch keeps 455 days' in option.help
        elif path in METRIC_COMMANDS:
            assert '(1-36500; a CloudWatch window above 455 days uses 455)' in option.help, path
        else:
            assert '(1-36500)' in option.help, path


@pytest.mark.parametrize('args', [
    ['ec2', 'check-idle-instances'], ['rds', 'check-idle-instances'], ['ai', 'sagemaker', 'check-idle-endpoints'],
    ['ec2', 'cost-audit'], ['ec2', 'check-stopped-instances'], ['snapshots', 'check-old-snapshots'],
    ['ai', 'bedrock', 'check-model-sizing']], ids=' '.join)
def test_days_above_the_maximum_exit_2(args, credentials_asked, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    monkeypatch.chdir(tmp_path)
    for value in (36501, 99999999):
        result = CliRunner().invoke(kosty_cli, args + ['--days', str(value)])
        assert result.exit_code == 2, result.output
        assert f"Invalid value for '--days': {value} is not in the range 1<=x<=36500." in result.output
    assert credentials_asked == []
    for value in (456, 730, 36500):   # accepted, as in 3.13.0: on to the scan
        result = CliRunner().invoke(kosty_cli, args + ['--days', str(value)])
        assert result.exit_code == 3, result.output
    assert credentials_asked == ['default'] * 3


METRIC_CHECKS = [('ec2.check_idle_instances', 'check_idle_instances'),
                 ('ec2.check_oversized_instances', 'check_oversized_instances'),
                 ('rds.check_idle_instances', 'check_idle_instances'),
                 ('rds.check_oversized_instances', 'check_oversized_instances'),
                 ('sagemaker.check_idle_endpoints', 'check_idle_endpoints')]


def _windows(monkeypatch, module, function, **kwargs):
    """The timedelta(days=) each call of *function* asks for (a session of mocks: no resource)."""
    import importlib
    from datetime import timedelta
    from unittest.mock import MagicMock
    from kosty.providers.aws.error_utils import collect_contained_errors
    mod = importlib.import_module('kosty.providers.aws.services.' + module)
    asked = []
    monkeypatch.setattr(mod, 'timedelta', lambda **kw: asked.append(kw.get('days')) or timedelta(**kw))
    with collect_contained_errors('lot169', 'us-east-1') as errors:
        assert getattr(mod, function)(session=MagicMock(), region='us-east-1', **kwargs) == []
    assert list(errors.messages) == []
    return asked


@pytest.fixture
def warned(monkeypatch):
    from kosty.providers.aws import cloudwatch_utils
    monkeypatch.setattr(cloudwatch_utils, '_CLAMP_WARNED', set())


@pytest.mark.parametrize('module, function', METRIC_CHECKS, ids=[m for m, _ in METRIC_CHECKS])
def test_metric_window_clamped_to_the_cloudwatch_retention(module, function, monkeypatch, capsys, warned):
    """Review: 456-36500 accepted; a CloudWatch window above 455 days reads 455 days, said once."""
    assert _windows(monkeypatch, module, function, days=730) == [455]
    assert _windows(monkeypatch, module, function, days=730) == [455]
    assert _windows(monkeypatch, module, function, days=455) == [455]
    assert _windows(monkeypatch, module, function, days=30) == [30]
    assert capsys.readouterr().err == (
        "⚠️  730 days: CloudWatch keeps hourly metric data 455 days, the metric windows (idle / oversized "
        "EC2 and RDS, idle SageMaker endpoints) use 455 days\n")


def test_rds_idle_days_from_kosty_yaml_clamped_too(monkeypatch, capsys, warned):
    from unittest.mock import MagicMock
    config = MagicMock()
    config.get_threshold.return_value = 600
    assert _windows(monkeypatch, 'rds.check_idle_instances', 'check_idle_instances', config_manager=config) == [455]
    assert '600 days: CloudWatch keeps hourly metric data 455 days' in capsys.readouterr().err


def test_ages_keep_the_full_value(monkeypatch, capsys, warned):
    """ec2 audit's --days also sets the stopped-instance age (aws-ec2-001): not clamped."""
    assert 730 in _windows(monkeypatch, 'ec2.check_stopped_instances', 'check_stopped_instances', days=730)
    assert capsys.readouterr().err == ''


def test_metric_window_days_values(warned, capsys):
    from kosty.providers.aws.cloudwatch_utils import metric_window_days
    assert [metric_window_days(v) for v in (1, 455, 456, 36500, 455.5)] == [1, 455, 455, 455, 455]
    assert metric_window_days(True) is True and metric_window_days(None) is None
    assert capsys.readouterr().err.count('⚠️') == 3   # once per value


def test_ec2_audit_days_reaches_both_checks_unclamped():
    """The CLI routes the full value: ec2-001 keeps it, ec2-002 clamps it itself."""
    from kosty.cli.ec2_commands import _ec2_cost_overrides
    assert _ec2_cost_overrides(730, None) == {'aws-ec2-001': {'days': 730}, 'aws-ec2-002': {'days': 730}}


@pytest.mark.parametrize('key', ['idle_days', 'stopped_days', 'old_snapshot_days', 'ami_days'])
def test_kosty_yaml_day_thresholds_have_the_same_maximum(tmp_path, key):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    path = tmp_path / 'k.yaml'
    for value in (456, 36500):
        path.write_text(f'thresholds:\n  {key}: {value}\n', encoding='utf-8')
        assert ConfigManager(config_file=str(path)).get_threshold(key) == value
    path.write_text(f'thresholds:\n  {key}: 36501\n', encoding='utf-8')
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=str(path))
    assert str(caught.value) == f"Invalid threshold '{key}': 36501 (at most 36500 days)"


def test_threshold_error_names_the_key_written(tmp_path):
    """Review: the legacy snapshot_days was reported as 'old_snapshot_days'."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    path = tmp_path / 'k.yaml'
    cases = [('thresholds:\n  snapshot_days: 36501\n', 'default', 'snapshot_days'),
             ('thresholds:\n  old_snapshot_days: 36501\n  snapshot_days: 5\n', 'default', 'old_snapshot_days'),
             ('thresholds:\n  old_snapshot_days: 5\nprofiles:\n  p:\n    thresholds:\n      snapshot_days: 36501\n',
              'p', 'snapshot_days'),
             ('thresholds:\n  snapshot_days: 5\nprofiles:\n  p:\n    thresholds:\n      old_snapshot_days: 36501\n',
              'p', 'old_snapshot_days'),
             ('thresholds:\n  snapshot_days: 36501\nprofiles:\n  p: {}\n', 'p', 'snapshot_days')]
    for text, profile, name in cases:
        path.write_text(text, encoding='utf-8')
        with pytest.raises(ConfigValidationError) as caught:
            ConfigManager(config_file=str(path), profile=profile)
        assert str(caught.value) == f"Invalid threshold '{name}': 36501 (at most 36500 days)", text


def test_other_thresholds_have_no_day_maximum(tmp_path):
    """Neighbours: ec2_cpu, max_metrics ... keep their rule (positive, finite)."""
    from kosty.core.config import ConfigManager
    path = tmp_path / 'k.yaml'
    path.write_text('thresholds:\n  max_metrics: 100000\n  lambda_memory: 40000\n', encoding='utf-8')
    assert ConfigManager(config_file=str(path)).get_threshold('max_metrics') == 100000
