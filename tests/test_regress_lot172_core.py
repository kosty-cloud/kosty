"""Regression tests of lot 172 (audit 44, core: report writing).

1. (M) Lot 169 opened the ABSOLUTE resolved directory of every report (dir_fd): in a current
   directory whose absolute path is longer than PATH_MAX (1024 on macOS, 4096 on Linux) the
   default report (no --save-to: audit, per-service, ai, public-exposure) was no longer written
   ("[Errno 63] File name too long", exit 1, after the whole scan). 3.13.0 wrote it (relative
   open). The directory is now opened by its path relative to the current directory.
2. (L) Only a refused sidecar (SaveLocationError) said "saved without its .sha256": a read-only
   .sha256 or a directory at its name said "JSON report not saved" although the report was
   overwritten, and the stale .sha256 was left (sha256sum -c mismatches).
3. (L) An OS error of a dir_fd open named only the basename ("Permission denied: 'r.json'").
4. (L) `audit --profiles`: one refused file stopped every remaining write (CSV, other profiles,
   summary), with a message saying both "Could not write" and "saved".
5. (L) A hard link, FIFO or symbolic link at the explicit --save-to name, its CSV sibling or a
   .sha256 was found only after the whole scan ("Save location validated successfully").
6. (nits) A directory swapped for a link gave a raw "[Errno 20] Not a directory".
"""
import asyncio
import hashlib
import os
import stat
from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from kosty.core import storage
from kosty.core.exceptions import SaveLocationError, SidecarNotSaved
from kosty.core.reporter import CostOptimizationReporter, _write_with_hash
from kosty.core.storage import StorageManager
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot161_core import _runner
from tests.test_regress_lot169_core import _within

posix = pytest.mark.skipif(os.name != 'posix', reason='POSIX (links, FIFOs, dir_fd, PATH_MAX)')
posix_user = pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='permissions: POSIX, not root')

LEVEL = 'd' * 200


def _path_max():
    try:
        return os.pathconf('/', 'PC_PATH_MAX')
    except (AttributeError, OSError, ValueError):
        return 4096


def _levels():
    return _path_max() // (len(LEVEL) + 1) + 2


def _go_deep(levels):
    """chdir *levels* times into LEVEL (created), relative: an absolute path that long cannot be used."""
    for _ in range(levels):
        os.makedirs(LEVEL, exist_ok=True)
        os.chdir(LEVEL)


@pytest.fixture
def deep(tmp_path, monkeypatch):
    """The current directory, its absolute path longer than PATH_MAX."""
    monkeypatch.chdir(tmp_path)
    _go_deep(_levels())
    assert len(os.getcwd()) > _path_max()
    with pytest.raises(OSError):   # the absolute path is unusable, as in the bug
        os.stat(os.getcwd())
    return tmp_path


def _sha(data):
    return hashlib.sha256(data).hexdigest()


def _save(*args, **kwargs):
    return asyncio.run(StorageManager().save_file(*args, **kwargs))


# --------------------------------------------------------------------------
# 1. A current directory longer than PATH_MAX
# --------------------------------------------------------------------------

@posix
def test_default_report_written_in_a_long_current_directory(deep):
    """Bug: OSError [Errno 63] File name too long (ENAMETOOLONG on Linux); 3.13.0 wrote it."""
    _write_with_hash('{"a": 1}', 'kosty_x.json')
    assert sorted(os.listdir('.')) == ['kosty_x.json', 'kosty_x.json.sha256']
    with open('kosty_x.json', 'rb') as handle:
        assert handle.read() == b'{"a": 1}'
    with open('kosty_x.json.sha256', encoding='utf-8') as handle:
        assert handle.read() == _sha(b'{"a": 1}') + '  kosty_x.json\n'


@posix
def test_every_default_writer_in_a_long_current_directory(deep):
    """The writers of the default reports: audit (save_json_report / save_csv_report) and the
    per-service / ai / public-exposure reports (save_file without --save-to)."""
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'audit', [{'Issue': 'x', 'severity': 'low', 'type': 'cost'}], '123456789012')
    json_name = reporter.save_json_report()
    csv_name = reporter.save_csv_report()
    assert _save('{}', 'kosty_sqs_audit.json', '', 'json') == 'kosty_sqs_audit.json'
    assert sorted(os.listdir('.')) == sorted(
        [json_name, json_name + '.sha256', csv_name, csv_name + '.sha256',
         'kosty_sqs_audit.json', 'kosty_sqs_audit.json.sha256'])


@posix
def test_protections_kept_in_a_long_current_directory(deep):
    """The lot 169 rules still hold there: a link, a FIFO, a hard link at the name are refused."""
    with open('victim', 'w', encoding='utf-8') as handle:
        handle.write('ORIGINAL\n')
    os.symlink('victim', 'link.json')
    with pytest.raises(SaveLocationError, match='Refusing to write through a symbolic link: .*link.json'):
        _write_with_hash('{}', 'link.json')
    os.mkfifo('fifo.json')
    with pytest.raises(SaveLocationError, match='fifo.json: not a regular file'), _within(10):
        _write_with_hash('{}', 'fifo.json')
    os.link('victim', 'hard.json')
    with pytest.raises(SaveLocationError, match='hard.json: it has other hard links'):
        _write_with_hash('{}', 'hard.json')
    with open('victim', encoding='utf-8') as handle:
        assert handle.read() == 'ORIGINAL\n'


@posix
def test_without_o_nofollow_the_link_is_refused_in_a_long_current_directory(deep, monkeypatch):
    """Without O_NOFOLLOW (Windows) the lstat check refuses a link: by the path from the current
    directory too (an absolute one that long cannot be looked at: the link would be followed)."""
    monkeypatch.delattr(os, 'O_NOFOLLOW', raising=False)
    with open('victim', 'w', encoding='utf-8') as handle:
        handle.write('ORIGINAL\n')
    os.symlink('victim', 'link.json')
    with pytest.raises(SaveLocationError, match='symbolic link'):
        _write_with_hash('{}', 'link.json')
    with open('victim', encoding='utf-8') as handle:
        assert handle.read() == 'ORIGINAL\n'


@posix
def test_subdirectory_of_a_long_current_directory(deep):
    """A relative directory under it (--profiles' output/, a relative name) is written too."""
    os.mkdir('out')
    _write_with_hash('{}', 'out/r.json')
    assert sorted(os.listdir('out')) == ['r.json', 'r.json.sha256']


@posix
def test_link_on_the_way_refused_in_a_long_current_directory(deep):
    """Review: in a current directory longer than PATH_MAX, Python 3.13's resolve() could not see
    `a -> ../OUTSIDE` (ENAMETOOLONG, taken for no link): a/b/r.json was written in OUTSIDE/b
    without --allow-outside-cwd. The directory is opened one component at a time, no link
    followed: refused on every Python."""
    outside = deep / 'OUTSIDE'
    (outside / 'b').mkdir(parents=True)
    os.symlink(outside, 'a')
    for name in ('a/b/r.json', 'a/r.json'):
        with pytest.raises(SaveLocationError, match='symbolic link|outside the current directory'):
            _write_with_hash('{}', name)
    assert sorted(os.listdir(outside)) == ['b'] and os.listdir(outside / 'b') == []
    os.mkdir('real')
    os.symlink('real', 'inside')   # a link that stays inside: refused too, on every Python
    with pytest.raises(SaveLocationError, match='Refusing to write through a symbolic link: .*inside'):
        _write_with_hash('{}', 'inside/r.json')
    assert os.listdir('real') == []


@posix
def test_relative_directory_through_a_link_refused_in_a_short_current_directory(tmp_path, monkeypatch):
    """The same rule in an ordinary current directory: a relative directory name is opened as
    given, one component at a time, a link on the way refused (it was followed when it stayed
    inside). The --save-to value itself is still resolved first (lot 4): written through."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'real').mkdir()
    (tmp_path / 'inside').symlink_to('real', target_is_directory=True)
    with pytest.raises(SaveLocationError) as caught:
        _write_with_hash('{}', 'inside/r.json')
    assert str(caught.value) == (f"Refusing to write through a symbolic link: {tmp_path.resolve() / 'inside'}. "
                                 "Remove it, or save the report elsewhere.")
    assert _save('{}', 'unused', 'inside/r.json', 'json') == str(tmp_path.resolve() / 'real' / 'r.json')
    assert sorted(os.listdir(tmp_path / 'real')) == ['r.json', 'r.json.sha256']


@posix
def test_parent_component_walked_as_the_system_does(tmp_path, monkeypatch):
    """`..` in a relative name: out/../r.json is r.json; a link before it is refused (its `..`
    is the parent of the link's target, not of the link)."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    (tmp_path / 'real' / 'sub').mkdir(parents=True)
    (tmp_path / 'lnk').symlink_to(tmp_path / 'real' / 'sub', target_is_directory=True)
    _write_with_hash('{}', 'out/../r.json')
    assert (tmp_path / 'r.json').read_text(encoding='utf-8') == '{}'
    with pytest.raises(SaveLocationError, match='symbolic link'):
        _write_with_hash('{}', 'lnk/../r2.json')
    assert not (tmp_path / 'r2.json').exists() and not (tmp_path / 'real' / 'r2.json').exists()


@posix_user
def test_unreadable_current_directory_still_written(tmp_path, monkeypatch):
    """The current directory itself cannot be read (write + search only): the file is opened by
    its path, a link at its name still refused."""
    (tmp_path / 'cwd').mkdir()
    (tmp_path / 'target').write_text('T', encoding='utf-8')
    (tmp_path / 'cwd' / 'link.json').symlink_to(tmp_path / 'target')
    monkeypatch.chdir(tmp_path / 'cwd')
    os.chmod(tmp_path / 'cwd', 0o300)
    try:
        _write_with_hash('{}', 'r.json')
        with pytest.raises(SaveLocationError, match='symbolic link'):
            _write_with_hash('{}', 'link.json')
    finally:
        os.chmod(tmp_path / 'cwd', 0o755)
    assert sorted(os.listdir(tmp_path / 'cwd')) == ['link.json', 'r.json', 'r.json.sha256']
    assert (tmp_path / 'target').read_text(encoding='utf-8') == 'T'


@posix_user
def test_file_on_the_way_below_an_unreadable_directory(tmp_path, monkeypatch):
    """A component that is a file, below a directory that cannot be read: "changed", not a raw
    "Not a directory"."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'f').write_text('x', encoding='utf-8')
    os.chmod(tmp_path / 'out', 0o300)
    try:
        with pytest.raises(SaveLocationError, match='it changed while being written'):
            _write_with_hash('{}', 'out/f/r.json')
    finally:
        os.chmod(tmp_path / 'out', 0o755)


@posix
def test_component_swapped_for_a_link_after_its_lstat(tmp_path, monkeypatch):
    """The race between a component's lstat and its open: O_NOFOLLOW refuses it ("changed");
    it is not followed into the link's target."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'other').mkdir()
    (tmp_path / 'out').symlink_to('other', target_is_directory=True)
    real = os.stat

    def lstat_before_the_swap(path, *args, dir_fd=None, follow_symlinks=True):
        if path == 'out' and not follow_symlinks:
            return real('other', dir_fd=dir_fd)   # still a directory when it was looked at
        return real(path, *args, dir_fd=dir_fd, follow_symlinks=follow_symlinks)
    monkeypatch.setattr(storage.os, 'stat', lstat_before_the_swap)
    with pytest.raises(SaveLocationError, match='it changed while being written'):
        _write_with_hash('{}', 'out/r.json')
    assert os.listdir(tmp_path / 'other') == []


@posix
def test_report_name_taken(tmp_path, monkeypatch):
    """Something at the name, the name not followed: a dangling link is there; nothing, or a
    file where a directory is expected, is not."""
    monkeypatch.chdir(tmp_path)
    os.symlink('missing', 'dangling')
    (tmp_path / 'f').write_text('x', encoding='utf-8')
    assert [storage.report_name_taken(n) for n in ('dangling', 'f', 'none', 'f/x')] == [True, True, False, False]


@posix_user
def test_unreadable_directory_on_the_way_still_checked(tmp_path, monkeypatch):
    """A directory kosty can search but not read cannot be opened: the components below it are
    checked by lstat and the file opened by its path (as before); a link there is refused."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out' / 'sub').mkdir(parents=True)
    (tmp_path / 'outside').mkdir()
    (tmp_path / 'out' / 'away').symlink_to(tmp_path / 'outside', target_is_directory=True)
    os.chmod(tmp_path / 'out', 0o300)
    try:
        _write_with_hash('{}', 'out/sub/r.json')
        with pytest.raises(SaveLocationError, match='symbolic link'):
            _write_with_hash('{}', 'out/away/r.json', allow_outside_cwd=True)
    finally:
        os.chmod(tmp_path / 'out', 0o755)
    assert sorted(os.listdir(tmp_path / 'out' / 'sub')) == ['r.json', 'r.json.sha256']
    assert os.listdir(tmp_path / 'outside') == []


@posix
def test_directory_opened_relative_to_the_current_directory(tmp_path, monkeypatch):
    """The directory of the file is opened from the current directory ('.'), one component at a
    time (out for out/r.json and for its absolute form): never by an absolute path that can
    exceed PATH_MAX. Outside the current directory (--allow-outside-cwd) from the root."""
    (tmp_path / 'cwd' / 'out').mkdir(parents=True)
    (tmp_path / 'away').mkdir()
    monkeypatch.chdir(tmp_path / 'cwd')
    real, opened = os.open, []

    def recording(path, flags, mode=0o777, *, dir_fd=None):
        if flags & getattr(os, 'O_DIRECTORY', 0):
            opened.append(str(path))
        return real(path, flags, mode, dir_fd=dir_fd)
    monkeypatch.setattr(storage.os, 'open', recording)
    monkeypatch.setattr(storage.os, 'supports_dir_fd', {recording} | set(os.supports_dir_fd))
    _write_with_hash('{}', 'r.json')
    _write_with_hash('{}', 'out/r.json')
    _write_with_hash('{}', str(tmp_path.resolve() / 'cwd' / 'out' / 's.json'))
    _write_with_hash('{}', str(tmp_path.resolve() / 'away' / 't.json'), allow_outside_cwd=True)
    away = ['/'] + list(tmp_path.resolve().parts[1:]) + ['away']
    assert opened == ['.', '.'] + ['.', 'out'] * 4 + away * 2


def _deep_kosty(kosty, tmp_path, levels):
    """Run kosty from a current directory *levels* deep under tmp_path (sitecustomize chdirs,
    relative, before kosty starts: no absolute path that long can be given as cwd)."""
    with open(tmp_path / 'guard' / 'sitecustomize.py', 'a', encoding='utf-8') as handle:
        handle.write(f"\nfor _ in range(int(os.environ.get('KOSTY_TEST_DEEP', '0'))):\n"
                     f"    os.makedirs({LEVEL!r}, exist_ok=True)\n    os.chdir({LEVEL!r})\n")

    def run(args, **kwargs):
        return kosty(args, KOSTY_TEST_DEEP=str(levels), **kwargs)
    return run


def _deep_listing(tmp_path, monkeypatch, levels):
    monkeypatch.chdir(tmp_path)
    for _ in range(levels):
        os.chdir(LEVEL)
    return sorted(os.listdir('.'))


@posix
@pytest.mark.parametrize('command', [['sqs', 'audit'], ['audit']], ids=' '.join)
def test_cli_default_report_in_a_long_current_directory(kosty, tmp_path, monkeypatch, command):
    """End to end: "❌ JSON report not saved: [Errno 63] File name too long", exit 1, after
    the scan; 3.13.0 saved it (exit 0)."""
    levels = _levels()
    run = _deep_kosty(kosty, tmp_path, levels)
    result = run(command + ['--output', 'json'])
    assert 'not saved' not in result.stderr and 'Traceback' not in result.stderr, result.stderr
    names = _deep_listing(tmp_path, monkeypatch, levels)
    reports = [n for n in names if n.endswith('.json')]
    assert len(reports) == 1 and names == sorted(reports + [reports[0] + '.sha256']), names
    with open(reports[0] + '.sha256', encoding='utf-8') as handle:
        digest = handle.read().split()[0]
    with open(reports[0], 'rb') as handle:
        assert digest == _sha(handle.read())


# --------------------------------------------------------------------------
# 2. A sidecar that cannot be written after the report was
# --------------------------------------------------------------------------

@pytest.fixture
def no_deletion(monkeypatch):
    """kosty deletes nothing while writing a report (review of lot 172: a stale .sha256 removed
    through a directory swapped for a link deleted a file outside; a read-only one the user
    protected was deleted)."""
    def refuse(*args, **kwargs):
        raise AssertionError(f'kosty deleted {args}')
    for name in ('unlink', 'remove', 'rmdir'):
        monkeypatch.setattr(os, name, refuse)


@posix_user
@pytest.mark.parametrize('folder', ['', 'out/'])
def test_read_only_sidecar_says_saved_without_it_and_is_kept(tmp_path, monkeypatch, folder):
    """Bug: "JSON report not saved: [Errno 13] ..." although the report was overwritten; the
    stale .sha256 is named as no longer matching, never deleted (the user protected it)."""
    from kosty.cli.utils import not_saved_line
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    (tmp_path / folder / 'r.json').write_text('old', encoding='utf-8')
    (tmp_path / folder / 'r.json.sha256').write_text('0000  r.json\n', encoding='utf-8')
    os.chmod(tmp_path / folder / 'r.json.sha256', 0o444)
    with monkeypatch.context() as patched:
        for name in ('unlink', 'remove', 'rmdir'):
            patched.setattr(os, name, lambda *a, **k: pytest.fail(f'kosty deleted {a}'))
        with pytest.raises(SidecarNotSaved) as caught:
            _write_with_hash('{"new": 1}', f'{folder}r.json')
    assert (tmp_path / folder / 'r.json').read_text(encoding='utf-8') == '{"new": 1}'
    assert (tmp_path / folder / 'r.json.sha256').read_text(encoding='utf-8') == '0000  r.json\n'
    assert str(caught.value) == (f"{folder}r.json saved without its .sha256: [Errno 13] Permission denied: "
                                 f"'{folder}r.json.sha256'; the {folder}r.json.sha256 left there does not match it")
    assert caught.value.report == f'{folder}r.json'
    assert not_saved_line('JSON', caught.value).startswith(f'\n❌ JSON report {folder}r.json saved without its .sha256')


@posix
def test_directory_swapped_before_the_note_deletes_nothing_outside(tmp_path, monkeypatch):
    """Review: the directory swapped for a link to a directory outside after the .sha256 failed:
    the file of that name outside was deleted. Nothing is deleted; at most a note."""
    (tmp_path / 'VICTIM').mkdir()
    (tmp_path / 'VICTIM' / 'r.json.sha256').write_text('user data\n', encoding='utf-8')
    (tmp_path / 'cwd' / 'out' / 'r.json.sha256').mkdir(parents=True)   # the .sha256 fails: EISDIR
    monkeypatch.chdir(tmp_path / 'cwd')
    real = storage.open_report_file

    def opening(path, *args, **kwargs):
        try:
            return real(path, *args, **kwargs)
        finally:
            if path.endswith('.sha256'):   # the attacker's swap, right after the failed open
                os.rename('out', 'out.orig')
                os.symlink(tmp_path / 'VICTIM', 'out')
    monkeypatch.setattr(storage, 'open_report_file', opening)
    with pytest.raises(SidecarNotSaved):
        _write_with_hash('{}', 'out/r.json')
    assert (tmp_path / 'VICTIM' / 'r.json.sha256').read_text(encoding='utf-8') == 'user data\n'


@posix_user
def test_read_only_hard_linked_sidecar_is_left(tmp_path, monkeypatch):
    """A read-only .sha256 with another name (a backup's hard link): left, named."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json.sha256').write_text('0000  r.json\n', encoding='utf-8')
    os.chmod(tmp_path / 'r.json.sha256', 0o444)
    os.link(tmp_path / 'r.json.sha256', tmp_path / 'backup')
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    # a hard link of another file is not read (lot 174): the neutral note
    assert str(caught.value).endswith("; the r.json.sha256 there was not rewritten")
    assert (tmp_path / 'r.json.sha256').read_text(encoding='utf-8') == '0000  r.json\n'


@posix_user
def test_sidecar_in_a_read_only_directory_is_named(tmp_path, monkeypatch):
    """The directory is read-only (the report, writable, overwritten in place): the stale
    .sha256 cannot be written; the message says it does not match."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'r.json').write_text('old', encoding='utf-8')
    (tmp_path / 'out' / 'r.json.sha256').write_text('0000  r.json\n', encoding='utf-8')
    os.chmod(tmp_path / 'out' / 'r.json.sha256', 0o444)
    os.chmod(tmp_path / 'out', 0o555)
    try:
        with pytest.raises(SidecarNotSaved) as caught:
            _write_with_hash('{"new": 1}', 'out/r.json')
    finally:
        os.chmod(tmp_path / 'out', 0o755)
    assert (tmp_path / 'out' / 'r.json').read_text(encoding='utf-8') == '{"new": 1}'
    assert (tmp_path / 'out' / 'r.json.sha256').read_text(encoding='utf-8') == '0000  r.json\n'
    assert str(caught.value) == (
        "out/r.json saved without its .sha256: [Errno 13] Permission denied: 'out/r.json.sha256'; "
        "the out/r.json.sha256 left there does not match it")


def test_directory_at_the_sidecar_name_is_left_and_named(tmp_path, monkeypatch, no_deletion):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json.sha256').mkdir()
    (tmp_path / 'r.json.sha256' / 'keep').write_text('k', encoding='utf-8')
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert (tmp_path / 'r.json').read_text(encoding='utf-8') == '{}'
    assert (tmp_path / 'r.json.sha256' / 'keep').read_text(encoding='utf-8') == 'k'
    assert str(caught.value).startswith('r.json saved without its .sha256: [Errno ')
    assert str(caught.value).endswith("'r.json.sha256'; the r.json.sha256 there was not rewritten")   # lot 174


def test_sidecar_write_failure_names_the_partial_sidecar(tmp_path, monkeypatch, no_deletion):
    """The .sha256 opened (emptied), its write failing (a full disk): named, not deleted."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json.sha256').write_text('0000  r.json\n', encoding='utf-8')
    real = storage.open_report_file

    class Full:
        def __init__(self, handle):
            self.handle = handle

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            self.handle.close()

        def write(self, data):
            raise OSError(28, 'No space left on device')

    def opening(path, *args, **kwargs):
        handle = real(path, *args, **kwargs)
        return Full(handle) if path.endswith('.sha256') else handle
    monkeypatch.setattr(storage, 'open_report_file', opening)
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value) == ("r.json saved without its .sha256: [Errno 28] No space left on device; "
                                 "the r.json.sha256 left there does not match it")
    assert sorted(os.listdir(tmp_path)) == ['r.json', 'r.json.sha256']


def test_new_sidecar_failure_names_nothing_left(tmp_path, monkeypatch, no_deletion):
    """Nothing was at the .sha256 name: no note."""
    monkeypatch.chdir(tmp_path)
    real = storage.open_report_file

    def opening(path, *args, **kwargs):
        if path.endswith('.sha256'):
            raise PermissionError(13, 'Permission denied', path)
        return real(path, *args, **kwargs)
    monkeypatch.setattr(storage, 'open_report_file', opening)
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value) == "r.json saved without its .sha256: [Errno 13] Permission denied: 'r.json.sha256'"


@posix
def test_refused_sidecar_link_message_unchanged_and_kept(tmp_path, monkeypatch):
    """Neighbour (lot 169): a symbolic link / hard link at the .sha256 name is refused, named in
    the message ("Remove it"), and not removed by kosty."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'target').write_text('T', encoding='utf-8')
    (tmp_path / 'r.json.sha256').symlink_to(tmp_path / 'target')
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value) == (f"r.json saved without its .sha256: Refusing to write through a symbolic link: "
                                 f"{tmp_path.resolve() / 'r.json.sha256'}. Remove it, or save the report elsewhere.")
    assert os.path.islink(tmp_path / 'r.json.sha256') and (tmp_path / 'target').read_text(encoding='utf-8') == 'T'
    os.unlink(tmp_path / 'r.json.sha256')
    os.link(tmp_path / 'target', tmp_path / 'r.json.sha256')
    with pytest.raises(SidecarNotSaved, match='it has other hard links'):
        _write_with_hash('{}', 'r.json')
    assert (tmp_path / 'r.json.sha256').read_text(encoding='utf-8') == 'T'


def test_report_failure_is_still_not_saved(tmp_path, monkeypatch):
    """Neighbour: the report itself not written is no SidecarNotSaved (no "saved")."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json').mkdir()
    with pytest.raises(OSError) as caught:
        _write_with_hash('{}', 'r.json')
    assert not isinstance(caught.value, SaveLocationError)
    assert not os.path.lexists(tmp_path / 'r.json.sha256')


@posix_user
def test_cli_read_only_sidecar_exit_1_saved_without_it(kosty, tmp_path):
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'r.json.sha256').write_text('0000  r.json\n', encoding='utf-8')
    os.chmod(tmp_path / 'out' / 'r.json.sha256', 0o444)
    result = kosty(['sqs', 'audit', '--output', 'json', '--save-to', 'out/r.json'])
    assert result.returncode == 1, result.stdout + result.stderr
    report = tmp_path.resolve() / 'out' / 'r.json'
    assert f'❌ JSON report {report} saved without its .sha256: [Errno 13] Permission denied' in result.stderr
    assert 'not saved' not in result.stderr and 'Traceback' not in result.stderr
    assert 'r.json.sha256 left there does not match it' in result.stderr
    assert sorted(os.listdir(tmp_path / 'out')) == ['r.json', 'r.json.sha256']


# --------------------------------------------------------------------------
# 3. The full path in an OS error
# --------------------------------------------------------------------------

@posix_user
@pytest.mark.parametrize('dir_fd', [True, False], ids=['dir_fd', 'path'])
def test_os_error_names_the_path_given(tmp_path, monkeypatch, dir_fd):
    """Bug: "Permission denied: 'r.json'" (the basename given to the dir_fd open); 96f8c56
    named the path written (absolute for a --save-to, as given otherwise)."""
    monkeypatch.chdir(tmp_path)
    if not dir_fd:
        monkeypatch.setattr(storage.os, 'supports_dir_fd', set())
    (tmp_path / 'sub').mkdir()
    (tmp_path / 'sub' / 'r.json').write_text('x', encoding='utf-8')
    os.chmod(tmp_path / 'sub' / 'r.json', 0o444)
    target = str(tmp_path / 'sub' / 'r.json')
    with pytest.raises(PermissionError) as caught:
        _write_with_hash('{}', target)
    assert caught.value.filename == target and str(caught.value) == f"[Errno 13] Permission denied: '{target}'"
    with pytest.raises(PermissionError) as caught:
        _write_with_hash('{}', 'sub/r.json')
    assert caught.value.filename == 'sub/r.json'


@posix_user
def test_cli_os_error_names_the_full_path(kosty, tmp_path):
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'r.json').write_text('x', encoding='utf-8')
    os.chmod(tmp_path / 'out' / 'r.json', 0o444)
    result = kosty(['sqs', 'audit', '--output', 'json', '--save-to', 'out/r.json'])
    assert result.returncode == 1
    assert (f"❌ JSON report not saved: [Errno 13] Permission denied: '{tmp_path.resolve() / 'out' / 'r.json'}'"
            in result.stderr), result.stderr


# --------------------------------------------------------------------------
# 4. audit --profiles: one file refused, the others still written
# --------------------------------------------------------------------------

FIXED = datetime(2026, 12, 11, 10, 0, 0, tzinfo=timezone.utc)
STAMP = '20261211_100000'


class _Clock(datetime):
    @classmethod
    def now(cls, tz=None):
        return FIXED


def _save_reports(runner, *args, **kwargs):
    with patch('kosty.core.multi_profile_runner.datetime', _Clock):
        return runner.save_reports(*args, **kwargs)


@posix
def test_profiles_refused_sidecar_does_not_stop_the_other_writes(tmp_path, monkeypatch, capsys):
    """Bug: a link at output/kosty_audit_a_<ts>.json.sha256 raised out of save_reports: a's CSV,
    b's reports and the summary were not written."""
    from kosty.core.exceptions import ReportsNotSaved
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'output').mkdir()
    (tmp_path / 'target').write_text('T', encoding='utf-8')
    sidecar = tmp_path / 'output' / f'kosty_audit_a_{STAMP}.json.sha256'
    sidecar.symlink_to(tmp_path / 'target')
    with pytest.raises(ReportsNotSaved) as caught:
        _save_reports(_runner(('a', 'b')), 'all')
    out = tmp_path.resolve() / 'output'
    assert sorted(os.listdir(out)) == sorted(
        [f'kosty_audit_{p}_{STAMP}.{e}{s}' for p in 'ab' for e in ('json', 'csv') for s in ('', '.sha256')]
        + [f'kosty_summary_{STAMP}.json', f'kosty_summary_{STAMP}.json.sha256'])
    assert os.path.islink(sidecar) and (tmp_path / 'target').read_text(encoding='utf-8') == 'T'
    assert caught.value.failures == [
        f"[a] JSON report {out}/kosty_audit_a_{STAMP}.json saved without its .sha256: Refusing to write through "
        f"a symbolic link: {out}/kosty_audit_a_{STAMP}.json.sha256. Remove it, or save the report elsewhere."]
    err = capsys.readouterr().err
    assert f'[a] CSV report: {out}/kosty_audit_a_{STAMP}.csv' in err and f'[b] JSON report: {out}' in err
    assert f'Summary report: {out}/kosty_summary_{STAMP}.json' in err
    assert f'[a] JSON report: {out}' not in err   # listed once, as saved without its .sha256


def test_profiles_failed_report_does_not_stop_the_other_writes(tmp_path, monkeypatch, capsys):
    """A report not written at all (a directory at its name): named "not saved", the rest written."""
    from kosty.core.exceptions import ReportsNotSaved
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'output' / f'kosty_audit_a_{STAMP}.csv').mkdir(parents=True)
    with pytest.raises(ReportsNotSaved) as caught:
        _save_reports(_runner(('a', 'b')), 'all')
    [failure] = caught.value.failures
    out = tmp_path.resolve() / 'output'
    assert failure.startswith('[a] CSV report not saved: [Errno ')
    assert failure.endswith(f"'{out}/kosty_audit_a_{STAMP}.csv'")
    assert os.path.isfile(out / f'kosty_audit_b_{STAMP}.csv') and os.path.isfile(out / f'kosty_summary_{STAMP}.json')
    assert f'[a] CSV report: ' not in capsys.readouterr().err


def test_profiles_every_failure_listed_summary_too(tmp_path, monkeypatch):
    from kosty.core import multi_profile_runner
    from kosty.core.exceptions import ReportsNotSaved
    monkeypatch.chdir(tmp_path)
    real = multi_profile_runner._write_with_hash

    def write(content, filename, **kwargs):
        if 'kosty_audit_b_' in filename or 'kosty_summary_' in filename:
            raise OSError(28, 'No space left on device')
        return real(content, filename, **kwargs)
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash', write)
    with pytest.raises(ReportsNotSaved) as caught:
        _save_reports(_runner(('a', 'b')), 'json')
    assert caught.value.failures == ['[b] JSON report not saved: [Errno 28] No space left on device',
                                     'Summary report not saved: [Errno 28] No space left on device']
    assert str(caught.value) == '\n'.join(caught.value.failures)
    assert os.path.isfile(tmp_path / 'output' / f'kosty_audit_a_{STAMP}.json')


def test_profiles_all_written_raise_nothing(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    saved = _save_reports(_runner(('a', 'b')), 'all')
    assert len(saved) == 5 and all(os.path.isfile(name + '.sha256') for name in saved)


def test_profiles_timeout_after_failures_prints_them(tmp_path, monkeypatch, capsys):
    """Review: a timeout following failures collected earlier: the earlier ones were never
    printed (the timeout message alone)."""
    from kosty.core import multi_profile_runner
    monkeypatch.chdir(tmp_path)

    def write(content, filename, **kwargs):
        if 'kosty_audit_a_' in filename:
            raise OSError(28, 'No space left on device')
        raise TimeoutError('operation timed out after 30s')
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash', write)
    with pytest.raises(TimeoutError):
        _save_reports(_runner(('a', 'b')), 'json')
    assert '❌ [a] JSON report not saved: [Errno 28] No space left on device' in capsys.readouterr().err


def test_profiles_timeout_still_stops(tmp_path, monkeypatch):
    """A share that stops answering: no further write (each would wait for the timeout)."""
    from kosty.core import multi_profile_runner
    monkeypatch.chdir(tmp_path)
    written = []

    def write(content, filename, **kwargs):
        written.append(os.path.basename(filename))
        raise TimeoutError('operation timed out after 30s')
    monkeypatch.setattr(multi_profile_runner, '_write_with_hash', write)
    with pytest.raises(TimeoutError):
        _save_reports(_runner(('a', 'b')), 'all')
    assert written == [f'kosty_audit_a_{STAMP}.json']


@posix
def test_cli_profiles_refused_sidecar_lists_each_failure_exit_1(tmp_path, monkeypatch):
    """The CLI: exit 1, the failure named once ("saved without its .sha256"), no "Could not
    write ... saved" line, the other files written and listed."""
    from click.testing import CliRunner
    from kosty.cli import cli
    from kosty.core.multi_profile_runner import MultiProfileRunner

    def run_parallel(self, *args, **kwargs):
        self.results = _runner(('a', 'b')).results
        return {}
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n  b: {}\n', encoding='utf-8')
    (tmp_path / 'output').mkdir()
    (tmp_path / 'target').write_text('T', encoding='utf-8')
    (tmp_path / 'output' / f'kosty_audit_a_{STAMP}.json.sha256').symlink_to(tmp_path / 'target')
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel), \
            patch('kosty.core.multi_profile_runner.datetime', _Clock):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output', 'json'])
    assert outcome.exit_code == 1, outcome.output
    out = tmp_path.resolve() / 'output'
    assert 'Could not write' not in outcome.output
    assert (f"❌ Reports in output not all saved:\n   • [a] JSON report {out}/kosty_audit_a_{STAMP}.json saved "
            f"without its .sha256: Refusing to write through a symbolic link") in outcome.output
    assert f'[b] JSON report: {out}' in outcome.output and 'Summary report: ' in outcome.output
    assert (tmp_path / 'target').read_text(encoding='utf-8') == 'T'
    files = [n for n in os.listdir(out) if not os.path.islink(out / n)]
    assert len(files) == 5   # a.json, b.json + .sha256, summary + .sha256 (a.json's sidecar refused)


# --------------------------------------------------------------------------
# 5. The names an explicit --save-to writes, checked before the scan
# --------------------------------------------------------------------------

def _validate(save_to, output, **kwargs):
    return asyncio.run(StorageManager().validate_save_location(save_to, output=output, **kwargs))


@pytest.fixture
def out(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    (tmp_path / 'victim').write_text('ORIGINAL\n', encoding='utf-8')
    return tmp_path


@posix
@pytest.mark.parametrize('name, output', [
    ('report.json', 'json'), ('report.json.sha256', 'json'), ('report.csv', 'csv'), ('report.csv.sha256', 'all'),
    ('report.csv', 'all'), ('report.json.sha256', 'all')])
@pytest.mark.parametrize('kind', ['hard link', 'fifo', 'symlink loop', 'symlink'])
def test_derived_name_refused_before_the_scan(out, capsys, name, output, kind):
    """Bug: "✅ Save location validated successfully", then the whole scan, then "not saved"."""
    target = out / 'out' / name
    if kind == 'hard link':
        os.link(out / 'victim', target)
        reason = 'it has other hard links'
    elif kind == 'fifo':
        os.mkfifo(target)
        reason = 'not a regular file'
    elif kind == 'symlink loop':
        os.symlink(name, target)   # resolve() cannot follow it: the write would meet the link
        reason = 'Refusing to write through a symbolic link'
    else:
        if name == 'report.json':
            pytest.skip('the --save-to value itself is resolved (lot 4): its link is followed, not met')
        os.symlink(out / 'victim', target)
        reason = 'Refusing to write through a symbolic link'
    with _within(10):   # a FIFO is not opened
        assert _validate('out/report.json', output) is False
    err = capsys.readouterr().err
    if kind == 'symlink loop' and name == 'report.json' and 'Too many levels of symbolic links' in err:
        # Python < 3.13: resolve() of the --save-to value itself raises (an OSError, lot 174)
        reason = 'Too many levels of symbolic links'
    assert 'Path access validation failed' in err and reason in err
    assert str(out.resolve() / 'out' / name) in err
    assert (out / 'victim').read_text(encoding='utf-8') == 'ORIGINAL\n'


@posix
def test_names_not_written_are_not_checked(out):
    """Neighbours: --output json writes no CSV (a hard link at report.csv is no concern); a
    directory --save-to names files with a timestamp; regular files are overwritten."""
    os.link(out / 'victim', out / 'out' / 'report.csv')
    os.link(out / 'victim', out / 'out' / 'report.csv.sha256')
    assert _validate('out/report.json', 'json') is True
    assert _validate('out/', 'all') is True
    os.unlink(out / 'out' / 'report.csv')
    os.unlink(out / 'out' / 'report.csv.sha256')
    for name in ('report.json', 'report.json.sha256', 'report.csv', 'report.csv.sha256'):
        (out / 'out' / name).write_text('old', encoding='utf-8')
    assert _validate('out/report.json', 'all') is True
    assert _validate('new/report.json', 'all') is True   # nothing there yet
    os.link(out / 'victim', out / 'out.csv')   # what a directory target's name would be with a suffix
    assert _validate('out', 'all') is True


@posix
def test_network_share_names_not_checked_outside_the_timeout(out, monkeypatch):
    """On a network share every call runs under the timeout (lot 154): the lstat checks are for
    local paths only."""
    root = str(out / 'share')
    os.makedirs(root)
    real = StorageManager._is_network_path
    monkeypatch.setattr(StorageManager, '_is_network_path', lambda self, p: str(p).startswith(root) or real(self, p))
    checked = []
    monkeypatch.setattr(storage, 'refuse_unwritable_name', checked.append)
    assert _validate(root + '/report.json', 'all', allow_outside_cwd=True) is True
    assert checked == []
    assert _validate('out/report.json', 'all') is True
    assert len(checked) == 4


@posix
def test_directory_at_a_derived_name_refused(out, capsys):
    (out / 'out' / 'report.csv').mkdir()
    assert _validate('out/report.json', 'all') is False
    assert f"Refusing to write to {out.resolve() / 'out' / 'report.csv'}: not a regular file" in capsys.readouterr().err
    assert _validate('out/report.json', 'json') is True


@posix
def test_followed_link_at_the_save_to_name_checks_its_target(out):
    """The --save-to value is resolved (lot 4): report.json -> real.json writes real.json and
    real.csv; the names checked are those written."""
    (out / 'out' / 'report.json').symlink_to('real.json')
    assert _validate('out/report.json', 'all') is True
    os.link(out / 'victim', out / 'out' / 'real.csv')
    assert _validate('out/report.json', 'all') is False


@posix
def test_unknown_output_checks_every_format(out):
    """A caller that does not say the formats (output None): both checked, as `all`."""
    os.link(out / 'victim', out / 'out' / 'report.csv')
    assert asyncio.run(StorageManager().validate_save_location('out/report.json')) is False


@posix
def test_cli_derived_name_refused_before_the_scan(kosty, tmp_path):
    (tmp_path / 'out').mkdir()
    (tmp_path / 'victim').write_text('ORIGINAL\n', encoding='utf-8')
    os.link(tmp_path / 'victim', tmp_path / 'out' / 'report.csv')
    result = kosty(['sqs', 'audit', '--output', 'all', '--save-to', 'out/report.json'])
    assert result.returncode == 1, result.stdout + result.stderr
    assert 'it has other hard links' in result.stderr and 'Aborting before the scan' in result.stderr
    assert 'report.json' not in os.listdir(tmp_path / 'out')   # nothing scanned, nothing written
    result = kosty(['audit', '--output', 'all', '--save-to', 'out/report.json'])
    assert result.returncode == 1, result.stdout + result.stderr
    assert 'it has other hard links' in result.stderr and 'Aborting scan' in result.stderr
    assert 'validated successfully' not in result.stdout
    assert (tmp_path / 'victim').read_text(encoding='utf-8') == 'ORIGINAL\n'


@posix
@pytest.mark.parametrize('command', [['sqs', 'audit'], ['audit']], ids=' '.join)
def test_cli_name_not_written_is_not_checked(kosty, tmp_path, command):
    """Neighbour: --output json writes no report.csv: a hard link there does not stop the run."""
    (tmp_path / 'out').mkdir()
    (tmp_path / 'victim').write_text('ORIGINAL\n', encoding='utf-8')
    os.link(tmp_path / 'victim', tmp_path / 'out' / 'report.csv')
    result = kosty(command + ['--output', 'json', '--save-to', 'out/report.json'])
    assert 'Path access validation failed' not in result.stderr, result.stderr
    assert (tmp_path / 'out' / 'report.json').is_file() and (tmp_path / 'out' / 'report.json.sha256').is_file()
    assert (tmp_path / 'victim').read_text(encoding='utf-8') == 'ORIGINAL\n'


# --------------------------------------------------------------------------
# 6. A directory swapped for a link: the "Refusing to write" message
# --------------------------------------------------------------------------

@posix
def test_directory_swapped_for_a_link_is_refused_by_name(tmp_path, monkeypatch):
    """Bug: "[Errno 20] Not a directory: '...'" (ELOOP on Linux), a raw OS error."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'other').mkdir()
    (tmp_path / 'out').symlink_to('other', target_is_directory=True)
    lexical = tmp_path.resolve() / 'out'   # as if resolved before the swap
    with pytest.raises(SaveLocationError) as caught:
        storage._open_directory(lexical, os.O_NOFOLLOW)
    assert str(caught.value) == (f"Refusing to write through a symbolic link: {lexical}. Remove it, or save "
                                 "the report elsewhere.")
    os.unlink(tmp_path / 'out')
    (tmp_path / 'out').write_text('a file now', encoding='utf-8')
    with pytest.raises(SaveLocationError) as caught:
        storage._open_directory(lexical, os.O_NOFOLLOW)
    assert str(caught.value) == f"Refusing to write to {lexical}: it changed while being written"


@posix
def test_directory_gone_is_still_an_os_error(tmp_path, monkeypatch):
    """Neighbour: a directory that is not there is no "changed" (FileNotFoundError)."""
    monkeypatch.chdir(tmp_path)
    with pytest.raises(FileNotFoundError):
        storage._open_directory(tmp_path.resolve() / 'missing', os.O_NOFOLLOW)


def test_removed_current_directory_falls_back_to_the_absolute_path(tmp_path, monkeypatch):
    """_from_cwd: no current directory (removed) -> the absolute path, no crash."""
    (tmp_path / 'gone').mkdir()
    monkeypatch.chdir(tmp_path / 'gone')
    os.rmdir(tmp_path / 'gone')
    try:
        os.getcwd()
    except OSError:
        pass
    else:
        pytest.skip('getcwd() of a removed directory succeeds here')
    assert storage._from_cwd(tmp_path / 'x') == str(tmp_path / 'x')


def test_file_mode_of_a_new_report_unchanged(tmp_path, monkeypatch):
    """Neighbour: a new report is created with the umask's mode, as open() did."""
    monkeypatch.chdir(tmp_path)
    _write_with_hash('{}', 'r.json')
    mask = os.umask(0)
    os.umask(mask)
    assert stat.S_IMODE(os.stat('r.json').st_mode) == 0o666 & ~mask


def test_report_name_taken_never_raises_when_the_directory_cannot_be_resolved(monkeypatch):
    """Review of lot 172: report_name_taken runs inside the .sha256 failure handler; an error
    resolving the directory (current directory removed) must not turn "saved without its
    .sha256" into "not saved"."""
    from kosty.core import storage

    def gone(*a, **k):
        raise FileNotFoundError(2, 'No such file or directory')
    monkeypatch.setattr(storage, '_as_opened', gone)
    assert storage.report_name_taken('out/r.json.sha256') is False
