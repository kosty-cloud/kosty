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
import os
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
        assert 'CSV report not saved: Refusing to write through a symbolic link' in result.stderr
        assert victim.read_text(encoding='utf-8') == 'ORIGINAL\n'
        assert (tmp_path / 'out' / 'report.json').exists() and 'Traceback' not in result.stderr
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
        assert 'Could not write the reports to output: Refusing to write outside the current directory' \
            in result.stderr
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
METRIC_COMMANDS = {'ec2 audit', 'ec2 cost-audit', 'ec2 check-oversized-instances', 'ec2 check-idle-instances',
                   'rds check-idle-instances', 'rds check-oversized-instances', 'ai audit', 'ai cost-audit',
                   'ai sagemaker audit', 'ai sagemaker cost-audit', 'ai sagemaker check-idle-endpoints'}
AGE_COMMANDS = {'ec2 security-audit', 'ec2 check-stopped-instances', 'ec2 check-old-ami',
                'ec2 check-no-recent-backup', 'snapshots check-old-snapshots', 'ai bedrock check-model-sizing',
                'ai bedrock check-batch-eligible'}


def test_every_days_option_has_its_maximum():
    """Bug: click.IntRange(min=1) without a maximum: `--days 99999999` reached timedelta's
    OverflowError, the check "could not run", exit 0."""
    options = _days_options()
    assert {path for path, _ in options} == METRIC_COMMANDS | AGE_COMMANDS
    for path, option in options:
        assert (option.type.min, option.type.max) == (1, 455 if path in METRIC_COMMANDS else 36500), path
        assert ('1-455: CloudWatch keeps hourly data 455 days' if path in METRIC_COMMANDS else '(1-36500)') \
            in option.help, path


@pytest.mark.parametrize('args, top', [
    (['ec2', 'check-idle-instances'], 455), (['rds', 'check-idle-instances'], 455),
    (['ai', 'sagemaker', 'check-idle-endpoints'], 455), (['ec2', 'audit'], 455),
    (['ec2', 'check-stopped-instances'], 36500), (['snapshots', 'check-old-snapshots'], 36500),
    (['ai', 'bedrock', 'check-model-sizing'], 36500)])
def test_days_above_the_maximum_exit_2(args, top, credentials_asked, tmp_path, monkeypatch):
    from click.testing import CliRunner
    from kosty.cli import cli as kosty_cli
    monkeypatch.chdir(tmp_path)
    for value in (top + 1, 99999999):
        result = CliRunner().invoke(kosty_cli, args + ['--days', str(value)])
        assert result.exit_code == 2, result.output
        assert f"Invalid value for '--days': {value} is not in the range 1<=x<={top}." in result.output
    assert credentials_asked == []
    result = CliRunner().invoke(kosty_cli, args + ['--days', str(top)])
    assert result.exit_code == 3 and credentials_asked == ['default'], result.output   # accepted: on to the scan


@pytest.mark.parametrize('key, top', [('idle_days', 455), ('stopped_days', 36500),
                                      ('old_snapshot_days', 36500), ('ami_days', 36500)])
def test_kosty_yaml_day_thresholds_have_the_same_maximum(tmp_path, key, top):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    path = tmp_path / 'k.yaml'
    path.write_text(f'thresholds:\n  {key}: {top}\n', encoding='utf-8')
    assert ConfigManager(config_file=str(path)).get_threshold(key) == top
    path.write_text(f'thresholds:\n  {key}: {top + 1}\n', encoding='utf-8')
    with pytest.raises(ConfigValidationError) as caught:
        ConfigManager(config_file=str(path))
    assert str(caught.value) == f"Invalid threshold '{key}': {top + 1} (at most {top} days)"


def test_other_thresholds_have_no_day_maximum(tmp_path):
    """Neighbours: ec2_cpu, max_metrics ... keep their rule (positive, finite)."""
    from kosty.core.config import ConfigManager
    path = tmp_path / 'k.yaml'
    path.write_text('thresholds:\n  max_metrics: 100000\n  lambda_memory: 40000\n', encoding='utf-8')
    assert ConfigManager(config_file=str(path)).get_threshold('max_metrics') == 100000
