"""Regression tests of lot 174 (audit 45, core / CLI, low findings).

1. A .sha256 that could not be rewritten was said to "not match" the report whenever something
   was at its name: a report rewritten byte for byte (a per-service CSV with no finding) keeps
   a matching .sha256 (`sha256sum -c` passes), yet kosty said it did not match. The file left
   there is read (as the report is written: no link followed, a FIFO not blocking, bounded) and
   compared: "still matches it" / "does not match it"; anything else (a link, a directory, an
   unreadable file) gets a neutral note ("was not rewritten").
2. The per-command savings were each rounded to cents: the rows and the account "Total" could
   add up to a cent more or less than the headline (four findings of $3.796: rows $7.59 +
   $3.80 + $3.80, Total $15.19, headline $15.18), in the console, the CSV, the --profiles CSV
   and JSON, and the dashboard cards. Whole cents are attributed by largest remainder.
3. A symbolic link loop at the --profiles ./output (or any path kosty resolves) raised
   RuntimeError("Symlink loop ...") on Python 3.10-3.12: a traceback. It is an OSError (ELOOP).
4. `audit --profiles` without save_to checked only the confinement of ./output before the scan:
   a read-only current directory or ./output failed after the whole scan. ./output gets the
   --save-to validation (created, a test file written) before the scan.
5-10. Docs: the derived names checked before the scan, the .sha256 notes; the tests' alarms
   keep an alarm set around them; iam _patterns_meet cases the prefilter lets through.
"""
import asyncio
import hashlib
import itertools
import json
import os
import random
import re
import signal
import subprocess
import sys
import textwrap
from pathlib import Path
from unittest.mock import patch

import pytest

from kosty.core import storage
from kosty.core.exceptions import SidecarNotSaved
from kosty.core import models
from kosty.core.models import deduplicated_savings
from kosty.core.reporter import CostOptimizationReporter, _write_with_hash
from kosty.core.storage import StorageManager
from tests.test_regress_lot136_core import fake_aws, kosty  # noqa: F401 (fixtures)
from tests.test_regress_lot169_core import _within

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
posix = pytest.mark.skipif(os.name != 'posix', reason='POSIX (links, FIFOs, permissions)')
posix_user = pytest.mark.skipif(os.name != 'posix' or os.geteuid() == 0, reason='permissions: POSIX, not root')


def _sha(data):
    return hashlib.sha256(data).hexdigest()


@pytest.fixture
def no_deletion(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError(f'kosty deleted {args}')
    for name in ('unlink', 'remove', 'rmdir'):
        monkeypatch.setattr(os, name, refuse)


# --------------------------------------------------------------------------
# 1. The note on a .sha256 kosty could not rewrite
# --------------------------------------------------------------------------

def _read_only_sidecar(folder, report, content):
    sidecar = folder / (report + '.sha256')
    sidecar.write_bytes(content)
    os.chmod(sidecar, 0o444)
    return sidecar


@posix_user
@pytest.mark.parametrize('folder', ['', 'out/'])
def test_matching_sidecar_left_is_said_to_match(tmp_path, monkeypatch, no_deletion, folder):
    """Bug: the report rewritten byte for byte, its read-only .sha256 still matching
    (`sha256sum -c` OK): kosty said "the r.csv.sha256 left there does not match it"."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'out').mkdir()
    data = b'Account,Service\n'
    sidecar = _read_only_sidecar(tmp_path / folder, 'r.csv', f'{_sha(data)}  r.csv\n'.encode())
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash(data.decode(), f'{folder}r.csv')
    assert str(caught.value) == (f"{folder}r.csv saved without its .sha256: [Errno 13] Permission denied: "
                                 f"'{folder}r.csv.sha256'; the {folder}r.csv.sha256 left there still matches it")
    assert sidecar.read_bytes() == f'{_sha(data)}  r.csv\n'.encode()


@posix_user
@pytest.mark.parametrize('content', [b'0000  r.json\n', b'', b'garbage', b'\xff\xfe\x00',
                                     ('a' * 64 + '  r.json\n').encode()])
def test_other_sidecar_left_is_said_not_to_match(tmp_path, monkeypatch, content):
    """Neighbour: an old digest, an empty file (emptied by a failed write) or anything without
    the report's digest: "does not match it", as before."""
    monkeypatch.chdir(tmp_path)
    _read_only_sidecar(tmp_path, 'r.json', content)
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith("'r.json.sha256'; the r.json.sha256 left there does not match it")


@posix_user
@pytest.mark.parametrize('form', ['{d}  other.json\n', '{d} *r.json\n', '{D}  r.json\n', '{d}  r.json',
                                  'x\n{d}  r.json\n'])
def test_sidecar_naming_the_digest_otherwise_gets_the_neutral_note(tmp_path, monkeypatch, form):
    """The digest is there, in another form (binary mark, upper case, no newline, another
    name, another line): neither "matches" nor "does not match" is sure."""
    monkeypatch.chdir(tmp_path)
    digest = _sha(b'{}')
    _read_only_sidecar(tmp_path, 'r.json', form.format(d=digest, D=digest.upper()).encode())
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith("'r.json.sha256'; the r.json.sha256 there was not rewritten")


def test_directory_at_the_sidecar_name_gets_the_neutral_note(tmp_path, monkeypatch, no_deletion):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json.sha256').mkdir()
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith("'r.json.sha256'; the r.json.sha256 there was not rewritten")


@posix_user
def test_unreadable_sidecar_gets_the_neutral_note(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    data = b'{}'
    sidecar = tmp_path / 'r.json.sha256'
    sidecar.write_bytes(f'{_sha(data)}  r.json\n'.encode())
    os.chmod(sidecar, 0o000)
    try:
        with pytest.raises(SidecarNotSaved) as caught:
            _write_with_hash('{}', 'r.json')
    finally:
        os.chmod(sidecar, 0o644)
    assert str(caught.value).endswith('; the r.json.sha256 there was not rewritten')


@posix_user
def test_hard_linked_matching_sidecar_gets_the_neutral_note(tmp_path, monkeypatch):
    """A hard link of another file is not read (open_report_file would not write it either)."""
    monkeypatch.chdir(tmp_path)
    _read_only_sidecar(tmp_path, 'r.json', f'{_sha(b"{}")}  r.json\n'.encode())
    os.link(tmp_path / 'r.json.sha256', tmp_path / 'backup')
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith('; the r.json.sha256 there was not rewritten')


def test_nothing_at_the_sidecar_name_no_note(tmp_path, monkeypatch, no_deletion):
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


def test_sidecar_emptied_by_a_failed_write_does_not_match(tmp_path, monkeypatch, no_deletion):
    """The .sha256 opened (emptied), its write failing (a full disk), with the matching line
    there before: emptied, it no longer matches."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json.sha256').write_bytes(f'{_sha(b"{}")}  r.json\n'.encode())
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
    assert str(caught.value).endswith('; the r.json.sha256 left there does not match it')


def _sidecar_error(monkeypatch):
    """The .sha256 open fails with EACCES whatever is there (the note is then decided alone)."""
    real = storage.open_report_file

    def opening(path, *args, **kwargs):
        if path.endswith('.sha256'):
            raise PermissionError(13, 'Permission denied', path)
        return real(path, *args, **kwargs)
    monkeypatch.setattr(storage, 'open_report_file', opening)


@posix
def test_link_at_the_sidecar_name_is_not_followed_for_the_note(tmp_path, monkeypatch):
    """A link to a matching file outside is not read (as it would not be written)."""
    (tmp_path / 'outside').write_bytes(f'{_sha(b"{}")}  r.json\n'.encode())
    (tmp_path / 'cwd').mkdir()
    (tmp_path / 'cwd' / 'r.json.sha256').symlink_to(tmp_path / 'outside')
    monkeypatch.chdir(tmp_path / 'cwd')
    _sidecar_error(monkeypatch)
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith('; the r.json.sha256 there was not rewritten')


@posix
def test_fifo_at_the_sidecar_name_is_not_blocked_on(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    os.mkfifo(tmp_path / 'r.json.sha256')
    _sidecar_error(monkeypatch)
    with _within(10), pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith('; the r.json.sha256 there was not rewritten')


def test_large_sidecar_read_bounded(tmp_path, monkeypatch):
    """Not read past 64 KiB (a huge file at the name): the neutral note."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'r.json.sha256').write_bytes(b'x' * 65537)
    _sidecar_error(monkeypatch)
    reads = []
    real_read = os.read
    monkeypatch.setattr(os, 'read', lambda fd, n: reads.append(n) or real_read(fd, n))
    with pytest.raises(SidecarNotSaved) as caught:
        _write_with_hash('{}', 'r.json')
    assert str(caught.value).endswith('; the r.json.sha256 there was not rewritten')
    assert all(n <= 65537 for n in reads)


@posix
def test_read_report_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'a').write_bytes(b'abc')
    assert storage.read_report_file('a') == b'abc'
    assert storage.read_report_file('a', limit=3) == b'abc'
    assert storage.read_report_file('a', limit=2) is None
    (tmp_path / 'out').mkdir()
    (tmp_path / 'out' / 'b').write_bytes(b'')
    assert storage.read_report_file('out/b') == b''
    assert storage.read_report_file(str(tmp_path / 'out' / 'b')) == b''
    assert storage.read_report_file('missing') is None
    assert storage.read_report_file('out') is None
    (tmp_path / 'l').symlink_to(tmp_path / 'a')
    assert storage.read_report_file('l') is None
    (tmp_path / 'ld').symlink_to(tmp_path / 'out')
    assert storage.read_report_file('ld/b') is None   # a link on the way
    os.link(tmp_path / 'a', tmp_path / 'h')
    assert storage.read_report_file('h') is None
    (tmp_path / 'away').mkdir()
    (tmp_path / 'away' / 'f').write_bytes(b'F')
    (tmp_path / 'cwd').mkdir()
    monkeypatch.chdir(tmp_path / 'cwd')
    assert storage.read_report_file(str(tmp_path / 'away' / 'f')) is None   # confined
    assert storage.read_report_file(str(tmp_path / 'away' / 'f'), allow_outside_cwd=True) == b'F'


def test_read_report_file_reads_until_the_end(tmp_path, monkeypatch):
    """A short read (os.read may return less) is continued, never asking past the limit."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'a').write_bytes(b'abcdef')
    real_read = os.read
    asked = []
    monkeypatch.setattr(os, 'read', lambda fd, n: asked.append(n) or real_read(fd, min(n, 2)))
    assert storage.read_report_file('a') == b'abcdef'
    asked.clear()
    assert storage.read_report_file('a', limit=5) is None
    assert asked == [6, 4, 2]


def test_read_report_file_read_error(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'a').write_bytes(b'abc')

    def failing(fd, n):
        raise OSError(5, 'Input/output error')
    monkeypatch.setattr(os, 'read', failing)
    assert storage.read_report_file('a') is None


@posix_user
def test_directory_swapped_while_the_note_reads_it(tmp_path, monkeypatch):
    """The .sha256 is read relative to the directory checked (dir_fd): a directory swapped for
    a link to one with a matching .sha256 after the walk is not read through."""
    digest = _sha(b'{}')
    (tmp_path / 'VICTIM').mkdir()
    (tmp_path / 'VICTIM' / 'r.json.sha256').write_bytes(f'{digest}  r.json\n'.encode())
    (tmp_path / 'cwd' / 'out').mkdir(parents=True)
    _read_only_sidecar(tmp_path / 'cwd' / 'out', 'r.json', b'0000  r.json\n')
    monkeypatch.chdir(tmp_path / 'cwd')
    real = storage._open_directory
    swapped = []

    def walking(directory, nofollow, local=None):
        fd = real(directory, nofollow, local)
        if fd is not None and not swapped and os.path.basename(str(local)) == 'out':
            os.rename('out', 'out.orig')
            os.symlink(tmp_path / 'VICTIM', 'out')
            swapped.append(True)
        return fd
    monkeypatch.setattr(storage, '_open_directory', walking)
    assert storage.read_report_file('out/r.json.sha256') == b'0000  r.json\n'
    assert swapped


def test_read_report_file_growing_past_the_limit(tmp_path, monkeypatch):
    """A file written to while read (its size checked first): not read past the limit."""
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'a').write_bytes(b'ab')
    real_read = os.read
    monkeypatch.setattr(os, 'read', lambda fd, n: real_read(fd, n) or b'z' * n)
    assert storage.read_report_file('a', limit=4) is None


@posix_user
def test_cli_byte_identical_report_says_the_sidecar_still_matches(kosty, tmp_path):
    """End to end (t/m9.py of the audit): a per-service CSV with no finding written twice, its
    .sha256 made read-only after the first run."""
    args = ['sqs', 'audit', '--output', 'csv', '--save-to', 'r.csv']
    first = kosty(args)
    assert first.returncode == 0, first.stdout + first.stderr
    os.chmod(tmp_path / 'r.csv.sha256', 0o444)
    second = kosty(args)
    assert second.returncode == 1, second.stdout + second.stderr
    assert 'r.csv.sha256 left there still matches it' in second.stderr
    assert 'does not match' not in second.stderr and 'Traceback' not in second.stderr
    digest, name = (tmp_path / 'r.csv.sha256').read_text(encoding='utf-8').split()
    assert name == 'r.csv' and digest == _sha((tmp_path / 'r.csv').read_bytes())


# --------------------------------------------------------------------------
# 2. Savings rows, account totals and headline add up in cents
# --------------------------------------------------------------------------

THIRD = 0.0104 * 730 * 0.5   # $3.796 a month


def _cost(resource, savings, service='EC2', account='123456789012'):
    return {'AccountId': account, 'Region': 'us-east-1', 'Service': service, 'ResourceId': resource,
            'type': 'cost', 'severity': 'low', 'Issue': 'idle', 'monthly_savings': savings}


def _repro():
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'check-a', [_cost('i-1', THIRD), _cost('i-2', THIRD)], '123456789012')
    reporter.add_results('ec2', 'check-b', [_cost('i-3', THIRD)], '123456789012')
    reporter.add_results('ec2', 'check-c', [_cost('i-4', THIRD)], '123456789012')
    return reporter


def test_console_rows_and_account_total_add_up_to_the_headline():
    """Bug: headline $15.18, account Total $15.19 (rows $7.59 + $3.80 + $3.80)."""
    text = _repro().generate_summary_report()
    assert 'Potential Monthly Savings: $15.18' in text
    assert 'Total: 4 issues, $15.18/mo' in text
    rows = [float(m) for m in re.findall(r'EC2 check-\w: \d+ issues \(\$([\d.]+)/mo\)', text)]
    assert rows == [7.59, 3.80, 3.79]
    assert round(sum(rows), 2) == 15.18


def test_csv_rows_add_up_to_the_headline(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    reporter = _repro()
    name = reporter.save_csv_report(filename='r.csv')
    rows = (tmp_path / name).read_text(encoding='utf-8').splitlines()[1:]
    monthly = [round(float(row.split(',')[4].strip('$')) * 100) for row in rows]
    assert monthly == [759, 380, 379] and sum(monthly) == 1518


def test_profiles_csv_json_and_summary_add_up(tmp_path, monkeypatch):
    """--profiles: the CSV rows and the JSON per-command figures add up to the profile's
    total_savings, which the summary lists."""
    from tests.test_regress_lot161_core import _runner
    monkeypatch.chdir(tmp_path)
    runner = _runner(('a',))
    reporter = _repro()
    runner.results['a'].update(reporter=reporter, total_issues=4, total_savings=15.18)
    csv_text = runner._generate_csv_for_profile(reporter, 'a')
    cents = [round(float(row.split(',')[5].strip('$')) * 100) for row in csv_text.splitlines()[1:]]
    assert sum(cents) == 1518
    runner.save_reports('json', 'output')
    report = json.loads(next((tmp_path / 'output').glob('kosty_audit_a_*.json')).read_text(encoding='utf-8'))
    commands = report['results']['123456789012']['ec2']
    assert round(sum(c['monthly_savings'] for c in commands.values()) * 100) == 1518
    assert report['total_savings'] == 15.18
    assert runner._generate_summary()['profiles']['a']['savings'] == 15.18


@pytest.mark.parametrize('amount', [0.005, 0.015, 0.085])
def test_half_cent_row_is_the_headline(amount):
    """The cents to share are those of the headline itself, round(sum, 2): 0.005 is
    0.00500000000000000010..., one cent (round(0.005 * 100), half to even, gives none)."""
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', [_cost('i-1', amount)], '1')
    text = reporter.generate_summary_report()
    shown = f'${round(amount, 2):,.2f}'
    assert f'Potential Monthly Savings: {shown}' in text and f'EC2 a: 1 issues ({shown}/mo)' in text
    assert f'Total: 1 issues, {shown}/mo' in text


def test_exact_cent_rows_keep_their_value():
    """Neighbour: rows already in whole cents are left as they were (7.59 is 758.99.. cents)."""
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', [_cost('i-1', 7.59)], '1')
    reporter.add_results('ebs', 'b', [_cost('v-1', 0.01, 'EBS'), _cost('v-2', 1.1, 'EBS')], '1')
    reporter.add_results('rds', 'c', [_cost('db', 0.29, 'RDS')], '2')
    reporter.attribute_savings()
    got = [c['monthly_savings'] for acc in reporter.results.values() for s in acc.values() for c in s.values()]
    assert got == [7.59, 1.11, 0.29]


def test_dedup_owner_kept_and_zero_rows():
    """Neighbour: a resource priced by two checks counts once, in the larger one's row; a
    row owning nothing is 0."""
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', [_cost('i-1', 2.5)], '1')
    reporter.add_results('ec2', 'b', [_cost('i-1', 4.0)], '1')
    reporter.add_results('ec2', 'c', [_cost('i-2', 0)], '1')
    reporter.attribute_savings()
    rows = reporter.results['1']['ec2']
    assert [rows[c]['monthly_savings'] for c in 'abc'] == [0, 4.0, 0]


def test_attributed_cents_property():
    """Random amounts: the cents add up to the headline, each within a cent of its exact value."""
    rng = random.Random(174)
    for _ in range(2000):
        amounts = [rng.choice([rng.random() * 50, round(rng.random() * 50, 2), 0.005 * rng.randint(1, 9),
                               THIRD * rng.randint(1, 3)]) for _ in range(rng.randint(1, 8))]
        total = round(sum(amounts), 2)
        cents = models.attributed_cents(amounts, total)
        assert sum(cents) == round(total * 100)
        assert all(abs(c - a * 100) < 1 + 1e-6 for c, a in zip(cents, amounts)), (amounts, cents)


@pytest.mark.parametrize('amounts, total, expected', [
    ([], 0.0, []),
    ([THIRD * 2, THIRD, THIRD], 15.18, [759, 380, 379]),          # the tie: the earlier first
    ([0.004, 0.004, 0.004], 0.01, [1, 0, 0]),
    ([0.006, 0.006], 0.01, [1, 0]),                              # floors 0 + 0, one cent left
    ([1.0, 2.0], 2.99, [100, 199]),                              # floors above: the smallest gives back
    ([0.0, 1.0], 0.99, [0, 99]),
    ([1.0, 0.0], 0.99, [99, 0]),                                 # nothing taken below 0
    ([0.0, 0.0], 0.02, [1, 1]),                                  # more cents than fractions
    ([0.0], 0.03, [3]),                                          # several rounds
    ([7.59, 0.01], 7.60, [759, 1]),
])
def test_attributed_cents_cases(amounts, total, expected):
    assert models.attributed_cents(amounts, total) == expected


def _js(script):
    from tests.test_regress_lot24_docs_tests import _node
    return _node(script)


@pytest.mark.parametrize('amounts, total', [
    ([], 0.0), ([THIRD * 2, THIRD, THIRD], 15.18), ([0.004, 0.004, 0.004], 0.01), ([0.006, 0.006], 0.01),
    ([1.0, 2.0], 2.99), ([0.0, 1.0], 0.99), ([1.0, 0.0], 0.99), ([0.0, 0.0], 0.02), ([0.0], 0.03), ([7.59, 0.01], 7.60)])
def test_dashboard_attributed_cents_mirrors_the_cli(amounts, total):
    assert _js(f"console.log(JSON.stringify(attributedCents({json.dumps(amounts)}, {total!r})))") == \
        models.attributed_cents(amounts, total)


def test_dashboard_cards_add_up_to_the_header_total():
    """Bug (dashboard): the service cards were each rounded: $7.59 + $3.80 + $3.80 under a
    total of $15.18."""
    items = [_cost('i-1', THIRD, 'A'), _cost('i-2', THIRD, 'A'), _cost('i-3', THIRD, 'B'), _cost('i-4', THIRD, 'C')]
    data = {'results': {'123456789012': items}}
    total, cards, chart = _js(
        f"const d = {json.dumps(data)};"
        "console.log(JSON.stringify([getStats(d, 'cost').totalMonthlySavings,"
        " getGroupedIssues(d, 'cost').map(g => [g.service, g.totalMonthlySavings]),"
        " getSavingsByService(d).values]));")
    assert total == 15.18
    assert sorted(cards) == [['a', 7.59], ['b', 3.8], ['c', 3.79]]
    assert chart == [7.59, 3.8, 3.79]


def test_dashboard_filtered_cards_add_up():
    """The severity filter re-attributes in cents too."""
    items = [dict(_cost(f'i-{i}', THIRD, s), severity='high') for i, s in enumerate('AABC')]
    data = {'results': {'123456789012': items}}
    cards = _js(f"const d = {json.dumps(data)};"
                "console.log(JSON.stringify(filterGroups(getGroupedIssues(d, 'cost'),"
                " {severity: 'high', service: 'all'}).map(g => g.totalMonthlySavings)));")
    assert sorted(cards) == [3.79, 3.8, 7.59]


def test_dashboard_attribution_mirrors_the_cli_on_random_reports(tmp_path):
    """The dashboard's attributedSavings gives every group the cents the CLI gives the same
    rows (same entries, same order), and they add up to the headline of both."""
    rng = random.Random(1740)
    cases = []
    for _ in range(150):
        reporter = CostOptimizationReporter()
        for g in range(rng.randint(1, 6)):
            items = [_cost(f'r-{rng.randint(0, 12)}', rng.choice([THIRD, rng.random() * 40, 0.005 * rng.randint(1, 5),
                                                                  round(rng.random() * 9, 2)]),
                           service='EC2') for _ in range(rng.randint(1, 4))]
            reporter.add_results('ec2', f'g{g}', items, '123456789012')
        reporter.attribute_savings()
        flat = [dict(item, Group=command) for command, data in reporter.results['123456789012']['ec2'].items()
                for item in data['items']]
        expected = {command: data['monthly_savings']
                    for command, data in reporter.results['123456789012']['ec2'].items() if data['monthly_savings']}
        headline = deduplicated_savings(e for item in flat for e in [((item['ResourceId'],), item['monthly_savings'])])
        cases.append((flat, expected, headline))
    (tmp_path / 'cases.json').write_text(json.dumps([c[0] for c in cases]), encoding='utf-8')
    got = _js(f"const cases = JSON.parse(require('fs').readFileSync({json.dumps(str(tmp_path / 'cases.json'))}, 'utf8'));"
              "console.log(JSON.stringify(cases.map(items => attributedSavings(items, i => i.Group))));")
    for (flat, expected, headline), js in zip(cases, got):
        js = {k: v for k, v in js.items() if v}
        assert js == expected, flat
        assert round(sum(js.values()) * 100) == round(headline * 100)


# --------------------------------------------------------------------------
# 3. A symbolic link loop: an OSError on every Python
# --------------------------------------------------------------------------

def _loop_error(self, *args, **kwargs):
    raise RuntimeError(f"Symlink loop from '{self}'")   # Python 3.10-3.12


def test_resolve_loop_is_an_os_error(tmp_path, monkeypatch):
    """Bug: on Python 3.10-3.12 Path.resolve() raises RuntimeError on a link loop, which
    no caller expecting an OSError caught."""
    import errno
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, 'resolve', _loop_error)
    with pytest.raises(OSError) as caught:
        storage.confine_local_path('output')
    assert caught.value.errno == errno.ELOOP and caught.value.filename == str(tmp_path / 'output')
    with pytest.raises(OSError):
        storage._as_opened('o/r.json')
    with pytest.raises(OSError):
        _write_with_hash('{}', 'o/r.json')
    assert storage.report_name_taken('o/r.json.sha256') is False
    assert storage.read_report_file('o/r.json.sha256') is None


def test_validation_of_a_loop_says_it(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr(Path, 'resolve', _loop_error)
    assert asyncio.run(StorageManager().validate_save_location('o/r.json')) is False
    assert 'Too many levels of symbolic links' in capsys.readouterr().err


def _profiles(tmp_path, monkeypatch, *args):
    """`kosty audit --profiles` in tmp_path with run_parallel recorded (the scan)."""
    from click.testing import CliRunner
    from kosty.cli import cli
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from tests.test_regress_lot161_core import _runner
    scanned = []

    def run_parallel(self, *a, **k):
        scanned.append(True)
        self.results = _runner(('a',)).results
        return {}
    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel):
        outcome = CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', *args])
    return outcome, scanned


@posix
def test_profiles_output_link_loop_refused_before_the_scan(tmp_path, monkeypatch):
    """Bug (t/m2.py): `ln -s output output; kosty audit --profiles --output json`: a
    RuntimeError traceback on Python 3.10-3.12 (on 3.13: refused after the whole scan)."""
    os.symlink('output', tmp_path / 'output')
    outcome, scanned = _profiles(tmp_path, monkeypatch, '--output', 'json')
    assert outcome.exit_code == 1, outcome.output
    assert not isinstance(outcome.exception, RuntimeError), outcome.exception
    assert 'Path access validation failed' in outcome.output and 'Aborting scan' in outcome.output
    assert not scanned
    assert os.readlink(tmp_path / 'output') == 'output'


@posix
def test_save_to_link_loop_refused_before_the_scan(tmp_path, monkeypatch):
    os.symlink('o', tmp_path / 'o')
    outcome, scanned = _profiles(tmp_path, monkeypatch, '--output', 'json', '--save-to', 'o')
    assert outcome.exit_code == 1 and not scanned, outcome.output
    assert not isinstance(outcome.exception, RuntimeError)


# --------------------------------------------------------------------------
# 4. --profiles' default ./output checked for writing before the scan
# --------------------------------------------------------------------------

@posix_user
@pytest.mark.parametrize('read_only', ['cwd', 'output'])
def test_profiles_unwritable_default_output_refused_before_the_scan(tmp_path, monkeypatch, read_only):
    """Bug: a read-only current directory (./output absent) or a read-only ./output: the whole
    scan, then "Permission denied", exit 1. `--save-to output` was refused before the scan."""
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    if read_only == 'output':
        (tmp_path / 'output').mkdir()
        os.chmod(tmp_path / 'output', 0o555)
    else:
        os.chmod(tmp_path, 0o555)
    try:
        outcome, scanned = _profiles(tmp_path, monkeypatch, '--output', 'json')
        explicit, scanned_explicit = _profiles(tmp_path, monkeypatch, '--output', 'json', '--save-to', 'output')
    finally:
        os.chmod(tmp_path, 0o755)
        if (tmp_path / 'output').exists():
            os.chmod(tmp_path / 'output', 0o755)
    assert outcome.exit_code == 1 and not scanned, outcome.output
    assert "Permission denied to write to 'output'" in outcome.output
    assert 'Aborting scan' in outcome.output
    assert (outcome.exit_code, outcome.output) == (explicit.exit_code, explicit.output)   # as --save-to output
    assert not scanned_explicit
    if read_only == 'cwd':
        assert not (tmp_path / 'output').exists()
    else:
        assert os.listdir(tmp_path / 'output') == []


def test_profiles_default_output_created_and_written(tmp_path, monkeypatch):
    """Neighbour: ./output absent is created, the reports written, no test file left."""
    outcome, scanned = _profiles(tmp_path, monkeypatch, '--output', 'json')
    assert outcome.exit_code == 0 and scanned, outcome.output
    names = sorted(os.listdir(tmp_path / 'output'))
    assert len(names) == 4 and not [n for n in names if 'kosty_write_test' in n], names


def test_profiles_default_output_outside_still_refused(tmp_path, monkeypatch):
    """Neighbour (lot 169): ./output leading outside, refused before the scan; allowed with
    --allow-outside-cwd."""
    (tmp_path / 'away').mkdir()
    (tmp_path / 'cwd').mkdir()
    os.symlink(tmp_path / 'away', tmp_path / 'cwd' / 'output')
    outcome, scanned = _profiles(tmp_path / 'cwd', monkeypatch, '--output', 'json')
    assert outcome.exit_code == 1 and not scanned, outcome.output
    assert 'Refusing to write outside the current directory' in outcome.output
    outcome, scanned = _profiles(tmp_path / 'cwd', monkeypatch, '--output', 'json', '--allow-outside-cwd')
    assert outcome.exit_code == 0 and scanned, outcome.output


@posix_user
def test_profiles_console_output_writes_nothing_and_checks_nothing(tmp_path, monkeypatch):
    """Neighbour: --output console writes no file: a read-only current directory is no error."""
    (tmp_path / 'kosty.yaml').write_text('profiles:\n  a: {}\n', encoding='utf-8')
    os.chmod(tmp_path, 0o555)
    try:
        outcome, scanned = _profiles(tmp_path, monkeypatch, '--output', 'console')
    finally:
        os.chmod(tmp_path, 0o755)
    assert outcome.exit_code == 0 and scanned, outcome.output
    assert not (tmp_path / 'output').exists()


# --------------------------------------------------------------------------
# 5, 6, 9, 10. Docs
# --------------------------------------------------------------------------

def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding='utf-8') as handle:
        return re.sub(r'\s+', ' ', handle.read())


def _notes_3131():
    text = _read('docs', 'RELEASE_NOTES.md')
    return text.split('## Version 3.13.1 ', 1)[1].split('## Version 3.13.0', 1)[0]


def test_docs_say_a_directory_at_the_report_name_is_written_into():
    """5: an existing directory at the explicit report name is the directory written into
    (as in 3.13.0), not refused."""
    notes = _notes_3131()
    assert 'a FIFO or a directory at a name the run writes' not in notes
    assert 'a FIFO or a directory at the report, its CSV sibling or a `.sha256`' not in notes
    assert 'an existing directory at the report name is the directory the reports go into' in notes


def test_docs_say_a_link_at_the_report_name_is_followed_inside():
    """6: a link at the --save-to name itself, resolving inside the current directory, is
    followed (as in 3.13.0, CONFIGURATION.md); only derived names, a loop or a link leading
    outside are refused before the scan."""
    notes = _notes_3131()
    documentation = _read('docs', 'DOCUMENTATION.md')
    for text in (notes, documentation):
        assert 'a name derived from the report name (its CSV sibling, each `.sha256`)' in text
        assert 'a report name that is a loop or leads outside' in text
    assert 'a link, a hard link or a FIFO at a name the run would write (the report, its CSV' not in documentation


def test_docs_sidecar_notes_match_the_messages():
    """1 and 9: the notes as kosty says them; a refused .sha256 gets no "left there" note."""
    configuration = _read('docs', 'CONFIGURATION.md')
    notes = _notes_3131()
    for text in (configuration, notes):
        assert 'still matches it' in text and 'was not rewritten' in text
    assert 'when something is at that name the message adds that the `.sha256` left there does not match it' \
        not in configuration
    assert 'a refused `.sha256` (a link, a hard link, a FIFO) gets no such note' in configuration


def test_docs_local_paths_only_before_the_scan():
    """10: the derived names of a network-share --save-to are checked when written only."""
    for doc in ('CONFIGURATION.md', 'DOCUMENTATION.md'):
        assert 'a network-share `--save-to` has them checked when written only' in _read('docs', doc), doc


def test_docs_profiles_default_directory_checked_for_writing():
    notes = _notes_3131()
    assert 'checks its directory (`./output`, or the save_to) before the scan' not in _read('docs', 'CONFIGURATION.md')
    assert 'created if absent and a test file written' in _read('docs', 'CONFIGURATION.md')
    assert 'a read-only current directory or `./output`' in notes


# --------------------------------------------------------------------------
# 7. The tests' alarms keep an alarm set around them (the gate's alarm.sh)
# --------------------------------------------------------------------------

@posix
@pytest.mark.parametrize('helper', ['tests.test_regress_lot169_core:_within(5)',
                                    'tests.test_regress_lot101_core:_keeping_outer_alarm()'])
def test_test_alarm_keeps_an_outer_alarm(helper):
    """Bug: _within() (lot 169) and the lot 101 Ctrl-C loop ended with alarm(0) /
    setitimer(0): an alarm set before pytest started (the gate's `perl -e 'alarm 2400; exec
    pytest'`, inherited across exec) was cancelled. It is put back, minus the time spent."""
    module, call = helper.split(':')
    script = textwrap.dedent(f"""
        import os, signal, sys, time
        sys.path.insert(0, {ROOT!r})
        import {module} as m
        signal.signal(signal.SIGALRM, lambda *a: None)
        signal.setitimer(signal.ITIMER_REAL, 100)
        with m.{call}:
            time.sleep(0.2)
        print(signal.getitimer(signal.ITIMER_REAL)[0])
    """)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'PYTHON'))}
    env.update(PYTHONPATH=ROOT, AWS_EC2_METADATA_DISABLED='true', AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE',
               AWS_SECRET_ACCESS_KEY='fake', AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    out = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, timeout=60, env=env, cwd=ROOT)
    assert out.returncode == 0, out.stderr
    left = float(out.stdout.split()[-1])
    assert 90 < left < 99.9, left


def _alarm_script(body):
    """Run *body* in a fresh interpreter (its own alarm, whatever alarm the test run has: the
    gate runs pytest under `perl -e 'alarm 2400; exec ...'`); its last line printed is returned."""
    script = textwrap.dedent(f"""
        import os, signal, sys, time
        sys.path.insert(0, {ROOT!r})
        import tests.test_regress_lot101_core as lot101
        import tests.test_regress_lot169_core as lot169
    """) + textwrap.dedent(body)
    env = {k: v for k, v in os.environ.items() if not k.startswith(('AWS_', 'PYTHON'))}
    env.update(PYTHONPATH=ROOT, AWS_EC2_METADATA_DISABLED='true', AWS_ACCESS_KEY_ID='AKIAFAKEFAKEFAKEFAKE',
               AWS_SECRET_ACCESS_KEY='fake', AWS_CONFIG_FILE=os.devnull, AWS_SHARED_CREDENTIALS_FILE=os.devnull)
    out = subprocess.run([sys.executable, '-c', script], capture_output=True, text=True, timeout=60, env=env, cwd=ROOT)
    assert out.returncode == 0, out.stderr
    return out.stdout.split('\n')[-2]


@posix
def test_test_alarm_without_outer_alarm_leaves_none():
    """Neighbour: no alarm before, none after (run with no alarm of its own: the gate's)."""
    assert _alarm_script("""
        signal.setitimer(signal.ITIMER_REAL, 0)
        with lot169._within(5):
            pass
        first = signal.getitimer(signal.ITIMER_REAL)[0]
        with lot101._keeping_outer_alarm():
            signal.setitimer(signal.ITIMER_REAL, 50)
        print(first, signal.getitimer(signal.ITIMER_REAL)[0])
    """) == '0.0 0.0'


@posix
def test_test_alarm_keeps_the_time_left_in_process():
    """The same in this process: the alarm left after the block is the one before it (none, or
    the gate's 2400 s), less the time spent."""
    import tests.test_regress_lot101_core as lot101
    before = signal.getitimer(signal.ITIMER_REAL)[0]
    with _within(5):
        pass
    with lot101._keeping_outer_alarm():
        signal.setitimer(signal.ITIMER_REAL, 50)
    after = signal.getitimer(signal.ITIMER_REAL)[0]
    assert (after == 0) if before == 0 else (before - 5 < after <= before)


@posix
def test_test_alarm_handler_not_set_from_python_is_not_the_blocks():
    """Nit of the review: a SIGALRM handler not set from Python (getsignal() is None) cannot be
    put back; the outer alarm is re-armed with the default action, never with the block's own
    handler (an AssertionError raised anywhere later)."""
    assert _alarm_script("""
        signal.setitimer(signal.ITIMER_REAL, 100)
        real = signal.getsignal
        signal.getsignal = lambda signum: None if signum == signal.SIGALRM else real(signum)
        with lot101._keeping_outer_alarm():
            signal.signal(signal.SIGALRM, lambda *a: None)
        signal.getsignal = real
        left = signal.getitimer(signal.ITIMER_REAL)[0]
        handler = signal.getsignal(signal.SIGALRM)
        signal.setitimer(signal.ITIMER_REAL, 0)
        print(90 < left <= 100, handler == signal.SIG_DFL)
    """) == 'True True'


# --------------------------------------------------------------------------
# 8. iam _patterns_meet: cases the literal-ends prefilter lets through
# --------------------------------------------------------------------------

def _regex(pattern):
    return re.compile(''.join('.*' if c == '*' else '.' if c == '?' else re.escape(c) for c in pattern) + r'\Z',
                      re.S)


def _brute_meet(a, b, extra=2):
    """Some string matches both: the expansions of *a* (each ? one character of the alphabet,
    each * up to *extra* characters) tried against *b*, and the reverse. Exact for these
    patterns: a common string, if any, exists with each * short."""
    alphabet = sorted({c for c in a + b if c not in '*?'} | {'#'})

    def expansions(p):
        pieces = [[c] if c not in '*?' else alphabet if c == '?' else
                  [''.join(t) for n in range(extra + 1) for t in itertools.product(alphabet, repeat=n)] for c in p]
        return (''.join(t) for t in itertools.product(*pieces))
    rb, ra = _regex(b), _regex(a)
    return any(rb.match(s) for s in expansions(a)) or any(ra.match(s) for s in expansions(b))


@pytest.mark.parametrize('a, b, meet', [
    ('?a?', '?b?', False),
    ('?a?', '?a*', True),
    ('a?x*b', 'a?y*b', False),
    ('a?x*b', 'a*b', True),
    ('a*x?b', 'a*y?b', False),
    ('*a*', '*b*', True),
    ('a?c', 'a?d*c', False),
    ('ab*', 'a?c*', True),
    ('ab?', 'a?c*d', False),
    ('role/dev-?-app*', 'role/dev-?-db*', False),
    ('role/dev-?-app*', 'role/dev-*-app', True),
    ('role/dev-?-app*', 'role/dev-?-ap?', True),
])
def test_patterns_meet_past_the_prefilter(a, b, meet):
    """Audit 45: no IAM test needed the automaton to say "no common string" once the
    head / tail prefilter let a pair through (the mutant "any literal matches" survived)."""
    from kosty.providers.aws.services.iam._permissions import _literal_ends_clash, _patterns_meet
    assert not _literal_ends_clash(a, b)   # decided by the automaton
    assert _brute_meet(a, b) is meet
    assert _patterns_meet(a, b) is meet and _patterns_meet(b, a) is meet


def test_dashboard_round_cents_is_pythons_round():
    """The dashboard total is the CLI's: Python's round(x, 2) (10.045 is 10.04499...: 10.04;
    Math.round(x * 100) / 100 gave 10.05), ties to even (0.125: 0.12)."""
    rng = random.Random(17)
    values = [0.0, 0.005, 0.015, 0.125, 0.375, 2.675, 6.985, 10.045, 0.185, 1.005, 15.18, 7.59, THIRD * 4, 1e6 + 0.125,
              123456.785, 0.0049999, 99.995]
    values += [rng.random() * 100 for _ in range(500)] + [rng.randint(0, 10 ** 6) / 1000 for _ in range(500)]
    values += [rng.randint(0, 10 ** 5) / 8 for _ in range(200)]   # exact ties .125 / .375 / .625 / .875
    values += [1e21, 1.5e22]   # written in exponent form: no decimals to read
    values += [-0.186, -2.675]   # not a saving (none is negative): Math.round's
    got = _js(f"console.log(JSON.stringify({json.dumps(values)}.map(roundCents)))")
    assert got == [round(v, 2) for v in values]


def test_dashboard_total_is_the_clis():
    """A total of $10.045 (10.04499... in binary): $10.04 in the CLI, $10.05 on the dashboard
    (10.045 * 100 is 1004.5)."""
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', [_cost('i-1', 10.045)], '1')
    assert 'Potential Monthly Savings: $10.04' in reporter.generate_summary_report()
    data = {'results': {'1': [_cost('i-1', 10.045)]}}
    assert _js(f"console.log(JSON.stringify(getStats({json.dumps(data)}, 'cost').totalMonthlySavings))") == 10.04


# --------------------------------------------------------------------------
# Review: totals added left to right on every Python, as the dashboard adds them
# --------------------------------------------------------------------------

# Savings whose float sum() (compensated since Python 3.12) and plain left-to-right sum round
# to different cents: the CLI on Python 3.13 said $0.39 for the first, Python 3.10 and the
# dashboard $0.40.
COMPENSATED = [
    [0.001, 0.092, 0.302], [0.301, 5.184, 6.6], [0.179, 0.755, 1.791], [2.757, 5.501, 0.967],
    [7.947, 0.788, 0.658, 8.922], [2.993, 1.72, 8.951, 0.141], [7.395, 2.529, 3.677, 0.184],
    [15.184, 11.388, 34.27, 0.989, 6.254], [8.406, 3.796, 4.587, 5.106], [6.718, 3.796, 4.531, 30.15],
    [34.68, 7.592, 42.253, 2.34], [15.184, 1.552, 0.169], [32.577, 10.276, 7.592, 32.57],
]


def _left(values):
    total = 0
    for value in values:
        total += value
    return total


def test_corpus_is_one_compensated_sum_rounds_otherwise():
    """The corpus is what it claims: on Python 3.12+ sum() gives another cent for each."""
    for values in COMPENSATED:
        if sys.version_info >= (3, 12):
            assert round(sum(values), 2) != round(_left(values), 2), values


@pytest.mark.parametrize('values', COMPENSATED, ids=str)
def test_headline_is_the_left_sum_on_every_python(values):
    """Review: 0.001 + 0.092 + 0.302 was $0.39 on Python 3.13, $0.40 on 3.10 and on the
    dashboard. The headline, the rows, the account total and the --profiles figures are the
    plain left-to-right sum on every Python."""
    from tests.test_regress_lot161_core import _runner
    items = [_cost(f'i-{n}', value) for n, value in enumerate(values)]
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', items[:2], '1')
    reporter.add_results('ec2', 'b', items[2:], '1')
    headline = f'${round(_left(values), 2):,.2f}'
    text = reporter.generate_summary_report()
    assert f'Potential Monthly Savings: {headline}' in text and f'issues, {headline}/mo' in text
    assert deduplicated_savings((n, v) for n, v in enumerate(values)) == round(_left(values), 2)
    total = _js(f"console.log(JSON.stringify(getStats({json.dumps({'results': {'1': items}})}, 'cost')"
                ".totalMonthlySavings))")
    assert total == round(_left(values), 2)
    runner = _runner(('a', 'b'))
    for name, share in (('a', values[:1]), ('b', values[1:])):
        runner.results[name]['total_savings'] = round(_left(share), 2)
    from kosty.core.multi_profile_runner import _cross_profile_totals
    runner.results['a']['reporter'] = runner.results['b']['reporter'] = None
    assert _cross_profile_totals(runner.results)[1] == round(_left([round(_left(values[:1]), 2),
                                                                     round(_left(values[1:]), 2)]), 2)


def _fuzz_reports(seed, count):
    rng = random.Random(seed)

    def value():
        k = rng.random()
        if k < .25:
            return THIRD * rng.randint(1, 4)
        if k < .4:
            return round(rng.random() * 100, 2)
        if k < .55:
            return 0.005 * rng.randint(0, 40)
        if k < .7:
            return round(rng.random() * rng.choice([1, 10, 100]), 3)
        if k < .8:
            return rng.randint(0, 10 ** 5) / 8
        return rng.random() * 1000
    reports = [[('ec2', 'c0', [_cost(f'r{n}', v) for n, v in enumerate(values)])] for values in COMPENSATED]
    for _ in range(count):
        commands = []
        for service in rng.sample(['ec2', 'ebs', 'rds', 's3'], rng.randint(1, 3)):
            for c in range(rng.randint(1, 3)):
                commands.append((service, f'c{c}', [_cost(f'r-{rng.randint(0, 12)}', value(), service.upper())
                                                     for _ in range(rng.randint(1, 5))]))
        reports.append(commands)
    return reports


def test_cli_and_dashboard_agree_on_fuzzed_reports(tmp_path):
    """Fixed seed, the corpus of compensated-sum cases first: the CLI headline and per-command
    rows (each service's rows added) are the dashboard's total and service cards, cent for
    cent, on every Python."""
    cases = []
    for commands in _fuzz_reports(1745, 600):
        reporter = CostOptimizationReporter()
        for service, command, items in commands:
            reporter.add_results(service, command, items, '123456789012')
        text = reporter.generate_summary_report()
        match = re.search(r'Potential Monthly Savings: \$([\d,]+\.\d\d)', text)
        headline = round(float(match.group(1).replace(',', '')) * 100) if match else 0
        services = {}
        for service, data in reporter.results['123456789012'].items():
            services[service] = sum(round(c['monthly_savings'] * 100) for c in data.values())
        assert sum(services.values()) == headline
        flat = [item for _s, _c, items in commands for item in items]
        cases.append(({'results': {'123456789012': flat}}, headline, {k: v for k, v in services.items() if v}))
    (tmp_path / 'cases.json').write_text(json.dumps([c[0] for c in cases]), encoding='utf-8')
    got = _js(f"const cases = JSON.parse(require('fs').readFileSync({json.dumps(str(tmp_path / 'cases.json'))}, 'utf8'));"
              "console.log(JSON.stringify(cases.map(d => [getStats(d, 'cost').totalMonthlySavings,"
              " Object.fromEntries(getGroupedIssues(d, 'cost').filter(g => g.totalMonthlySavings > 0)"
              ".map(g => [g.service, Math.round(g.totalMonthlySavings * 100)]))])));")
    differ = [(n, headline, total) for n, ((_d, headline, _s), (total, _c)) in enumerate(zip(cases, got))
              if round(total * 100) != headline]
    assert not differ
    # the cards are per service (the CLI's rows per command, added): same cents only where a
    # service's rows hold one command each or its cents come out alike; the total is checked
    # above, the cards adding up to it here
    assert all(sum(cards.values()) == round(total * 100) for total, cards in got)


@pytest.mark.parametrize('value', [float('inf'), 1e307, 1.8e306])
def test_infinite_savings_do_not_crash(value):
    """Review: math.floor(inf * 100) raised OverflowError: a traceback, no report; 3.13.0
    printed $inf. An infinite figure falls back to each row rounded alone."""
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', [_cost('i-1', value), _cost('i-2', 1.0)], '1')
    reporter.add_results('ec2', 'b', [_cost('i-3', THIRD)], '1')
    text = reporter.generate_summary_report()
    assert 'Potential Monthly Savings: $' in text
    rows = reporter.results['1']['ec2']
    assert rows['b']['monthly_savings'] == 3.8   # rounded alone
    assert rows['a']['monthly_savings'] == round(value + 1.0, 2)
    cards = _js(f"console.log(JSON.stringify(getGroupedIssues({json.dumps({'results': {'1': [_cost('i-1', 1e307), _cost('i-2', 1e307), _cost('i-3', 2.5, 'S3')]}})}, 'cost').map(g => g.totalMonthlySavings)))")
    assert cards[1] == 2.5


def test_nan_savings_skipped():
    reporter = CostOptimizationReporter()
    reporter.add_results('ec2', 'a', [_cost('i-1', float('nan')), _cost('i-2', 1.25)], '1')
    assert 'Potential Monthly Savings: $1.25' in reporter.generate_summary_report()
    assert reporter.results['1']['ec2']['a']['monthly_savings'] == 1.25


@pytest.mark.parametrize('values', [values for values in COMPENSATED if len(values) == 4], ids=str)
def test_rds001_cluster_share_uses_the_left_fold(values):
    """Review of lot 174: rds-001 split an unrounded sum() into per-instance shares; with four
    different amounts the share could differ between Python 3.10 and 3.12+. It adds left to
    right like every other savings total (audit 46: tested on the check, not on its source).
    A cluster of four idle members of four classes with no cluster price: the instances' sum."""
    from kosty.providers.aws.services.rds import check_idle_instances as mod
    from tests.test_regress_lot112_diff import _cluster, _member
    members = [_member('postgres', DBInstanceIdentifier=f'orders-{i}', DBInstanceClass=f'db.test{i}.large',
                       DBInstanceArn=f'arn:aws:rds:us-east-1:123456789012:db:orders-{i}') for i in range(4)]
    prices = {f'db.test{i}.large': value for i, value in enumerate(values)}
    with patch.object(mod, 'rds_cluster_monthly', return_value=0.0), \
            patch.object(mod, 'rds_monthly', side_effect=lambda klass, *engine, **kw: prices[klass]):
        [finding] = _cluster('check_idle_instances', members)
    monthly = _left(values)
    share = round(monthly / 4, 2)
    assert finding.monthly_savings == round(monthly, 2)
    assert finding.details['priced_instances'] == {
        'orders-0': share, 'orders-1': share, 'orders-2': share, 'orders-3': round(monthly - share * 3, 2)}
    if sys.version_info >= (3, 12):   # sum() would say otherwise (the corpus)
        assert (finding.monthly_savings, share) != (round(sum(values), 2), round(sum(values) / 4, 2))
