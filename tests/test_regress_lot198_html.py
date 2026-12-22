"""Regression tests for lot 198 (3.14, axe A): `--output html` (self-contained report).

A single `.html` file with inlined CSS — no external fonts, scripts or network — so
it opens anywhere, offline and from a CI artifact store included. Additive and
explicit like junit/sarif: never implied by `all`. Every interpolated value is
HTML-escaped, so a resource name or issue cannot inject markup.

Offline: findings are built by hand and rendered.
"""

from kosty.core.models import Finding, FindingType, Severity
from kosty.core.reporter import CostOptimizationReporter


def _finding(check_id="aws-ec2-005", service="EC2", resource_id="i-abc",
             issue="SSH open to the world", severity=Severity.HIGH,
             finding_type=FindingType.SECURITY, risk="Anyone can reach port 22"):
    return Finding(
        check_id=check_id, service=service, resource_id=resource_id, region="us-east-1",
        account_id="123456789012", issue=issue, severity=severity,
        finding_type=finding_type, risk=risk,
    )


def _reporter(*findings):
    reporter = CostOptimizationReporter()
    by_cmd = {}
    for f in findings:
        by_cmd.setdefault((f.service, f.check_id), []).append(f.to_dict())
    for (service, check), items in by_cmd.items():
        reporter.add_results(service, check, items, account_id=items[0]['AccountId'])
    return reporter


def _html(*findings):
    from kosty.core.output_formats import render_html
    return render_html(_reporter(*findings))


# ---------------------------------------------------------------------------
# 1. registry contract
# ---------------------------------------------------------------------------

def test_html_is_additive_and_not_part_of_all():
    from kosty.core.output_formats import ALL_FORMATS, CORE_FORMATS
    assert 'html' in ALL_FORMATS and 'html' not in CORE_FORMATS


def test_html_extension_and_flags():
    from kosty.core.output_formats import (
        REPORT_FILE_EXTENSIONS, prints_console, report_content_type, report_extension, writes_file,
    )
    assert REPORT_FILE_EXTENSIONS['html'] == '.html'
    assert report_extension('html') == '.html'
    assert report_content_type('html') == 'text/html'
    assert writes_file('html') is True
    assert prints_console('html') is False


# ---------------------------------------------------------------------------
# 2. document structure
# ---------------------------------------------------------------------------

def test_html_is_a_valid_self_contained_document():
    from kosty import __version__
    doc = _html(_finding())
    assert doc.startswith('<!DOCTYPE html>')
    assert '<html lang="en">' in doc and '</html>' in doc
    assert '<style>' in doc and 'href=' not in doc and '<script' not in doc   # no external refs, no JS
    assert f'kosty {__version__}' in doc


def test_one_row_per_finding_with_counts():
    doc = _html(
        _finding(resource_id='i-1'),
        _finding(resource_id='i-2', severity=Severity.CRITICAL, issue='Root keys active'),
    )
    assert doc.count('class="sev"') == 2              # one severity cell per finding row
    assert 'CRITICAL: 1' in doc and 'HIGH: 1' in doc  # per-severity counts
    assert 'Root keys active' in doc and 'SSH open to the world' in doc


def test_rows_ordered_most_severe_first():
    doc = _html(
        _finding(resource_id='i-low', severity=Severity.LOW, issue='low thing'),
        _finding(resource_id='i-crit', severity=Severity.CRITICAL, issue='crit thing'),
    )
    assert doc.index('crit thing') < doc.index('low thing')


def test_values_are_html_escaped():
    doc = _html(_finding(resource_id='<script>alert(1)</script>', issue='a & b "q" <x>'))
    assert '<script>alert(1)</script>' not in doc          # raw markup never emitted
    assert '&lt;script&gt;alert(1)&lt;/script&gt;' in doc
    assert 'a &amp; b' in doc and '&lt;x&gt;' in doc


def test_empty_scan_is_a_valid_page():
    from kosty.core.output_formats import render_html
    doc = render_html(CostOptimizationReporter())
    assert doc.startswith('<!DOCTYPE html>') and 'No findings' in doc
    assert '<tbody>' not in doc                            # no table body without findings


# ---------------------------------------------------------------------------
# 3. wiring: reporter + per-service path write .html; `all` never does
# ---------------------------------------------------------------------------

def test_reporter_saves_an_html_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    written = _reporter(_finding()).save_html_report()
    htmls = list(tmp_path.glob('*.html'))
    assert len(htmls) == 1 and htmls[0].name == written.split('/')[-1]
    assert htmls[0].read_text(encoding='utf-8').startswith('<!DOCTYPE html>')


def test_output_html_on_per_service_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from kosty.cli.utils import _output_findings
    _output_findings([_finding()], 'ec2', 'html')
    htmls = list(tmp_path.glob('*.html'))
    assert len(htmls) == 1
    assert '<!DOCTYPE html>' in htmls[0].read_text(encoding='utf-8')


def test_output_all_never_writes_html(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from kosty.cli.utils import _output_findings
    _output_findings([_finding()], 'ec2', 'all')
    assert list(tmp_path.glob('*.json'))
    assert list(tmp_path.glob('*.csv'))
    assert not list(tmp_path.glob('*.html'))
