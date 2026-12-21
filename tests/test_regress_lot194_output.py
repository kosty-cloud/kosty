"""Lot 194 (3.14, axe A) — output-format core + JUnit renderer.

Offline: Findings are built by hand and rendered; no boto3/STS/network, no
save_to path. Guards the backward-compatibility contract of the output layer
(the core formats console/json/csv/all are unchanged; new formats are additive
and never part of ``all``) and the JUnit renderer's structure/escaping.
"""

import xml.etree.ElementTree as ET

import pytest

from kosty.core.reporter import CostOptimizationReporter
from kosty.core.models import Finding, Severity, FindingType


def _reporter(*findings):
    reporter = CostOptimizationReporter()
    by_cmd = {}
    for f in findings:
        by_cmd.setdefault((f.service, f.check_id), []).append(f.to_dict())
    for (service, check), items in by_cmd.items():
        reporter.add_results(service, check, items, account_id=items[0]['AccountId'])
    return reporter


def _finding(check_id="aws-ec2-005", service="EC2", resource_id="i-abc",
             issue="SSH open to the world", severity=Severity.HIGH,
             finding_type=FindingType.SECURITY, risk="Anyone can reach port 22"):
    return Finding(
        check_id=check_id, service=service, resource_id=resource_id,
        region="us-east-1", account_id="123456789012", issue=issue,
        severity=severity, finding_type=finding_type, risk=risk,
    )


# ---------------------------------------------------------------------------
# Format registry — backward-compatibility contract
# ---------------------------------------------------------------------------

def test_core_formats_are_the_frozen_three_plus_all():
    """The pre-3.14 formats are unchanged and in the same order."""
    from kosty.core.output_formats import CORE_FORMATS
    assert CORE_FORMATS == ('console', 'json', 'csv', 'all')


def test_junit_is_additive_and_not_part_of_all():
    """junit is a new, explicit format; `all` must never imply it."""
    from kosty.core.output_formats import CORE_FORMATS, ALL_FORMATS
    assert 'junit' in ALL_FORMATS
    assert 'junit' not in CORE_FORMATS
    # ALL_FORMATS keeps the core formats first and in order
    assert ALL_FORMATS[:len(CORE_FORMATS)] == CORE_FORMATS


def test_json_and_csv_keep_their_file_extensions():
    """storage derives report extensions from the registry; the core two never move."""
    from kosty.core.output_formats import REPORT_FILE_EXTENSIONS
    assert REPORT_FILE_EXTENSIONS['json'] == '.json'
    assert REPORT_FILE_EXTENSIONS['csv'] == '.csv'
    assert REPORT_FILE_EXTENSIONS['junit'] == '.xml'


# ---------------------------------------------------------------------------
# JUnit renderer
# ---------------------------------------------------------------------------

def test_render_junit_one_testcase_per_finding():
    from kosty.core.output_formats import render_junit
    reporter = _reporter(
        _finding(resource_id="i-1"),
        _finding(resource_id="i-2", check_id="aws-ec2-006", issue="RDP open"),
    )
    root = ET.fromstring(render_junit(reporter))
    assert root.tag == 'testsuites'
    suite = root.find('testsuite')
    assert suite.get('name') == 'kosty'
    assert suite.get('tests') == '2'
    assert suite.get('failures') == '2'
    cases = suite.findall('testcase')
    assert len(cases) == 2
    # every finding becomes a failing testcase carrying its severity and check id
    failure = cases[0].find('failure')
    assert failure is not None
    assert failure.get('type') == 'high'
    assert 'aws-ec2-005' in cases[0].get('name')
    assert cases[0].get('classname') == '123456789012.EC2'


def test_render_junit_escapes_xml_metacharacters():
    """A finding with <, &, " stays well-formed XML (no injection, no crash)."""
    from kosty.core.output_formats import render_junit
    reporter = _reporter(_finding(issue='port <22> open & "unsafe"'))
    xml = render_junit(reporter)
    # parses cleanly, and the raw metacharacters are escaped in the serialized text
    root = ET.fromstring(xml)
    assert '<22>' not in xml
    msg = root.find('testsuite/testcase/failure').get('message')
    assert msg == 'port <22> open & "unsafe"'


def test_render_junit_empty_scan_is_valid_xml():
    """A clean scan renders a valid, empty suite (tests=0), not a crash."""
    from kosty.core.output_formats import render_junit
    root = ET.fromstring(render_junit(CostOptimizationReporter()))
    assert root.find('testsuite').get('tests') == '0'


# ---------------------------------------------------------------------------
# Backward-compatibility guard: the JSON report is untouched by lot 194
# ---------------------------------------------------------------------------

def test_output_junit_writes_an_xml_report(tmp_path, monkeypatch):
    """`--output junit` on a per-service command writes a parseable .xml report."""
    monkeypatch.chdir(tmp_path)
    from kosty.cli.utils import _output_findings
    _output_findings([_finding()], 'ec2', 'junit')
    xmls = list(tmp_path.glob('*.xml'))
    assert len(xmls) == 1
    root = ET.fromstring(xmls[0].read_text())
    assert root.find('testsuite/testcase/failure').get('type') == 'high'


def test_output_all_never_writes_junit(tmp_path, monkeypatch):
    """`all` means console + json + csv only; it must not produce a junit .xml."""
    monkeypatch.chdir(tmp_path)
    from kosty.cli.utils import _output_findings
    _output_findings([_finding()], 'ec2', 'all')
    assert list(tmp_path.glob('*.json'))
    assert list(tmp_path.glob('*.csv'))
    assert not list(tmp_path.glob('*.xml'))


def test_json_report_top_level_keys_unchanged(tmp_path, monkeypatch):
    """The JSON report's shape is exactly what 3.13.1 produced — no junit leakage."""
    import json
    monkeypatch.chdir(tmp_path)
    reporter = _reporter(_finding())
    written = reporter.save_json_report()
    data = json.loads((tmp_path / written).read_text())
    assert set(data) == {
        'scan_timestamp', 'total_issues', 'results', 'summary', 'errors', 'pricing_basis',
    }
