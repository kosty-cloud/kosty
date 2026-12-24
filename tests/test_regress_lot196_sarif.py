"""Regression tests for lot 196 (3.14, axe A): `--output sarif` (SARIF 2.1.0).

SARIF is the lingua franca of code-scanning tools (GitHub code scanning, Azure
DevOps): a finding becomes a `result` under a `tool.driver` rule, so a CI pipeline
can upload kosty's findings alongside its source scanners. Additive and explicit,
exactly like junit — never implied by `all`. A clean scan is a valid, empty run.

Offline: findings are built by hand and rendered; no boto3/STS/network.
"""

import json

import pytest

from kosty.core.models import Finding, FindingType, Severity
from kosty.core.reporter import CostOptimizationReporter


def _finding(check_id="aws-ec2-005", service="EC2", resource_id="i-abc",
             issue="SSH open to the world", severity=Severity.HIGH,
             finding_type=FindingType.SECURITY, risk="Anyone can reach port 22",
             arn="", resource_name=""):
    return Finding(
        check_id=check_id, service=service, resource_id=resource_id,
        region="us-east-1", account_id="123456789012", issue=issue,
        severity=severity, finding_type=finding_type, risk=risk, arn=arn,
        resource_name=resource_name,
    )


def _reporter(*findings):
    reporter = CostOptimizationReporter()
    by_cmd = {}
    for f in findings:
        by_cmd.setdefault((f.service, f.check_id), []).append(f.to_dict())
    for (service, check), items in by_cmd.items():
        reporter.add_results(service, check, items, account_id=items[0]['AccountId'])
    return reporter


def _sarif(*findings):
    from kosty.core.output_formats import render_sarif
    return json.loads(render_sarif(_reporter(*findings)))


# ---------------------------------------------------------------------------
# 1. registry contract — additive, never part of `all`
# ---------------------------------------------------------------------------

def test_sarif_is_additive_and_not_part_of_all():
    from kosty.core.output_formats import ALL_FORMATS, CORE_FORMATS
    assert 'sarif' in ALL_FORMATS
    assert 'sarif' not in CORE_FORMATS          # `all` can never imply it


def test_sarif_extension_and_writes_file():
    from kosty.core.output_formats import (
        REPORT_FILE_EXTENSIONS, prints_console, report_extension, writes_file,
    )
    assert REPORT_FILE_EXTENSIONS['sarif'] == '.sarif'
    assert report_extension('sarif') == '.sarif'
    assert writes_file('sarif') is True
    assert prints_console('sarif') is False


# ---------------------------------------------------------------------------
# 2. SARIF document structure (SARIF 2.1.0)
# ---------------------------------------------------------------------------

def test_sarif_top_level_shape():
    from kosty import __version__
    doc = _sarif(_finding())
    assert doc['version'] == '2.1.0'
    assert doc['$schema'].endswith('sarif-2.1.0.json')
    [run] = doc['runs']
    driver = run['tool']['driver']
    assert driver['name'] == 'kosty'
    assert driver['version'] == __version__
    assert driver['informationUri'].startswith('https://')


def test_one_rule_per_check_results_per_finding():
    doc = _sarif(
        _finding(check_id='aws-ec2-005', resource_id='i-1'),
        _finding(check_id='aws-ec2-005', resource_id='i-2'),   # same rule, 2 results
        _finding(check_id='aws-s3-001', service='S3', resource_id='bucket-x',
                 issue='Bucket is public', severity=Severity.CRITICAL),
    )
    run = doc['runs'][0]
    rule_ids = [r['id'] for r in run['tool']['driver']['rules']]
    assert sorted(rule_ids) == ['aws-ec2-005', 'aws-s3-001']        # deduped by check
    assert len(run['results']) == 3                                  # one per finding
    # every result's ruleId exists in the driver's rules
    assert all(res['ruleId'] in rule_ids for res in run['results'])


@pytest.mark.parametrize('severity,level', [
    (Severity.CRITICAL, 'error'), (Severity.HIGH, 'error'),
    (Severity.MEDIUM, 'warning'), (Severity.LOW, 'note'), (Severity.INFO, 'note'),
])
def test_severity_maps_to_sarif_level(severity, level):
    doc = _sarif(_finding(severity=severity))
    assert doc['runs'][0]['results'][0]['level'] == level


def test_rule_carries_github_security_severity():
    """GitHub code scanning ranks alerts by the rule's `security-severity` and the
    `security` tag; a critical finding must outrank a low one."""
    doc = _sarif(_finding(check_id='aws-s3-001', severity=Severity.CRITICAL))
    rule = doc['runs'][0]['tool']['driver']['rules'][0]
    assert 'security' in rule['properties']['tags']
    assert float(rule['properties']['security-severity']) >= 9.0


def test_result_message_and_location():
    doc = _sarif(_finding(issue='SSH open to the world', resource_id='i-abc',
                          arn='arn:aws:ec2:us-east-1:123456789012:instance/i-abc'))
    res = doc['runs'][0]['results'][0]
    assert 'SSH open to the world' in res['message']['text']
    loc = res['locations'][0]
    # logical location carries the resource identity (ARN preferred)
    logical = loc['logicalLocations'][0]
    assert logical['fullyQualifiedName'] == 'arn:aws:ec2:us-east-1:123456789012:instance/i-abc'
    # a physicalLocation makes GitHub render the result (uri + a region line)
    assert loc['physicalLocation']['artifactLocation']['uri']
    assert loc['physicalLocation']['region']['startLine'] == 1
    props = res['properties']
    assert props['service'] == 'EC2' and props['region'] == 'us-east-1'
    assert props['accountId'] == '123456789012'


def test_fingerprints_are_stable_and_distinct():
    """partialFingerprints let GitHub track the same finding across runs: stable for
    the same resource, distinct across resources."""
    a1 = _sarif(_finding(resource_id='i-1'))['runs'][0]['results'][0]['partialFingerprints']
    a2 = _sarif(_finding(resource_id='i-1'))['runs'][0]['results'][0]['partialFingerprints']
    b = _sarif(_finding(resource_id='i-2'))['runs'][0]['results'][0]['partialFingerprints']
    assert a1 and a1 == a2        # same finding, same fingerprint
    assert a1 != b                # different resource, different fingerprint


def test_empty_scan_is_valid_sarif():
    from kosty.core.output_formats import render_sarif
    doc = json.loads(render_sarif(CostOptimizationReporter()))
    run = doc['runs'][0]
    assert run['results'] == [] and run['tool']['driver']['rules'] == []


def test_special_characters_stay_valid_json():
    """Resource ids / issues with quotes and newlines must not break the JSON."""
    doc = _sarif(_finding(resource_id='name"with\nquote', issue='weird <&> "quote"'))
    # json.loads in _sarif already parsed it; just confirm the content round-trips
    res = doc['runs'][0]['results'][0]
    assert 'weird <&> "quote"' in res['message']['text']


# ---------------------------------------------------------------------------
# 3. wiring: reporter + per-service path write a .sarif; `all` never does
# ---------------------------------------------------------------------------

def test_reporter_saves_a_sarif_file(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    written = _reporter(_finding()).save_sarif_report()
    sarifs = list(tmp_path.glob('*.sarif'))
    assert len(sarifs) == 1 and str(sarifs[0]).endswith(written.split('/')[-1])
    json.loads(sarifs[0].read_text(encoding='utf-8'))      # parseable


def test_output_sarif_on_per_service_command(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from kosty.cli.utils import _output_findings
    _output_findings([_finding()], 'ec2', 'sarif')
    sarifs = list(tmp_path.glob('*.sarif'))
    assert len(sarifs) == 1
    doc = json.loads(sarifs[0].read_text(encoding='utf-8'))
    assert doc['version'] == '2.1.0'


def test_output_all_never_writes_sarif(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    from kosty.cli.utils import _output_findings
    _output_findings([_finding()], 'ec2', 'all')
    assert list(tmp_path.glob('*.json'))
    assert list(tmp_path.glob('*.csv'))
    assert not list(tmp_path.glob('*.sarif'))
