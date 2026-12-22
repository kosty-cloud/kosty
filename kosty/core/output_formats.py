"""Output-format registry and renderers for machine-readable reports (3.14, axe A).

One place names the output formats kosty accepts and how each is written, so the
CLI option, the config validation and the storage layer never drift apart as new
formats are added.

Backward-compatibility contract (frozen):
- ``CORE_FORMATS`` are the pre-3.14 formats, unchanged and in the same order.
  ``console`` prints the summary; ``json`` / ``csv`` write their reports; ``all``
  means exactly console + json + csv.
- New formats (``junit`` today; ``sarif`` / ``html`` next) are **additive and
  explicit**: they are requested by name and are never implied by ``all``.
- ``json`` and ``csv`` keep their file extensions and content types; the storage
  layer derives both from this module, so adding a format cannot move them.
"""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any, Dict, Iterator, Tuple


# The pre-3.14 formats. Order matters: it is the order shown in `--output`'s help.
CORE_FORMATS: Tuple[str, ...] = ('console', 'json', 'csv', 'all')

# Additive formats introduced from 3.14 on. Explicit only — not part of `all`.
EXTRA_FORMATS: Tuple[str, ...] = ('junit',)

# Every value `--output` accepts (core first, then the additive ones).
ALL_FORMATS: Tuple[str, ...] = CORE_FORMATS + EXTRA_FORMATS

# Formats that write a file (everything but console/all). The storage layer reads
# the extension and S3 content type from here so the core two never move.
REPORT_FILE_EXTENSIONS: Dict[str, str] = {
    'json': '.json',
    'csv': '.csv',
    'junit': '.xml',
}
CONTENT_TYPES: Dict[str, str] = {
    'json': 'application/json',
    'csv': 'text/csv',
    'junit': 'application/xml',
}


def iter_findings(reporter) -> Iterator[Dict[str, Any]]:
    """Yield every finding dict of a reporter's results (account → service → command)."""
    for account_data in reporter.results.values():
        for service_data in account_data.values():
            for command_data in service_data.values():
                for item in command_data.get('items', []):
                    if isinstance(item, dict):
                        yield item


def findings_to_junit(findings, timestamp) -> str:
    """Render findings as a JUnit XML document (one failing testcase per finding).

    *findings* is any iterable of finding dicts (``Finding.to_dict()`` shape), so
    the full-audit reporter, the per-service path and the AI path can all share it.
    JUnit is the lingua franca of CI test reporters: a finding maps to a failing
    testcase so a pipeline surfaces each one. A clean scan is a valid, empty suite
    (``tests="0"``), never an error. Everything is built through ElementTree, so
    resource ids and messages are XML-escaped (no injection, no malformed output).
    """
    items = [f for f in findings if isinstance(f, dict)]
    root = ET.Element('testsuites')
    suite = ET.SubElement(root, 'testsuite', {
        'name': 'kosty',
        'tests': str(len(items)),
        'failures': str(len(items)),
        'errors': '0',
        'timestamp': timestamp.isoformat(),
    })
    for item in items:
        account_id = str(item.get('AccountId') or item.get('account_id') or 'unknown')
        service = str(item.get('Service') or item.get('service') or '')
        check = str(item.get('check') or '')
        resource = str(item.get('ResourceId') or item.get('resource_id') or 'unknown')
        severity = str(item.get('severity') or 'info')
        issue = str(item.get('Issue') or '')
        region = str(item.get('Region') or item.get('region') or '')
        risk = str(item.get('Risk') or '')
        case = ET.SubElement(suite, 'testcase', {
            'classname': f'{account_id}.{service}',
            'name': f'{check} {resource}'.strip(),
        })
        failure = ET.SubElement(case, 'failure', {'message': issue, 'type': severity})
        failure.text = '\n'.join(line for line in (
            f'check: {check}',
            f'severity: {severity}',
            f'region: {region}',
            f'resource: {resource}',
            f'issue: {issue}',
            f'risk: {risk}' if risk else '',
        ) if line)
    ET.indent(root)  # Python 3.9+; kosty requires 3.10+
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding='unicode')


def render_junit(reporter) -> str:
    """JUnit XML for a full-audit reporter (thin wrapper over findings_to_junit)."""
    return findings_to_junit(iter_findings(reporter), reporter.scan_timestamp)


def count_findings_at_or_above(findings, threshold) -> int:
    """Count findings whose severity is at or above *threshold* (e.g. ``'high'``).

    Severity order is CRITICAL > HIGH > MEDIUM > LOW > INFO
    (``models.SEVERITY_ORDER``), so ``threshold='high'`` counts critical and high
    findings. *findings* is any iterable of finding dicts. The comparison is
    case-insensitive; a finding with a missing or unknown severity never counts,
    and an unknown *threshold* counts nothing. Used by ``--fail-on`` to turn a
    clean-but-flagged scan into a non-zero exit without touching error codes.
    """
    from .models import SEVERITY_ORDER
    try:
        cutoff = SEVERITY_ORDER.index(str(threshold).lower())
    except ValueError:
        return 0
    count = 0
    for item in findings:
        if not isinstance(item, dict):
            continue
        severity = str(item.get('severity') or '').lower()
        if severity in SEVERITY_ORDER and SEVERITY_ORDER.index(severity) <= cutoff:
            count += 1
    return count


def report_extension(file_format: str) -> str:
    """The file extension for a report format ('.xml' for junit), '.'+name if unknown."""
    return REPORT_FILE_EXTENSIONS.get(file_format, f'.{file_format}')


def report_content_type(file_format: str) -> str:
    """The S3 content type for a report format; defaults to text/csv for unknown names."""
    return CONTENT_TYPES.get(file_format, 'text/csv')


def writes_file(output) -> bool:
    """True when an --output value writes at least one report file (not plain console).

    ``all`` writes files (json+csv); a single file format (json, csv, junit, …)
    writes itself; ``console`` writes none.
    """
    return output == 'all' or output in REPORT_FILE_EXTENSIONS


def prints_console(output) -> bool:
    """True when an --output value prints the console summary (``console`` or ``all``)."""
    return output in ('console', 'all')
