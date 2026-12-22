"""Audit report generation for Kosty scan results.

Handles three output formats:
- Console summary (generate_summary_report)
- JSON for the web dashboard (save_json_report)
- CSV for spreadsheet analysis (save_csv_report)

The reporter is intentionally dumb about how findings are produced —
it just aggregates whatever the engine feeds it via add_results().

Report integrity:
    Every report written to a filesystem path is accompanied by a .sha256
    sidecar: the current directory, a local or network-share --save-to path,
    and the `kosty audit --profiles` reports and summary. For example:
        kosty_full_123456789012_20260504_101014.json
        kosty_full_123456789012_20260504_101014.json.sha256

    The sidecar contains a single line in the standard sha256sum(1) format:
        <hex_digest>  <filename>

    Verify with:  sha256sum -c kosty_full_*.json.sha256

    A sidecar stored next to its report detects corruption and accidental
    edits. It does not prove the report was not tampered with: anyone who can
    rewrite the report can rewrite the sidecar. To detect tampering, send the
    digest through a separate channel (e.g. a CI log or a signed message).

    Reports uploaded to S3 with --save-to s3:// get no sidecar; S3 keeps its
    own object checksums (ETag, optional additional checksums).
"""

import asyncio
from .interrupts import run_async
import hashlib
import json
import csv
import os
from datetime import datetime, timezone
from io import StringIO
from typing import Dict, List, Any

from .models import (PRICING_BASIS, PRICING_BASIS_LINE, attributed_cents, deduplicated_savings,
                     savings_entries, total_savings_of)

# Characters that trigger formula evaluation when a cell is opened in a
# spreadsheet. A value starting with one of these is a CSV-injection vector.
# OWASP "CSV Injection" lists the full-width (double-byte) variants too:
# ＝ ＋ － ＠ "may be interpreted as formulas in some locales (e.g., Japanese
# environments)"; a tag value starting with ＝ was written as is.
_CSV_FORMULA_PREFIXES = ('=', '+', '-', '@', '\t', '\r', '\n',  # leading whitespace too (OWASP)
                         '\uff1d', '\uff0b', '\uff0d', '\uff20')  # ＝ ＋ － ＠


def sanitize_csv_field(value: Any) -> str:
    """Neutralize spreadsheet formula injection in a CSV cell.

    AWS-provided strings (resource names, tags) are untrusted. A value whose
    first character is one of = + - @ (or their full-width forms ＝ ＋ － ＠,
    a tab, CR or LF) is prefixed with a single quote so a
    spreadsheet treats it as text instead of evaluating it as a formula.
    Non-string values are returned stringified and untouched.
    """
    text = value if isinstance(value, str) else str(value)
    if text and text[0] in _CSV_FORMULA_PREFIXES:
        return "'" + text
    return text


def _is_cost(item: Dict[str, Any]) -> bool:
    """A cost finding: to_dict()'s 'type', or a legacy dict's 'Type'."""
    return (item.get('type') or item.get('Type') or '').lower() == 'cost'


def _write_with_hash(content: str, filename: str, allow_outside_cwd: bool = False,
                     new_name: bool = False, first: int = 1) -> str:
    """Write content to filename and a SHA-256 sidecar alongside it; return the name written.

    With *new_name* (a default report name), the report is created, never rewritten: a
    name taken by another run's report gives name_2, name_3 ... (storage.open_new_report_file),
    the suffix *first* tried first (the one the run's first file got).

    The sidecar uses the same format as sha256sum(1) so it can be verified
    with a single command:  sha256sum -c <filename>.sha256

    The sidecar records the basename, not the full path, so verification
    works when run from the report directory regardless of where the report
    was written.

    Both files are confined to the current directory unless allow_outside_cwd,
    and neither is written through a symbolic link (storage.open_report_file):
    SaveLocationError otherwise.
    """
    from .interrupts import stop_if_interrupted
    from .storage import open_new_report_file, open_report_file
    stop_if_interrupted()   # nothing written after Ctrl-C / SIGTERM
    # Write the exact bytes that are hashed. Text mode used the locale
    # encoding and translated '\n' to '\r\n' on Windows, so the sidecar
    # never matched the file there (and CSV rows became '\r\r\n').
    data = content.encode('utf-8')
    if new_name:
        filename, report = open_new_report_file(filename, allow_outside_cwd, first=first)
    else:
        report = open_report_file(filename, allow_outside_cwd)
    with report as f:
        f.write(data)
    digest = hashlib.sha256(data).hexdigest()
    # UTF-8 too: a profile name such as 审计 cannot be written in cp1252.
    from .exceptions import SaveLocationError, SidecarNotSaved
    sidecar = f'{filename}.sha256'
    line = f'{digest}  {os.path.basename(filename)}\n'.encode('utf-8')
    try:
        with open_report_file(sidecar, allow_outside_cwd) as f:
            f.write(line)
    except SaveLocationError as exc:
        # the report is on disk: "not saved" would be false. What was refused (a link, a
        # FIFO, a hard link) is named by the message ("Remove it") and left to the user.
        raise SidecarNotSaved(filename, exc) from None
    except OSError as exc:
        # A read-only .sha256, a directory at its name, a full disk: the report was
        # overwritten, and what is left at the .sha256 name is said, never deleted: kosty
        # removes no file (a read-only one is the user's choice; a removal through a directory
        # swapped for a link deleted a file outside).
        raise SidecarNotSaved(filename, exc, _sidecar_left_note(sidecar, line, digest,
                                                                allow_outside_cwd)) from None
    return filename


def _sidecar_left_note(sidecar: str, line: bytes, digest: str, allow_outside_cwd: bool) -> str:
    """What the .sha256 kosty could not rewrite says of the report now: '' when nothing is at
    its name; "still matches it" when it holds the very line kosty writes (a report rewritten
    byte for byte: `sha256sum -c` still passes); "does not match it" when the report's digest
    is not in it (an old digest, emptied by a failed write); else (a link, a directory, a file
    kosty cannot read or that names the digest otherwise) only that it was not rewritten.
    "does not match" was said whatever the content (lot 174)."""
    from .storage import report_name_taken, read_report_file
    if not report_name_taken(sidecar):
        return ''
    # read as the report is written: confined, no link followed, a FIFO not blocking, bounded
    left = read_report_file(sidecar, allow_outside_cwd)
    if left == line:
        return f'; the {sidecar} left there still matches it'
    if left is not None and digest.encode('ascii') not in left.lower():
        return f'; the {sidecar} left there does not match it'
    return f'; the {sidecar} there was not rewritten'


class CostOptimizationReporter:
    """Collects scan findings and renders them into human-readable reports.

    Findings flow in via add_results() after the engine completes each
    service scan. The reporter groups them by account → service → command
    and computes per-group savings totals for the summary view.
    """

    def __init__(self):
        self.results: Dict[str, Any] = {}
        # UTC, like --profiles reports: file names of one run share one clock
        self.scan_timestamp = datetime.now(timezone.utc)
        self.organization = False
        self.org_admin_account_id = None
        # Accounts actually scanned (None: unknown, the accounts with findings
        # are counted) and the scan's errors, written to the JSON report.
        self.accounts_scanned = None
        self.scan_errors: List[str] = []
        # suffix the run's first default-named report got (_2 ...): its sibling tries it first
        self._report_suffix = 1

    def _report_scope(self) -> str:
        """Account named in report file names: the account scanned, even when clean."""
        if self.accounts_scanned:
            return self.accounts_scanned[0] if len(self.accounts_scanned) == 1 else "org"
        return list(self.results.keys())[0] if self.results else "unknown"

    def set_scan_context(self, organization: bool = False, org_admin_account_id: str = None):
        """Store org context so filenames reflect the scan scope."""
        self.organization = organization
        self.org_admin_account_id = org_admin_account_id

    def add_results(self, service: str, command: str, data: List[Dict[str, Any]], account_id: str = "current"):
        """Ingest findings for one service/command pair.

        monthly_savings is read directly from each finding — plugins set it
        on the Finding object, and it survives serialization via to_dict().
        """
        if account_id not in self.results:
            self.results[account_id] = {}
        if service not in self.results[account_id]:
            self.results[account_id][service] = {}

        self.results[account_id][service][command] = {
            'count': len(data),
            'items': data,
            # Within this command; attribute_savings() settles the figures
            # across services before any report is written.
            'monthly_savings': total_savings_of(item for item in data if isinstance(item, dict)),
        }

    def attribute_savings(self) -> None:
        """Set each service/command's monthly_savings so they add up to the total.

        One physical resource priced by several checks (ec2-002 and ec2-003 on
        one instance; ec2-001 pricing a stopped instance's volume and ebs-002
        the same volume) counts once, in the row of its largest saving. The
        per-account totals, the top-savings list and the CSV rows then agree
        with the deduplicated headline (models.total_savings_of).
        """
        best = {}
        for account_id, account_data in self.results.items():
            for service, service_data in account_data.items():
                for command, command_data in service_data.items():
                    for item in command_data.get('items', []):
                        if not isinstance(item, dict):
                            continue
                        for key, value in savings_entries(item):
                            value = value or 0
                            if value > 0 and value > best.get(key, (0, None))[0]:
                                best[key] = (value, (account_id, service, command))
        owned = {}
        for value, owner in best.values():
            owned[owner] = owned.get(owner, 0) + value
        # In whole cents adding up to the headline (its very sum: deduplicated_savings over
        # the same values in the same order); each rounded on its own, the rows and the
        # account totals could be a cent off the headline.
        headline = deduplicated_savings((key, value) for key, (value, _owner) in best.items())
        cents = attributed_cents(list(owned.values()), headline)
        if cents is not None:
            figures = {owner: share / 100 for owner, share in zip(owned, cents)}
        else:   # an infinite figure (a corrupt price) or beyond exact cents (~$45 trillion):
            # each row rounded alone, as 3.13.0 did
            figures = {owner: round(value, 2) for owner, value in owned.items()}
        for account_id, account_data in self.results.items():
            for service, service_data in account_data.items():
                for command, command_data in service_data.items():
                    command_data['monthly_savings'] = figures.get((account_id, service, command), 0)

    def generate_summary_report(self) -> str:
        """Build the console summary printed at the end of every scan.

        Shows totals, per-account breakdown, top cost savings, and the
        worst critical/high security findings — deduplicated by issue text
        so you don't see the same finding listed 50 times for 50 resources.
        """
        self.attribute_savings()
        report = []
        report.append("\n" + "=" * 80)
        report.append("KOSTY - AWS AUDIT REPORT")
        report.append("=" * 80)
        report.append(f"Scan Date: {self.scan_timestamp.strftime('%Y-%m-%d %H:%M:%S')} UTC")

        total_issues = sum(
            sum(cmd['count'] for cmd in svc.values())
            for acc in self.results.values()
            for svc in acc.values()
        )
        # Across services too: ec2-001 prices a stopped instance's volumes,
        # ebs-002 the same gp2 volume; each volume is counted once.
        total_savings = total_savings_of(
            item
            for acc in self.results.values()
            for svc in acc.values()
            for cmd in svc.values()
            for item in cmd.get('items', [])
        )

        total_cost = 0
        total_security = 0
        for acc in self.results.values():
            for svc in acc.values():
                for cmd_data in svc.values():
                    for item in cmd_data.get('items', []):
                        if _is_cost(item):
                            total_cost += 1
                        else:
                            total_security += 1

        report.append(f"Total Issues: {total_issues} (🔐 {total_security} security, 💰 {total_cost} cost)")
        if total_savings > 0:
            report.append(f"Potential Monthly Savings: ${total_savings:,.2f}")
            report.append(f"Potential Annual Savings: ${total_savings * 12:,.2f}")
            report.append(PRICING_BASIS_LINE)   # us-east-1 prices, whatever the region
        report.append("")

        for account_id, account_data in self.results.items():
            report.append(f"Account: {account_id}")
            report.append("-" * 50)

            account_issues = 0
            account_savings = 0

            for service, service_data in account_data.items():
                for command, command_data in service_data.items():
                    count = command_data['count']
                    savings = command_data.get('monthly_savings', 0)
                    if count > 0:
                        if savings > 0:
                            report.append(f"  {service.upper()} {command}: {count} issues (${savings:,.2f}/mo)")
                        else:
                            report.append(f"  {service.upper()} {command}: {count} issues")
                        account_issues += count
                        account_savings += savings

            if account_savings > 0:
                report.append(f"  Total: {account_issues} issues, ${account_savings:,.2f}/mo")
            else:
                report.append(f"  Total: {account_issues} issues")
            report.append("")

        if total_savings > 0:
            report.append("💰 TOP COST SAVINGS")
            report.append("-" * 40)

            cost_items = []
            # an organization scan: "EC2 audit" of each account, named
            several = len(self.results) > 1
            for account_id, account_data in self.results.items():
                for service, service_data in account_data.items():
                    for command, command_data in service_data.items():
                        savings = command_data.get('monthly_savings', 0)
                        if savings > 0:
                            cost_items.append({
                                'account': f"{account_id} " if several else '',
                                'service': service,
                                'command': command,
                                # a savings ranking: the line's cost findings, not
                                # the security findings grouped with them under
                                # 'audit' (25 issues for 1 priced instance)
                                'count': sum(1 for item in command_data.get('items', []) if _is_cost(item)),
                                'savings': savings,
                            })

            cost_items.sort(key=lambda x: x['savings'], reverse=True)
            for i, item in enumerate(cost_items[:10], 1):
                report.append(f"  {i}. {item['account']}{item['service'].upper()} {item['command']}:"
                              f" ${item['savings']:,.2f}/mo ({item['count']} issues)")
            report.append("")

        # Deduplicate security findings by (service, issue text) so a finding
        # affecting 50 resources shows as one line with a count, not 50 lines.
        security_by_issue = {}
        for account_data in self.results.values():
            for service, service_data in account_data.items():
                for command_data in service_data.values():
                    for item in command_data.get('items', []):
                        item_type = (item.get('type') or item.get('Type') or '').lower()
                        severity = (item.get('severity') or item.get('Severity') or '').lower()
                        if item_type != 'cost' and severity in ('critical', 'high'):
                            issue_text = item.get('Issue', '')
                            key = f"{service.upper()}:{issue_text}"
                            if key not in security_by_issue:
                                security_by_issue[key] = {
                                    'service': service.upper(),
                                    'issue': issue_text,
                                    'severity': severity,
                                    'count': 0,
                                    'resource': item.get('ResourceId') or item.get('ResourceName', ''),
                                }
                            security_by_issue[key]['count'] += 1

        if security_by_issue:
            report.append("🔐 TOP SECURITY FINDINGS")
            report.append("-" * 40)
            sorted_findings = sorted(
                security_by_issue.values(),
                key=lambda x: (0 if x['severity'] == 'critical' else 1, -x['count'])
            )
            for f in sorted_findings[:10]:
                icon = '🔴' if f['severity'] == 'critical' else '🟠'
                if f['count'] > 1:
                    report.append(f"  {icon} {f['service']}: {f['issue']} ({f['count']} resources)")
                else:
                    report.append(f"  {icon} {f['service']}: {f['issue']} — {f['resource']}")
            remaining = len(sorted_findings) - min(10, len(sorted_findings))
            if remaining > 0:
                report.append(f"  ... and {remaining} more critical/high finding types")
            report.append("")

        report.append("=" * 80)
        return "\n".join(report)

    def save_json_report(self, filename: str = None, organization: bool = False,
                         org_admin_account_id: str = None, save_to: str = None,
                         allow_outside_cwd: bool = False, session=None) -> str:
        """Write findings to a JSON file consumable by the web dashboard.

        The dashboard expects a flat list of finding dicts per account, so we
        flatten the account → service → command nesting here. Service and
        AccountId are injected if a plugin forgot to set them (shouldn't happen
        in practice, but defensive is better than a broken dashboard).
        """
        default_name = not filename
        if not filename:
            timestamp = self.scan_timestamp.strftime('%Y%m%d_%H%M%S')
            if organization:
                scope = f"org_{org_admin_account_id}" if org_admin_account_id else "org"
            else:
                scope = self._report_scope()
            filename = f"kosty_full_{scope}_{timestamp}.json"

        standardized_results = {}
        for account_id, account_data in self.results.items():
            standardized_results[account_id] = []
            for service, service_data in account_data.items():
                for command_data in service_data.values():
                    for item in command_data['items']:
                        if isinstance(item, dict):
                            # Copy to avoid mutating the in-memory results
                            item_copy = dict(item)
                            item_copy.setdefault('Service', service.upper())
                            item_copy.setdefault('AccountId', account_id)
                            standardized_results[account_id].append(item_copy)

        total = sum(
            sum(cmd['count'] for cmd in svc.values())
            for acc in self.results.values()
            for svc in acc.values()
        )
        report_data = {
            'scan_timestamp': self.scan_timestamp.isoformat(),
            'total_issues': total,
            'results': standardized_results,
            'summary': {
                # accounts scanned, not only those with findings
                'total_accounts': (len(self.accounts_scanned) if self.accounts_scanned is not None
                                   else len(self.results)),
                'accounts_with_findings': len(self.results),
                'total_issues': total,
            },
            # checks or accounts that could not complete: an empty account is
            # not necessarily a clean one
            'errors': list(self.scan_errors),
            # what the monthly_savings figures are (models.PRICING_BASIS)
            'pricing_basis': PRICING_BASIS,
        }

        content = json.dumps(report_data, indent=2, default=str)

        return self._save_default(content, filename, save_to, 'json', allow_outside_cwd, session, default_name)

    def save_junit_report(self, filename: str = None, organization: bool = False,
                          org_admin_account_id: str = None, save_to: str = None,
                          allow_outside_cwd: bool = False, session=None) -> str:
        """Write findings as a JUnit XML report (one failing testcase per finding).

        For CI pipelines that read JUnit: a finding becomes a failing testcase so
        the run surfaces each one. A clean scan is a valid, empty suite, not a crash.
        """
        from .output_formats import render_junit
        default_name = not filename
        if not filename:
            timestamp = self.scan_timestamp.strftime('%Y%m%d_%H%M%S')
            if organization:
                scope = f"org_{org_admin_account_id}" if org_admin_account_id else "org"
            else:
                scope = self._report_scope()
            filename = f"kosty_full_{scope}_{timestamp}.xml"

        content = render_junit(self)
        return self._save_default(content, filename, save_to, 'junit', allow_outside_cwd, session, default_name)

    def save_sarif_report(self, filename: str = None, organization: bool = False,
                          org_admin_account_id: str = None, save_to: str = None,
                          allow_outside_cwd: bool = False, session=None) -> str:
        """Write findings as a SARIF 2.1.0 report (one result per finding).

        For code-scanning pipelines (GitHub code scanning, Azure DevOps): each check
        becomes a rule and each finding a result. A clean scan is a valid, empty run.
        """
        from .output_formats import render_sarif
        default_name = not filename
        if not filename:
            timestamp = self.scan_timestamp.strftime('%Y%m%d_%H%M%S')
            if organization:
                scope = f"org_{org_admin_account_id}" if org_admin_account_id else "org"
            else:
                scope = self._report_scope()
            filename = f"kosty_full_{scope}_{timestamp}.sarif"

        content = render_sarif(self)
        return self._save_default(content, filename, save_to, 'sarif', allow_outside_cwd, session, default_name)

    def save_html_report(self, filename: str = None, organization: bool = False,
                         org_admin_account_id: str = None, save_to: str = None,
                         allow_outside_cwd: bool = False, session=None) -> str:
        """Write findings as a self-contained HTML report (one row per finding).

        The document inlines its own CSS — no external fonts, scripts or network —
        so it opens anywhere, offline included. A clean scan is a valid page.
        """
        from .output_formats import render_html
        default_name = not filename
        if not filename:
            timestamp = self.scan_timestamp.strftime('%Y%m%d_%H%M%S')
            if organization:
                scope = f"org_{org_admin_account_id}" if org_admin_account_id else "org"
            else:
                scope = self._report_scope()
            filename = f"kosty_full_{scope}_{timestamp}.html"

        content = render_html(self)
        return self._save_default(content, filename, save_to, 'html', allow_outside_cwd, session, default_name)

    def _save_default(self, content, filename, save_to, file_format, allow_outside_cwd, session, default_name):
        """Write one report of the run; the name a default one got (name_2 ...) gives the
        suffix its siblings try first, so the JSON and CSV of one run share one name."""
        from .storage import StorageManager, report_suffix
        first = getattr(self, '_report_suffix', 1)
        if save_to:
            written = run_async(StorageManager(session=session).save_file(
                content, filename, save_to, file_format, allow_outside_cwd=allow_outside_cwd, first=first))
        else:
            written = _write_with_hash(content, filename, new_name=default_name, first=first)
        if default_name and first == 1:
            self._report_suffix = report_suffix(filename, written)
        return written

    def save_csv_report(self, filename: str = None, organization: bool = False,
                        org_admin_account_id: str = None, save_to: str = None,
                        allow_outside_cwd: bool = False, session=None) -> str:
        """Write a summary CSV — one row per service/command, not per finding.

        Intentionally coarse-grained: the CSV is meant for a quick spreadsheet
        overview, not a full finding dump. Use the JSON report for that.
        """
        default_name = not filename
        if not filename:
            timestamp = self.scan_timestamp.strftime('%Y%m%d_%H%M%S')
            if organization:
                scope = f"org_{org_admin_account_id}" if org_admin_account_id else "org"
            else:
                scope = self._report_scope()
            filename = f"kosty_full_{scope}_{timestamp}.csv"

        self.attribute_savings()
        output = StringIO()
        writer = csv.writer(output)
        writer.writerow(['Account', 'Service', 'Command', 'Resource Count',
                         'Monthly Cost (USD)', 'Annual Cost (USD)', 'Details'])

        for account_id, account_data in self.results.items():
            for service, service_data in account_data.items():
                for command, command_data in service_data.items():
                    if command_data['count'] == 0:
                        continue
                    # First 5 resource IDs as a quick reference in the spreadsheet
                    details = '; '.join(
                        item.get('ResourceId') or item.get('resource_id', 'unknown')
                        for item in command_data['items'][:5]
                    )
                    monthly = command_data.get('monthly_savings', 0)
                    annual = monthly * 12 if monthly > 0 else 0
                    writer.writerow([
                        sanitize_csv_field(account_id),
                        sanitize_csv_field(service),
                        sanitize_csv_field(command),
                        command_data['count'],
                        f"${monthly:,.2f}" if monthly > 0 else "N/A",
                        f"${annual:,.2f}" if annual > 0 else "N/A",
                        sanitize_csv_field(details),
                    ])

        csv_content = output.getvalue()
        output.close()

        return self._save_default(csv_content, filename, save_to, 'csv', allow_outside_cwd, session, default_name)
