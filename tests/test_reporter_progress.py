"""Tests for the console summary, the CSV summary report and the progress bars.

These were the least covered modules (reporter.py 46 %, scan_progress.py 57 %).
"""

import csv
import io
import sys

import pytest

from kosty.core.models import Finding, FindingType, Severity
from kosty.core.reporter import CostOptimizationReporter


def _f(resource, issue="Idle", savings=0.0, ftype=FindingType.COST, severity=Severity.LOW, service="EC2"):
    return Finding(check_id="c", service=service, resource_id=resource, region="us-east-1",
                   account_id="111111111111", issue=issue, severity=severity, finding_type=ftype,
                   monthly_savings=savings).to_dict()


def _reporter():
    r = CostOptimizationReporter()
    r.add_results("ec2", "audit", [_f("i-1", savings=100.0), _f("i-2", savings=50.0)], "111111111111")
    r.add_results("s3", "audit", [_f(f"b{n}", "Public read access via ACL", ftype=FindingType.SECURITY,
                                     severity=Severity.CRITICAL, service="S3") for n in range(3)], "111111111111")
    r.add_results("iam", "audit", [_f("bob", "Admin access without MFA", ftype=FindingType.SECURITY,
                                      severity=Severity.HIGH, service="IAM")], "222222222222")
    return r


def test_summary_totals_and_sections():
    text = _reporter().generate_summary_report()
    assert "Total Issues: 6 (🔐 4 security, 💰 2 cost)" in text
    assert "Potential Monthly Savings: $150.00" in text
    assert "Potential Annual Savings: $1,800.00" in text
    assert "Account: 111111111111" in text and "Account: 222222222222" in text
    # two accounts: the line names the account (lot 143)
    assert "1. 111111111111 EC2 audit: $150.00/mo (2 cost issues)" in text


def test_security_findings_are_grouped_and_critical_first():
    lines = _reporter().generate_summary_report().splitlines()
    top = lines[lines.index("🔐 TOP SECURITY FINDINGS") + 2:]
    assert top[0] == "  🔴 S3: Public read access via ACL (3 resources)"
    assert top[1] == "  🟠 IAM: Admin access without MFA — bob"


def test_more_than_ten_security_issue_types_are_summarised():
    r = CostOptimizationReporter()
    r.add_results("sg", "audit", [_f(f"sg-{n}", f"Issue {n}", ftype=FindingType.SECURITY, severity=Severity.HIGH)
                                  for n in range(13)], "111111111111")
    assert "... and 3 more critical/high finding types" in r.generate_summary_report()


def test_no_savings_section_without_savings():
    r = CostOptimizationReporter()
    r.add_results("sg", "audit", [_f("sg-1", ftype=FindingType.SECURITY)], "111111111111")
    text = r.generate_summary_report()
    assert "Potential Monthly Savings" not in text and "TOP COST SAVINGS" not in text


def test_csv_summary_report(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = _reporter()
    r.add_results("rds", "audit", [], "111111111111")  # empty groups are skipped
    path = r.save_csv_report(filename="summary.csv")
    rows = list(csv.reader(io.StringIO((tmp_path / path).read_text(encoding="utf-8"))))
    assert rows[0][0] == "Account"
    by_service = {row[1]: row for row in rows[1:]}
    assert set(by_service) == {"ec2", "s3", "iam"}
    assert by_service["ec2"][4:6] == ["$150.00", "$1,800.00"]
    assert by_service["s3"][4] == "N/A"
    assert (tmp_path / "summary.csv.sha256").exists()


def test_csv_summary_neutralises_formula_injection(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = CostOptimizationReporter()
    r.add_results("s3", "audit", [_f("=HYPERLINK(evil)")], "111111111111")
    content = (tmp_path / r.save_csv_report(filename="x.csv")).read_text(encoding="utf-8")
    assert "'=HYPERLINK(evil)" in content


def test_default_csv_filename_reflects_scope(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    r = _reporter()
    assert r.save_csv_report(organization=True, org_admin_account_id="999").startswith("kosty_full_org_999_")
    assert r.save_csv_report().startswith("kosty_full_111111111111_")


# --------------------------------------------------------------------------
# progress bars
# --------------------------------------------------------------------------

class _TTY(io.StringIO):
    def isatty(self):
        return True


@pytest.fixture
def tty(monkeypatch):
    # pytest's capture replaces sys.stderr between fixture setup and the test,
    # so the module's own reference to sys is patched instead.
    from types import SimpleNamespace
    from kosty.core import scan_progress
    stream = _TTY()
    monkeypatch.setattr(scan_progress, "sys", SimpleNamespace(stderr=stream))
    return stream


def test_bar_rendering():
    from kosty.core.scan_progress import BAR_WIDTH, _bar
    assert _bar(0, 0) == "-" * BAR_WIDTH
    assert _bar(5, 10) == "#" * (BAR_WIDTH // 2) + "-" * (BAR_WIDTH - BAR_WIDTH // 2)
    assert _bar(10, 10) == "#" * BAR_WIDTH


def test_single_account_progress_on_tty(tty):
    from kosty.core.scan_progress import SingleAccountProgress
    progress = SingleAccountProgress(3)
    for service in ("EC2", "S3", "IAM"):
        progress.update(service)
    progress.finish()
    out = tty.getvalue()
    assert "3/3" in out and "IAM" in out and out.endswith("\n")


def test_progress_is_silent_when_piped_or_debugging(monkeypatch, tty):
    from kosty.core.scan_progress import MultiAccountProgress, SingleAccountProgress
    progress = SingleAccountProgress(3, debug=True)
    progress.update("EC2")
    progress.finish()
    assert tty.getvalue() == ""
    from types import SimpleNamespace
    from kosty.core import scan_progress
    piped = io.StringIO()
    monkeypatch.setattr(scan_progress, "sys", SimpleNamespace(stderr=piped))
    multi = MultiAccountProgress(["1"], 2)
    multi.update("1")
    multi.finish()
    assert piped.getvalue() == ""


def test_multi_account_progress_on_tty(tty):
    from kosty.core.scan_progress import MultiAccountProgress
    progress = MultiAccountProgress(["111111111111", "222222222222"], 4)
    progress.update("111111111111")
    progress.update("111111111111")
    progress.update("222222222222")
    progress.finish()
    out = tty.getvalue()
    assert "111111111111" in out and " 50%" in out and " 25%" in out
