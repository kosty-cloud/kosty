"""Regression tests for lot 201 (3.14, axis B): `kosty audit --framework cis|fsbp`.

The flag prints a compliance coverage summary after the scan for the chosen
framework (CIS AWS Foundations Benchmark v3.0.0 or AWS FSBP). It groups the
scan's findings by the control ids they already carry (attached by the engine
from the generated mapping, lot 200) and reports them against the controls
kosty maps — an honest denominator, stated in the heading. Opt-in: without the
flag, output is unchanged.

Offline: the scan is replaced by a prebuilt reporter whose findings carry
compliance_ids, exactly as a real mapped-check finding does.
"""

from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from kosty.core import compliance
from kosty.core.models import Finding, FindingType, Severity
from kosty.core.reporter import CostOptimizationReporter

ACCOUNT = "123456789012"


def _finding(check_id, severity, compliance_ids):
    return Finding(
        check_id=check_id, service="svc", resource_id=f"r-{check_id}", region="us-east-1",
        account_id=ACCOUNT, issue="issue", severity=Severity(severity),
        finding_type=FindingType.SECURITY, compliance_ids=compliance_ids,
    ).to_dict()


def _reporter(*findings):
    reporter = CostOptimizationReporter()
    reporter.add_results("svc", "audit", list(findings), account_id=ACCOUNT)
    return reporter


def _audit(tmp_path, monkeypatch, reporter, extra_args, base_args=("--output", "console")):
    import kosty.cli as cli_mod
    from kosty.cli import cli, utils
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils

    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")

    async def fake_scan(self):
        self.errors = []
        return reporter

    monkeypatch.setattr(EngineScanner, "_load_plugins", lambda self: None)
    monkeypatch.setattr(EngineScanner, "run_comprehensive_scan", fake_scan)
    session = MagicMock()
    session.region_name = "us-east-1"
    for module in (utils, cli_mod):
        monkeypatch.setattr(module, "session_or_exit", lambda ctx, cm, region=None: session)
    monkeypatch.setattr(session_utils, "get_account_id", lambda s: ACCOUNT)
    monkeypatch.setattr(session_utils, "rejected_credentials", lambda *a, **k: "")
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", *base_args, *extra_args])


# --------------------------------------------------------------------------
# the pure formatter
# --------------------------------------------------------------------------

def test_coverage_report_lines_handles_dict_findings():
    findings = [
        {"check": "aws-iam-002", "compliance_ids": {"CIS": ["1.4"]}},
        {"check": "aws-iam-002", "compliance_ids": {"CIS": ["1.4"]}},
    ]
    lines = compliance.coverage_report_lines(findings, "cis")
    text = "\n".join(lines)
    assert "CIS AWS Foundations Benchmark v3.0.0" in text
    assert "control(s) kosty maps" in text
    assert "✗ 1.4" in text
    assert "(2)" in text
    # exactly one control flagged, the rest clean (line-level, so "21" can't
    # masquerade as "1")
    assert any(ln.strip().startswith("1 with findings,") for ln in lines)


def test_coverage_report_lines_handles_finding_objects():
    f = Finding(check_id="aws-iam-002", service="IAM", resource_id="root", region="us-east-1",
                account_id=ACCOUNT, issue="x", severity=Severity.CRITICAL,
                finding_type=FindingType.SECURITY, compliance_ids={"CIS": ["1.4"]})
    lines = compliance.coverage_report_lines([f], "cis")
    assert any("✗ 1.4" in ln for ln in lines)


def test_coverage_report_lines_verbose_lists_clean_controls():
    lines = compliance.coverage_report_lines([], "cis", verbose=True)
    # nothing flagged, every mapped control listed as clean
    assert all("✗" not in ln for ln in lines)
    assert sum(ln.strip().startswith("✓") for ln in lines) == len(compliance.all_controls("CIS"))


def test_coverage_report_lines_non_verbose_summarises_clean():
    lines = compliance.coverage_report_lines([], "cis")
    assert not any(ln.strip().startswith("✓") for ln in lines)
    assert any("clean in this scan" in ln for ln in lines)


def test_coverage_report_lines_unknown_framework_is_empty():
    assert compliance.coverage_report_lines([], "pci") == []


def test_compliance_ids_of_both_shapes():
    assert compliance._compliance_ids_of({"compliance_ids": {"CIS": ["1.4"]}}) == {"CIS": ["1.4"]}
    assert compliance._compliance_ids_of({"check": "x"}) == {}
    f = Finding(check_id="c", service="s", resource_id="r", region="us-east-1", account_id="1",
                issue="x", severity=Severity.LOW, finding_type=FindingType.SECURITY,
                compliance_ids={"FSBP": ["S3.1"]})
    assert compliance._compliance_ids_of(f) == {"FSBP": ["S3.1"]}


# --------------------------------------------------------------------------
# the CLI flag
# --------------------------------------------------------------------------

def test_audit_framework_cis_prints_summary(tmp_path, monkeypatch):
    reporter = _reporter(_finding("aws-iam-002", "critical", {"CIS": ["1.4"]}))
    result = _audit(tmp_path, monkeypatch, reporter, ["--framework", "cis"])
    assert result.exit_code == 0, result.output
    assert "CIS AWS Foundations Benchmark v3.0.0" in result.output
    assert "✗ 1.4" in result.output
    assert "(1)" in result.output


def test_audit_framework_fsbp_prints_summary(tmp_path, monkeypatch):
    reporter = _reporter(_finding("aws-s3-013", "high", {"FSBP": ["S3.1"]}))
    result = _audit(tmp_path, monkeypatch, reporter, ["--framework", "fsbp"])
    assert result.exit_code == 0, result.output
    assert "AWS Foundational Security Best Practices" in result.output
    assert "✗ S3.1" in result.output


def test_audit_framework_is_case_insensitive(tmp_path, monkeypatch):
    reporter = _reporter(_finding("aws-iam-002", "critical", {"CIS": ["1.4"]}))
    result = _audit(tmp_path, monkeypatch, reporter, ["--framework", "CIS"])
    assert result.exit_code == 0, result.output
    assert "✗ 1.4" in result.output


def test_audit_without_framework_has_no_summary(tmp_path, monkeypatch):
    reporter = _reporter(_finding("aws-iam-002", "critical", {"CIS": ["1.4"]}))
    result = _audit(tmp_path, monkeypatch, reporter, [])
    assert result.exit_code == 0, result.output
    assert "control(s) kosty maps" not in result.output


def test_audit_framework_rejects_unknown(tmp_path, monkeypatch):
    reporter = _reporter(_finding("aws-iam-002", "critical", {"CIS": ["1.4"]}))
    result = _audit(tmp_path, monkeypatch, reporter, ["--framework", "pci"])
    assert result.exit_code == 2  # click usage error for an invalid choice
    assert "framework" in result.output.lower()


def test_audit_framework_summary_prints_with_json_output(tmp_path, monkeypatch):
    """The coverage summary is independent of --output (JSON goes to a file; the
    summary still prints on stdout)."""
    reporter = _reporter(_finding("aws-iam-002", "critical", {"CIS": ["1.4"]}))
    result = _audit(tmp_path, monkeypatch, reporter, ["--framework", "cis"],
                    base_args=("--output", "json"))
    assert result.exit_code == 0, result.output
    assert "CIS AWS Foundations Benchmark v3.0.0" in result.output
