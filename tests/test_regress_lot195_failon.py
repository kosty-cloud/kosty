"""Regression tests for lot 195 (3.14, axe A): `kosty audit --fail-on <severity>`.

Opt-in CI gate: `--fail-on <severity>` exits 6 when the scan — otherwise a success
— found a finding at or above that severity. Without the flag, findings never
change the exit code (unchanged pre-3.14 behaviour). A real error (1/3/4/5) always
wins, because the scan was then incomplete and that matters more than a threshold.

All offline: the scan is replaced by a prebuilt reporter, sessions and the account
id are fakes, output is `console` (no files) unless a test needs otherwise.
"""

from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from kosty.core.models import Finding, FindingType, Severity
from kosty.core.output_formats import count_findings_at_or_above, iter_findings
from kosty.core.reporter import CostOptimizationReporter


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

ACCOUNT = "123456789012"


def _finding(severity):
    return Finding(
        check_id="aws-ec2-001", service="ec2", resource_id="i-0abc", region="us-east-1",
        account_id=ACCOUNT, issue=f"{severity} issue", severity=Severity(severity),
        finding_type=FindingType.SECURITY,
    ).to_dict()


def _reporter(*severities):
    """A reporter holding one ec2 finding per given severity."""
    reporter = CostOptimizationReporter()
    reporter.add_results("ec2", "audit", [_finding(s) for s in severities], account_id=ACCOUNT)
    return reporter


def _audit(tmp_path, monkeypatch, reporter, extra_args, errors=(), base_args=("--output", "console")):
    """Run `kosty audit` offline with *reporter* as the scan result."""
    import kosty.cli as cli_mod
    from kosty.cli import cli, utils
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils

    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")

    async def fake_scan(self):
        self.errors = list(errors)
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
# 1. the severity-counting helper (at or above)
# --------------------------------------------------------------------------

def test_count_findings_at_or_above_is_inclusive_downward():
    findings = [_finding("critical"), _finding("high"), _finding("medium"), _finding("low"), _finding("info")]
    assert count_findings_at_or_above(findings, "critical") == 1
    assert count_findings_at_or_above(findings, "high") == 2
    assert count_findings_at_or_above(findings, "medium") == 3
    assert count_findings_at_or_above(findings, "low") == 4
    assert count_findings_at_or_above(findings, "info") == 5


def test_count_findings_ignores_unknown_and_missing_severity():
    assert count_findings_at_or_above([{"severity": "bogus"}, {}, "not-a-dict"], "info") == 0
    # an unknown threshold matches nothing, even with real findings present
    assert count_findings_at_or_above([_finding("critical")], "catastrophic") == 0


def test_count_findings_is_case_insensitive():
    assert count_findings_at_or_above([_finding("high")], "HIGH") == 1
    assert count_findings_at_or_above([{"severity": "HIGH"}], "high") == 1


# --------------------------------------------------------------------------
# 2. --fail-on gates the exit code (opt-in), at or above the threshold
# --------------------------------------------------------------------------

def test_fail_on_exits_6_when_a_finding_meets_the_threshold(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, _reporter("high"), ["--fail-on", "high"])
    assert result.exit_code == 6, result.output
    assert "--fail-on high" in result.output and "at or above HIGH" in result.output


def test_fail_on_counts_more_severe_findings_too(tmp_path, monkeypatch):
    # critical is above the `high` threshold
    result = _audit(tmp_path, monkeypatch, _reporter("critical"), ["--fail-on", "high"])
    assert result.exit_code == 6, result.output


def test_fail_on_ignores_findings_below_the_threshold(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, _reporter("medium", "low"), ["--fail-on", "high"])
    assert result.exit_code == 0, result.output
    assert "--fail-on" not in result.output


def test_fail_on_info_fails_on_any_finding(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, _reporter("low"), ["--fail-on", "info"])
    assert result.exit_code == 6, result.output


def test_fail_on_info_still_passes_a_clean_scan(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, _reporter(), ["--fail-on", "info"])
    assert result.exit_code == 0, result.output


def test_fail_on_is_case_insensitive(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, _reporter("high"), ["--fail-on", "HIGH"])
    assert result.exit_code == 6, result.output


# --------------------------------------------------------------------------
# 3. retrocompat: without --fail-on, findings never change the exit code
# --------------------------------------------------------------------------

def test_without_fail_on_findings_do_not_change_exit_code(tmp_path, monkeypatch):
    result = _audit(tmp_path, monkeypatch, _reporter("critical", "high"), [])
    assert result.exit_code == 0, result.output
    assert "--fail-on" not in result.output


# --------------------------------------------------------------------------
# 4. a real error always wins over the threshold (scan was incomplete)
# --------------------------------------------------------------------------

def test_real_error_outranks_fail_on(tmp_path, monkeypatch):
    # a permission denial (exit 4) with findings above the threshold: 4, not 6
    errors = ["aws-ec2-001 [us-east-1]: An error occurred (AccessDenied) when calling"
              " the DescribeInstances operation: not authorized"]
    result = _audit(tmp_path, monkeypatch, _reporter("critical"), ["--fail-on", "high"], errors=errors)
    assert result.exit_code == 4, result.output


# --------------------------------------------------------------------------
# 5. exit_with_status precedence (unit level, no CLI)
# --------------------------------------------------------------------------

class _Ctx:
    def exit(self, code=0):
        raise SystemExit(code)


def _status(**kwargs):
    from kosty.cli.utils import exit_with_status
    try:
        exit_with_status(_Ctx(), kwargs.pop("errors", []), **kwargs)
    except SystemExit as exc:
        return exc.code
    return 0


def test_exit_with_status_findings_exceed_is_six():
    assert _status(findings_exceed=True) == 6


def test_exit_with_status_findings_exceed_defaults_off():
    # the new parameter must default to False so every existing caller is unchanged
    assert _status() == 0
    assert _status(findings_exceed=False) == 0


def test_exit_with_status_general_error_outranks_six():
    assert _status(saved=False, findings_exceed=True) == 1
    assert _status(plugin_errors=["plugin loader: boom"], findings_exceed=True) == 1


def test_exit_with_status_credentials_outranks_six():
    assert _status(credentials_failed=True, findings_exceed=True) == 3


# --------------------------------------------------------------------------
# 6. --profiles aggregates findings across every profile's reporter
# --------------------------------------------------------------------------

def _audit_profiles(tmp_path, monkeypatch, reporters, extra_args):
    """Run `kosty audit --profiles` offline; *reporters* maps profile name -> reporter."""
    import kosty.cli as cli_mod
    from kosty.cli import cli
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from kosty.core import storage as storage_mod

    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(
        "profiles:\n  a:\n    regions: [us-east-1]\n  b:\n    regions: [us-east-1]\n")

    def fake_run_parallel(self, cli_args, max_parallel=3, group_args=None):
        self.results = {
            name: {"reporter": rep, "errors": [], "loader_errors": [],
                   "total_savings": 0, "total_issues": 0, "status": "success", "timestamp": "now"}
            for name, rep in reporters.items()
        }
        self.errors = {}

    async def ok_location(self, *a, **k):
        return True

    monkeypatch.setattr(MultiProfileRunner, "run_parallel", fake_run_parallel)
    monkeypatch.setattr(MultiProfileRunner, "save_reports", lambda self, **k: [])
    monkeypatch.setattr(storage_mod.StorageManager, "validate_save_location", ok_location)
    return CliRunner().invoke(
        cli, ["--config-file", "kosty.yaml", "audit", "--profiles",
              "--output", "json", "--save-to", "out/", *extra_args])


def test_profiles_fail_on_aggregates_across_reporters(tmp_path, monkeypatch):
    # neither profile alone is critical, but one has a high finding
    reporters = {"a": _reporter("medium"), "b": _reporter("high")}
    result = _audit_profiles(tmp_path, monkeypatch, reporters, ["--fail-on", "high"])
    assert result.exit_code == 6, result.output
    assert "--fail-on high" in result.output


def test_profiles_without_fail_on_exits_zero(tmp_path, monkeypatch):
    reporters = {"a": _reporter("critical"), "b": _reporter("high")}
    result = _audit_profiles(tmp_path, monkeypatch, reporters, [])
    assert result.exit_code == 0, result.output
