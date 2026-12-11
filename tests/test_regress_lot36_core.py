"""Regression tests for lot 36 (3.13.0): low core findings of the 6th audit."""

import pathlib
import json
import os
from unittest.mock import AsyncMock, patch

import pytest
from click.testing import CliRunner

from kosty.core.models import Finding, FindingType, ScanResult, Severity

ACCOUNT = "123456789012"


class _FakeSession:
    region_name = "us-east-1"

    def get_credentials(self):
        return object()


def _finding(resource, arn="", account=ACCOUNT):
    return Finding(check_id="aws-ec2-001", service="EC2", resource_id=resource, region="us-east-1",
                   account_id=account, issue="x", severity=Severity.HIGH, finding_type=FindingType.COST, arn=arn)


# --------------------------------------------------------------------------
# 1. Console total after the ARN exclusions
# --------------------------------------------------------------------------

def test_console_total_counts_findings_after_arn_exclusions(tmp_path, capsys):
    """Bug: "Total issues found: 3" was printed before exclude.arns removed two
    findings; the summary then said 1."""
    from kosty.core.config import ConfigManager
    from kosty.core.engine_scanner import EngineScanner
    config = tmp_path / "k.yaml"
    config.write_text("default:\n  regions: [us-east-1]\nexclude:\n  arns: ['arn:aws:ec2:*:*:instance/i-skip*']\n")
    manager = ConfigManager(config_file=str(config))
    result = ScanResult(findings=[_finding("i-keep"), _finding("i-skip1", "arn:aws:ec2:us-east-1:1:instance/i-skip1"),
                                  _finding("i-skip2", "arn:aws:ec2:us-east-1:1:instance/i-skip2")])
    with patch.object(EngineScanner, "_load_plugins"), patch("kosty.core.engine.ScanEngine.run", return_value=result):
        scanner = EngineScanner(False, ["us-east-1"], 2, config_manager=manager, session=_FakeSession())
        import asyncio
        asyncio.run(scanner.run_comprehensive_scan())
    assert "Total issues found: 1" in capsys.readouterr().out


# --------------------------------------------------------------------------
# 2. audit --profiles: save_to, file targets, per-profile summary
# --------------------------------------------------------------------------

def _profiles(tmp_path, monkeypatch, config, args):
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(config)

    async def scan(self):
        self.reporter.add_results("ec2", "audit", [_finding("i-1").to_dict()], ACCOUNT)
        self.reporter.accounts_scanned = [ACCOUNT, "210987654321"]
        self.reporter.scan_errors = ["210987654321: aws-s3-001 [us-east-1]: AccessDenied (check continued)"]
        self.errors = list(self.reporter.scan_errors)
        return self.reporter

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(EngineScanner, "_load_plugins"), patch.object(EngineScanner, "run_comprehensive_scan", scan):
        return CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"] + args)


def test_profiles_console_output_ignores_an_s3_save_to(tmp_path, monkeypatch):
    """Bug: `default: save_to: s3://...` with console output stopped --profiles
    ("not supported", exit 1) although nothing was to be saved."""
    result = _profiles(tmp_path, monkeypatch, "default:\n  save_to: s3://bucket/reports/\nprofiles:\n  a: {}\n",
                       ["--output", "console"])
    assert "not supported" not in result.output
    assert result.exit_code == 4, result.output   # the AccessDenied of the scan, not a save_to refusal


def test_profiles_save_to_must_be_a_directory(tmp_path, monkeypatch):
    """Bug: --save-to out/report.json created a directory named report.json."""
    result = _profiles(tmp_path, monkeypatch, "profiles:\n  a: {}\n", ["--output", "json", "--save-to", "out/report.json"])
    assert result.exit_code == 2, result.output
    assert not (tmp_path / "out" / "report.json").exists()


def test_profile_report_has_a_summary_and_errors(tmp_path, monkeypatch):
    """Bug: --profiles reports had no summary (the dashboard counted only accounts
    with findings), and their `errors` list was untested."""
    _profiles(tmp_path, monkeypatch, "profiles:\n  a: {}\n", ["--output", "json", "--save-to", "out/"])
    [name] = [n for n in os.listdir(tmp_path / "out") if n.startswith("kosty_audit_a_") and n.endswith(".json")]
    data = json.loads(pathlib.Path(tmp_path / "out" / name).read_text(encoding="utf-8"))
    assert data["summary"] == {"total_accounts": 2, "accounts_with_findings": 1, "total_issues": 1}
    assert data["errors"] == ["210987654321: aws-s3-001 [us-east-1]: AccessDenied (check continued)"]


# --------------------------------------------------------------------------
# 3. Small ones: sidecar encoding, warnings once, report names
# --------------------------------------------------------------------------

def test_sha256_sidecar_is_utf8_whatever_the_locale(tmp_path, monkeypatch):
    """Bug: the sidecar was written in the locale encoding: a profile name such as
    审计 raised UnicodeEncodeError on cp1252 / ISO-8859-1 systems."""
    import builtins
    from kosty.core.reporter import _write_with_hash
    real_open = builtins.open

    def latin1_open(file, mode="r", *args, **kwargs):
        if "b" not in mode and "encoding" not in kwargs:
            kwargs["encoding"] = "latin-1"
        return real_open(file, mode, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", latin1_open)
    monkeypatch.chdir(tmp_path)   # reports are confined to the current directory (lot 169)
    target = tmp_path / "kosty_audit_审计_x.json"
    _write_with_hash("{}", str(target))
    assert (tmp_path / "kosty_audit_审计_x.json.sha256").read_bytes().decode("utf-8").endswith("kosty_audit_审计_x.json\n")


def test_config_warning_printed_once_under_profiles(tmp_path, capsys):
    """Bug: --profiles builds one ConfigManager per profile: the same unknown-key
    warning was printed once per profile (4 times for 2 profiles)."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from kosty.core.config import ConfigManager
    config = tmp_path / "k.yaml"
    config.write_text("default:\n  max_worker: 3\nprofiles:\n  a: {}\n  b: {}\n")
    MultiProfileRunner(config_file=str(config))
    for profile in ("a", "b"):
        ConfigManager(config_file=str(config), profile=profile)
    assert capsys.readouterr().err.count("unknown key") == 1


def test_clean_single_account_report_is_named_after_the_account(tmp_path, monkeypatch):
    """Bug: with no findings the report was kosty_full_unknown_*.json although the
    scanned account is known."""
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    reporter = CostOptimizationReporter()
    reporter.accounts_scanned = [ACCOUNT]
    assert os.path.basename(reporter.save_json_report()).startswith(f"kosty_full_{ACCOUNT}_")


def test_per_service_report_of_several_accounts_is_named_org(tmp_path, monkeypatch):
    """Bug: a per-service --organization report holding every account was named
    after the first finding's account."""
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    _output_findings([_finding("i-1"), _finding("i-2", account="210987654321")], "ec2", "json")
    [name] = [n for n in os.listdir(tmp_path) if n.endswith(".json")]
    assert name.startswith("kosty_ec2_org_")
