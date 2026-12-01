"""Regression tests for lot 29 (3.12.0): low-severity core findings of the 5th audit.

- `kosty ai audit` honours exclude.services;
- an aborted organization scan writes no report (per-service commands, --profiles);
- the JSON report counts the accounts scanned (not only those with findings)
  and lists the scan errors;
- `<service> ... --organization` loads the plugins once;
- `output:` / `save_to:` in a profile block are reported as ignored by --profiles.
"""

import pathlib
import asyncio
import json
import os
from unittest.mock import AsyncMock, patch

from click.testing import CliRunner

from kosty.core.models import Finding, FindingType, ScanResult, Severity


class _FakeSession:
    region_name = "us-east-1"

    def get_credentials(self):
        return object()


def _invoke(tmp_path, monkeypatch, config, args, **patches):
    from kosty.cli import cli
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(config)
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value="", create=True), \
            patch("kosty.cli.utils.rejected_credentials", return_value="", create=True):
        ctx = [patch(target, value) for target, value in patches.items()]
        for p in ctx:
            p.start()
        try:
            return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)
        finally:
            for p in ctx:
                p.stop()


def test_ai_audit_skips_excluded_services(tmp_path, monkeypatch):
    """Bug: `kosty ai bedrock audit` honoured exclude.services, `kosty ai audit`
    still scanned Bedrock and SageMaker."""
    scanned = []

    def fake_run_scan(session, reg_list, workers, config_manager, org, debug=False, **kw):
        scanned.append(kw.get("service"))
        return ScanResult()

    result = _invoke(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\nexclude:\n  services: [bedrock]\n",
                     ["ai", "audit"], **{"kosty.cli.ai_commands._run_scan": fake_run_scan})
    assert result.exit_code == 0, result.output
    assert scanned == ["SageMaker"]


def test_per_service_organization_abort_writes_no_report(tmp_path, monkeypatch):
    """Bug: `ec2 audit --organization --output json` wrote an empty
    kosty_EC2_unknown_*.json when the organization scan never started."""
    def fake_run_scan(*a, **k):
        return ScanResult(errors=["organization: access validation failed (AWSOrganizationsNotInUseException)"])

    result = _invoke(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n",
                     ["ec2", "audit", "--organization", "--output", "json"],
                     **{"kosty.cli.utils._run_scan": fake_run_scan})
    assert result.exit_code == 1, result.output
    assert not [n for n in os.listdir(tmp_path) if n.startswith("kosty_")]


def test_profiles_organization_abort_fails_the_profile(tmp_path, monkeypatch):
    """Bug: with `organization: true` in a profile, an aborted organization
    scan counted the profile as successful and wrote its reports."""
    from kosty.core.engine_scanner import EngineScanner

    async def aborted(self):
        self.errors = ["organization: access validation failed"]
        return self.reporter

    with patch.object(EngineScanner, "_load_plugins"), patch.object(EngineScanner, "run_comprehensive_scan", aborted):
        result = _invoke(tmp_path, monkeypatch,
                         "profiles:\n  orgp:\n    organization: true\n    regions: [us-east-1]\n",
                         ["audit", "--profiles", "--output", "json"])
    assert result.exit_code == 1, result.output
    written = os.listdir(tmp_path / "output") if (tmp_path / "output").is_dir() else []
    assert not [n for n in written if n.startswith("kosty_audit_orgp")], written


def test_json_report_counts_scanned_accounts_and_lists_errors(tmp_path, monkeypatch):
    """Bug: summary.total_accounts counted only accounts with findings (1 of 3
    here) and nothing in the report said one account was not scanned."""
    from kosty.core.engine_scanner import EngineScanner
    monkeypatch.chdir(tmp_path)

    def fake_run(self, session, **kw):
        result = ScanResult()
        if session == "S-222222222222":
            result.findings.append(Finding(check_id="aws-ec2-001", service="EC2", resource_id="i-1",
                                           region="us-east-1", account_id="222222222222", issue="x",
                                           severity=Severity.HIGH, finding_type=FindingType.COST))
        return result

    async def session_for(self, session, account_id, caller):
        if account_id == "333333333333":
            raise RuntimeError("An error occurred (AccessDenied) when calling the AssumeRole operation")
        return f"S-{account_id}"

    accounts = ["111111111111", "222222222222", "333333333333"]
    with patch.object(EngineScanner, "_load_plugins"), \
            patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", AsyncMock(return_value=accounts)), \
            patch.object(EngineScanner, "_caller_account", AsyncMock(return_value="111111111111")), \
            patch.object(EngineScanner, "_session_for", session_for), \
            patch("kosty.core.engine.ScanEngine.run", fake_run):
        scanner = EngineScanner(True, ["us-east-1"], 2, session=object())
        reporter = asyncio.run(scanner.run_comprehensive_scan())
        data = json.loads(pathlib.Path(reporter.save_json_report(organization=True)).read_text(encoding="utf-8"))
    assert data["summary"]["total_accounts"] == 2          # 111 and 222 were scanned
    assert data["summary"]["accounts_with_findings"] == 1
    assert any("333333333333" in e and "not scanned" in e for e in data["errors"]), data.get("errors")


def test_per_service_organization_loads_plugins_once():
    """Bug: plugins loaded by the CLI were loaded again by the organization
    scanner (every loader warning printed twice)."""
    from kosty.cli.utils import _run_scan
    from kosty.core.engine_scanner import EngineScanner
    loads = []
    with patch.object(EngineScanner, "_load_plugins", lambda self: loads.append(1)), \
            patch.object(EngineScanner, "run_service_across_organization", AsyncMock(return_value=ScanResult())):
        _run_scan(object(), ["us-east-1"], 2, None, {"organization": True}, service="EC2")
    assert loads == []


def test_profile_level_output_is_reported_as_ignored(tmp_path, capsys):
    """Bug: `output:` / `save_to:` inside a profile block were silently
    ignored by --profiles (only default: and the command line count)."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    config = tmp_path / "k.yaml"
    config.write_text("profiles:\n  a:\n    output: json\n    save_to: reports/\n  b: {}\n")
    MultiProfileRunner(config_file=str(config))
    err = capsys.readouterr().err
    assert "profile 'a'" in err and "output" in err and "save_to" in err
