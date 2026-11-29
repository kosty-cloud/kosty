"""Regression tests (lot 10d): CLI / config edge cases, platform and tooling.

Offline: CliRunner with the scan stubbed, MagicMock sessions.
"""

import asyncio
import csv
import io
import os
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from click.testing import CliRunner

from kosty.core.models import ScanResult


def _cfg(tmp_path, text):
    path = tmp_path / "kosty.yaml"
    path.write_text(text)
    return str(path)


def _run(args, cfg=None, scan_result=None):
    from kosty.cli import cli
    calls = []

    def scan(session, regs, workers, cm, org, debug=False, **kw):
        calls.append({"regions": list(regs), "kwargs": kw})
        return scan_result or ScanResult()

    outputs = []

    def output(findings, service, out, save_to=None, **kw):
        outputs.append(out)
        return True

    argv = (["--config-file", cfg] if cfg else []) + list(args)
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.cli.utils._run_scan", side_effect=scan), \
            patch("kosty.cli.utils._output_findings", side_effect=output):
        outcome = CliRunner().invoke(cli, argv)
    return outcome, calls, outputs


@pytest.fixture
def isolated(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("HOME", str(tmp_path))
    return tmp_path


# --------------------------------------------------------------------------
# config edge cases
# --------------------------------------------------------------------------

def test_scalar_exclusions_are_lists_and_account_ids_strings(isolated):
    """Bug: `accounts: 123456789012` crashed (TypeError), `services: ec2` became
    'Unknown service: e / c / 2', and int account ids never matched."""
    from kosty.core.config import ConfigManager
    cm = ConfigManager(config_file=_cfg(isolated, "default: {}\nexclude:\n  accounts: 123456789012\n"
                                                  "  services: ec2\n"))
    assert cm.should_exclude_account("123456789012")
    assert cm.should_exclude_service("EC2")


@pytest.mark.parametrize("profile_body", ["    exclude: [ec2]\n", "    thresholds: 5\n"])
def test_malformed_profile_blocks_are_config_errors(isolated, profile_body):
    outcome, calls, _ = _run(["ec2", "audit", "--profile", "p"],
                             _cfg(isolated, "default: {}\nprofiles:\n  p:\n" + profile_body))
    assert outcome.exit_code == 1
    assert calls == []


def test_config_errors_are_printed_once(isolated):
    outcome, _, _ = _run(["ec2", "audit"], _cfg(isolated, "default:\n  max_workers: -4\n"))
    assert outcome.exit_code == 1
    assert outcome.output.count("max_workers") == 1


def test_profile_region_beats_default_regions(isolated):
    """Bug: a profile's `region:` lost to the default block's `regions:`."""
    cfg = _cfg(isolated, "default:\n  regions: [us-east-1, eu-west-1]\nprofiles:\n  p:\n    region: ap-south-1\n")
    outcome, calls, _ = _run(["ec2", "audit", "--profile", "p"], cfg)
    assert outcome.exit_code == 0, outcome.output
    assert calls[0]["regions"] == ["ap-south-1"]


# --------------------------------------------------------------------------
# regions on the command line
# --------------------------------------------------------------------------

def test_duplicate_regions_are_scanned_once(isolated):
    outcome, calls, _ = _run(["ec2", "audit", "--regions", "us-east-1,us-east-1,eu-west-1"])
    assert outcome.exit_code == 0, outcome.output
    assert calls[0]["regions"] == ["us-east-1", "eu-west-1"]


def test_invalid_cli_region_is_a_usage_error(isolated):
    """Bug: --region values were never validated (only kosty.yaml was)."""
    outcome, calls, _ = _run(["ec2", "audit", "--region", "us-east-x"])
    assert outcome.exit_code == 2
    assert calls == []


def test_every_region_excluded_is_an_error_not_a_clean_scan(isolated):
    """Bug: excluding every requested region printed 'No issues found', exit 0."""
    cfg = _cfg(isolated, "default:\n  regions: [eu-west-1]\nexclude:\n  regions: [eu-west-1]\n")
    outcome, calls, _ = _run(["ec2", "audit"], cfg)
    assert outcome.exit_code == 1
    assert "excluded" in outcome.output
    assert calls == []


# --------------------------------------------------------------------------
# CLI options
# --------------------------------------------------------------------------

def test_group_output_applies_to_subcommands(isolated):
    """Bug: `kosty --output json ec2 audit` silently ignored the group --output."""
    outcome, _, outputs = _run(["--output", "json", "ec2", "audit"])
    assert outcome.exit_code == 0, outcome.output
    assert outputs == ["json"]


def test_deep_only_check_without_deep_is_a_usage_error(isolated):
    """Bug: `kosty ai bedrock check-model-sizing` without --deep filtered out its only
    check and printed 'No issues found' with exit 0."""
    outcome, calls, _ = _run(["ai", "bedrock", "check-model-sizing"])
    assert outcome.exit_code == 2
    assert "--deep" in outcome.output
    assert calls == []


def test_max_metrics_flag_beats_yaml_and_is_not_forced(isolated):
    """Bug: --max-metrics defaulted to 50 and the yaml threshold overrode an explicit flag."""
    outcome, calls, _ = _run(["cloudwatch", "check-unused-metrics"])
    assert outcome.exit_code == 0, outcome.output
    assert "max_metrics" not in calls[0]["kwargs"]
    from kosty.core.config import ConfigManager, resolve_threshold
    cm = ConfigManager(config_file=_cfg(isolated, "default: {}\nthresholds:\n  max_metrics: 40\n"))
    assert resolve_threshold({"config_manager": cm, "max_metrics": 5}, "max_metrics", "max_metrics", 50) == 5
    assert resolve_threshold({"config_manager": cm}, "max_metrics", "max_metrics", 50) == 40


def test_role_session_name_is_ascii_and_short():
    """Bug: Unicode \\w let accented profile names through and long names
    exceeded 64 characters: AssumeRole failed (exit 3)."""
    import re
    from kosty.core.config import role_session_name
    name = role_session_name("équipe-données-" + "x" * 80)
    assert len(name) <= 64 and re.fullmatch(r"[A-Za-z0-9+=,.@_-]+", name)


# --------------------------------------------------------------------------
# multi-profile
# --------------------------------------------------------------------------

def test_profile_csv_is_properly_quoted():
    from kosty.core.multi_profile_runner import MultiProfileRunner
    reporter = MagicMock()
    reporter.results = {"111111111111": {"s3": {"audit": {"count": 1, "monthly_savings": 2.0,
                                                          "items": [{"ResourceId": 'bucket,"x"'}]}}}}
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    rows = list(csv.reader(io.StringIO(runner._generate_csv_for_profile(reporter, "client, inc"))))
    assert rows[1][0] == "client, inc" and rows[1][-1] == 'bucket,"x"' and len(rows[1]) == len(rows[0])


def test_profiles_only_config_does_not_run_an_empty_default(isolated):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner(config_file=_cfg(isolated, "profiles:\n  a: {}\n  b: {}\n"))
    assert runner.profiles == ["a", "b"]


# --------------------------------------------------------------------------
# platform
# --------------------------------------------------------------------------

def test_manifest_lookup_uses_forward_slashes(tmp_path, monkeypatch):
    """Bug: on Windows relpath gives 'acm\\\\x.py' while the manifest uses 'acm/x.py',
    so strict mode refused every plugin in a subdirectory."""
    import hashlib
    import ntpath
    from kosty.core import loader as loader_mod
    plugin = tmp_path / "acm" / "check_x.py"
    plugin.parent.mkdir()
    plugin.write_text("# plugin\n" * 10)
    digest = hashlib.sha256(plugin.read_bytes()).hexdigest()
    loader = loader_mod.PluginLoader()
    loader._manifest = {"acm/check_x.py": digest}
    loader._manifest_root = str(tmp_path)
    loader._strict = True
    monkeypatch.setattr(loader_mod.os.path, "relpath", lambda p, start: "acm\\check_x.py")
    monkeypatch.setattr(loader_mod.os, "sep", "\\")
    assert loader._verify_plugin(str(plugin))


def test_sts_is_called_in_the_session_region():
    """Bug: get_account_id used the global STS endpoint, which rejects GovCloud /
    China credentials (InvalidClientTokenId)."""
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.region_name = "us-gov-west-1"
    session.get_credentials.return_value = None
    session.client.return_value.get_caller_identity.return_value = {"Account": "1", "Arn": "arn:aws-us-gov:iam::1:u"}
    session_utils.get_account_id(session)
    session.client.assert_called_with("sts", region_name="us-gov-west-1")


def test_management_account_is_scanned_with_the_current_session(clean_registry):
    """Bug: the management account (no OrganizationAccountAccessRole by default)
    was assumed like a member and reported 'not scanned'."""
    from kosty.core.engine_scanner import EngineScanner
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 1, session=MagicMock())
    assume = AsyncMock(return_value=MagicMock())
    with patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", AsyncMock(return_value=["111111111111", "222222222222"])), \
            patch.object(EngineScanner, "_caller_account", AsyncMock(return_value="111111111111")), \
            patch.object(EngineScanner, "_assume_role", assume):
        asyncio.run(scanner.run_comprehensive_scan())
    assert [c.args[1] for c in assume.call_args_list] == ["222222222222"]


def test_iam_policy_script_ignores_deny_statements(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_iam_policy", os.path.join(os.path.dirname(__file__), "..", "scripts", "check_iam_policy.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    doc = tmp_path / "doc.md"
    doc.write_text('### Required Permissions\n```json\n{"Statement": [{"Effect": "Allow", "Action": ["ec2:Describe*"]},'
                   ' {"Effect": "Deny", "Action": ["iam:*"]}]}\n```\n')
    assert mod.documented_actions(str(doc)) == ["ec2:Describe*"]
    assert mod.UNRESOLVED == [] or all("client not resolved" in u for u in mod.UNRESOLVED)
