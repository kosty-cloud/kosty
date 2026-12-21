"""Regression tests for lot 41 (3.13.1): core findings of the 7th audit."""

import pathlib
import asyncio
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner


class _FakeSession:
    region_name = "us-east-1"

    def get_credentials(self):
        return object()


def _cli(tmp_path, monkeypatch, config, args):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(config)
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)


# --------------------------------------------------------------------------
# 1. AWS_PROFILE naming a missing profile
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["ec2", "audit"], ["audit"], ["audit", "--profiles"]])
def test_missing_aws_profile_variable_exits_3(tmp_path, monkeypatch, args):
    """Bug: AWS_PROFILE=does-not-exist made boto3.Session() raise ProfileNotFound in the
    default-chain branch (no try): a traceback and exit 1 (3.12.1 fixed the same crash
    for role_arn + aws_profile only)."""
    monkeypatch.setenv("AWS_PROFILE", "does-not-exist")
    config = "default:\n  regions: [us-east-1]\n" if "--profiles" not in args else \
        "default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n"
    result = _cli(tmp_path, monkeypatch, config, args)
    assert result.exit_code == 3, result.output
    assert not isinstance(result.exception, Exception) or isinstance(result.exception, SystemExit)


# --------------------------------------------------------------------------
# 2. MFA without a terminal says why it exits 3
# --------------------------------------------------------------------------

def test_mfa_without_terminal_prints_the_reason(tmp_path, monkeypatch):
    """Bug: exit 3 with nothing on stderr: in CI only the MFA prompt was visible."""
    result = _cli(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n"
                  "  role_arn: arn:aws:iam::123456789012:role/A\n  mfa_serial: arn:aws:iam::123456789012:mfa/me\n",
                  ["ec2", "audit"])
    assert result.exit_code == 3
    assert "MFA token required" in result.output


# --------------------------------------------------------------------------
# 3. --profiles with an invalid --region
# --------------------------------------------------------------------------

def test_profiles_invalid_region_exits_2_once(tmp_path, monkeypatch):
    """Bug: validated inside each profile thread: every profile failed (exit 1) and
    the error was printed once per profile; `audit --region` exits 2."""
    result = _cli(tmp_path, monkeypatch, "profiles:\n  a: {}\n  b: {}\n", ["audit", "--profiles", "--region", "us-east-1x"])
    assert result.exit_code == 2, result.output
    assert result.output.count("us-east-1x") <= 2


# --------------------------------------------------------------------------
# 4. Plugin loader warnings once under --profiles
# --------------------------------------------------------------------------

def test_loader_warnings_printed_once_under_profiles(tmp_path, monkeypatch):
    """Bug: each profile's EngineScanner reloaded the plugins and printed the loader
    warnings again ("not in manifest" 3 times for 3 profiles)."""
    from kosty.core.engine_scanner import EngineScanner
    from kosty.core.loader import PluginLoader
    from kosty.providers.aws import session_utils
    real = PluginLoader._load_manifest

    def stale(self, path):
        manifest = real(self, path)
        if manifest:
            manifest.pop(sorted(manifest)[0])
        return manifest

    async def scan(self):
        return self.reporter

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(PluginLoader, "_load_manifest", stale), \
            patch.object(EngineScanner, "run_comprehensive_scan", scan):
        result = _cli(tmp_path, monkeypatch, "profiles:\n  a: {}\n  b: {}\n  c: {}\n", ["audit", "--profiles"])
    assert result.output.count("not in manifest") == 1, result.output


# --------------------------------------------------------------------------
# 5. --verbose needs console output
# --------------------------------------------------------------------------

def test_verbose_with_json_output_is_reported(tmp_path, monkeypatch):
    """--verbose only changes the console output; with --output json it did nothing
    silently (and CLI_REFERENCE showed that combination)."""
    from kosty.providers.aws import session_utils
    from kosty.core.models import ScanResult
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()):
        result = _cli(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n",
                      ["ec2", "audit", "--verbose", "--output", "json"])
    assert "--verbose" in result.output and "console" in result.output


def test_cli_reference_has_no_verbose_json_example():
    import os
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    text = pathlib.Path(os.path.join(root, "docs", "CLI_REFERENCE.md")).read_text(encoding="utf-8")
    assert "--verbose --output json" not in text


# --------------------------------------------------------------------------
# 6. Organizations / STS clients use kosty.yaml timeouts and retries
# --------------------------------------------------------------------------

def test_organizations_clients_use_the_configured_botocore_config(tmp_path):
    """Bug: the Organizations clients (validation, account listing) were built
    without build_boto_config: connect_timeout / max_retries were ignored there."""
    from kosty.core.config import ConfigManager
    from kosty.core.engine_scanner import EngineScanner
    config = tmp_path / "k.yaml"
    config.write_text("default:\n  regions: [us-east-1]\n  connect_timeout: 2\n  max_retries: 0\n")
    manager = ConfigManager(config_file=str(config))
    calls = []
    session = MagicMock()
    session.client.side_effect = lambda *a, **k: (calls.append((a, k)), MagicMock())[1]
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 2, config_manager=manager, session=session)
    asyncio.run(scanner._validate_organization_access())
    asyncio.run(scanner._list_org_accounts(session))
    org_calls = [k for a, k in calls if a and a[0] == "organizations"]
    assert org_calls and all(k.get("config") is not None for k in org_calls)
    assert all(k["config"].connect_timeout == 2 for k in org_calls)
