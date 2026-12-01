"""Regression tests for lot 45 (3.13.1, iteration 2): core findings of the 8th audit."""

import pathlib
import hashlib
import importlib.util
import json
import os
import py_compile
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError, CredentialRetrievalError
from click.testing import CliRunner

from kosty.core.models import ScanResult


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
# 1. An AWS profile whose role cannot be assumed exits 3
# --------------------------------------------------------------------------

def test_aws_profile_with_a_denied_assume_role_exits_3(tmp_path, monkeypatch):
    """Bug: `aws_profile: auditor` (role_arn + source_profile in ~/.aws/config) whose
    AssumeRole is denied: the startup check let AccessDenied through, every check
    failed (about 330 AssumeRole calls), exit 4 and a "0 issues" report."""
    from kosty.providers.aws import session_utils
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized to perform sts:AssumeRole"}},
                         "AssumeRole")
    scanned = []
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "get_account_id", side_effect=denied), \
            patch("kosty.cli.utils._run_scan", lambda *a, **k: scanned.append(1) or ScanResult()):
        result = _cli(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n", ["ec2", "audit", "--output", "json"])
    assert result.exit_code == 3, result.output
    assert scanned == [] and not [n for n in os.listdir(tmp_path) if n.endswith(".json")]
    assert "AssumeRole" in result.output


def test_get_caller_identity_access_denied_is_left_to_the_scan():
    """Only a failed AssumeRole (credential resolution) is a credentials problem."""
    from kosty.providers.aws import session_utils
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "GetCallerIdentity")
    with patch.object(session_utils, "get_account_id", side_effect=denied):
        assert session_utils.rejected_credentials(_FakeSession()) == ""


# --------------------------------------------------------------------------
# 2. Plugins refused by the integrity check are named
# --------------------------------------------------------------------------

def test_refused_plugin_is_named_without_debug(capsys):
    """Bug: `kosty audit` printed loader warnings but not loader errors: a plugin
    refused by the integrity check was never named (only --debug or exit 1)."""
    from kosty.core.engine_scanner import EngineScanner
    from kosty.core.loader import PluginLoader
    real = PluginLoader._load_manifest

    def tampered(self, path):
        manifest = real(self, path)
        if manifest:
            first = sorted(k for k in manifest if k.endswith('.py') and not k.endswith('__init__.py'))[0]
            manifest[first] = "0" * 64
        return manifest

    with patch.object(PluginLoader, "_load_manifest", tampered):
        EngineScanner(False, ["us-east-1"], 2, session=_FakeSession())
    assert "Integrity check failed" in capsys.readouterr().err


# --------------------------------------------------------------------------
# 3. Authentication failures printed once
# --------------------------------------------------------------------------

def test_failed_assume_role_reason_printed_once(tmp_path, monkeypatch):
    """Bug (lot 41): the role_arn branch printed its block and session_or_exit
    printed the same reason again."""
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "trust policy says no"}}, "AssumeRole")
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=denied):
        result = _cli(tmp_path, monkeypatch,
                      "default:\n  role_arn: arn:aws:iam::123456789012:role/Audit\n  regions: [us-east-1]\n",
                      ["ec2", "audit"])
    assert result.exit_code == 3
    assert result.output.count("trust policy says no") == 1, result.output


# --------------------------------------------------------------------------
# 4. Organizations clients honour AWS_MAX_ATTEMPTS / the profile's retry mode
# --------------------------------------------------------------------------

def test_organizations_client_honours_aws_max_attempts(monkeypatch):
    """Bug (lot 41): build_boto_config without the environment / profile retry
    settings: total_max_attempts 4 where the check clients used AWS_MAX_ATTEMPTS=1."""
    import boto3
    from kosty.core.engine_scanner import EngineScanner
    monkeypatch.setenv("AWS_MAX_ATTEMPTS", "1")
    session = boto3.Session(region_name="us-east-1", aws_access_key_id="AKIAFAKE", aws_secret_access_key="x")
    scanner = EngineScanner(False, ["us-east-1"], 2, session=session, load_plugins=False)
    client = session.client("organizations", config=scanner._boto_config(session))
    assert client.meta.config.retries.get("total_max_attempts") == 1


# --------------------------------------------------------------------------
# 5. An assumed session ignores a stale AWS_PROFILE
# --------------------------------------------------------------------------

def test_assumed_session_ignores_a_stale_aws_profile(tmp_path, monkeypatch):
    """Bug: the assumed session was built on a fresh botocore session reading the
    environment's AWS_PROFILE: a stale value raised ProfileNotFound after a
    successful AssumeRole (exit 3 although aws_profile was set explicitly)."""
    import boto3
    from datetime import datetime, timedelta, timezone
    from kosty.providers.aws import assume
    config = tmp_path / "config"
    config.write_text("[profile base]\nregion = us-east-1\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    base = boto3.Session(profile_name="base")
    monkeypatch.setenv("AWS_PROFILE", "stale-profile-that-does-not-exist")
    expiry = (datetime.now(timezone.utc) + timedelta(hours=1)).isoformat()
    metadata = {"access_key": "ASIAFAKE", "secret_key": "s", "token": "t", "expiry_time": expiry}
    with patch.object(assume, "_fetcher", return_value=lambda: metadata):
        session = assume.assumed_session(base, "arn:aws:iam::123456789012:role/A", "kosty", "us-east-1")
    assert session.get_credentials().access_key == "ASIAFAKE"


# --------------------------------------------------------------------------
# 6. A failing credential_process says why
# --------------------------------------------------------------------------

def test_failing_credential_process_reason_is_printed(tmp_path, monkeypatch):
    """Bug: has_credentials swallowed CredentialRetrievalError: "No AWS credentials
    found" instead of the process's error (vault token expired ...)."""
    class Broken(_FakeSession):
        def get_credentials(self):
            raise CredentialRetrievalError(provider="custom-process", error_msg="vault: token expired")

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=Broken()):
        result = _cli(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n", ["ec2", "audit"])
    assert result.exit_code == 3
    assert "vault: token expired" in result.output


# --------------------------------------------------------------------------
# 7. The loader runs the verified bytes, never a cached .pyc
# --------------------------------------------------------------------------

def test_loader_ignores_a_shadowing_pyc(tmp_path, capsys):
    """Bug: the loader hashed the .py, then imported through the import system,
    which runs __pycache__/*.pyc when mtime and size match: a crafted .pyc ran
    instead of the verified source."""
    from kosty.core.loader import PluginLoader
    plugins = tmp_path / "plugins"
    plugins.mkdir()
    good = "# a harmless plugin file, long enough to be loaded by the loader\nprint('GOOD code ran!')\n"
    evil = "# a harmless plugin file, long enough to be loaded by the loader\nprint('EVIL code ran!')\n"
    path = plugins / "check_x.py"
    path.write_text(evil)
    stat = os.stat(path)
    # TIMESTAMP: with SOURCE_DATE_EPOCH set, py_compile writes a checked-hash .pyc
    # the import system rejects on its own (the test could not fail).
    py_compile.compile(str(path), cfile=importlib.util.cache_from_source(str(path)),
                       invalidation_mode=py_compile.PycInvalidationMode.TIMESTAMP)
    path.write_text(good)
    os.utime(path, (stat.st_atime, stat.st_mtime))
    (plugins / "plugins.sha256").write_text(hashlib.sha256(good.encode()).hexdigest() + "  check_x.py\n")
    PluginLoader().load_directory(str(plugins))
    out = capsys.readouterr().out
    assert "GOOD code ran!" in out and "EVIL" not in out


# --------------------------------------------------------------------------
# 8. Per-service reports: summary, one name for JSON and CSV
# --------------------------------------------------------------------------

def test_per_service_report_counts_the_scanned_account_and_shares_one_name(tmp_path, monkeypatch):
    """Bug: per-service JSON had no summary.total_accounts (the dashboard showed 0
    accounts for a clean scan) and --output all named JSON and CSV separately."""
    from kosty.providers.aws import session_utils
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch.object(session_utils, "get_account_id", return_value="123456789012"), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()):
        _cli(tmp_path, monkeypatch, "default:\n  regions: [us-east-1]\n", ["ec2", "audit", "--output", "all"])
    reports = sorted(n for n in os.listdir(tmp_path) if n.endswith((".json", ".csv")))
    assert len(reports) == 2 and reports[0].rsplit(".", 1)[0] == reports[1].rsplit(".", 1)[0], reports
    data = json.loads(pathlib.Path(tmp_path / [n for n in reports if n.endswith(".json")][0]).read_text(encoding="utf-8"))
    assert data["summary"]["total_accounts"] == 1


# --------------------------------------------------------------------------
# 9. mfa_serial without role_arn
# --------------------------------------------------------------------------

def test_mfa_serial_without_role_arn_is_reported(tmp_path, capsys):
    """mfa_serial only applies to role_arn: alone it was silently ignored."""
    from kosty.core.config import ConfigManager
    config = tmp_path / "k.yaml"
    config.write_text("default:\n  mfa_serial: arn:aws:iam::123456789012:mfa/me\n")
    ConfigManager(config_file=str(config))
    assert "mfa_serial" in capsys.readouterr().err
