"""Regression tests for lot 60 (3.13.1, iteration 7): core findings of the 13th audit."""

import threading
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from tests.test_regress_lot57_core import ROLE, MFA, _aws_config_mfa, _fake_session, _runner, _scanner_factory


# --------------------------------------------------------------------------
# 1. --profiles: profiles without MFA resolve their credentials in parallel
# --------------------------------------------------------------------------

def test_profiles_without_mfa_are_prepared_in_their_workers(tmp_path):
    """Bug (lot 57): every profile's credentials (AssumeRole, SSO, credential_process,
    instance metadata) were resolved one after the other in the main thread."""
    from kosty.providers.aws import session_utils
    threads = []

    def assume(*args, **kwargs):
        threads.append(threading.current_thread() is threading.main_thread())
        return _fake_session()

    config = "profiles:\n" + "".join(f"  p{i}:\n    role_arn: {ROLE}\n    regions: [us-east-1]\n" for i in range(3))
    runner = _runner(tmp_path, config)
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=assume), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_scanner_factory([])):
        runner.run_parallel({}, max_parallel=3)
    assert threads == [False, False, False]
    assert set(runner.results) == {"p0", "p1", "p2"}


# --------------------------------------------------------------------------
# 2. --profiles: a ~/.aws/config MFA role with STS down exits 5
# --------------------------------------------------------------------------

def test_profiles_aws_config_mfa_with_sts_down_exits_5(tmp_path, monkeypatch):
    """The "STS unreachable -> 5" branch of the main-thread preparation was untested."""
    import botocore.credentials
    from kosty.cli import cli
    _aws_config_mfa(tmp_path, monkeypatch)
    with patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs",
                      lambda self: {"RoleArn": ROLE, "RoleSessionName": "kosty", "SerialNumber": MFA,
                                    "TokenCode": "123456"}):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"])
    assert result.exit_code == 5, result.output


def test_profiles_with_every_region_excluded_still_exit_1(tmp_path, monkeypatch):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(
        f"default:\n  role_arn: {ROLE}\n  mfa_serial: {MFA}\n  regions: [us-east-1]\n  exclude:\n    regions: [us-east-1]\n")
    with patch("builtins.input", return_value="123456"):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"])
    assert result.exit_code == 1, result.output
    assert "IndexError" not in result.output


# --------------------------------------------------------------------------
# 3. No credentials: the chain is looked up once
# --------------------------------------------------------------------------

def test_missing_credentials_are_looked_up_once(tmp_path, monkeypatch):
    """Bug: session_or_exit looked the chain up twice (instance metadata probed twice)."""
    from kosty.cli import cli
    session = MagicMock()
    session.get_credentials.return_value = None
    session.region_name = "us-east-1"
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ec2", "audit"])
    assert result.exit_code == 3
    assert session.get_credentials.call_count == 1


# --------------------------------------------------------------------------
# 4. The kosty.yaml MFA prompt goes to stderr
# --------------------------------------------------------------------------

def test_mfa_prompt_is_written_to_stderr(capsys):
    from kosty.core.config import ConfigManager
    manager = ConfigManager.__new__(ConfigManager)
    manager.profile = "p"
    manager.get = lambda key, default=None: MFA if key == "mfa_serial" else default
    with patch("builtins.input", return_value="123456"):
        assert manager.read_mfa_token() == "123456"
    captured = capsys.readouterr()
    assert "Enter MFA token" in captured.err and "Enter MFA token" not in captured.out
