"""Regression tests for lot 74 (3.13.1, 18th audit): core findings."""

import asyncio
import os
import subprocess
import sys
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

from kosty.core.models import ScanResult

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _cli(tmp_path, monkeypatch, args, config="default:\n  regions: [us-east-1]\n"):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(config)
    return CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)


# --------------------------------------------------------------------------
# 1. SIGTERM exits 143, Ctrl-C keeps 1
# --------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
@pytest.mark.parametrize("sig,code", [("SIGTERM", 143), ("SIGINT", 1)])
def test_signal_exit_codes(sig, code):
    """Bug (lot 72): SIGTERM exited 1 ("general error"); it was 143 (killed by it),
    which systemd and CI wrappers read as a clean stop."""
    script = (
        "import os, signal, sys, time\n"
        "from kosty import cli as m\n"
        "@m.cli.command('boom')\n"
        "def boom():\n"
        f"    os.kill(os.getpid(), signal.{sig})\n"
        "    time.sleep(5)\n"
        "sys.argv = ['kosty', 'boom']\n"
        "m.main()\n")
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30,
                         cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    assert out.returncode == code and "Aborted!" in out.stderr


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_an_ignored_sigterm_stays_ignored():
    script = (
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGTERM, signal.SIG_IGN)\n"
        "from kosty import cli as m\n"
        "@m.cli.command('wait')\n"
        "def wait():\n"
        "    os.kill(os.getpid(), signal.SIGTERM)\n"
        "    time.sleep(0.5)\n"
        "    print('still running')\n"
        "sys.argv = ['kosty', 'wait']\n"
        "m.main()\n")
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30,
                         cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    assert out.returncode == 0 and "still running" in out.stdout


# --------------------------------------------------------------------------
# 2. Credentials error reasons: no empty or multi-line reason
# --------------------------------------------------------------------------

@pytest.mark.parametrize("error,text", [(EOFError(), "(EOFError)"),
                                        (RuntimeError("vault: token expired\n"), "vault: token expired")])
def test_credentials_reason_is_clean(error, text):
    from kosty.providers.aws.session_utils import describe_credentials_error
    _kind, message = describe_credentials_error(error)
    assert text in message and "\n" not in message and ": )" not in message


# --------------------------------------------------------------------------
# 3. Per-service organization scans: abort and accounts not scanned
# --------------------------------------------------------------------------

def _per_service(tmp_path, monkeypatch, errors):
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult(errors=list(errors))):
        return _cli(tmp_path, monkeypatch, ["ec2", "audit", "--organization", "--output", "console"])


def test_organization_abort_is_not_a_failed_check(tmp_path, monkeypatch):
    result = _per_service(tmp_path, monkeypatch, ["organization: access validation failed: ClientError: AccessDenied"])
    assert "check(s) could not complete" not in result.output
    assert result.output.count("access validation failed") == 0   # explained once, by the scanner


def test_accounts_not_scanned_are_named(tmp_path, monkeypatch):
    errors = ["111111111111: account not scanned: ClientError: AccessDenied",
              "222222222222: account not scanned: ClientError: AccessDenied"]
    result = _per_service(tmp_path, monkeypatch, errors)
    assert "✗ 111111111111: account not scanned" in result.output
    assert "check(s) could not complete" not in result.output
    assert "2 account(s) could not run" in result.output


# --------------------------------------------------------------------------
# 4. --profiles: no interleaved "Aborting." block per failed role
# --------------------------------------------------------------------------

def test_profiles_role_failure_prints_no_aborting_block(tmp_path, monkeypatch):
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
    config = "profiles:\n" + "".join(f"  p{i}:\n    role_arn: arn:aws:iam::123456789012:role/A\n"
                                      "    regions: [us-east-1]\n" for i in range(3))
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error):
        result = _cli(tmp_path, monkeypatch, ["audit", "--profiles"], config=config)
    assert result.exit_code == 3
    assert "Aborting" not in result.output and result.output.count("✗ Failed") == 3


def test_single_run_role_failure_keeps_its_block(tmp_path, monkeypatch):
    error = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=error):
        result = _cli(tmp_path, monkeypatch, ["ec2", "audit"],
                      config="default:\n  role_arn: arn:aws:iam::123456789012:role/A\n  regions: [us-east-1]\n")
    assert result.exit_code == 3 and "Cannot proceed without valid role access" in result.output


# --------------------------------------------------------------------------
# 5. An empty --regions / --region is an error
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["--regions", ""], ["--regions", ","], ["--region", " , "]])
def test_empty_regions_option_is_a_usage_error(tmp_path, monkeypatch, args):
    result = _cli(tmp_path, monkeypatch, ["audit"] + args)
    assert result.exit_code == 2 and "empty" in result.output
