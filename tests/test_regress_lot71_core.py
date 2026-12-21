"""Regression tests for lot 71 (3.13.1, 17th audit): core findings."""

import asyncio
import os
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. Only a lost stdin is "no terminal"; other RuntimeErrors keep their reason
# --------------------------------------------------------------------------

def test_expired_refreshed_credentials_are_not_reported_as_no_terminal():
    """Bug (lot 67): every RuntimeError became "an MFA code is required but no
    terminal is available" (e.g. a credential_process returning expired keys)."""
    from kosty.providers.aws.session_utils import describe_credentials_error
    kind, message = describe_credentials_error(
        RuntimeError("Credentials were refreshed, but the refreshed credentials are still expired."))
    assert kind == "credentials" and "no terminal" not in message and "still expired" in message


def test_lost_stdin_is_no_terminal_with_its_reason():
    from kosty.providers.aws.session_utils import describe_credentials_error
    _kind, message = describe_credentials_error(RuntimeError("input(): lost sys.stdin"))
    assert "no terminal" in message and "lost sys.stdin" in message


# --------------------------------------------------------------------------
# 2. An ignored SIGINT stays ignored
# --------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_main_keeps_an_ignored_sigint():
    """Bug (lot 67): main() replaced an inherited SIG_IGN (a background job of a
    script) by its handler: SIGINT aborted the scan."""
    script = (
        "import os, signal, sys, time\n"
        "signal.signal(signal.SIGINT, signal.SIG_IGN)   # as inherited by a background job\n"
        "from kosty import cli as m\n"
        "@m.cli.command('wait')\n"
        "def wait():\n"
        "    os.kill(os.getpid(), signal.SIGINT)\n"
        "    time.sleep(0.5)\n"
        "    print('still running')\n"
        "sys.argv = ['kosty', 'wait']\n"
        "m.main()\n")
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=30,
                         cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    assert out.returncode == 0 and "still running" in out.stdout


# --------------------------------------------------------------------------
# 3. An S3 call stuck on the network does not hold a cancelled save
# --------------------------------------------------------------------------

def test_cancelled_s3_call_does_not_wait_for_the_thread():
    """Bug: `with ThreadPoolExecutor()` joined the S3 call on cancel: Ctrl-C waited
    for an endpoint that does not answer (59 s)."""
    from kosty.core.storage import _in_thread
    release = threading.Event()

    async def scenario():
        task = asyncio.ensure_future(_in_thread(lambda: release.wait(10)))
        await asyncio.sleep(0.2)
        task.cancel()
        start = time.monotonic()
        with pytest.raises(asyncio.CancelledError):
            await task
        return time.monotonic() - start

    try:
        assert asyncio.run(scenario()) < 2
    finally:
        release.set()


# --------------------------------------------------------------------------
# 4. Organization failures on stderr; --save-to with console output is explained
# --------------------------------------------------------------------------

def test_organization_failure_messages_go_to_stderr(capsys):
    from kosty.core.engine_scanner import EngineScanner
    from botocore.exceptions import ClientError
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    with patch.object(EngineScanner, "_org_session", side_effect=ClientError(
            {"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListAccounts")):
        assert asyncio.run(scanner._list_org_accounts(MagicMock())) == []
    captured = capsys.readouterr()
    assert "Failed to list accounts" in captured.err and "Failed to list accounts" not in captured.out


def test_save_to_with_console_output_is_explained(tmp_path, monkeypatch):
    from kosty.cli import cli
    from kosty.core.models import ScanResult
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.utils._run_scan", return_value=ScanResult()):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ec2", "audit", "--output", "console",
                                          "--save-to", "reports/"])
    assert "is ignored: the output is console" in result.output
    assert not (tmp_path / "reports").exists()
