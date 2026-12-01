"""Regression tests for lot 67 (3.13.1, 16th audit): core findings."""

import os
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from tests.test_regress_lot57_core import MFA, ROLE, _aws_config_mfa, _runner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _runner_split():
    try:
        return CliRunner(mix_stderr=False)
    except TypeError:   # click >= 8.2: stdout and stderr are always separate
        return CliRunner()


# --------------------------------------------------------------------------
# 1. Ctrl-C does not wait for AWS calls in flight
# --------------------------------------------------------------------------

def test_ctrl_c_exits_without_joining_busy_worker_threads():
    """Bug: after Ctrl-C the interpreter joined the scan's worker threads, still
    waiting on AWS calls (118 s with unanswered endpoints)."""
    script = (
        "import sys, threading, time\n"
        "from kosty import cli as m\n"
        "threading.Thread(target=time.sleep, args=(30,)).start()   # a check waiting on AWS\n"
        "import os, signal\n"
        "@m.cli.command('boom')\n"
        "def boom():\n"
        "    print('scan output before ctrl-c')   # redirected stdout must be flushed\n"
        "    os.kill(os.getpid(), signal.SIGINT)   # Ctrl-C\n"
        "    time.sleep(5)\n"
        "sys.argv = ['kosty', 'boom']\n"
        "m.main()\n")
    start = time.monotonic()
    out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=25,
                         cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    assert time.monotonic() - start < 10
    assert out.returncode == 1 and "Aborted!" in out.stderr
    assert "scan output before ctrl-c" in out.stdout


def test_entry_points_use_main():
    with open(os.path.join(ROOT, "pyproject.toml"), encoding="utf-8") as fh:
        assert 'kosty = "kosty.cli:main"' in fh.read()


# --------------------------------------------------------------------------
# 2. --profiles: MFA profiles keep the hint; non-MFA profiles do not wait
# --------------------------------------------------------------------------

def test_profiles_refused_mfa_role_keeps_the_trust_policy_hint(tmp_path, monkeypatch):
    """Bug (lot 62): the main-thread preparation of an MFA profile printed the raw
    botocore error, without the trust-policy hint of the single run."""
    import botocore.credentials
    from botocore.exceptions import ClientError
    _aws_config_mfa(tmp_path, monkeypatch)
    runner = _runner(tmp_path, "profiles:\n  a:\n    aws_profile: mfa\n    regions: [us-east-1]\n")
    with patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs",
                      lambda self: {"RoleArn": ROLE, "RoleSessionName": "kosty", "SerialNumber": MFA,
                                    "TokenCode": "123456"}), \
            patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_get_credentials",
                         side_effect=ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "AssumeRole")):
        runner.run_parallel({}, max_parallel=1)
    assert "trust policy" in runner.errors["a"]["error"] and runner.errors["a"]["credentials"]


def test_profiles_without_mfa_start_before_an_mfa_prompt(tmp_path):
    """Bug: profiles listed after an MFA profile waited for its code although
    slots were free (the guide said they do not)."""
    started = []
    both = threading.Event()

    def fake(self, profile, cli_args, prepared=None):
        started.append(profile)
        if {"a", "b"} <= set(started):
            both.set()
        return {"profile": profile, "status": "success", "errors": [], "total_issues": 0, "total_savings": 0,
                "timestamp": "", "reporter": None}

    seen_at_prompt = []

    def ask(prompt=""):
        seen_at_prompt.append(both.wait(5))
        return "123456"

    from kosty.core.multi_profile_runner import MultiProfileRunner
    config = (f"profiles:\n  m:\n    role_arn: {ROLE}\n    mfa_serial: {MFA}\n    regions: [us-east-1]\n"
              "  a:\n    regions: [us-east-1]\n  b:\n    regions: [us-east-1]\n")
    runner = _runner(tmp_path, config)
    with patch.object(MultiProfileRunner, "_run_profile_audit", fake), patch("builtins.input", ask), \
            patch("kosty.providers.aws.assume.assumed_session", return_value=MagicMock()):
        runner.run_parallel({}, max_parallel=3)
    assert seen_at_prompt == [True]


# --------------------------------------------------------------------------
# 3. botocore's MFA prompt without a terminal: a clear message
# --------------------------------------------------------------------------

@pytest.mark.parametrize("error", [EOFError(), RuntimeError("input(): lost sys.stdin"),
                                   AttributeError("'NoneType' object has no attribute 'readline'")])
def test_mfa_prompt_without_terminal_is_explained(error):
    from kosty.providers.aws.session_utils import describe_credentials_error
    kind, message = describe_credentials_error(error)
    assert kind == "credentials" and "no terminal" in message


def test_shared_description_keeps_hints_and_unavailable():
    from botocore.exceptions import ClientError, EndpointConnectionError, SSOTokenLoadError
    from kosty.providers.aws.session_utils import describe_credentials_error
    assert describe_credentials_error(EndpointConnectionError(endpoint_url="https://sts"))[0] == "unavailable"
    assert "aws sso login" in describe_credentials_error(SSOTokenLoadError(error_msg="expired"))[1]
    assert "trust policy" in describe_credentials_error(
        ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "AssumeRole"))[1]


# --------------------------------------------------------------------------
# 4. --profile with --profiles is refused; save-location abort on stderr
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["audit", "--profiles", "--profile", "x"], ["--profile", "x", "audit", "--profiles"]])
def test_profile_with_profiles_is_a_usage_error(tmp_path, monkeypatch, args):
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + args)
    assert result.exit_code == 2 and "--profiles" in result.output


def test_save_location_abort_goes_to_stderr(tmp_path, monkeypatch):
    from kosty.cli import cli
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    session = MagicMock()
    session.get_credentials.return_value = object()

    async def refuse(*args, **kwargs):
        return False

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.core.storage.StorageManager.validate_save_location", refuse):
        result = _runner_split().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--output", "json",
                                              "--save-to", "out/"])
    assert result.exit_code == 1
    assert "Save location validation failed" not in result.stdout
    from importlib.metadata import version
    if tuple(int(x) for x in version("click").split(".")[:2]) >= (8, 1):
        # click 8.0's runner leaves the separate stderr empty here
        assert "Save location validation failed" in result.stderr


def test_engine_stops_waiting_for_a_stuck_check_after_cancel():
    """Bug: as_completed() waited for the next check to finish: after Ctrl-C the
    engine thread (joined by asyncio.run) waited up to a read timeout x retries."""
    from concurrent.futures import ThreadPoolExecutor
    from kosty.core.engine import ScanCancelled, ScanEngine
    engine = ScanEngine(max_workers=1)
    release = threading.Event()
    executor = ThreadPoolExecutor(max_workers=1)
    try:
        future = executor.submit(release.wait, 10)   # a check stuck on AWS
        threading.Timer(0.3, engine.cancel).start()
        start = time.monotonic()
        with pytest.raises(ScanCancelled):
            for _ in engine._completed({future: None}):
                pass
        assert time.monotonic() - start < 6   # the stuck check alone waits 10 s
    finally:
        release.set()
        executor.shutdown(wait=True)
