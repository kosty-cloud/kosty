"""Regression tests for lot 57 (3.13.1, iteration 6): core findings of the 12th audit."""

import os
import subprocess
import sys
import threading
import time
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

ROLE = "arn:aws:iam::123456789012:role/Audit"
MFA = "arn:aws:iam::123456789012:mfa/me"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _scanner_factory(events, seconds=0.2):
    def factory(*args, **kwargs):
        scanner = MagicMock()

        async def scan():
            events.append(("scan-start", time.monotonic()))
            time.sleep(seconds)
            events.append(("scan-end", time.monotonic()))
            reporter = MagicMock()
            reporter.results = {}
            return reporter
        scanner.run_comprehensive_scan.side_effect = scan
        scanner.errors = []
        scanner.loader_errors = []
        return scanner
    return factory


def _runner(tmp_path, config):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    path = tmp_path / "kosty.yaml"
    path.write_text(config)
    return MultiProfileRunner(config_file=str(path))


def _mfa_profiles(count):
    return "profiles:\n" + "".join(f"  p{i}:\n    role_arn: {ROLE}\n    mfa_serial: {MFA}\n"
                                   "    regions: [us-east-1]\n" for i in range(count))


def _fake_session():
    session = MagicMock()
    session.get_credentials.return_value = object()
    return session


# --------------------------------------------------------------------------
# 1. --profiles: a profile's MFA session is made when it gets a slot
# --------------------------------------------------------------------------

def test_queued_profile_assumes_its_role_when_its_scan_starts(tmp_path):
    """Bug (lot 54): every MFA session was made up front: a queued profile's
    credentials aged during the earlier scans (ExpiredToken mid-scan)."""
    from kosty.providers.aws import session_utils
    events = []

    def assume(*args, **kwargs):
        events.append(("assume", time.monotonic(), threading.current_thread() is threading.main_thread()))
        return _fake_session()

    def ask(prompt=""):
        events.append(("prompt", time.monotonic(), threading.current_thread() is threading.main_thread()))
        return "123456"

    runner = _runner(tmp_path, _mfa_profiles(3))
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=assume), patch("builtins.input", ask), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.core.multi_profile_runner.EngineScanner", side_effect=_scanner_factory(events)):
        runner.run_parallel({}, max_parallel=1)
    kinds = [e[0] for e in events if e[0] != "scan-end"]
    assert kinds == ["prompt", "assume", "scan-start"] * 3, kinds
    assumes = [e for e in events if e[0] == "assume"]
    ends = [e[1] for e in events if e[0] == "scan-end"]
    assert all(e[2] for e in events if e[0] in ("prompt", "assume"))   # main thread only
    assert assumes[1][1] >= ends[0] and assumes[2][1] >= ends[1]       # fresh when its scan starts
    assert set(runner.results) == {"p0", "p1", "p2"}


@pytest.mark.parametrize("setup", ["env", "chain", "aws_profile+role_arn"])
def test_aws_config_mfa_prompts_in_the_main_thread_whatever_the_path(tmp_path, monkeypatch, setup):
    """Bug: only a kosty.yaml aws_profile with its own mfa_serial was prepared: with
    AWS_PROFILE, a source_profile chain or aws_profile + role_arn, botocore asked
    the code in a worker thread (Ctrl-C hung)."""
    config = tmp_path / "awsconfig"
    config.write_text("[profile src]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\nregion = us-east-1\n"
                      f"[profile mfa]\nrole_arn = {ROLE}\nsource_profile = src\nmfa_serial = {MFA}\n"
                      "region = us-east-1\n"
                      f"[profile chained]\nrole_arn = {ROLE}\nsource_profile = mfa\nregion = us-east-1\n")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(config))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "none"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    block = {"env": "    regions: [us-east-1]\n",
             "chain": "    aws_profile: chained\n    regions: [us-east-1]\n",
             "aws_profile+role_arn": f"    aws_profile: mfa\n    role_arn: {ROLE}\n    regions: [us-east-1]\n"}[setup]
    if setup == "env":
        monkeypatch.setenv("AWS_PROFILE", "mfa")
    threads = []

    def prompt(self):
        threads.append(threading.current_thread() is threading.main_thread())
        raise KeyboardInterrupt   # Ctrl-C at botocore's prompt

    import botocore.credentials
    runner = _runner(tmp_path, f"profiles:\n  a:\n{block}")
    with patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs", prompt), \
            pytest.raises(KeyboardInterrupt):
        runner.run_parallel({}, max_parallel=2)
    assert threads == [True]


# --------------------------------------------------------------------------
# 2. A ~/.aws/config MFA role: wrong code exits 3, STS down 5, before the scan
# --------------------------------------------------------------------------

def _aws_config_mfa(tmp_path, monkeypatch):
    config = tmp_path / "awsconfig"
    config.write_text("[profile src]\naws_access_key_id = AKIAFAKE\naws_secret_access_key = x\nregion = us-east-1\n"
                      f"[profile mfa]\nrole_arn = {ROLE}\nsource_profile = src\nmfa_serial = {MFA}\n"
                      "region = us-east-1\n")
    for name, value in {"AWS_CONFIG_FILE": str(config), "AWS_SHARED_CREDENTIALS_FILE": str(tmp_path / "none"),
                        "AWS_MAX_ATTEMPTS": "1", "AWS_ENDPOINT_URL": "http://127.0.0.1:9",
                        "AWS_EC2_METADATA_DISABLED": "true"}.items():
        monkeypatch.setenv(name, value)
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  aws_profile: mfa\n  regions: [us-east-1]\n")


@pytest.mark.parametrize("failure,code", [
    (ClientError({"Error": {"Code": "AccessDenied", "Message": "MultiFactorAuthentication failed"}}, "AssumeRole"), 3),
    (None, 5),   # the fake endpoint refuses the connection: STS unreachable
])
def test_aws_config_mfa_failure_exits_before_the_scan(tmp_path, monkeypatch, failure, code):
    """Bug: the first failure was swallowed, botocore's one-shot MFA refresher then
    failed every check ("Cannot refresh credentials: MFA token required"): exit 1."""
    import botocore.credentials
    from kosty.cli import cli
    _aws_config_mfa(tmp_path, monkeypatch)
    scanned = []
    patches = [patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_assume_role_kwargs",
                            lambda self: {"RoleArn": ROLE, "RoleSessionName": "kosty", "SerialNumber": MFA,
                                          "TokenCode": "000000"}),
               patch("kosty.cli.utils._run_scan", lambda *a, **k: scanned.append(1))]
    if failure is not None:
        patches.append(patch.object(botocore.credentials.AssumeRoleCredentialFetcher, "_get_credentials",
                                    side_effect=failure))
    for p in patches:
        p.start()
    try:
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ec2", "audit"])
    finally:
        for p in patches:
            p.stop()
    assert result.exit_code == code, result.output
    assert scanned == []


def test_mfa_refresh_failure_is_a_credentials_error():
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(["aws-ec2-001 [us-east-1]: RefreshWithMFAUnsupportedError: Cannot refresh "
                                 "credentials: MFA token required"]) == 3


# --------------------------------------------------------------------------
# 3. --profiles: reports that cannot be written keep 3 / 4 / 5
# --------------------------------------------------------------------------

def test_profiles_report_write_failure_keeps_the_credentials_code(tmp_path, monkeypatch):
    from kosty.cli import cli
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")

    def run(self, cli_args, max_parallel=3, group_args=None):
        self.errors["default"] = {"profile": "default", "status": "error", "error": "no creds", "credentials": True}
        return {}

    with patch.object(MultiProfileRunner, "run_parallel", run), \
            patch.object(MultiProfileRunner, "save_reports", side_effect=OSError("disk full")):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles", "--output", "json"])
    assert result.exit_code == 3, result.output


# --------------------------------------------------------------------------
# 4. `python -m kosty --help` names the program kosty
# --------------------------------------------------------------------------

def test_python_m_kosty_names_the_program_kosty():
    out = subprocess.run([sys.executable, "-m", "kosty", "--help"], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60,
                         cwd=ROOT, env=dict(os.environ, PYTHONPATH=ROOT))
    assert out.stdout.startswith("Usage: kosty "), out.stdout[:80]
