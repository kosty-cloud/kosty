"""Regression tests for lot 23 (3.11.0): core, CLI and config findings of the 4th audit."""

import asyncio
import datetime
import os
import subprocess
import sys
import signal
import threading
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from botocore.exceptions import ClientError
from click.testing import CliRunner

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# --------------------------------------------------------------------------
# 1. Exit codes: failed checks and accounts not scanned
# --------------------------------------------------------------------------

CONTAINED = " (check continued; results may be incomplete)"


@pytest.mark.parametrize("errors,code", [
    (["aws-ec2-001 [us-east-1]: ReadTimeoutError: Read timeout on endpoint URL"], 5),
    (["aws-ec2-001 [us-east-1]: ClientError: An error occurred (ThrottlingException): Rate exceeded"], 5),
    (["aws-ebs-001 [us-east-1]: ClientError: An error occurred (RequestLimitExceeded): Request limit"], 5),
    (["aws-ec2-001 [us-east-1]: KeyError: 'Reservations'"], 1),
    (["111111111111: aws-ec2-001 [us-east-1]: KeyError: 'Reservations'"], 1),
    (["222222222222: account not scanned: ClientError: An error occurred (RegionDisabledException)"], 1),
    (["222222222222: account not scanned: ReadTimeoutError: Read timeout"], 5),
    # contained (the check went on): unchanged, 0
    (["aws-ec2-001 [us-east-1]: ClientError: An error occurred (ThrottlingException)" + CONTAINED], 0),
    (["aws-ec2-001 [us-east-1]: KeyError: 'x'" + CONTAINED], 0),
    ([], 0),
])
def test_failed_checks_and_unscanned_accounts_change_the_exit_code(errors, code):
    """Bug: a check that failed outright (timeout, throttling, plugin bug) or
    an organization account that could not be scanned left the exit code at
    0: in CI an incomplete scan passed as a success. Expected: 5 for network
    / throttling causes, 1 otherwise; contained errors unchanged (0)."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(errors) == code


def test_per_service_org_scan_marks_unscanned_accounts(tmp_path):
    """Bug: `ec2 audit --organization` with an account whose AssumeRole failed
    for a non-IAM reason exited 0."""
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\n")

    def assume(_session, account):
        if account == "222222222222":
            raise ClientError({"Error": {"Code": "RegionDisabledException", "Message": "STS not activated"}},
                              "AssumeRole")
        return MagicMock()

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch.object(EngineScanner, "_load_plugins"), \
            patch("kosty.cli.utils._ensure_plugins_loaded", return_value=[]), \
            patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", AsyncMock(return_value=["111111111111", "222222222222"])), \
            patch.object(EngineScanner, "_caller_account", AsyncMock(return_value="")), \
            patch.object(EngineScanner, "_assume_role", AsyncMock(side_effect=assume)):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "ec2", "audit", "--organization"])
    assert outcome.exit_code == 1, outcome.output


def test_profiles_with_refused_plugins_exit_1(tmp_path, monkeypatch, clean_registry):
    """Bug: strict_plugins refusing plugins made `kosty audit` exit 1 but
    `kosty audit --profiles` exit 0. (clean_registry: every plugin refused, no
    check runs, whatever earlier tests registered; lot 158: the ~150 checks
    left by them ran over the MagicMock session and once hung the suite.)"""
    from kosty.cli import cli
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "kosty.yaml"
    config.write_text("default:\n  strict_plugins: true\n  regions: [us-east-1]\nprofiles:\n  a: {}\n")
    with patch("kosty.core.loader.PluginLoader._load_manifest", return_value=None), \
            patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "audit", "--profiles"])
    assert outcome.exit_code == 1, outcome.output
    assert clean_registry.count == 0   # every plugin refused: no check ran


# --------------------------------------------------------------------------
# 2. Session / STS region after exclusions
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [["audit"], ["ec2", "audit"]])
def test_session_region_skips_excluded_regions(tmp_path, args):
    """Bug: the session (and STS) used the first configured region even when
    exclude.regions removed it (an opt-in region not enabled): the run
    failed before scanning. Expected: the first region actually scanned."""
    from kosty.cli import cli
    config = tmp_path / "kosty.yaml"
    config.write_text("default:\n  regions: [me-south-1, eu-west-1]\nexclude:\n  regions: [me-south-1]\n")
    seen = []

    def session_or_exit(ctx, cm, region=None):
        seen.append(region)
        ctx.exit(0)

    with patch("kosty.cli.session_or_exit", side_effect=session_or_exit), \
            patch("kosty.cli.utils.session_or_exit", side_effect=session_or_exit):
        CliRunner().invoke(cli, ["--config-file", str(config)] + args)
    assert seen == ["eu-west-1"]


# --------------------------------------------------------------------------
# 3. profiles: default:
# --------------------------------------------------------------------------

def test_profiles_default_block_is_applied(tmp_path):
    """Bug: a `profiles: default:` block was silently ignored: `kosty audit`
    then scanned with the ambient credentials, without its role or regions."""
    from kosty.core.config import ConfigManager
    config = tmp_path / "kosty.yaml"
    config.write_text("profiles:\n  default:\n    regions: [eu-west-1]\n"
                      "    role_arn: arn:aws:iam::123456789012:role/Audit\n  other: {}\n")
    manager = ConfigManager(config_file=str(config))
    assert manager.get("regions") == ["eu-west-1"]
    assert manager.get("role_arn") == "arn:aws:iam::123456789012:role/Audit"


def test_profiles_default_conflicting_with_default_is_an_error(tmp_path):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    config = tmp_path / "kosty.yaml"
    config.write_text("default:\n  regions: [us-east-1]\nprofiles:\n  default:\n    regions: [eu-west-1]\n")
    with pytest.raises(ConfigValidationError, match="default"):
        ConfigManager(config_file=str(config))


def test_profiles_runs_the_profiles_default_block(tmp_path):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    config = tmp_path / "kosty.yaml"
    config.write_text("profiles:\n  default:\n    regions: [eu-west-1]\n  prod: {}\n")
    assert sorted(MultiProfileRunner(config_file=str(config)).profiles) == ["default", "prod"]


# --------------------------------------------------------------------------
# 4. Ctrl-C during audit --profiles
# --------------------------------------------------------------------------

def test_ctrl_c_stops_queued_profiles(tmp_path):
    """Bug: the `with ThreadPoolExecutor` exit waited for every queued
    profile: Ctrl-C at 0.3 s still started all 6 profiles."""
    from kosty.core.multi_profile_runner import MultiProfileRunner
    config = tmp_path / "k.yaml"
    config.write_text("profiles:\n" + "".join(f"  p{i}: {{}}\n" for i in range(6)))
    started = []
    both_running = threading.Event()

    def fake(self, profile, cli_args, prepared=None):
        started.append(profile)
        if len(started) == 2:
            both_running.set()
        time.sleep(2.0)   # all 6 run: 3 x 2 s; stopped: about 2 s
        return {"profile": profile, "status": "success", "errors": [], "total_issues": 0, "total_savings": 0,
                "timestamp": "", "reporter": None}

    runner = MultiProfileRunner(config_file=str(config))
    # a real SIGINT (as Ctrl-C) once both workers run (a fixed 0.2 s timer
    # fired before the first one started on a loaded machine): it interrupts
    # the main thread's wait
    timer = threading.Thread(target=lambda: both_running.wait(10) and os.kill(os.getpid(), signal.SIGINT),
                             daemon=True)
    # 3.13.1: sessions are prepared in the main thread right before a profile
    # starts (MFA prompts); not under test here.
    with patch.object(MultiProfileRunner, "_run_profile_audit", fake), \
            patch.object(MultiProfileRunner, "_prepare_session", lambda self, profile, cli_args: None):
        timer.start()
        t0 = time.monotonic()
        with pytest.raises(KeyboardInterrupt):
            runner.run_parallel({}, max_parallel=2)
        elapsed = time.monotonic() - t0
    assert len(started) == 2, started   # the 4 queued profiles never start
    assert elapsed < 4.0


# --------------------------------------------------------------------------
# 5. Windows: output encoding
# --------------------------------------------------------------------------

def test_cli_survives_a_non_utf8_stdout(tmp_path):
    """Bug: with stdout redirected on Windows (cp1252), the first emoji
    crashed the CLI with UnicodeEncodeError."""
    from kosty.core.config import VALID_SERVICES as _VALID_SERVICES
    # every service excluded and fake static keys: the scan banner is printed, no AWS call is made
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\nexclude:\n  services: ["
                                         + ", ".join(sorted(_VALID_SERVICES)) + "]\n")
    from tests.test_regress_lot132_core import _fake_aws
    # the start-up STS check answered by a local fake STS (an unreachable STS now stops
    # the run before the banner, exit 5: lot 183)
    server, sts = _fake_aws('sts')
    env = dict(os.environ, PYTHONIOENCODING="cp1252", PYTHONPATH=ROOT, HOME=str(tmp_path),
               AWS_ACCESS_KEY_ID="AKIAFAKE", AWS_SECRET_ACCESS_KEY="fake",
               AWS_ENDPOINT_URL_STS=sts, AWS_MAX_ATTEMPTS="1",
               AWS_CONFIG_FILE=str(tmp_path / "none"), AWS_SHARED_CREDENTIALS_FILE=str(tmp_path / "none"))
    env.pop("AWS_PROFILE", None)
    try:
        out = subprocess.run([sys.executable, "-m", "kosty.cli", "audit"], cwd=tmp_path, env=env,
                             capture_output=True, timeout=60)
    finally:
        server.shutdown()
        server.server_close()
    assert b"UnicodeEncodeError" not in out.stderr, out.stderr[-500:]
    assert b"KOSTY" in out.stdout


# --------------------------------------------------------------------------
# 6. AssumeRole: duration_seconds
# --------------------------------------------------------------------------

@pytest.mark.parametrize("duration", [300, 899, 43201])
def test_duration_seconds_outside_aws_bounds_is_rejected(tmp_path, duration):
    """Bug: values AWS rejects (below 900 or above 43200) were accepted."""
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    config = tmp_path / "kosty.yaml"
    config.write_text(f"default:\n  role_arn: arn:aws:iam::123456789012:role/r\n  duration_seconds: {duration}\n")
    with pytest.raises(ConfigValidationError, match="duration_seconds"):
        ConfigManager(config_file=str(config))


def test_short_sessions_do_not_reassume_on_every_request():
    """Bug: with duration_seconds 900, botocore's 15-minute advisory refresh
    window was always reached: every signed request called AssumeRole."""
    from kosty.providers.aws.assume import assumed_session
    sts = MagicMock()

    def assume_role(**params):
        expiry = datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(seconds=params["DurationSeconds"])
        return {"Credentials": {"AccessKeyId": "AKIA", "SecretAccessKey": "s", "SessionToken": "t",
                                "Expiration": expiry}}

    sts.assume_role.side_effect = assume_role
    base = MagicMock()
    base.client.return_value = sts
    credentials = assumed_session(base, "arn:aws:iam::111111111111:role/r", "kosty", "us-east-1", 900).get_credentials()
    for _ in range(50):
        credentials.get_frozen_credentials()
    assert sts.assume_role.call_count == 1


# --------------------------------------------------------------------------
# 7. Config validation gaps
# --------------------------------------------------------------------------

def _config(tmp_path, text):
    from kosty.core.config import ConfigManager
    path = tmp_path / "kosty.yaml"
    path.write_text(text)
    return ConfigManager(config_file=str(path))


def test_unquoted_tag_values_match(tmp_path):
    """Bug: `value: true` / `value: 1234` (YAML bool / int) never matched the
    string tag values AWS returns."""
    manager = _config(tmp_path, "exclude:\n  tags:\n    - key: keep\n      value: true\n    - key: cc\n      value: 1234\n")
    assert manager.should_exclude_by_tags([{"Key": "keep", "Value": "true"}])
    assert manager.should_exclude_by_tags([{"Key": "cc", "Value": "1234"}])


@pytest.mark.parametrize("text,word", [
    ("exclude:\n  service: [ec2]\n", "service"),
    ("thresholds:\n  ec2_cpu_threshold: 5\n", "ec2_cpu_threshold"),
])
def test_unknown_exclude_and_threshold_keys_are_reported(tmp_path, capsys, text, word):
    """Bug: a misspelled `exclude:` key (service:) or threshold key
    (ec2_cpu_threshold) was ignored with no message."""
    _config(tmp_path, text)
    assert word in capsys.readouterr().err


def test_excluded_region_names_are_validated(tmp_path):
    from kosty.core.exceptions import ConfigValidationError
    with pytest.raises(ConfigValidationError, match="eu-west-l"):
        _config(tmp_path, "exclude:\n  regions: [eu-west-l]\n")


# --------------------------------------------------------------------------
# 8. Per-service commands: excluded service, negative values
# --------------------------------------------------------------------------

def test_per_service_command_honours_excluded_service(tmp_path):
    """Bug: `kosty ec2 audit` ran the EC2 checks although exclude.services
    listed ec2 (documented: "completely skipped")."""
    from kosty.cli import cli
    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\nexclude:\n  services: [ec2]\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch("kosty.core.engine.ScanEngine.run_service") as run_service:
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "ec2", "audit"])
    assert outcome.exit_code == 0, outcome.output
    assert not run_service.called
    assert "excluded" in outcome.output


@pytest.mark.parametrize("args", [["ec2", "audit", "--days", "-30"], ["ec2", "audit", "--cpu-threshold", "0"],
                                  ["rds", "audit", "--days", "0"]])
def test_negative_or_zero_values_are_rejected(args):
    from kosty.cli import cli
    assert CliRunner().invoke(cli, args).exit_code == 2


# --------------------------------------------------------------------------
# 9. Organization admin account = caller
# --------------------------------------------------------------------------

def test_org_admin_equal_to_caller_does_not_assume_a_role():
    """Bug: --org-admin-account-id set to the caller's own management account
    assumed OrganizationAccountAccessRole into itself and aborted."""
    from kosty.core.engine_scanner import EngineScanner
    base = MagicMock()
    base.client.return_value.list_accounts.return_value = {"Accounts": []}
    with patch.object(EngineScanner, "_load_plugins"):
        scanner = EngineScanner(True, ["us-east-1"], 2, org_admin_account_id="999999999999", session=base)
    with patch.object(EngineScanner, "_caller_account", AsyncMock(return_value="999999999999")), \
            patch.object(EngineScanner, "_assume_role", AsyncMock(side_effect=AssertionError("assumed"))):
        assert asyncio.run(scanner._validate_organization_access()) is True


def test_cli_org_admin_account_id_is_validated():
    from kosty.cli import cli
    outcome = CliRunner().invoke(cli, ["audit", "--organization", "--org-admin-account-id", "../etc"])
    assert outcome.exit_code == 2


def test_no_reports_after_an_aborted_organization_scan(tmp_path, monkeypatch):
    """Bug: after the organization validation failed, `audit --output json`
    still wrote empty reports and printed "All reports generated"."""
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    monkeypatch.chdir(tmp_path)
    config = tmp_path / "kosty.yaml"
    config.write_text("default: {}\n")
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=MagicMock()), \
            patch.object(EngineScanner, "_load_plugins"), \
            patch.object(EngineScanner, "_validate_organization_access", AsyncMock(return_value=False)):
        outcome = CliRunner().invoke(cli, ["--config-file", str(config), "audit", "--organization", "--output", "json"])
    assert outcome.exit_code == 1
    assert not list(tmp_path.glob("kosty_full_*.json"))


# --------------------------------------------------------------------------
# 10. Smaller items
# --------------------------------------------------------------------------

def test_save_to_directory_with_a_dot_in_its_name(tmp_path, monkeypatch):
    """Bug: --save-to reports/2026.11 (a directory not created yet) was taken
    as a file name and written as reports/2026.json."""
    from kosty.core.storage import StorageManager
    monkeypatch.chdir(tmp_path)
    path = asyncio.run(StorageManager().save_file("{}", "kosty_full.json", "reports/2026.11", "json"))
    assert path.endswith(os.path.join("2026.11", "kosty_full.json"))


def test_arn_exclusion_with_wildcard_partition_is_valid(tmp_path):
    manager = _config(tmp_path, "exclude:\n  arns:\n    - \"arn:*:s3:::prod-*\"\n")  # no "Invalid ARN"
    assert manager.should_exclude_arn("arn:aws:s3:::prod-logs")


def test_arn_exclusion_is_case_sensitive(tmp_path):
    """fnmatch is case-insensitive on Windows: Prod-* matched prod-logs there
    but not on Linux. ARNs are case-sensitive."""
    manager = _config(tmp_path, "exclude:\n  arns:\n    - \"arn:aws:s3:::Prod-*\"\n")
    assert not manager.should_exclude_arn("arn:aws:s3:::prod-logs")


def test_multi_account_progress_output_stays_small(monkeypatch, capsys):
    """Bug: every update redrew every bar: 100 accounts x 200 check runs wrote
    ~210 MB to the terminal, and more bars than screen lines broke the
    cursor-up redraw. Expected: throttled redraws, one aggregate line."""
    from kosty.core import scan_progress
    monkeypatch.setattr(scan_progress, "_is_tty", lambda: True)
    accounts = [f"{i:012d}" for i in range(100)]
    progress = scan_progress.MultiAccountProgress(accounts, 200)
    for account in accounts:
        for _ in range(200):
            progress.update(account)
    progress.finish()
    err = capsys.readouterr().err
    assert len(err) < 200_000
    import re
    assert "100/100 accounts done" in re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", err)
