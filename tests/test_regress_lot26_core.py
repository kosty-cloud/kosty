"""Regression tests for lot 26 (3.11.1): 3.11.0 fixes that missed some paths (5th audit).

- an expired SSO login exits 3 before the scan (it ran every check and exited 1);
- `audit --profiles`: --save-to alone writes JSON, rejected keys exit 3, Ctrl-C
  stops the profiles already running;
- --save-to DIR (no trailing slash) is validated where the report is written;
- `--days` below 1 is refused by the ai commands, and an empty metric window is
  unknown, never "no traffic";
- dashboard service cards never fall back to the raw (double-counted) sum.
"""

import pathlib
import asyncio
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import textwrap
import time
from datetime import datetime, timezone
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError, UnauthorizedSSOTokenError
from click.testing import CliRunner

from tests.aws_stubs import ACCOUNT_ID

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class _FakeSession:
    region_name = "us-east-1"

    def get_credentials(self):
        return object()


def _sts_raises(exc):
    def get_account_id(session):
        raise exc
    return get_account_id


# --------------------------------------------------------------------------
# 1. Expired SSO login
# --------------------------------------------------------------------------

def _expired_sso_home(tmp_path, monkeypatch):
    start_url = "https://example.awsapps.com/start"
    aws = tmp_path / ".aws"
    (aws / "sso" / "cache").mkdir(parents=True)
    (aws / "config").write_text("[profile ssoexp]\nsso_start_url = %s\nsso_region = us-east-1\n"
                                "sso_account_id = %s\nsso_role_name = ReadOnly\nregion = us-east-1\n"
                                % (start_url, ACCOUNT_ID))
    cache = aws / "sso" / "cache" / (hashlib.sha1(start_url.encode()).hexdigest() + ".json")
    cache.write_text(json.dumps({"startUrl": start_url, "region": "us-east-1", "accessToken": "x",
                                 "expiresAt": "2020-01-01T00:00:00Z"}))
    (tmp_path / "kosty.yaml").write_text("default:\n  aws_profile: ssoexp\n  regions: [us-east-1]\n")
    for name, value in {"HOME": str(tmp_path), "AWS_CONFIG_FILE": str(aws / "config"),
                        "AWS_SHARED_CREDENTIALS_FILE": str(aws / "none"), "AWS_MAX_ATTEMPTS": "1",
                        "AWS_ENDPOINT_URL": "http://127.0.0.1:9", "AWS_EC2_METADATA_DISABLED": "true"}.items():
        monkeypatch.setenv(name, value)
    # botocore reads the SSO cache directory it resolved at import: this HOME's
    from tests.conftest import _point_botocore_caches
    _point_botocore_caches(monkeypatch, tmp_path)
    monkeypatch.chdir(tmp_path)


@pytest.mark.parametrize("command", [["ec2", "check-stopped-instances"], ["audit"]])
def test_expired_sso_login_exits_3_before_the_scan(tmp_path, monkeypatch, command):
    """Bug: an expired SSO token (UnauthorizedSSOTokenError, no AWS error code)
    passed the startup STS check: every check failed, "Total Issues: 0" and
    exit 1. Expected: exit 3 before any check, with the `aws sso login` hint."""
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    _expired_sso_home(tmp_path, monkeypatch)
    scanned = []
    with patch("kosty.cli.utils._run_scan", lambda *a, **k: scanned.append(1)), \
            patch.object(EngineScanner, "run_comprehensive_scan", lambda self: scanned.append(1)):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml"] + command)
    assert result.exit_code == 3, result.output
    assert "aws sso login" in result.output
    assert scanned == []


@pytest.mark.parametrize("exc", [
    UnauthorizedSSOTokenError(),
    ClientError({"Error": {"Code": "ExpiredToken", "Message": "expired"}}, "GetCallerIdentity"),
    ClientError({"Error": {"Code": "InvalidClientTokenId", "Message": "bad"}}, "GetCallerIdentity"),
])
def test_rejected_credentials_covers_expired_and_sso(exc):
    from kosty.providers.aws import session_utils
    with patch.object(session_utils, "get_account_id", _sts_raises(exc)):
        assert session_utils.rejected_credentials(_FakeSession())


def test_network_failure_is_not_a_credentials_problem():
    """Throttling is not rejected credentials (3); since lot 183 it stops the run at
    startup (AWSUnavailableError, exit 5) instead of being left to every check."""
    from kosty.core.exceptions import AWSUnavailableError
    from kosty.providers.aws import session_utils
    exc = ClientError({"Error": {"Code": "Throttling", "Message": "slow down"}}, "GetCallerIdentity")
    with patch.object(session_utils, "get_account_id", _sts_raises(exc)):
        with pytest.raises(AWSUnavailableError):
            session_utils.rejected_credentials(_FakeSession())


# --------------------------------------------------------------------------
# 2. audit --profiles
# --------------------------------------------------------------------------

def _profiles_cli(tmp_path, monkeypatch, args, rejected=""):
    from kosty.cli import cli
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\nprofiles:\n  a: {}\n")

    async def fake_scan(self):
        return self.reporter

    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=_FakeSession()), \
            patch.object(session_utils, "rejected_credentials", return_value=rejected), \
            patch.object(EngineScanner, "_load_plugins"), \
            patch.object(EngineScanner, "run_comprehensive_scan", fake_scan):
        return CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "audit", "--profiles"] + args)


def test_profiles_save_to_alone_writes_json(tmp_path, monkeypatch):
    """Bug: `audit --profiles --save-to multi/` without --output wrote nothing
    and exited 0 (the 3.11.0 "--save-to implies JSON" fix only reached `audit`)."""
    result = _profiles_cli(tmp_path, monkeypatch, ["--save-to", "multi/"])
    assert result.exit_code == 0, result.output
    written = os.listdir(tmp_path / "multi")
    assert any(name.startswith("kosty_audit_a_") and name.endswith(".json") for name in written), written


def test_profiles_rejected_keys_exit_3(tmp_path, monkeypatch):
    """Bug: rejected keys were not checked per profile: every check recorded
    InvalidClientTokenId, the profile counted as successful, exit 4."""
    result = _profiles_cli(tmp_path, monkeypatch, [], rejected="InvalidClientTokenId")
    assert result.exit_code == 3, result.output


_CTRL_C_SCRIPT = textwrap.dedent("""
    import os, signal, sys, threading, time
    from unittest.mock import patch
    from kosty.core.models import CheckMetadata, FindingType
    from kosty.core.registry import registry
    from kosty.core.engine_scanner import EngineScanner
    from kosty.providers.aws import session_utils

    def slow_check(session, region, **kw):
        sys.__stderr__.write("CHECK STARTED\\n")
        time.sleep(0.5)
        return []

    checks = [{"func": slow_check, "metadata": CheckMetadata(f"aws-fake-{i:03d}", "Fake", "aws", FindingType.COST)}
              for i in range(20)]

    class FakeSession:
        region_name = "us-east-1"
        def get_credentials(self): return object()

    for p in (patch("kosty.core.config.ConfigManager.get_aws_session", return_value=FakeSession()),
              patch.object(session_utils, "rejected_credentials", return_value="", create=True),
              patch.object(EngineScanner, "_load_plugins"),
              patch.object(registry, "get_checks_by_provider", return_value=checks)):
        p.start()
    from kosty.cli import cli
    threading.Timer(0.8, lambda: os.kill(os.getpid(), signal.SIGINT)).start()
    try:
        cli.main(["--config-file", "kosty.yaml", "audit", "--profiles", "--max-parallel-profiles", "2"],
                 standalone_mode=False)
    except KeyboardInterrupt:
        pass
""")


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX signals")
def test_ctrl_c_cancels_the_profiles_already_running(tmp_path):
    """Bug: Ctrl-C dropped the queued profiles, but the running ones scanned
    all their checks (about 5 s here) before the process could exit.
    Expected: their engines are cancelled; the process ends well before the scan would."""
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n  max_workers: 2\nprofiles:\n  a: {}\n")
    script = tmp_path / "ctrl_c.py"
    script.write_text(_CTRL_C_SCRIPT)
    env = dict(os.environ, PYTHONPATH=ROOT)
    t0 = time.monotonic()
    proc = subprocess.run([sys.executable, str(script)], cwd=tmp_path, env=env, capture_output=True,
                          text=True, timeout=60)
    elapsed = time.monotonic() - t0
    assert "CHECK STARTED" in proc.stderr, proc.stderr[-2000:]   # the scan really ran
    assert "Completed" not in proc.stderr, proc.stderr[-2000:]
    assert elapsed < 4.5, (elapsed, proc.stderr[-2000:])   # the scan alone takes ~5 s


# --------------------------------------------------------------------------
# 3. --save-to DIR without a trailing slash
# --------------------------------------------------------------------------

@pytest.mark.skipif(sys.platform == "win32" or os.geteuid() == 0, reason="POSIX permissions, not root")
def test_save_location_validated_where_the_report_goes(tmp_path, monkeypatch):
    """Bug: `--save-to reports` (an existing read-only directory) probed the
    parent directory, passed, and the report failed after the whole scan."""
    from kosty.core.storage import StorageManager
    monkeypatch.chdir(tmp_path)
    (tmp_path / "reports").mkdir()
    os.chmod(tmp_path / "reports", stat.S_IRUSR | stat.S_IXUSR)
    try:
        assert asyncio.run(StorageManager().validate_save_location("reports")) is False
        assert asyncio.run(StorageManager().validate_save_location("reports/")) is False
    finally:
        os.chmod(tmp_path / "reports", 0o755)
    assert asyncio.run(StorageManager().validate_save_location("out/report.json")) is True
    assert asyncio.run(StorageManager().validate_save_location("reports/2026.11")) is True


# --------------------------------------------------------------------------
# 4. --days below 1 and empty metric windows
# --------------------------------------------------------------------------

@pytest.mark.parametrize("args", [
    ["ai", "audit", "--days", "0"],
    ["ai", "cost-audit", "--days", "-3"],
    ["ai", "sagemaker", "check-idle-endpoints", "--days", "0"],
    ["ai", "bedrock", "check-model-sizing", "--deep", "--days", "-5"],
])
def test_ai_days_below_one_is_refused(args):
    """Bug: the ai commands declared --days as a plain int: --days 0 reached
    sagemaker-001, which reported every busy endpoint as CRITICAL idle."""
    from kosty.cli import cli
    result = CliRunner().invoke(cli, args)
    assert result.exit_code == 2, result.output


def test_empty_metric_window_is_unknown_not_zero_traffic():
    """Bug: start == end made the GetMetricStatistics fallback return [] (no
    traffic). Expected: every key left out (unknown), no AWS call."""
    from kosty.providers.aws.cloudwatch_utils import metric_values

    class NoCalls:
        def __getattr__(self, name):
            raise AssertionError(f"unexpected CloudWatch call {name}")

    now = datetime.now(timezone.utc)
    assert metric_values(NoCalls(), [("e", "AWS/SageMaker", "Invocations", [])], now, now, 3600, "Sum") == {}


# --------------------------------------------------------------------------
# 5. Dashboard service cards
# --------------------------------------------------------------------------

def _item(service, resource, savings, severity="Low", **extra):
    return {"service": service, "resource_id": resource, "monthly_savings": savings, "type": "cost",
            "severity": severity, "check_id": f"aws-{service}-001", **extra}


def test_issue_card_has_no_raw_sum_fallback():
    """Bug: IssueCard used `totalMonthlySavings || <sum of monthly_savings>`, so a
    card whose savings all belong to another card (0) showed them again."""
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    card = text[text.index("const IssueCard"):text.index("return (", text.index("const IssueCard"))]
    assert "reduce(" not in card


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_cards_add_up_with_and_without_a_severity_filter():
    text = pathlib.Path(os.path.join(ROOT, "dashboard", "index.html")).read_text(encoding="utf-8")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    report = {"results": {ACCOUNT_ID: [
        _item("ec2", "i-2", 80.0, priced_volumes={"vol-1": 80.0}),    # stopped: its volume
        _item("ebs", "vol-1", 16.0),                                  # gp2 on that volume
        _item("ec2", "i-1", 100.0, severity="High"), _item("ec2", "i-1", 50.0)]}}
    script = text[start:end] + f"""
    const data = {json.dumps(report)};
    const filters = {{service: 'all', severity: 'low'}};
    const groups = getGroupedIssues(data, 'cost');
    const card = gs => Object.fromEntries(gs.map(g => [g.service, g.totalMonthlySavings]));
    console.log(JSON.stringify([getStats(data, 'cost').totalMonthlySavings, card(groups),
                                card(filterGroups(groups, filters))]));
    """
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    total, cards, filtered = json.loads(out.stdout)
    assert total == 180.0
    assert cards == {"ec2": 180.0, "ebs": 0}
    # Low only: i-1 at 50 (its 100 is High), vol-1 once at 80 in the EC2 card
    assert filtered == {"ec2": 130.0, "ebs": 0}
