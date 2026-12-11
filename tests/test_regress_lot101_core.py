"""Regression tests for lot 101 (3.13.1, 26th audit): core findings."""

import asyncio
import contextlib
import json
import signal
import threading
import time
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from kosty.core.models import ScanResult
from tests.test_regress_lot78_core import _cli


# --------------------------------------------------------------------------
# 1. Per-service scans run off the main thread; Ctrl-C cancels the engine
# --------------------------------------------------------------------------

def test_off_main_thread_returns_and_raises():
    from kosty.cli.utils import _off_main_thread
    engine = MagicMock()
    assert _off_main_thread(engine, lambda: threading.current_thread().name) == "kosty-engine"
    with pytest.raises(ValueError):
        _off_main_thread(engine, lambda: (_ for _ in ()).throw(ValueError("x")))


@contextlib.contextmanager
def _keeping_outer_alarm():
    """The SIGALRM handler and the ITIMER_REAL alarm set before the block, put back after it
    (the alarm minus the time spent; at once when that is over). A block arming its own alarm
    used to end with alarm(0) / setitimer(0): an alarm set before pytest started (the gate's
    `perl -e 'alarm 2400; exec pytest'`, kept across exec) was cancelled (lot 174)."""
    handler = signal.getsignal(signal.SIGALRM)
    remaining, interval = signal.getitimer(signal.ITIMER_REAL)
    started = time.monotonic()
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        # None: a handler not set from Python, which cannot be put back: the default action
        # (what an alarm set before exec meets), never the block's own handler
        signal.signal(signal.SIGALRM, signal.SIG_DFL if handler is None else handler)
        if remaining > 0:
            signal.setitimer(signal.ITIMER_REAL, max(remaining - (time.monotonic() - started), 0.001), interval)


@pytest.mark.skipif(not hasattr(signal, "setitimer"), reason="POSIX timers")
def test_ctrl_c_cancels_the_engine_without_hanging():
    """Bug: a KeyboardInterrupt inside the engine's lock acquires (a future's,
    the completion queue's) left the lock held: the process hung at shutdown."""
    from kosty.cli.utils import _off_main_thread
    from kosty.core.engine import ScanEngine

    class Meta:
        def __init__(self, i):
            self.check_id, self.service = f"aws-x-{i:03d}", "X"
    with _keeping_outer_alarm():
        signal.signal(signal.SIGALRM, lambda *a: (_ for _ in ()).throw(KeyboardInterrupt))
        for _ in range(40):
            engine = ScanEngine(max_workers=8)
            engine._timed_check = lambda check, session, region, **kw: (time.sleep(0.001), ([], [], 0.0))[1]
            tasks = [({"metadata": Meta(i)}, "us-east-1") for i in range(500)]
            signal.setitimer(signal.ITIMER_REAL, 0.005)
            with pytest.raises(KeyboardInterrupt):
                _off_main_thread(engine, lambda: engine._run_tasks(tasks, None))
            signal.setitimer(signal.ITIMER_REAL, 0)
            assert engine._cancelled.is_set()
            deadline = time.monotonic() + 10
            while any(t.name == "kosty-engine" and t.is_alive() for t in threading.enumerate()):
                assert time.monotonic() < deadline, "engine thread still running 10 s after Ctrl-C"
                time.sleep(0.01)


def test_per_service_scan_uses_the_worker_thread():
    import inspect
    from kosty.cli import utils
    assert "_off_main_thread(engine, lambda: engine.run_service(" in inspect.getsource(utils._run_scan)


# --------------------------------------------------------------------------
# 2. Organization per-service: only scanned accounts counted
# --------------------------------------------------------------------------

def test_refused_accounts_are_not_counted_as_scanned():
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    with patch.object(EngineScanner, "_validate_organization_access", new=AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", new=AsyncMock(return_value=["1" * 12, "2" * 12])), \
            patch.object(EngineScanner, "_assume_role", new=AsyncMock(side_effect=RuntimeError("AccessDenied"))):
        result = asyncio.run(scanner.run_service_across_organization("EC2"))
    assert result.accounts_scanned == 0


# --------------------------------------------------------------------------
# 3. A profile's empty save_to: ignored by --profiles, refused where used
# --------------------------------------------------------------------------

def test_profile_empty_save_to_only_fails_where_used(tmp_path, monkeypatch):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text('profiles:\n  p:\n    regions: [us-east-1]\n    save_to: "  "\n')
    ConfigManager(config_file=str(tmp_path / "kosty.yaml"), profile="p")   # no ConfigValidationError
    from kosty.providers.aws import session_utils
    session = MagicMock()
    session.get_credentials.return_value = object()
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""):
        result = _cli(tmp_path, monkeypatch, ["ec2", "audit", "--profile", "p", "--output", "json"],
                      config='profiles:\n  p:\n    regions: [us-east-1]\n    save_to: "  "\n')
    assert result.exit_code == 1 and "'save_to' is empty" in result.output


# --------------------------------------------------------------------------
# 4. Loader: paths without a manifest; a half-executed plugin's checks removed
# --------------------------------------------------------------------------

def test_failed_plugin_checks_are_unregistered(tmp_path, clean_registry):
    from kosty.core.loader import PluginLoader
    plugin = tmp_path / "svc" / "check_half.py"
    plugin.parent.mkdir()
    (plugin.parent / "__init__.py").write_text("")
    plugin.write_text("from kosty.core.registry import register_check\n"
                      "@register_check(check_id='aws-half-001', service='Half', provider='aws', finding_type=None,"
                      " description='x')\ndef c(session, region, **kw):\n    return []\nraise RuntimeError('boom')\n")
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert clean_registry.get_check("aws-half-001") is None
    assert any("svc/check_half.py" in e for e in loader.errors)


# --------------------------------------------------------------------------
# 5. YAML: `=` / `<<` as values or names; tag rules with extra keys
# --------------------------------------------------------------------------

def test_yaml_value_and_merge_scalars(tmp_path):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text('default:\n  regions: [us-east-1]\nexclude:\n  tags:\n'
                                         '    - key: A\n      value: =\n    - key: B\n      value: <<\n'
                                         '    - {key: Cost, value: 1.50}\nprofiles:\n  =:\n    regions: [eu-west-1]\n')   # lot 104: extra keys refused
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert manager.should_exclude_by_tags([{"Key": "A", "Value": "="}])
    assert manager.should_exclude_by_tags([{"Key": "B", "Value": "<<"}])
    assert manager.should_exclude_by_tags([{"Key": "Cost", "Value": "1.50"}])
    assert "=" in manager.get_all_profiles()


# --------------------------------------------------------------------------
# 6. ai JSON total_accounts; dashboard wording
# --------------------------------------------------------------------------

def test_ai_report_counts_accounts(tmp_path, monkeypatch):
    from tests.test_regress_lot78_core import _ai
    import glob
    monkeypatch.chdir(tmp_path)
    with patch("kosty.cli.ai_commands._report_account", return_value="123456789012"):
        from kosty.providers.aws import session_utils
        session = MagicMock()
        session.get_credentials.return_value = object()
        with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
                patch.object(session_utils, "rejected_credentials", return_value=""), \
                patch("kosty.cli.ai_commands._run_scan", side_effect=lambda *a, **k: ScanResult()):
            _cli(tmp_path, monkeypatch, ["ai", "audit", "--output", "json"])
    [report] = glob.glob(str(tmp_path / "kosty_ai_*.json"))
    from pathlib import Path
    assert json.loads(Path(report).read_text(encoding="utf-8"))["summary"]["total_accounts"] == 1


def test_dashboard_banner_mentions_profiles():
    from pathlib import Path
    html = (Path(__file__).resolve().parent.parent / "dashboard" / "index.html").read_text(encoding="utf-8")
    assert "check(s), account(s) or profile(s) could not complete" in html


# --------------------------------------------------------------------------
# 7. A Ctrl-C during the abort handling still exits 1
# --------------------------------------------------------------------------

def test_keyboard_interrupt_escaping_click_exits_1(capsys):
    from kosty import cli as cli_module
    with patch.object(cli_module.cli, "main", side_effect=KeyboardInterrupt):
        with pytest.raises(SystemExit) as exc:
            cli_module.main()
    assert exc.value.code == 1 and "Aborted!" in capsys.readouterr().err
    # handlers restored by the conftest fixture (lot 105: SIGTERM leaked)


# --------------------------------------------------------------------------
# 8. Behaviour-level tests for lots 96-100 (mutants that survived)
# --------------------------------------------------------------------------

def test_lb001_fail_open_is_low_and_seen_in_any_target_group():
    from datetime import datetime, timezone
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.lb import check_load_balancers as mod
    elb = MagicMock()
    elb.describe_target_groups.return_value = {"TargetGroups": [{"TargetGroupArn": "tg1"}, {"TargetGroupArn": "tg2"}]}
    elb.describe_target_health.side_effect = lambda TargetGroupArn: {"TargetHealthDescriptions": (
        [{"Target": {"Id": "i-1"}, "TargetHealth": {"State": "unhealthy"}}] if TargetGroupArn == "tg1" else [])}
    elb.describe_listeners.return_value = {"Listeners": [{"DefaultActions": [{"Type": "forward"}]}]}
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "web", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/web/1",
          "Type": "application", "CreatedTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}
    with patch.object(mod, "iter_items", return_value=iter([lb])), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lb-001", "us-east-1"):
            [finding] = mod.check_no_healthy_targets(session=session, region="us-east-1")
    assert finding.severity.value == "low" and "fails open" in finding.issue


def test_rds003_multi_az_replica_and_engine_note():
    import importlib
    from datetime import datetime, timezone
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services._pricing import rds_monthly
    from tests.test_regress_lot90_cost import _db
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_unused_read_replicas")
    # an engine priced at the MySQL baseline (lot 181: Oracle SE2 licence-included has its own prices)
    replica = _db("r", "sqlserver-se", MultiAZ=True, LicenseModel="license-included", ReadReplicaSourceDBInstanceIdentifier="p",
                  InstanceCreateTime=datetime(2025, 1, 1, tzinfo=timezone.utc))
    with patch.object(mod, "iter_items", return_value=iter([replica])), patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={"r": [0.0]}):
        with collect_contained_errors("aws-rds-003", "us-east-1"):
            [finding] = mod.check_unused_read_replicas(session=MagicMock(), region="us-east-1")
    assert finding.monthly_savings == 2 * rds_monthly("db.r6g.large") and "licen" in finding.risk.lower()


def _ct(trails, selectors=None, error=None):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.cloudtrail import check_not_enabled as mod
    ct = MagicMock()
    ct.describe_trails.return_value = {"trailList": trails}
    ct.get_trail_status.return_value = {"IsLogging": True}
    if error:
        ct.get_event_selectors.side_effect = error
    else:
        ct.get_event_selectors.side_effect = lambda TrailName: selectors.get(TrailName, {})
    session = MagicMock()
    session.client.return_value = ct
    with patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-cloudtrail-001", "us-east-1") as errors:
            return mod.check_not_enabled(session=session, region="us-east-1"), errors.messages


def test_cloudtrail_multi_region_trail_must_record_management_events():
    single = {"Name": "s", "TrailARN": "s", "IsMultiRegionTrail": False, "HomeRegion": "us-east-1"}
    multi = {"Name": "m", "TrailARN": "m", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}
    data_only = {"EventSelectors": [{"IncludeManagementEvents": False}]}
    findings, _ = _ct([single, multi], {"s": {}, "m": data_only})
    # lot 103: a multi-region trail exists: the finding names it and what it misses
    assert [f.issue for f in findings] == ["Multi-region CloudTrail trail records no read and write management events"]
    assert _ct([multi], {"m": {}})[0] == []   # no selectors: the default records management events


def test_cloudtrail_selector_access_denied_is_recorded():
    from botocore.exceptions import ClientError
    multi = {"Name": "m", "TrailARN": "m", "IsMultiRegionTrail": True, "HomeRegion": "us-east-1"}
    _, messages = _ct([multi], error=ClientError({"Error": {"Code": "AccessDeniedException", "Message": "x"}},
                                                 "GetEventSelectors"))
    assert any("AccessDenied" in m for m in messages)


def test_tag_value_null_means_any_value(tmp_path):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\nexclude:\n  tags:\n"
                                         "    - key: A\n      value: null\n    - key: B\n      value: ~\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert manager.should_exclude_by_tags([{"Key": "A", "Value": "anything"}])
    assert manager.should_exclude_by_tags([{"Key": "B", "Value": "x"}])


def test_integrity_failure_names_the_package_path(tmp_path):
    from kosty.core.loader import PluginLoader
    plugin = tmp_path / "svc" / "check_x.py"
    plugin.parent.mkdir()
    (plugin.parent / "__init__.py").write_text("")
    plugin.write_text("x = 1\n")
    (tmp_path / "plugins.sha256").write_text("0" * 64 + "  svc/check_x.py\n" + "0" * 64 + "  svc/__init__.py\n")
    loader = PluginLoader()
    loader.load_directory(str(tmp_path))
    assert any("svc/" in e for e in loader.errors), loader.errors


def test_expand_home_leaves_user_forms_alone():
    from kosty.core.storage import expand_home
    assert expand_home("~backup/r.json") == "~backup/r.json"
    assert expand_home("reports/r.json") == "reports/r.json"


def test_profiles_save_to_home_reaches_the_runner(tmp_path, monkeypatch):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    monkeypatch.setenv("HOME", str(tmp_path))
    seen = {}
    with patch.object(MultiProfileRunner, "run_parallel", return_value=None), \
            patch.object(MultiProfileRunner, "save_reports", side_effect=lambda **kw: seen.update(out=kw["output_dir"]) or []), \
            patch.object(MultiProfileRunner, "print_summary", return_value=None), \
            patch.object(MultiProfileRunner, "exit_code", create=True, return_value=0):
        _cli(tmp_path, monkeypatch, ["audit", "--profiles", "--save-to", "~/reps", "--output", "json",
                                     "--allow-outside-cwd"], config="profiles:\n  a: {}\n")
    assert str(seen.get("out", "")).startswith(str(tmp_path))


def test_per_service_organization_report_has_total_accounts(tmp_path, monkeypatch):
    import glob
    from pathlib import Path
    from kosty.providers.aws import session_utils
    result = ScanResult()
    result.accounts_scanned = 5
    session = MagicMock()
    session.get_credentials.return_value = object()
    monkeypatch.chdir(tmp_path)
    with patch("kosty.core.config.ConfigManager.get_aws_session", return_value=session), \
            patch.object(session_utils, "rejected_credentials", return_value=""), \
            patch("kosty.cli.utils._run_scan", return_value=result), \
            patch("kosty.cli.utils._report_account", return_value="org"):
        outcome = _cli(tmp_path, monkeypatch, ["ec2", "audit", "--organization", "--output", "json"])
    assert glob.glob(str(tmp_path / "kosty_EC2_*.json")), outcome.output[-800:]
    [report] = glob.glob(str(tmp_path / "kosty_EC2_*.json"))
    assert json.loads(Path(report).read_text(encoding="utf-8"))["summary"]["total_accounts"] == 5
