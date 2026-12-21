"""Regression tests for lot 98 (3.13.1, 25th audit): core / docs / dashboard."""

import asyncio
import importlib
import json
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from kosty.core.models import ScanResult
from tests.test_regress_lot78_core import _cli


# --------------------------------------------------------------------------
# 1. YAML-typed names keep their text; duplicates once; unhashable keys
# --------------------------------------------------------------------------

@pytest.mark.parametrize("key,name", [("012345670123", "012345670123"), ("no", "no"), ("1.50", "1.50"),
                                      ("123456789012", "123456789012")])
def test_profile_names_as_written(tmp_path, key, name):
    """Bug (lot 94): str() of the YAML value: 012345670123 -> 1402433619, no -> False."""
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text(f"profiles:\n  {key}:\n    regions: [eu-west-1]\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"), profile=name)
    assert name in manager.get_all_profiles()


def test_quoted_and_bare_account_id_are_duplicates(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text('profiles:\n  123456789012: {}\n  "123456789012": {}\n')
    ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert "duplicate key '123456789012'" in capsys.readouterr().err


def test_duplicate_key_warned_once(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("default:\n  output: json\ndefault:\n  regions: [us-east-1]\n"
                                         "profiles:\n  a: {}\n  b: {}\n")
    for profile in ("default", "a", "b"):
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"), profile=profile)
    assert capsys.readouterr().err.count("duplicate key 'default' (line 3)") == 1


def test_unhashable_key_is_a_yaml_error(tmp_path):
    from kosty.core.config import ConfigManager
    from kosty.core.exceptions import ConfigValidationError
    (tmp_path / "kosty.yaml").write_text("? [a, b]\n: 1\n")
    with pytest.raises(ConfigValidationError, match="unhashable key"):
        ConfigManager(config_file=str(tmp_path / "kosty.yaml"))


@pytest.mark.parametrize("value,tag", [("1.50", "1.50"), ("0x1F", "0x1F"), ("2025-01-01", "2025-01-01")])
def test_tag_values_as_written(tmp_path, value, tag):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text(f"default:\n  regions: [us-east-1]\nexclude:\n  tags:\n"
                                         f"    - key: Version\n      value: {value}\n    - key: 0\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert manager.should_exclude_by_tags([{"Key": "Version", "Value": tag}])
    assert manager.should_exclude_by_tags([{"Key": "0", "Value": "x"}])


# --------------------------------------------------------------------------
# 2. save_to: ~ under --profiles; empty save_to in kosty.yaml
# --------------------------------------------------------------------------

def test_profiles_reports_expand_the_home_directory():
    import inspect
    from kosty import cli
    assert "output_dir = expand_home(save_to)" in inspect.getsource(cli)


def test_empty_save_to_in_kosty_yaml_is_refused(tmp_path, monkeypatch):
    result = _cli(tmp_path, monkeypatch, ["ec2", "audit"], config='default:\n  regions: [us-east-1]\n  save_to: "  "\n')
    assert result.exit_code == 1 and "'save_to' is empty" in result.output


# --------------------------------------------------------------------------
# 3. Loader paths; organization per-service accounts; debug labels
# --------------------------------------------------------------------------

def test_strict_refusal_names_the_package_path(tmp_path):
    """Bug: "Refused __init__.py: not in manifest" did not say which package."""
    from kosty.core.loader import PluginLoader
    loader = PluginLoader()
    loader._strict = True
    loader._manifest = {"other.py": "0" * 64}
    loader._manifest_root = str(tmp_path)
    (tmp_path / "ec2").mkdir()
    target = tmp_path / "ec2" / "__init__.py"
    target.write_text("")
    assert loader._verify_plugin(str(target)) is False
    assert any("Refused ec2/__init__.py" in e for e in loader.errors)


def test_organization_per_service_report_counts_accounts():
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    with patch.object(EngineScanner, "_validate_organization_access", new=AsyncMock(return_value=True)), \
            patch.object(EngineScanner, "_list_org_accounts", new=AsyncMock(return_value=["1" * 12, "2" * 12])), \
            patch.object(EngineScanner, "_assume_role", new=AsyncMock(return_value=MagicMock())), \
            patch.object(scanner._engine, "run_service", return_value=ScanResult()):
        result = asyncio.run(scanner.run_service_across_organization("EC2"))
    assert result.accounts_scanned == 2


def test_organization_json_total_accounts(tmp_path, monkeypatch):
    from kosty.cli.utils import _output_findings
    monkeypatch.chdir(tmp_path)
    _output_findings([], "ec2", "json", None, organization=True, accounts=24)
    [report] = list(tmp_path.glob("kosty_ec2_*.json"))
    assert json.loads(report.read_text(encoding="utf-8"))["summary"]["total_accounts"] == 24


def test_debug_check_errors_are_labelled(capsys):
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(False, ["us-east-1"], 2, session=MagicMock(), load_plugins=False, debug=True)
    scanner.label = "[prod] "
    with patch.object(scanner._engine, "run", return_value=ScanResult(errors=["aws-ec2-001 [us-east-1]: x"])), \
            patch("kosty.providers.aws.session_utils.get_account_id", return_value="1"):
        asyncio.run(scanner._run_single_account_scan([]))
    assert "[DEBUG]   ✗ [prod] aws-ec2-001" in capsys.readouterr().err


# --------------------------------------------------------------------------
# 4. --profiles console summary lists incomplete profiles; dashboard too
# --------------------------------------------------------------------------

def test_console_summary_lists_incomplete_profiles(capsys):
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    base = {"status": "success", "total_issues": 0, "total_savings": 0, "timestamp": "t", "reporter": None}
    runner.results = {"a": dict(base, errors=["aws-ec2-001 [us-east-1]: EndpointConnectionError"]),
                      "b": dict(base, errors=[])}
    runner.errors = {}
    runner.profiles = ["a", "b"]
    runner.print_summary()
    assert "Incomplete: 1 profile(s) (a)" in capsys.readouterr().out


def test_dashboard_banner_for_incomplete_profiles():
    import shutil
    if shutil.which("node") is None:
        pytest.skip("node not installed")
    from tests.test_regress_lot24_docs_tests import _node
    out = _node("""
    const data = {"errors": {}, "incomplete_profiles": ["a"]};
    console.log(JSON.stringify(scanErrors(data)));
    """)
    assert out == ["a: incomplete (checks, accounts or plugins could not run)"]


# --------------------------------------------------------------------------
# 5. lambda-002 skips $LATEST (it is the unqualified policy)
# --------------------------------------------------------------------------

def test_latest_version_is_not_a_second_target():
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.lambda_func import check_functions as mod
    lam = MagicMock()
    lam.get_paginator.return_value.paginate.return_value = [{"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn"}]}]
    public = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
                                        "Resource": "*"}]})
    lam.get_policy.return_value = {"Policy": public}
    session = MagicMock()
    session.client.return_value = lam
    items = lambda client, op, key, **kw: iter([] if op == "list_aliases" else [{"Version": "$LATEST"}])
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lambda-002", "us-east-1"):
            findings = mod.check_public_functions(session=session, region="us-east-1")
    assert [f.resource_id for f in findings] == ["fn"]


# --------------------------------------------------------------------------
# 6. Engine completion: no concurrent.futures.wait (Ctrl-C hang)
# --------------------------------------------------------------------------

def test_completed_yields_every_future_and_stops_on_cancel():
    from concurrent.futures import ThreadPoolExecutor
    from kosty.core.engine import ScanCancelled, ScanEngine
    engine = ScanEngine(max_workers=2)
    with ThreadPoolExecutor(2) as pool:
        futures = [pool.submit(lambda i=i: i) for i in range(20)]
        assert sorted(f.result() for f in engine._completed(futures)) == list(range(20))
    engine._cancelled.set()
    with ThreadPoolExecutor(1) as pool:
        with pytest.raises(ScanCancelled):
            list(engine._completed([pool.submit(lambda: 1)]))
    import inspect
    code = [line for line in inspect.getsource(ScanEngine._completed).splitlines()
            if line.strip() and not line.strip().startswith("#")]
    assert not any(" wait(" in line or "=wait(" in line for line in code)
