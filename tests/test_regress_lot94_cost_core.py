"""Regression tests for lot 94 (3.13.1, 24th audit): cost and core findings."""

import json
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from click.testing import CliRunner

from tests.test_regress_lot78_core import _cli


# --------------------------------------------------------------------------
# 1. rds-005: RDS Custom for SQL Server; sizes that exist; RDS prices
# --------------------------------------------------------------------------

def test_custom_sqlserver_baselines():
    from kosty.providers.aws.services.rds.check_gp2_storage import baseline_iops
    assert baseline_iops("custom-sqlserver-se", 2000) == (6000, 3000)
    assert baseline_iops("custom-sqlserver-ee", 16384) == (16000, 3000)


@pytest.mark.parametrize("instance_type,expected", [
    ("i9g.48xlarge", "i9g.24xlarge"), ("x9g.12xlarge", "x9g.4xlarge"), ("x9gd.48xlarge", "x9gd.24xlarge"),
    ("i9ge.6xlarge", "i9ge.3xlarge"), ("db.x2m.16xlarge", "db.x2m.8xlarge"),
])
def test_next_smaller_sizes_exist(instance_type, expected):
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(instance_type) == expected


@pytest.mark.parametrize("instance_type", ["i9g.large", "i9ge.large", "u8inh-48tb.516xlarge", "u7i-12tb.224xlarge",
                                           "u-6tb1.56xlarge", "db.x2m.xlarge"])
def test_smallest_or_single_sizes(instance_type):
    from kosty.providers.aws.services._pricing import is_smallest_size
    assert is_smallest_size(instance_type)


@pytest.mark.parametrize("klass,hourly", [("db.t4g.large", 0.129), ("db.r6g.2xlarge", 0.859), ("db.r6g.16xlarge", 6.874),
                                          ("db.m5.8xlarge", 2.74), ("db.m5.16xlarge", 5.47)])
def test_rds_prices_follow_the_price_list(klass, hourly):
    from kosty.providers.aws.services._pricing import RDS_HOURLY
    assert RDS_HOURLY[klass] == hourly


# --------------------------------------------------------------------------
# 2. Profile names YAML reads as numbers
# --------------------------------------------------------------------------

def test_numeric_profile_names(tmp_path):
    """Bug: profiles: 123456789012: crashed with a TypeError (traceback)."""
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("profiles:\n  123456789012:\n    regions: [eu-west-1]\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"), profile="123456789012")
    assert "123456789012" in manager.get_all_profiles()
    assert ", ".join(manager.get_all_profiles())


# --------------------------------------------------------------------------
# 3. Duplicate keys, tags, ~ and an empty --save-to
# --------------------------------------------------------------------------

def test_duplicate_yaml_keys_are_warned(tmp_path, capsys):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("default:\n  output: json\ndefault:\n  regions: [us-east-1]\n")
    ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    assert "duplicate key 'default'" in capsys.readouterr().err


@pytest.mark.parametrize("rule,tags", [
    ({"key": "Env", "value": ""}, [{"Key": "Env", "Value": ""}]),
    ({"key": 2024, "value": "x"}, [{"Key": "2024", "Value": "x"}]),
])
def test_tag_exclusions_with_empty_values_and_numeric_keys(tmp_path, rule, tags):
    from kosty.core.config import ConfigManager
    (tmp_path / "kosty.yaml").write_text("default:\n  regions: [us-east-1]\n")
    manager = ConfigManager(config_file=str(tmp_path / "kosty.yaml"))
    with patch.object(ConfigManager, "get_exclusions", return_value={"tags": [rule]}):
        assert manager.should_exclude_by_tags(tags)


@pytest.mark.parametrize("path,home", [("~/reports/r.json", True), ("~", True), ("~backup/r.json", False),
                                       ("reports/~x.json", False)])
def test_save_to_expands_the_home_directory(tmp_path, monkeypatch, path, home):
    """save_to: ~/reports wrote to ./~/reports; ~backup is a folder name, not a user."""
    from kosty.core.storage import expand_home
    monkeypatch.setenv("HOME", str(tmp_path))
    assert expand_home(path).startswith(str(tmp_path)) is home


@pytest.mark.parametrize("args", [["ec2", "audit", "--save-to", ""], ["audit", "--save-to", " "]])
def test_empty_save_to_is_a_usage_error(tmp_path, monkeypatch, args):
    result = _cli(tmp_path, monkeypatch, args)
    assert result.exit_code == 2 and "--save-to" in result.output


# --------------------------------------------------------------------------
# 4. Loader messages: relative path; findings with loader errors; labels
# --------------------------------------------------------------------------

def test_integrity_error_names_the_package_file(tmp_path):
    from kosty.core.loader import PluginLoader
    loader = PluginLoader.__new__(PluginLoader)
    loader._manifest_root = str(tmp_path)
    assert loader._display_path(str(tmp_path / "ec2" / "__init__.py")) == "ec2/__init__.py"


def test_findings_with_loader_errors_are_marked(capsys):
    from kosty.cli.utils import _output_findings
    from kosty.core.models import Finding, FindingType, Severity
    finding = Finding(check_id="aws-ec2-001", service="EC2", resource_id="i-1", region="us-east-1",
                      account_id="1", issue="x", severity=Severity.LOW, finding_type=FindingType.COST, risk="r")
    _output_findings([finding], "ec2", "console", None, errors=["plugin loader: Integrity check failed: ec2/x.py"])
    assert "1 issues found (1 plugin loader error(s): see ❌ above)" in capsys.readouterr().out


def test_organization_banner_lines_are_labelled():
    import inspect
    from kosty.core import engine_scanner
    source = inspect.getsource(engine_scanner)
    for text in ("Accounts in parallel", "Scanning {len(accounts)} accounts...\\n", "finding(s) by ARN"):
        line = next(l for l in source.splitlines() if text in l)
        assert "{self.label}" in line, text


# --------------------------------------------------------------------------
# 5. --profiles summary JSON names incomplete profiles
# --------------------------------------------------------------------------

def test_summary_names_incomplete_profiles():
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    base = {"status": "success", "total_issues": 0, "total_savings": 0, "timestamp": "t", "reporter": None}
    runner.results = {"a": dict(base, errors=["aws-ec2-001 [us-east-1]: x"]), "b": dict(base, errors=[])}
    runner.errors = {}
    runner.profiles = ["a", "b"]
    assert runner._generate_summary()["incomplete_profiles"] == ["a"]
