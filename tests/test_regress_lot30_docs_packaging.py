"""Regression tests for lot 30 (3.12.0): auth guarantees, exit-code precedence,
packaging / CI gates, docs and dashboard findings of the 5th audit."""

import pathlib
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from datetime import timezone
from unittest.mock import patch

import pytest
import yaml
from botocore.exceptions import ClientError
from click.testing import CliRunner

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read(*parts):
    with open(os.path.join(ROOT, *parts), encoding="utf-8") as fh:
        return fh.read()


# --------------------------------------------------------------------------
# 1. A failed role_arn / aws_profile exits 3 and never falls back
# --------------------------------------------------------------------------

def _cli_without_scan(tmp_path, monkeypatch, config):
    from kosty.cli import cli
    from kosty.providers.aws import session_utils
    monkeypatch.chdir(tmp_path)
    (tmp_path / "kosty.yaml").write_text(config)
    # Ambient credentials a silent fallback would use (and an STS check that
    # accepts them): without them the fallback also ended in exit 3.
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "AKIAFALLBACKFALLBACK")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "fallback-secret")
    scanned = []
    with patch("kosty.cli.utils._run_scan", lambda *a, **k: scanned.append(a) or __import__(
            "kosty.core.models", fromlist=["ScanResult"]).ScanResult()), \
            patch.object(session_utils, "rejected_credentials", return_value=""):
        result = CliRunner().invoke(cli, ["--config-file", "kosty.yaml", "ec2", "audit"])
    return result, scanned


def test_failed_role_arn_exits_3_without_scanning(tmp_path, monkeypatch):
    """Documented (CONFIGURATION.md): a role that cannot be assumed exits 3 and
    never falls back to the default credentials. No test held it: returning
    the base session there kept the suite green (a scan of the wrong account)."""
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "not authorized"}}, "AssumeRole")
    with patch("kosty.providers.aws.assume.assumed_session", side_effect=denied):
        result, scanned = _cli_without_scan(
            tmp_path, monkeypatch,
            "default:\n  role_arn: arn:aws:iam::123456789012:role/Audit\n  regions: [us-east-1]\n")
    assert result.exit_code == 3, result.output
    assert scanned == []


def test_unusable_aws_profile_exits_3_without_scanning(tmp_path, monkeypatch):
    result, scanned = _cli_without_scan(
        tmp_path, monkeypatch, "default:\n  aws_profile: does-not-exist\n  regions: [us-east-1]\n")
    assert result.exit_code == 3, result.output
    assert scanned == []


# --------------------------------------------------------------------------
# 2. Exit-code precedence 3 > 4 > 5 > 1
# --------------------------------------------------------------------------

FAILED_PLAIN = "aws-ec2-001 [us-east-1]: KeyError: 'Reservations'"
FAILED_THROTTLED = "aws-ec2-002 [us-east-1]: ClientError: An error occurred (Throttling) when calling X"
DENIED = "aws-s3-001 [us-east-1]: ClientError: An error occurred (AccessDenied) when calling X"
EXPIRED = "aws-iam-001 [us-east-1]: ClientError: An error occurred (ExpiredToken) when calling X"
CONTAINED_DENIED = "aws-s3-005 [us-east-1]: AccessDenied on bucket b (check continued)"


@pytest.mark.parametrize("errors,code", [
    ([FAILED_PLAIN, FAILED_THROTTLED, DENIED, EXPIRED], 3),
    ([FAILED_PLAIN, FAILED_THROTTLED, DENIED], 4),
    ([FAILED_PLAIN, FAILED_THROTTLED], 5),
    ([FAILED_PLAIN], 1),
    ([CONTAINED_DENIED], 4),     # a contained AccessDenied: partial results (CLI_REFERENCE.md)
    ([], 0),
])
def test_exit_code_precedence(errors, code):
    """No test held the documented order: swapping the credential and the
    permission branches kept the suite green."""
    from kosty.core.exit_codes import exit_code_for_errors
    assert exit_code_for_errors(errors) == code


# --------------------------------------------------------------------------
# 3. CI static gate
# --------------------------------------------------------------------------

def _static(*paths):
    return subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "check_static.py"), *paths],
                          capture_output=True, text=True)


def test_static_gate_fails_on_an_undefined_name(tmp_path):
    """The CI gate was `pyflakes kosty | grep ...`: a missing or crashing
    pyflakes printed nothing and the step passed."""
    pytest.importorskip("pyflakes")
    (tmp_path / "bad.py").write_text("def f():\n    return undefined_thing\n")
    (tmp_path / "good.py").write_text("import os\n\n\ndef f():\n    return 1\n")   # unused import: not gated
    assert _static(str(tmp_path / "bad.py")).returncode == 1
    assert _static(str(tmp_path / "good.py")).returncode == 0


def test_ci_runs_the_static_gate_script():
    workflow = _read(".github", "workflows", "tests.yml")
    assert "scripts/check_static.py" in workflow
    assert "pyflakes kosty | grep" not in workflow


# --------------------------------------------------------------------------
# 4. Packaging, install script, Docker
# --------------------------------------------------------------------------

def test_sdist_does_not_ship_the_readme_screenshots():
    """The 3.11.0 notes said "no screenshots", but MANIFEST.in still included
    dashboard/*.png (2.5 MB)."""
    lines = [line for line in _read("MANIFEST.in").splitlines() if not line.lstrip().startswith("#")]
    assert not any("dashboard" in line and ".png" in line for line in lines)


def test_install_script_stops_at_the_first_error():
    """install.sh printed "Installation complete!" after a failed pip."""
    script = _read("install.sh")
    assert script.index("set -e") < script.index("pip install")


def test_docker_base_images_are_pinned_and_kept_up_to_date():
    froms = [line for line in _read("Dockerfile").splitlines() if line.startswith("FROM ")]
    assert froms and all("@sha256:" in line for line in froms), froms
    updates = yaml.safe_load(_read(".github", "dependabot.yml"))["updates"]
    assert {u["package-ecosystem"] for u in updates} >= {"docker", "github-actions"}


def test_docker_image_is_smoke_tested_before_it_is_pushed():
    """The image was pushed without ever being run."""
    steps = yaml.safe_load(_read(".github", "workflows", "docker-publish.yml"))["jobs"]["build-and-push"]["steps"]
    names = [s.get("name", "") for s in steps]
    smoke = names.index("Smoke test the image")
    push = names.index("Build and push")
    assert smoke < push
    assert "--version" in steps[smoke]["run"] and "test \"$code\" -eq 3" in steps[smoke]["run"]
    builds = [s for s in steps if s.get("name", "").startswith("Build image for the smoke test")]
    assert builds and all(b["with"]["load"] is True and b["with"]["push"] is False for b in builds)


# --------------------------------------------------------------------------
# 5. Public exposure honours tag exclusions (EC2 instances, RDS databases)
# --------------------------------------------------------------------------

def test_public_exposure_skips_tag_excluded_instances_and_databases():
    """CONFIGURATION.md lists EC2 instances and RDS databases as tag-excludable;
    public exposure listed them anyway."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    inst = {"InstanceId": "i-1", "InstanceType": "t3.micro", "PublicIpAddress": "198.51.100.7",
            "State": {"Name": "running"}, "SecurityGroups": [], "Tags": [{"Key": "DoNotAudit", "Value": "yes"}]}
    db = {"DBInstanceIdentifier": "db-1", "PubliclyAccessible": True, "VpcSecurityGroups": [],
          "TagList": [{"Key": "DoNotAudit", "Value": "yes"}]}
    aws = StubbedAWS()
    aws.stub("ec2").add_response("describe_instances", {"Reservations": [{"Instances": [inst]}]})
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]})
    with patch("kosty.core.tag_utils.should_exclude_resource_by_tags",
               side_effect=lambda resource, config: any(t["Key"] == "DoNotAudit" for t in resource["Tags"])):
        with aws:
            service = PublicExposureService()
            tags = {"config_manager": object()}
            assert service._check_ec2_public_ips(aws.session, aws.region, tags) == []
            assert service._check_rds_public(aws.session, aws.region, tags) == []


# --------------------------------------------------------------------------
# 6. UTC timestamps
# --------------------------------------------------------------------------

def test_report_timestamps_are_utc(tmp_path, monkeypatch):
    """kosty_full_* names and scan_timestamp used local time while --profiles
    used UTC: two clocks in one run (..._143728 next to ..._133728)."""
    from kosty.core.reporter import CostOptimizationReporter
    monkeypatch.chdir(tmp_path)
    reporter = CostOptimizationReporter()
    assert reporter.scan_timestamp.tzinfo == timezone.utc
    data = json.loads(pathlib.Path(reporter.save_json_report()).read_text(encoding="utf-8"))
    assert data["scan_timestamp"].endswith("+00:00")


# --------------------------------------------------------------------------
# 7. IAM policy checker: dynamic operations, method references, helper clients
# --------------------------------------------------------------------------

def _checker():
    spec = importlib.util.spec_from_file_location("check_iam_policy_lot30",
                                                  os.path.join(ROOT, "scripts", "check_iam_policy.py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_policy_checker_reports_operations_it_cannot_see(tmp_path):
    checker = _checker()
    (tmp_path / "check_x.py").write_text(
        "def check(session, region, op, loop):\n"
        "    iam = session.client('iam')\n"
        "    org = session.client('organizations')\n"
        "    iam.get_paginator(op)\n"
        "    getattr(iam, op)()\n"
        "    iter_items(iam, op, 'Users')\n"
        "    loop.run_in_executor(None, org.list_accounts)\n"
        "    _sts(session).get_caller_identity()\n")
    calls = checker.find_calls(str(tmp_path), helpers_dir=None, core_dirs=())
    assert len(checker.UNRESOLVED) == 3, checker.UNRESOLVED
    assert ("organizations", "list_accounts") in {(s, m) for s, m, _, _ in calls}
    assert ("sts", "get_caller_identity") in {(s, m) for s, m, _, _ in calls}


def test_policy_checker_resolves_every_call_of_the_checks():
    """The pytest check only compared the policy; UNRESOLVED was asserted by
    the CI script alone."""
    checker = _checker()
    checker.required_actions()
    assert checker.UNRESOLVED == []


# --------------------------------------------------------------------------
# 8. Dashboard: accounts scanned; demo data uses real checks
# --------------------------------------------------------------------------

@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
def test_dashboard_counts_the_accounts_scanned():
    text = _read("dashboard", "index.html")
    start, end = text.index("// kosty:data-begin"), text.index("// kosty:data-end")
    reports = [
        {"results": {ACCOUNT_ID: [{"service": "EC2"}]}, "summary": {"total_accounts": 3}},
        {"results": {ACCOUNT_ID: [{"service": "EC2"}], "111111111111": []}},
    ]
    script = text[start:end] + f"console.log(JSON.stringify({json.dumps(reports)}.map(accountCount)));"
    out = subprocess.run(["node", "-e", script], capture_output=True, text=True, timeout=30)
    assert out.returncode == 0, out.stderr
    assert json.loads(out.stdout) == [3, 2]


def test_demo_findings_use_real_checks_of_the_right_type():
    """The demo used aws-rds-004 (Multi-AZ on dev/test, a cost check) for a
    public database, and typed aws-cloudwatch-001 (a security check) as cost."""
    from kosty.core.loader import PluginLoader
    from kosty.core.registry import registry
    if registry.count == 0:
        PluginLoader().load_directory(os.path.join(ROOT, "kosty", "providers", "aws", "services"))
    types = {c["metadata"].check_id: c["metadata"].finding_type.value for c in registry.get_checks_by_provider("aws")}
    for name in ("demo_full_audit.json", "demo_ai_audit.json"):
        data = json.loads(_read("dashboard", name))
        results = data["results"]
        items = [i for v in (results.values() if isinstance(results, dict) else [results]) for i in v]
        for item in items:
            assert item["check"] in types, (name, item["check"])
            assert item["type"] == types[item["check"]], (name, item["check"], item["type"])
