"""Regression tests for lot 95 (3.13.1, 24th audit): behaviour-level tests for
lots 90-94 (surviving mutants), demo data, isolation."""

import asyncio
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

from kosty.core.models import ScanResult


# --------------------------------------------------------------------------
# 1. --profiles completion line
# --------------------------------------------------------------------------

@pytest.mark.parametrize("errors,incomplete", [
    ([], False),
    (["aws-ec2-001 [us-east-1]: ClientError: x"], True),
    (["111111111111: account not scanned: AccessDenied"], True),
    (["plugin loader: Integrity check failed: ec2/x.py"], True),
])
def test_completion_line(errors, incomplete):
    from kosty.core.multi_profile_runner import _completion_line
    line = _completion_line("p", 3, 12.5, errors)
    assert line.startswith("[p] ✓ Completed: 3 issues, $12.50/month")
    assert ("(incomplete: see the warnings above)" in line) is incomplete


# --------------------------------------------------------------------------
# 2. ai audit total with loader errors
# --------------------------------------------------------------------------

@pytest.mark.parametrize("loader,expected", [
    (["Integrity check failed: x.py"], "— 1 plugin loader error(s) (see ❌ above)"),
    (["Refused all plugins in x (strict mode)"], "— incomplete: the plugin loader refused every plugin"),
])
def test_ai_total_names_loader_errors(tmp_path, monkeypatch, loader, expected, loaded_registry):
    """(loaded_registry: the Bedrock / SageMaker checks the patched loader does not load; run
    alone, the lot 183 guard said "No Bedrock, SageMaker check is available", exit 1, lot 186)"""
    from tests.test_regress_lot78_core import _ai
    with patch("kosty.cli.ai_commands._ensure_plugins_loaded", return_value=loader):
        result = _ai(tmp_path, monkeypatch, [])
    assert expected in result.output


# --------------------------------------------------------------------------
# 3. [profile] labels on the scan banner and on accounts not scanned
# --------------------------------------------------------------------------

def test_comprehensive_banner_is_labelled(capsys):
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(False, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    scanner.label = "[prod] "
    with patch.object(EngineScanner, "_run_single_account_scan", new=AsyncMock(return_value=None)):
        asyncio.run(scanner.run_comprehensive_scan())
    out = capsys.readouterr().out
    assert "🚀 [prod] KOSTY" in out and "🌍 [prod] Regions: us-east-1" in out


def test_account_not_scanned_line_is_labelled(capsys):
    from kosty.core.engine_scanner import EngineScanner
    scanner = EngineScanner(True, ["us-east-1"], 2, session=MagicMock(), load_plugins=False)
    scanner.label = "[prod] "
    with patch.object(EngineScanner, "_list_org_accounts", new=AsyncMock(return_value=["111111111111"])), \
            patch.object(EngineScanner, "_assume_role", new=AsyncMock(side_effect=RuntimeError("denied"))):
        asyncio.run(scanner._run_organization_scan([]))
    assert "✗ [prod] 111111111111: denied" in capsys.readouterr().err


# --------------------------------------------------------------------------
# 4. sagemaker-001 types once; rds-006 on an instance name; rds-005 equality
# --------------------------------------------------------------------------

def test_idle_endpoint_lists_a_shared_type_once():
    import importlib
    from datetime import datetime, timezone
    from kosty.providers.aws.error_utils import collect_contained_errors
    mod = importlib.import_module("kosty.providers.aws.services.sagemaker.check_idle_endpoints")
    sm = MagicMock()
    sm.describe_endpoint.return_value = {
        "EndpointName": "e", "EndpointConfigName": "c",
        "ProductionVariants": [{"VariantName": "main", "CurrentInstanceCount": 1}],
        "ShadowProductionVariants": [{"VariantName": "shadow", "CurrentInstanceCount": 1}]}
    sm.describe_endpoint_config.return_value = {
        "ProductionVariants": [{"VariantName": "main", "InstanceType": "ml.g5.xlarge"}],
        "ShadowProductionVariants": [{"VariantName": "shadow", "InstanceType": "ml.g5.xlarge"}]}
    sm.get_paginator.return_value.paginate.return_value = [{"Endpoints": [
        {"EndpointName": "e", "EndpointArn": "arn:aws:sagemaker:us-east-1:1:endpoint/e",
         "CreationTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}]}]
    session = MagicMock()
    session.client.return_value = sm
    with patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={("e", "main"): [0.0], ("e", "shadow"): [0.0]}):
        with collect_contained_errors("aws-sagemaker-001", "us-east-1"):
            [finding] = mod.check_idle_endpoints(session=session, region="us-east-1")
    assert "(ml.g5.xlarge, 0 invocations" in finding.issue


def test_backup_retention_dev_instance_in_a_cluster_with_a_neutral_name():
    from tests.test_regress_lot90_cost import _db, _run
    dbs = [_db("orders-dev-1", "aurora-mysql", BackupRetentionPeriod=14, DBClusterIdentifier="orders")]
    [finding] = _run("check_long_backup_retention", "check_long_backup_retention", dbs)
    assert finding.resource_id == "orders"


def test_equal_baselines_say_costs_the_same():
    from tests.test_regress_lot90_cost import _db, _run
    [finding] = _run("check_gp2_storage", "check_gp2_storage",
                     [_db("sql", "sqlserver-se", StorageType="gp2", AllocatedStorage=1000)])
    assert finding.issue.endswith("gp3 costs the same") and "3,000" in finding.risk


# --------------------------------------------------------------------------
# 5. bedrock-003 embedding ids; _has_endpoint without partitions / unknown region
# --------------------------------------------------------------------------

@pytest.mark.parametrize("model", ["us.amazon.titan-embed-text-v2:0", "twelvelabs.marengo-embed-2-7-v1:0",
                                   "amazon.nova-2-multimodal-embeddings-v1:0", "cohere.embed-english-v3"])
def test_embedding_model_ids(model):
    from kosty.providers.aws.services.bedrock.check_no_guardrails import _covers_all
    assert _covers_all({"includedModels": ["ALL"], "excludedModels": [model]})


def test_has_endpoint_edges():
    import boto3
    from kosty.providers.aws.services.bedrock._usage import _has_endpoint
    empty = MagicMock()
    empty.get_available_partitions.return_value = []
    assert _has_endpoint(empty, "us-east-1", "bedrock") is True   # no endpoint data: assume it exists
    real = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y", region_name="us-east-1")
    assert _has_endpoint(real, "xx-nowhere-1", "bedrock") is False


# --------------------------------------------------------------------------
# 6. Isolation: the CLI plugin cache does not leak real plugins into tests
# --------------------------------------------------------------------------

def test_organization_ai_test_runs_alone():
    import subprocess
    import sys
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent
    out = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                          "tests/test_organization_per_service.py::test_ai_audit_scans_every_member_account"],
                         cwd=root, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=120)
    assert out.returncode == 0, out.stdout[-800:]


# --------------------------------------------------------------------------
# 7. Demo amounts are what the checks compute
# --------------------------------------------------------------------------

def test_demo_cost_amounts_are_the_checks_computations():
    """Bug: the demo showed $182.40 / $74 (ec2-003), $40 (ebs-001), $240
    (rds-001) where the checks compute $140.16 / $62.05, $32, $700.80."""
    import json
    import re
    from pathlib import Path
    from kosty.providers.aws.services._pricing import ebs_volume_monthly, ec2_monthly, next_smaller_size, rds_monthly
    data = json.loads((Path(__file__).resolve().parent.parent / "dashboard" / "demo_full_audit.json")
                      .read_text(encoding="utf-8"))
    items = []

    def walk(node):
        if isinstance(node, dict):
            if "check" in node and "severity" in node:
                items.append(node)
            else:
                for value in node.values():
                    walk(value)
        elif isinstance(node, list):
            for value in node:
                walk(value)
    walk(data)
    checked = 0
    for item in items:
        issue, saving = item["Issue"], item.get("monthly_savings", 0)
        if item["check"] == "aws-ec2-003":
            itype = re.search(r"CPU, ([\w.]+)\)", issue).group(1)
            expected = ec2_monthly(itype) - ec2_monthly(next_smaller_size(itype))
            assert item["Risk"] == f"Low CPU — downsize to {next_smaller_size(itype)}"
        elif item["check"] == "aws-ebs-001":
            size, vtype = re.search(r"\((\d+)GB (\w+)\)", issue).groups()
            expected = ebs_volume_monthly({"Size": int(size), "VolumeType": vtype})
        elif item["check"] == "aws-rds-001":
            expected = rds_monthly(re.search(r"(db\.[\w.]+)\)", issue).group(1))
            assert item["Risk"].startswith("Idle database: its whole cost is the saving")
        elif item["check"] == "aws-lb-001":
            from kosty.providers.aws.services._pricing import LB_MONTHLY
            expected = LB_MONTHLY["application"]
            assert issue == "No registered targets"
        else:
            continue
        checked += 1
        assert saving == pytest.approx(round(expected, 2)), (item["check"], issue)
    assert checked >= 5
