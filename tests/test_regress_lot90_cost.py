"""Regression tests for lot 90 (3.13.1, 23rd audit): cost / AI findings."""

import importlib
from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors


def _db(identifier, engine="mysql", **extra):
    return {"DBInstanceIdentifier": identifier, "Engine": engine, "DBInstanceClass": "db.r6g.large",
            "DBInstanceArn": f"arn:aws:rds:us-east-1:123456789012:db:{identifier}", **extra}


def _run(module, function, dbs, **kwargs):
    mod = importlib.import_module(f"kosty.providers.aws.services.rds.{module}")
    with patch.object(mod, "iter_items", return_value=iter(dbs)), \
            patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("t", "us-east-1"):
            return getattr(mod, function)(session=MagicMock(), region="us-east-1", **kwargs)


# --------------------------------------------------------------------------
# 1. Neptune / DocumentDB instances are not RDS
# --------------------------------------------------------------------------

@pytest.mark.parametrize("module,function,extra,judged", [
    # lot 162: each check judges them where its setting applies to them (rds-007 DocumentDB,
    # rds-006 both: tests/test_regress_lot162_security.py)
    ("check_no_performance_insights", "check_no_performance_insights", {"PerformanceInsightsEnabled": False},
     ["docs-dev"]),
    ("check_long_backup_retention", "check_long_backup_retention", {"BackupRetentionPeriod": 14},
     ["graph-dev", "docs-dev"]),
    ("check_gp2_storage", "check_gp2_storage", {"StorageType": "gp2", "AllocatedStorage": 100}, []),
])
def test_neptune_and_docdb_are_skipped(module, function, extra, judged):
    """Bug: DescribeDBInstances also returns Neptune / DocumentDB instances:
    they were reported as RDS databases."""
    dbs = [_db("graph-dev", "neptune", **extra), _db("docs-dev", "docdb", **extra), _db("app-dev", **extra)]
    assert [f.resource_id for f in _run(module, function, dbs)] == judged + ["app-dev"]


def test_every_rds_check_filters_other_engines():
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent / "kosty" / "providers" / "aws" / "services" / "rds"
    for path in root.glob("check_*.py"):
        text = path.read_text(encoding="utf-8")
        if "describe_db_instances" in text:
            assert "rds_only(iter_items(rds, 'describe_db_instances'" in text, path.name


# --------------------------------------------------------------------------
# 2. rds-005: gp3 baseline by engine and size
# --------------------------------------------------------------------------

@pytest.mark.parametrize("engine,size,gp2,gp3", [
    ("mysql", 100, 300, 3000), ("mysql", 400, 1200, 12000), ("mysql", 5000, 15000, 12000),
    ("oracle-ee", 200, 600, 12000), ("sqlserver-se", 4000, 12000, 3000), ("sqlserver-ex", 20000, 16000, 3000),
    ("postgres", 20, 100, 3000),
])
def test_baseline_iops(engine, size, gp2, gp3):
    from kosty.providers.aws.services.rds.check_gp2_storage import baseline_iops
    assert baseline_iops(engine, size) == (gp2, gp3)


def test_gp2_with_a_higher_baseline_is_not_called_equal():
    """Bug: SQL Server gp2 4000 GB: "gp3 costs the same … 3,000 IOPS" (gp2 had 12,000)."""
    [finding] = _run("check_gp2_storage", "check_gp2_storage",
                     [_db("sql", "sqlserver-se", StorageType="gp2", AllocatedStorage=4000)])
    assert "lower baseline" in finding.issue and "12,000" in finding.risk


# --------------------------------------------------------------------------
# 3. rds-006: once per Aurora cluster
# --------------------------------------------------------------------------

def test_backup_retention_once_per_cluster():
    dbs = [_db(f"orders-dev-{i}", "aurora-mysql", BackupRetentionPeriod=14, DBClusterIdentifier="orders-dev")
           for i in range(3)]
    [finding] = _run("check_long_backup_retention", "check_long_backup_retention", dbs)
    assert finding.resource_id == "orders-dev"
    assert finding.arn == "arn:aws:rds:us-east-1:123456789012:cluster:orders-dev"


# --------------------------------------------------------------------------
# 4. SageMaker instance types listed once
# --------------------------------------------------------------------------

def test_instance_types_once():
    from kosty.providers.aws.services.sagemaker._endpoints import endpoint_instance_types
    sm = MagicMock()
    sm.describe_endpoint_config.return_value = {
        "ProductionVariants": [{"VariantName": "a", "InstanceType": "ml.g5.xlarge"}],
        "ShadowProductionVariants": [{"VariantName": "b", "InstanceType": "ml.g5.xlarge"}]}
    assert endpoint_instance_types(sm, {"EndpointConfigName": "c"}) == ["ml.g5.xlarge"]


# --------------------------------------------------------------------------
# 5. Bedrock endpoint data in every partition
# --------------------------------------------------------------------------

def test_endpoint_found_in_another_partition():
    """Bug: only aws / aws-cn / aws-us-gov were asked: eusc-de-east-1 had "no
    Bedrock", so an unreachable endpoint there was silently "not used"."""
    from kosty.providers.aws.services.bedrock._usage import _has_endpoint
    session = MagicMock()
    session.get_available_partitions.return_value = ["aws", "aws-eusc"]
    session.get_available_regions.side_effect = lambda service, partition_name: (
        ["eusc-de-east-1"] if partition_name == "aws-eusc" else ["us-east-1"])
    assert _has_endpoint(session, "eusc-de-east-1", "bedrock") is True
    assert _has_endpoint(session, "ap-east-1", "bedrock") is False


def test_real_botocore_knows_regions_with_and_without_bedrock():
    import boto3
    from kosty.providers.aws.services.bedrock._usage import _has_endpoint
    session = boto3.Session(aws_access_key_id="x", aws_secret_access_key="y", region_name="us-east-1")
    assert _has_endpoint(session, "us-east-1", "bedrock") is True
    assert _has_endpoint(session, "xx-nowhere-1", "bedrock") is False   # lot 95: the "without" case


# --------------------------------------------------------------------------
# 6. bedrock-003: embedding model ids, not any name containing "embed"
# --------------------------------------------------------------------------

@pytest.mark.parametrize("excluded,covers", [
    (["amazon.titan-embed-text-v2:0", "cohere.embed-english-v3"], True),
    (["arn:aws:bedrock:us-east-1:123456789012:custom-model/embedded-support-bot/abc"], False),
])
def test_embedding_exclusions(excluded, covers):
    from kosty.providers.aws.services.bedrock.check_no_guardrails import _covers_all
    assert _covers_all({"includedModels": ["ALL"], "excludedModels": excluded}) is covers


# --------------------------------------------------------------------------
# 7. bedrock-007: the next used region when one refuses
# --------------------------------------------------------------------------

def test_prompt_caching_models_from_the_next_region():
    from botocore.exceptions import ClientError
    from kosty.providers.aws.services.bedrock import _usage
    mod = importlib.import_module("kosty.providers.aws.services.bedrock.check_no_prompt_caching")
    denied, ok = MagicMock(), MagicMock()
    denied.list_foundation_models.side_effect = ClientError({"Error": {"Code": "AccessDeniedException",
                                                                       "Message": "SCP"}}, "ListFoundationModels")
    ok.list_foundation_models.return_value = {"modelSummaries": [{"modelId": "anthropic.claude-sonnet-4-6"}]}
    session = MagicMock()
    session.client.side_effect = lambda name, region_name: {"us-east-1": denied, "eu-west-1": ok}[region_name]
    with patch.object(_usage, "bedrock_used", return_value=True), \
            patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-bedrock-007", "us-east-1") as errors:
            findings = mod.check_no_prompt_caching(session=session, region="us-east-1", primary_region="us-east-1",
                                                   scan_regions=("us-east-1", "eu-west-1"))
    assert len(findings) == 1 and errors.messages == []


# --------------------------------------------------------------------------
# 8. eip-001: service-managed addresses
# --------------------------------------------------------------------------

def test_service_managed_eip_is_not_unattached():
    from kosty.providers.aws.services.eip import check_unattached_eips as mod
    ec2 = MagicMock()
    ec2.describe_addresses.return_value = {"Addresses": [
        {"AllocationId": "eipalloc-1", "PublicIp": "1.2.3.4", "ServiceManaged": "alb"},
        {"AllocationId": "eipalloc-2", "PublicIp": "1.2.3.5"}]}
    session = MagicMock()
    session.client.return_value = ec2
    with patch.object(mod, "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-eip-001", "us-east-1"):
            findings = mod.check_unattached_eips(session=session, region="us-east-1")
    assert [f.resource_id for f in findings] == ["eipalloc-2"]
