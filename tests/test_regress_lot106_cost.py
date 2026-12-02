"""Regression tests for lot 106 (3.13.1, 28th audit): cost findings."""

import importlib
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors


@pytest.mark.parametrize("key,situation,expected,unexpected", [
    ("karpenter.sh/nodepool", "idle", "NodePool", "desired capacity"),
    ("eks:kubernetes-node-pool-name", "oversized", "NodePool requirements", "launch template; a resized"),
    ("aws:elasticmapreduce:job-flow-id", "idle", "resize the instance group or fleet", "desired capacity"),
    ("aws:ec2spot:fleet-request-id", "stopped", "check why it is stopped", "warm pool"),   # lot 109: Spot only
    ("aws:ec2:fleet-id", "idle", "target capacity", "desired capacity"),
    ("eks:nodegroup-name", "stopped", "warm pool", "interruption"),   # lot 109: EKS warm pools
    ("aws:autoscaling:groupName", "stopped", "warm pool", "interruption"),
])
def test_managed_advice_fits_its_manager(key, situation, expected, unexpected):
    """Bug (lot 102): every manager got the Auto Scaling group advice (desired
    capacity, launch template, warm pool)."""
    from kosty.providers.aws.services._pricing import managed_by_note
    note = managed_by_note({"Tags": [{"Key": key, "Value": "x"}]}, situation)
    assert expected in note and unexpected not in note


def test_gpu_instance_keeps_the_capacity_reservation_note():
    from tests.test_regress_lot39_cost import _ec2
    [(_sev, _saving, risk)] = _ec2("idle", "g5.12xlarge", CapacityReservationId="cr-1")
    assert "Capacity Reservation cr-1" in risk


def _sagemaker(variants):
    mod = importlib.import_module("kosty.providers.aws.services.sagemaker.check_idle_endpoints")
    sm = MagicMock()
    sm.describe_endpoint.return_value = {"EndpointName": "e", "EndpointConfigName": "c",
                                         "ProductionVariants": [{"VariantName": v["VariantName"],
                                                                 "CurrentInstanceCount": 1} for v in variants]}
    sm.describe_endpoint_config.return_value = {"ProductionVariants": variants}
    sm.get_paginator.return_value.paginate.return_value = [{"Endpoints": [
        {"EndpointName": "e", "EndpointArn": "arn:aws:sagemaker:us-east-1:1:endpoint/e",
         "CreationTime": datetime(2025, 1, 1, tzinfo=timezone.utc)}]}]
    session = MagicMock()
    session.client.return_value = sm
    with patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={("e", v["VariantName"]): [0.0] for v in variants}):
        with collect_contained_errors("aws-sagemaker-001", "us-east-1"):
            [finding] = mod.check_idle_endpoints(session=session, region="us-east-1")
    return finding


SERVERLESS = {"VariantName": "s", "ServerlessConfig": {"MemorySizeInMB": 2048, "MaxConcurrency": 5,
                                                       "ProvisionedConcurrency": 2}}


def test_serverless_provisioned_concurrency_is_billed_idle():
    finding = _sagemaker([SERVERLESS])
    assert "provisioned concurrency billed 24/7" in finding.risk


def test_mixed_endpoint_names_both_variants():
    finding = _sagemaker([{"VariantName": "a", "InstanceType": "ml.m5.large"}, SERVERLESS])
    assert "ml.m5.large, serverless (provisioned concurrency)" in finding.issue
    assert "serverless provisioned concurrency" in finding.risk


def test_rds003_reads_replicas_of_multi_az_clusters():
    """Bug: a replica of a Multi-AZ DB cluster (ReadReplicaSourceDBClusterIdentifier) was never checked."""
    from tests.test_regress_lot90_cost import _db
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_unused_read_replicas")
    replica = _db("r", ReadReplicaSourceDBClusterIdentifier="mazcluster",
                  InstanceCreateTime=datetime(2025, 1, 1, tzinfo=timezone.utc))
    with patch.object(mod, "iter_items", return_value=iter([replica])), patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={"r": [0.0]}):
        with collect_contained_errors("aws-rds-003", "us-east-1"):
            [finding] = mod.check_unused_read_replicas(session=MagicMock(), region="us-east-1")
    assert finding.resource_id == "r"
