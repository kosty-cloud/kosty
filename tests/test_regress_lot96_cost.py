"""Regression tests for lot 96 (3.13.1, 25th audit): cost findings."""

from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors


# --------------------------------------------------------------------------
# 1. lb-001: registered but unhealthy targets are served (fail-open)
# --------------------------------------------------------------------------

def _lb001(health):
    from kosty.providers.aws.services.lb import check_load_balancers as mod
    elb = MagicMock()
    elb.describe_target_groups.return_value = {"TargetGroups": [{"TargetGroupArn": "tg"}]}
    elb.describe_target_health.return_value = {"TargetHealthDescriptions": health}
    elb.describe_listeners.return_value = {"Listeners": [{"DefaultActions": [{"Type": "forward"}]}]}
    session = MagicMock()
    session.client.return_value = elb
    lb = {"LoadBalancerName": "web", "LoadBalancerArn": "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/web/x",
          "Type": "application", "CreatedTime": __import__("datetime").datetime(2025, 1, 1,
                                                                                 tzinfo=__import__("datetime").timezone.utc)}
    with patch.object(mod, "iter_items", return_value=iter([lb])), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lb-001", "us-east-1"):
            return mod.check_no_healthy_targets(session=session, region="us-east-1")


def test_unhealthy_targets_are_not_idle():
    """Bug: an ALB whose targets were all unhealthy was "no traffic served",
    $16.43 saving: ALB / NLB fail open and still route to them."""
    [finding] = _lb001([{"Target": {"Id": "i-1"}, "TargetHealth": {"State": "unhealthy"}}])
    assert "fails open" in finding.issue and not finding.monthly_savings


def test_no_registered_target_is_idle():
    [finding] = _lb001([])
    assert finding.issue == "No registered targets" and finding.monthly_savings == 16.43


# --------------------------------------------------------------------------
# 2. rds-003 / rds-004 price what their text claims
# --------------------------------------------------------------------------

def test_unused_replica_and_multi_az_are_priced():
    from tests.test_regress_lot90_cost import _db, _run
    from kosty.providers.aws.services._pricing import rds_monthly
    [multi] = _run("check_multi_az_non_prod", "check_multi_az_non_prod", [_db("app-dev", MultiAZ=True)])
    assert multi.monthly_savings == rds_monthly("db.r6g.large")
    import importlib
    from datetime import datetime, timezone
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_unused_read_replicas")
    replica = _db("app-replica", ReadReplicaSourceDBInstanceIdentifier="app",
                  InstanceCreateTime=datetime(2025, 1, 1, tzinfo=timezone.utc))
    with patch.object(mod, "iter_items", return_value=iter([replica])), \
            patch.object(mod, "get_account_id", return_value="1"), \
            patch.object(mod, "metric_values", return_value={"app-replica": [0.0]}):
        with collect_contained_errors("aws-rds-003", "us-east-1"):
            [finding] = mod.check_unused_read_replicas(session=MagicMock(), region="us-east-1")
    assert finding.monthly_savings == rds_monthly("db.r6g.large")


# --------------------------------------------------------------------------
# 3. u-6tb1 has two sizes
# --------------------------------------------------------------------------

def test_u_6tb1_ladder():
    from kosty.providers.aws.services._pricing import is_smallest_size, next_smaller_size
    assert next_smaller_size("u-6tb1.112xlarge") == "u-6tb1.56xlarge"
    assert is_smallest_size("u-6tb1.56xlarge") and not is_smallest_size("u-6tb1.112xlarge")
    assert is_smallest_size("u-12tb1.112xlarge")
