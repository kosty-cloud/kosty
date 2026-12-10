"""Regression tests for lot 44 (3.13.1, iteration 2): cost findings of the 8th audit."""

from datetime import datetime, timedelta, timezone

import sys
from unittest.mock import patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)


def _clean(run):
    with collect_contained_errors("t", "us-east-1") as errors:
        out = run()
    assert errors.messages == []
    return out


# --------------------------------------------------------------------------
# 1. Real size ladders (families that skip a step)
# --------------------------------------------------------------------------

@pytest.mark.parametrize("instance_type,target", [
    ("m7i.48xlarge", "m7i.24xlarge"), ("c7i.48xlarge", "c7i.24xlarge"), ("r7i.48xlarge", "r7i.24xlarge"),
    ("m8g.48xlarge", "m8g.24xlarge"), ("m7i.metal-48xl", "m7i.24xlarge"),
    ("i3.16xlarge", "i3.8xlarge"), ("r4.16xlarge", "r4.8xlarge"),
    ("m4.10xlarge", "m4.4xlarge"), ("m4.16xlarge", "m4.10xlarge"),
    ("i3en.24xlarge", "i3en.12xlarge"), ("i3en.12xlarge", "i3en.6xlarge"), ("i3en.3xlarge", "i3en.2xlarge"),
    ("x1.32xlarge", "x1.16xlarge"), ("x1e.32xlarge", "x1e.16xlarge"), ("h1.16xlarge", "h1.8xlarge"),
    ("d3en.12xlarge", "d3en.8xlarge"), ("r7iz.32xlarge", "r7iz.16xlarge"),
    ("m5.metal", "m5.16xlarge"), ("m6a.48xlarge", "m6a.32xlarge"), ("m5.24xlarge", "m5.16xlarge"),
])
def test_next_smaller_size_exists(instance_type, target):
    """Bug: families whose sizes skip a step got a size that does not exist
    (m7i.48xlarge -> m7i.32xlarge, i3.16xlarge -> i3.12xlarge, m4.10xlarge ->
    m4.8xlarge): the saving was 33-67% too low; .metal had no target."""
    from kosty.providers.aws.services._pricing import next_smaller_size
    assert next_smaller_size(instance_type) == target


def test_metal_downsize_saving_is_priced():
    from kosty.providers.aws.services._pricing import downsize, ec2_monthly
    saving, target = downsize("m5.metal", ec2_monthly)
    assert target == "m5.16xlarge" and saving == pytest.approx(ec2_monthly("m5.24xlarge") - ec2_monthly("m5.16xlarge"),
                                                               abs=0.02)


@pytest.mark.parametrize("instance_type", ["mac2.metal", "mac1.metal", "u-12tb1.metal", "u7i-12tb.224xlarge",
                                           "hpc6a.48xlarge", "hpc7a.96xlarge", "x2idn.16xlarge"])
def test_single_size_families_are_smallest(instance_type):
    """Bug: mac*, u-*, hpc* have one size (x2idn starts at 16xlarge): they were told
    to "downsize to a smaller type" (ec2-003 HIGH, ec2-013 CRITICAL)."""
    from kosty.providers.aws.services._pricing import is_smallest_size
    assert is_smallest_size(instance_type)


# --------------------------------------------------------------------------
# 2. rds-001: cross-region DR replicas
# --------------------------------------------------------------------------

def test_rds_001_skips_cross_region_dr_replicas():
    """Bug: a cross-region read replica kept for disaster recovery has no connection
    and low CPU by design; rds-001 reported it idle at full cost (rds-003 skips it)."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    db = {"DBInstanceIdentifier": "orders-dr", "DBInstanceClass": "db.r5.4xlarge", "Engine": "mysql",
          "DBInstanceStatus": "available", "InstanceCreateTime": OLD, "MultiAZ": False,
          "ReadReplicaSourceDBInstanceIdentifier": f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:db:orders",
          "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:orders-dr"}
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
    aws.stub("cloudwatch")
    with aws:
        assert _clean(lambda: check_idle_instances(session=aws.session, region=aws.region)) == []


# --------------------------------------------------------------------------
# 3. rds-002: family missing from the orderable list; engine price baseline
# --------------------------------------------------------------------------

def _rds_002(klass, engine, orderable):
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    db = {"DBInstanceIdentifier": "orders", "DBInstanceClass": klass, "Engine": engine, "EngineVersion": "1",
          "DBInstanceStatus": "available", "InstanceCreateTime": OLD, "MultiAZ": False,
          "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:orders"}
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [db]}, {})
    rds.add_response("describe_orderable_db_instance_options",
                     {"OrderableDBInstanceOptions": [{"DBInstanceClass": c, "Engine": engine} for c in orderable]},
                     {"Engine": engine, "EngineVersion": "1"})
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", [{"Name": "DBInstanceIdentifier", "Value": "orders"}])],
                     [[3.0]], 3600, "Average")
    cw.assert_no_pending_responses = lambda: None
    # no Blue/Green deployment (lot 163: read when a database would be downsized)
    module = sys.modules[check_oversized_instances.__module__]
    with aws, patch.object(module, "blue_green_members", lambda rds: {}):
        return [(f.monthly_savings, f.risk) for f in _clean(lambda: check_oversized_instances(session=aws.session,
                                                                                               region=aws.region))]


@pytest.mark.parametrize("klass", ["db.t2.micro", "db.m4.large"])
def test_rds_002_smallest_class_of_a_family_missing_from_orderable(klass):
    """Bug: when the family was absent from the orderable answer, the smallest-size
    fallback was skipped: db.t2.micro -> "db.t2.nano", db.m4.large -> "db.m4.medium"."""
    assert _rds_002(klass, "mysql", ["db.t3.micro", "db.t3.small", "db.m5.large"]) == []


def test_rds_002_says_the_price_is_a_mysql_baseline_for_licensed_engines():
    """rds-001/002 price every engine at the MySQL rate: SQL Server / Oracle licence-
    included classes cost 2-4x more; the text says it is a baseline."""
    [(_saving, risk)] = _rds_002("db.r5.4xlarge", "sqlserver-se", ["db.r5.large", "db.r5.4xlarge"])
    assert "MySQL" in risk


def test_rds_003_text_has_no_dollar_figure_it_does_not_compute():
    """rds-003 said "$100-500/mo" with monthly_savings 0."""
    import inspect
    from kosty.providers.aws.services.rds import check_unused_read_replicas
    assert "$100-500" not in inspect.getsource(check_unused_read_replicas)
