"""Regression tests for lot 120 (3.13.1): RDS prices of the storage-optimized
families and of Multi-AZ DB clusters (readable standbys)."""

import pytest

from kosty.providers.aws.services._pricing import (HOURS_PER_MONTH, RDS_CLUSTER_HOURLY, RDS_HOURLY, downsize,
                                                   rds_cluster_monthly, rds_monthly)
from tests.test_regress_lot112_diff import _cluster, _member


def _members(klass, n=3):
    return [_member("postgres", DBInstanceIdentifier=f"orders-{i}", DBInstanceClass=klass,
                    DBInstanceArn=f"arn:aws:rds:us-east-1:123456789012:db:orders-{i}") for i in range(n)]


@pytest.mark.parametrize("klass,hourly", [("db.r6gd.large", 0.257), ("db.m6gd.large", 0.187), ("db.r5d.large", 0.286),
                                          ("db.m5d.large", 0.21), ("db.r6id.large", 0.298), ("db.x2iedn.xlarge", 1.902)])
def test_single_az_prices_of_storage_families(klass, hourly):
    """These classes said "price unknown" ($0)."""
    assert rds_monthly(klass) == pytest.approx(hourly * HOURS_PER_MONTH, abs=0.01)


def test_cluster_prices_are_the_readable_standbys_deployment():
    assert rds_cluster_monthly("db.r6gd.large") == pytest.approx(0.722 * HOURS_PER_MONTH, abs=0.01)
    assert rds_cluster_monthly("db.r5.2xlarge") == 0.0   # not a Multi-AZ DB cluster class


def test_cluster_prices_are_consistent_with_instance_prices():
    """Price-list sanity: a cluster costs between 2 and 3.2 single-AZ instances."""
    for klass, cluster in RDS_CLUSTER_HOURLY.items():
        single = RDS_HOURLY.get(klass)
        if single:
            assert 2.0 * single <= cluster <= 3.2 * single, klass


def test_idle_cluster_saves_the_cluster_price():
    [finding] = _cluster("check_idle_instances", _members("db.r6gd.large"))
    assert finding.monthly_savings == pytest.approx(rds_cluster_monthly("db.r6gd.large"), abs=0.02)
    assert "price unknown" not in finding.risk
    share = round(rds_cluster_monthly("db.r6gd.large") / 3, 2)
    shares = finding.details["priced_instances"]
    assert shares["orders-0"] == shares["orders-1"] == share
    assert round(sum(shares.values()), 2) == finding.monthly_savings   # the last share takes the remainder


def test_oversized_cluster_saves_the_cluster_difference():
    [finding] = _cluster("check_oversized_instances", _members("db.r6gd.2xlarge"))
    saving, target = downsize("db.r6gd.2xlarge", rds_cluster_monthly)
    assert target == "db.r6gd.xlarge" and saving > 0
    assert finding.monthly_savings == pytest.approx(saving, abs=0.02)
    assert "instance class to db.r6gd.xlarge" in finding.risk


def test_unlisted_cluster_class_keeps_the_instance_sum():
    [finding] = _cluster("check_idle_instances", _members("db.r5.2xlarge"))
    assert finding.monthly_savings == pytest.approx(3 * rds_monthly("db.r5.2xlarge", "postgres"), abs=0.05)


def test_cluster_counted_once_in_totals():
    from kosty.core.models import total_savings_of
    idle = _cluster("check_idle_instances", _members("db.r6gd.2xlarge"))
    over = _cluster("check_oversized_instances", _members("db.r6gd.2xlarge"))
    assert total_savings_of(idle + over) == pytest.approx(rds_cluster_monthly("db.r6gd.2xlarge"), abs=0.05)


# --------------------------------------------------------------------------
# Pre-merge review of lot 120
# --------------------------------------------------------------------------

@pytest.mark.parametrize("check,klass", [("check_idle_instances", "db.c6gd.medium"),
                                         ("check_oversized_instances", "db.r6gd.2xlarge")])
def test_member_shares_add_up_to_the_finding(check, klass):
    [finding] = _cluster(check, _members(klass))
    shares = finding.details["priced_instances"]
    assert round(sum(shares.values()), 2) == finding.monthly_savings
    assert len(shares) == 3


def test_oversized_priced_instances_are_cluster_shares():
    [finding] = _cluster("check_oversized_instances", _members("db.r6gd.2xlarge"))
    saving, _ = downsize("db.r6gd.2xlarge", rds_cluster_monthly)
    assert max(finding.details["priced_instances"].values()) <= round(saving / 3, 2) + 0.02


def test_rds004_skips_multi_az_db_cluster_members():
    """Review: a member marked MultiAZ was priced again by rds-004 next to its cluster."""
    from tests.test_regress_lot90_cost import _db, _run
    member = _db("dev-orders-0", "postgres", MultiAZ=True, DBClusterIdentifier="dev-orders", DBInstanceClass="db.m5d.large")
    plain = _db("dev-alone", "postgres", MultiAZ=True, DBInstanceClass="db.m5d.large")
    findings = _run("check_multi_az_non_prod", "check_multi_az_non_prod", [member, plain])
    assert [f.resource_id for f in findings] == ["dev-alone"]


@pytest.mark.parametrize("klass,smallest", [("db.x2iedn.xlarge", True), ("db.x2iedn.2xlarge", False),
                                            ("db.r6gd.large", True), ("db.t3.micro", True)])
def test_smallest_rds_size_without_orderable(klass, smallest):
    from kosty.providers.aws.services.rds.check_oversized_instances import _smallest_rds_size
    assert _smallest_rds_size(klass) is smallest
