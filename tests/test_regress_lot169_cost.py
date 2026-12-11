"""Regression tests for lot 169 (3.13.1, audit 43, cost):

1. (C1) The Serverless v2 MinCapacity was ignored: "Each Aurora serverless writer or reader
   can scale between the minimum and maximum capacity values" (Aurora User Guide, "How Aurora
   serverless works"), so a Serverless v2 reader has at least MinCapacity x 2 GiB. With a
   MinCapacity above the writer's memory, a tier 0 / 1 Serverless v2 reader is larger than the
   writer, and an idle provisioned reader of the same tier smaller than it is no failover
   target (it was kept, never reported). In tiers 2-15 MinCapacity is a floor too: the readers
   smaller than it are no target; its own size above it stays unknown.

Offline: botocore Stubber (StubbedAWS).
"""

import pytest

from kosty.providers.aws.services.rds._engines import aurora_failover_readers
from tests.test_regress_lot131_cost import _db
from tests.test_regress_lot163_cost import _cluster, _idle_run, _member, _no_bg, _oversized_run


def _targets(*readers, writer_class="db.r6g.large", max_acu=None, min_acu=None):
    """The failover targets of a cluster with a writer of *writer_class* and *readers*
    ((name, class, tier)), as a sorted list (tests/test_regress_lot167_cost.py, with MinCapacity)."""
    dbs = [_db("w", DBInstanceClass=writer_class)] + [_db(name, DBInstanceClass=klass) for name, klass, _t in readers]
    members = [_member("w", True, 1)] + [_member(name, False, tier) for name, _k, tier in readers]
    result = aurora_failover_readers({"c": members}, dbs,
                                     max_acus={} if max_acu is None else {"c": max_acu},
                                     min_acus={} if min_acu is None else {"c": min_acu})
    assert result["c"][1] == "w"
    return sorted(result["c"][0])


SV = ("sv", "db.serverless", 1)


# --------------------------------------------------------------------------
# aurora_failover_readers with MinCapacity
# --------------------------------------------------------------------------

@pytest.mark.parametrize("max_acu", [128, None])
def test_tier_1_serverless_reader_held_above_the_writer_by_min_capacity(max_acu):
    """Bug (audit 43): writer db.r6g.large (2 vCPUs, 16 GiB), MinCapacity 64 ACUs (128 GiB):
    the Serverless v2 reader is the writer scaled up to (16, 128), larger than a db.r6g.xlarge
    (4, 32) reader of the same tier, which was kept as a possible target. MaxCapacity unknown
    too (it is at least MinCapacity)."""
    assert _targets(SV, ("x", "db.r6g.xlarge", 1), max_acu=max_acu, min_acu=64) == ["sv"]
    assert _targets(SV, ("m", "db.m6g.2xlarge", 1), max_acu=max_acu, min_acu=64) == ["sv"]   # (8, 32)
    # a reader larger than the floor, or that cannot be ordered, still is a target
    assert _targets(SV, ("big", "db.r6g.8xlarge", 1), max_acu=max_acu, min_acu=64) == ["big"]   # (32, 256)
    assert _targets(SV, ("x2", "db.x2g.4xlarge", 1), max_acu=max_acu, min_acu=64) == ["sv", "x2"]   # (16, 256)


def test_min_capacity_below_the_writer_changes_nothing():
    """Neighbour: MinCapacity at or below the writer's memory (16 GiB = 8 ACUs): the reader is
    the writer, as before (the r6g.xlarge reader, larger than the writer, stays the target)."""
    for min_acu in (0.5, 8, 8.0):
        assert _targets(SV, ("x", "db.r6g.xlarge", 1), max_acu=128, min_acu=min_acu) == ["x"]
    # just above: the writer scaled up to (2.125, 17) still smaller than the r6g.xlarge
    assert _targets(SV, ("x", "db.r6g.xlarge", 1), max_acu=128, min_acu=8.5) == ["x"]
    # and above a reader of another family it can now be compared with: (5, 40) > (4, 32)
    assert _targets(SV, ("x", "db.r6g.xlarge", 1), min_acu=20) == ["sv"]


def test_min_capacity_that_is_no_number_is_unknown():
    for min_acu in ("64", True, None):
        assert _targets(SV, ("x", "db.r6g.xlarge", 1), max_acu=128, min_acu=min_acu) == ["x"]
    # True is no 1 ACU: next to a db.t3.micro writer (2 vCPUs, 1 GiB) it would make the reader
    # (4, 2) and push out a db.t2.micro (1, 1) of another family
    assert _targets(SV, ("t", "db.t2.micro", 1), writer_class="db.t3.micro", min_acu=True) == ["sv", "t"]
    assert _targets(SV, ("t", "db.t2.micro", 1), writer_class="db.t3.micro", min_acu=1) == ["sv"]


def test_tiers_2_15_serverless_floor_drops_smaller_readers_only():
    """Tiers 2-15 "scale independently from the writer": at least MinCapacity, the rest
    unknown. A reader smaller than the floor is no target; the Serverless v2 reader always is."""
    sv2 = ("sv", "db.serverless", 2)
    assert _targets(sv2, ("x", "db.r6g.xlarge", 2), min_acu=64) == ["sv"]
    assert _targets(sv2, ("big", "db.r6g.8xlarge", 2), min_acu=64) == ["big", "sv"]   # larger: both
    assert _targets(sv2, ("x", "db.r6g.xlarge", 2)) == ["sv", "x"]                    # unknown: both
    assert _targets(sv2, ("x", "db.r6g.xlarge", 2), min_acu=0.5) == ["sv", "x"]
    # two Serverless v2 readers of tier 2: both stay
    assert _targets(sv2, ("sv2", "db.serverless", 2), min_acu=64) == ["sv", "sv2"]


def test_serverless_writer_gives_no_floor():
    """The writer's shape unknown (a Serverless v2 writer): no vCPU ratio, no floor used."""
    assert _targets(SV, ("x", "db.r6g.xlarge", 1), writer_class="db.serverless", min_acu=64) == ["sv", "x"]
    assert _targets(("sv", "db.serverless", 2), ("x", "db.r6g.xlarge", 2), writer_class="db.serverless",
                    min_acu=64) == ["sv", "x"]


def test_lot167_max_capacity_rules_unchanged():
    """MaxCapacity alone (no MinCapacity): the lot 167 results."""
    big = dict(writer_class="db.r6g.16xlarge")
    assert _targets(SV, ("x", "db.x2g.4xlarge", 1), max_acu=64, **big) == ["sv", "x"]
    assert _targets(SV, ("x", "db.x2g.4xlarge", 1), max_acu=256, **big) == ["sv"]
    assert _targets(SV, ("x", "db.x2g.4xlarge", 1), max_acu=64, min_acu=0.5, **big) == ["sv", "x"]


# --------------------------------------------------------------------------
# rds-001 / rds-002: MinCapacity read from DescribeDBClusters
# --------------------------------------------------------------------------

def _probe_cluster(**scaling):
    return _cluster(_member("o-1", True, 1), _member("o-sv", False, 1), _member("o-2", False, 1),
                    ServerlessV2ScalingConfiguration=scaling)


DBS = [_db("o-1", cluster="orders", DBInstanceClass="db.r6g.large"),
       _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
       _db("o-2", cluster="orders", DBInstanceClass="db.r6g.xlarge")]


def test_rds001_reader_below_a_serverless_reader_held_at_min_capacity_is_reported():
    """Probe of audit 43: writer db.r6g.large, tier-1 db.serverless, tier-1 idle db.r6g.xlarge,
    MinCapacity 64 / MaxCapacity 128: the r6g.xlarge is idle and no failover target."""
    findings, errors = _idle_run(DBS, _probe_cluster(MinCapacity=64.0, MaxCapacity=128.0),
                                 {"o-1": 35.0, "o-2": 2.0}, {"o-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-2"]
    assert "(Aurora reader: o-sv stays the cluster's failover target)" in findings[0].risk


def test_rds001_low_min_capacity_keeps_the_reader():
    """Neighbour: MinCapacity 0.5: the r6g.xlarge (larger than the writer) stays the target."""
    findings, errors = _idle_run(DBS, _probe_cluster(MinCapacity=0.5, MaxCapacity=128.0),
                                 {"o-1": 35.0, "o-2": 2.0}, {"o-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds002_reader_below_the_min_capacity_floor_is_not_floored_at_the_writer():
    """rds-002 reads the same MinCapacity: the r6g.xlarge is no failover target, downsized as
    any instance (no "failover target" note); with MinCapacity 0.5 it is the target, its
    downsizing to the writer's db.r6g.large says so (the writer, the family's smallest
    orderable class, is no candidate)."""
    findings, errors = _oversized_run(DBS, _probe_cluster(MinCapacity=64.0, MaxCapacity=128.0),
                                      {"o-2": 2.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-2"]
    assert "downsize to db.r6g.large" in findings[0].risk and "failover" not in findings[0].risk
    findings, errors = _oversized_run(DBS, _probe_cluster(MinCapacity=0.5, MaxCapacity=128.0),
                                      {"o-2": 2.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-2"]
    assert "(Aurora failover target: not below writer o-1's db.r6g.large)" in findings[0].risk


def test_aurora_dr_clusters_records_min_and_max_capacity():
    from unittest.mock import MagicMock
    from kosty.providers.aws.services.rds._engines import aurora_dr_clusters
    rds = MagicMock()
    rds.get_paginator.side_effect = Exception("no paginator")
    rds.can_paginate.return_value = False
    clusters = [{"DBClusterIdentifier": "orders", "DBClusterMembers": [],
                 "ServerlessV2ScalingConfiguration": {"MinCapacity": 64.0, "MaxCapacity": 128.0}},
                {"DBClusterIdentifier": "half", "DBClusterMembers": [],
                 "ServerlessV2ScalingConfiguration": {"MinCapacity": 2.0}}]
    rds.describe_global_clusters.return_value = {"GlobalClusters": []}
    rds.describe_db_clusters.return_value = {"DBClusters": clusters}
    members, max_acus, min_acus = {}, {}, {}
    aurora_dr_clusters(rds, [_db("o-1", cluster="orders"), _db("h-1", cluster="half")], members=members,
                       max_acus=max_acus, min_acus=min_acus)
    assert (max_acus, min_acus) == ({"orders": 128.0}, {"orders": 64.0, "half": 2.0})
    # min_acus not asked: no error (callers of lot 167)
    aurora_dr_clusters(rds, [_db("o-1", cluster="orders")], members={}, max_acus={})
