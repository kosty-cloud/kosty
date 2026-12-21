"""Regression tests for lot 167 (3.13.1, audit 42, cost):

1. (C1) aurora_failover_readers kept the largest reader of EACH instance family in
   the best promotion tier: a db.t4g.medium reader next to a db.r6g.4xlarge one of the
   same tier was a "possible failover target", never reported idle. AWS promotes "the
   replica that is largest in size" (Aurora User Guide, "High availability for Amazon
   Aurora"): a reader smaller than another candidate in both vCPUs and memory is no
   target now; readers that cannot be ordered so (more vCPUs, less memory; a size kosty
   cannot read) stay possible targets.

Offline: botocore Stubber (StubbedAWS).
"""

import pytest

from kosty.providers.aws.services.rds._engines import aurora_failover_readers
from tests.test_regress_lot131_cost import _db
from tests.test_regress_lot163_cost import _cluster, _idle_run, _member, _no_bg, _oversized_run


def _targets(*readers, writer_class="db.r6g.2xlarge", max_acu=None):
    """The failover targets of a cluster with a writer of *writer_class* and *readers*
    ((name, class, tier)), as a sorted list; *max_acu*: the cluster's Serverless v2
    MaxCapacity (None: unknown)."""
    dbs = [_db("w", DBInstanceClass=writer_class)] + [_db(name, DBInstanceClass=klass) for name, klass, _t in readers]
    members = [_member("w", True, 1)] + [_member(name, False, tier) for name, _k, tier in readers]
    result = aurora_failover_readers({"c": members}, dbs, max_acus={} if max_acu is None else {"c": max_acu})
    assert result["c"][1] == "w"
    return sorted(result["c"][0])


# --------------------------------------------------------------------------
# class_shape: (vCPUs, GiB) of an RDS class
# --------------------------------------------------------------------------

@pytest.mark.parametrize("klass, shape", [
    ("db.r6g.4xlarge", (16, 128)), ("db.r6g.large", (2, 16)), ("db.r7g.16xlarge", (64, 512)),
    ("db.r8g.medium", (1, 8)), ("db.r6gd.xlarge", (4, 32)), ("db.r6id.2xlarge", (8, 64)),
    ("db.r5b.large", (2, 16)), ("db.r5.24xlarge", (96, 768)), ("db.r4.large", (2, 15.25)),
    ("db.r3.xlarge", (4, 30.5)), ("db.m6g.4xlarge", (16, 64)), ("db.m5d.large", (2, 8)),
    ("db.m7i.48xlarge", (192, 768)), ("db.x2g.2xlarge", (8, 128)), ("db.x2iedn.xlarge", (4, 128)),
    ("db.x2iezn.2xlarge", (8, 256)), ("db.x1.16xlarge", (64, 976)), ("db.x1e.xlarge", (4, 122)),
    ("db.z1d.large", (2, 16)), ("db.c6gd.medium", (1, 2)),
    ("db.t4g.medium", (2, 4)), ("db.t3.micro", (2, 1)), ("db.t3.small", (2, 2)), ("db.t3.large", (2, 8)),
    ("db.t3.2xlarge", (8, 32)), ("db.t2.micro", (1, 1)), ("db.t2.medium", (2, 4)), ("db.t4g.xlarge", (4, 16)),
])
def test_class_shape(klass, shape):
    from kosty.providers.aws.services.rds._engines import class_shape
    assert class_shape(klass) == shape


@pytest.mark.parametrize("klass", [
    "db.serverless", "db.r6g.metal", "db.r6g.huge", "db.m3.medium", "db.m1.small", "db.cv11.large",
    "db.r5.large.tpc2.mem4x", "db.t3.nano9", "db.t3.nano", "xx.r6g.large", None, "", "r6g.large", "db.t3.4xlarge", "db.q1.large",
])
def test_class_shape_unknown(klass):
    """A class kosty cannot size (or a family whose shape it does not know): None."""
    from kosty.providers.aws.services.rds._engines import class_shape
    assert class_shape(klass) is None


# --------------------------------------------------------------------------
# aurora_failover_readers: the largest candidates only
# --------------------------------------------------------------------------

def test_smaller_reader_of_another_family_is_no_target():
    """Bug (audit 42): db.t4g.medium next to db.r6g.4xlarge (same tier) was kept."""
    assert _targets(("big", "db.r6g.4xlarge", 1), ("tiny", "db.t4g.medium", 1)) == ["big"]
    assert _targets(("tiny", "db.t4g.medium", 1), ("big", "db.r6g.4xlarge", 1)) == ["big"]
    assert _targets(("a", "db.m6g.8xlarge", 1), ("b", "db.r6g.2xlarge", 1)) == ["a"]   # 32/128 > 8/64
    assert _targets(("a", "db.r6g.4xlarge", 1), ("b", "db.x2g.xlarge", 1)) == ["a"]    # 16/128 > 4/64


@pytest.mark.parametrize("other", [
    "db.m6g.4xlarge",   # same vCPUs (16), less memory
    "db.x2g.2xlarge",   # fewer vCPUs (8), same memory (128)
    "db.m6g.8xlarge",   # more vCPUs (32), same memory (128)
    "db.x2g.8xlarge",   # more memory (512), more vCPUs (32): "big" is the smaller one
])
def test_readers_that_cannot_be_ordered_both_stay(other):
    """Larger in one of vCPUs / memory only, or equal in one: AWS's "largest in size" is
    not known, both stay possible targets (conservative). Larger in both: that one only."""
    expected = ["other"] if other == "db.x2g.8xlarge" else ["big", "other"]
    assert _targets(("big", "db.r6g.4xlarge", 1), ("other", other, 1)) == expected


def test_burstable_readers_compared_with_memory_too():
    assert _targets(("t", "db.t3.medium", 1), ("r", "db.r6g.large", 1)) == ["r", "t"]   # 2 vCPUs each
    assert _targets(("t", "db.t3.xlarge", 1), ("r", "db.r6g.large", 1)) == ["r", "t"]   # 16 GiB each
    assert _targets(("t", "db.t4g.medium", 1), ("r", "db.r6g.xlarge", 1)) == ["r"]
    assert _targets(("t", "db.t3.2xlarge", 1), ("r", "db.r6g.large", 1)) == ["t"]       # 8/32 > 2/16


def test_reader_of_unknown_size_stays_and_drops_nobody():
    assert _targets(("metal", "db.r6g.metal", 1), ("tiny", "db.t4g.medium", 1)) == ["metal", "tiny"]
    assert _targets(("old", "db.m3.medium", 1), ("big", "db.r6g.4xlarge", 1)) == ["big", "old"]


def test_same_family_rule_unchanged():
    """Same family: the largest size, the first identifier among equals (lot 163)."""
    assert _targets(("b", "db.r6g.large", 1), ("a", "db.r6g.4xlarge", 1)) == ["a"]
    assert _targets(("b", "db.r6g.4xlarge", 1), ("a", "db.r6g.4xlarge", 1)) == ["a"]
    # another family of the same shape: both
    assert _targets(("a", "db.r6g.4xlarge", 1), ("b", "db.r7g.4xlarge", 1)) == ["a", "b"]


def test_only_the_best_tier_is_compared():
    """A small reader of tier 0 beats a large one of tier 1 (the tier comes first)."""
    assert _targets(("tiny", "db.t4g.medium", 0), ("big", "db.r6g.4xlarge", 1)) == ["tiny"]


@pytest.mark.parametrize("max_acu", [32, 64, 256.0])
def test_serverless_reader_of_tier_0_1_sized_as_the_writer(max_acu):
    """A Serverless v2 reader in tier 0 / 1 whose cluster MaxCapacity reaches the writer's
    memory (db.r6g.2xlarge: 64 GiB = 32 ACUs) is "at least as large as the writer": a
    provisioned reader of the same tier smaller than the writer is no target; one larger
    than the writer, or that cannot be ordered, still is."""
    sv = ("sv", "db.serverless", 1)
    assert _targets(sv, ("tiny", "db.t4g.medium", 1), max_acu=max_acu) == ["sv"]
    assert _targets(sv, ("small", "db.m6g.xlarge", 1), max_acu=max_acu) == ["sv"]          # 4/16 < 8/64
    assert _targets(sv, ("big", "db.x2g.4xlarge", 1), max_acu=max_acu) == ["big"]          # 16/256 > 8/64
    assert _targets(sv, ("odd", "db.m6g.2xlarge", 1), max_acu=max_acu) == ["odd", "sv"]    # 8 vCPUs each
    assert _targets(sv, ("r", "db.r6g.large", 1), max_acu=max_acu) == ["sv"]               # same family
    # tiers 2-15: sizes unknown, nothing dropped
    assert _targets(("sv", "db.serverless", 2), ("tiny", "db.t4g.medium", 2)) == ["sv", "tiny"]
    # a Serverless v2 writer: its readers' sizes are not compared with it
    assert _targets(sv, ("tiny", "db.t4g.medium", 1), writer_class="db.serverless", max_acu=256) == ["sv", "tiny"]


def test_serverless_reader_capped_by_the_cluster_max_capacity():
    """Review (audit 42): its "maximum capacity is the maximum ACU value specified for the
    cluster" (Aurora User Guide, "How Aurora Serverless v2 works"): below the writer's
    memory, it is the writer scaled down to MaxCapacity x 2 GiB, not the writer."""
    sv = ("sv", "db.serverless", 1)
    big = dict(writer_class="db.r6g.16xlarge")   # 64 vCPUs, 512 GiB = 256 ACUs
    # 64 ACUs: (16 vCPUs, 128 GiB), db.x2g.4xlarge (16, 256) is not smaller
    assert _targets(sv, ("x", "db.x2g.4xlarge", 1), max_acu=64, **big) == ["sv", "x"]
    assert _targets(sv, ("x", "db.x2g.4xlarge", 1), max_acu=256, **big) == ["sv"]
    # nor the writer's family: a db.r6g.4xlarge (16, 128) is no smaller than it
    assert _targets(sv, ("r", "db.r6g.4xlarge", 1), max_acu=64, **big) == ["r", "sv"]
    assert _targets(sv, ("r", "db.r6g.4xlarge", 1), max_acu=255.5, **big) == ["sv"]
    # still larger than a small reader, smaller than a large one
    assert _targets(sv, ("tiny", "db.t4g.medium", 1), max_acu=64, **big) == ["sv"]
    assert _targets(sv, ("r", "db.r6g.2xlarge", 1), max_acu=64, **big) == ["sv"]           # 8/64
    assert _targets(sv, ("x", "db.x2g.8xlarge", 1), max_acu=64, **big) == ["x"]            # 32/512
    assert _targets(sv, ("r", "db.r6g.8xlarge", 1), max_acu=64, **big) == ["r"]            # 32/256
    # scaled down in vCPUs too: 16 vCPUs, not the writer's 64, against db.m6g.4xlarge (16, 64)
    assert _targets(sv, ("m", "db.m6g.4xlarge", 1), max_acu=64, **big) == ["m", "sv"]
    # MaxCapacity exactly the writer's memory: the writer's class (same size: the first id)
    assert _targets(sv, ("r", "db.r6g.2xlarge", 1), max_acu=32) == ["r"]
    assert _targets(sv, ("r", "db.r6g.2xlarge", 1), max_acu=31.5) == ["r"]   # (7.9, 63) < (8, 64)
    # a max capacity that is no number: unknown
    assert _targets(sv, ("x", "db.x2g.4xlarge", 1), max_acu="64", **big) == ["sv", "x"]
    assert _targets(sv, ("x", "db.x2g.4xlarge", 1), max_acu=True, **big) == ["sv", "x"]


def test_serverless_reader_of_unknown_max_capacity_beats_no_other_family():
    """MaxCapacity unknown: sized as the writer within its family only (lot 163), it pushes
    no reader of another family out; a larger reader still pushes it out."""
    sv = ("sv", "db.serverless", 1)
    big = dict(writer_class="db.r6g.16xlarge")
    assert _targets(sv, ("x", "db.x2g.4xlarge", 1), **big) == ["sv", "x"]
    assert _targets(sv, ("tiny", "db.t4g.medium", 1)) == ["sv", "tiny"]
    assert _targets(sv, ("r", "db.r6g.large", 1)) == ["sv"]                    # its family
    assert _targets(sv, ("r", "db.r7g.large", 1)) == ["r", "sv"]               # another one
    assert _targets(sv, ("big", "db.x2g.4xlarge", 1)) == ["big"]               # 16/256 > 8/64


# --------------------------------------------------------------------------
# rds-001 / rds-002 on such clusters
# --------------------------------------------------------------------------

def test_rds001_small_idle_reader_next_to_a_large_one_is_reported():
    """Bug (audit 42): never reported; it is no failover target."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.4xlarge"),
         _db("orders-3", cluster="orders", DBInstanceClass="db.t4g.medium")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1), _member("orders-3", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0, "orders-3": 2.0}, {"orders-2": 0.0, "orders-3": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-3"]
    assert "(Aurora reader: orders-2 stays the cluster's failover target)" in findings[0].risk


@pytest.mark.parametrize("tier", [0, 1])
def test_rds001_reader_smaller_than_a_serverless_one_sized_as_the_writer_is_reported(tier):
    """Serverless v2 reader of tier 0 / 1 "at least as large as" a db.x2g.xlarge writer
    (4 vCPUs, 64 GiB): the db.r6g.large reader (2, 16) of that tier is no target
    (lot 163 kept it, sizes compared within one family only)."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders", DBInstanceClass="db.x2g.xlarge"),
         _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
         _db("o-2", cluster="orders", DBInstanceClass="db.r6g.large")],
        _cluster(_member("o-1", True, 1), _member("o-sv", False, tier), _member("o-2", False, tier),
                 ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 32.0}),
        {"o-1": 35.0, "o-2": 2.0}, {"o-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-2"]
    assert "(Aurora reader: o-sv stays the cluster's failover target)" in findings[0].risk


def test_rds001_readers_that_cannot_be_ordered_both_kept():
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.4xlarge"),
         _db("orders-3", cluster="orders", DBInstanceClass="db.m6g.4xlarge")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1), _member("orders-3", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0, "orders-3": 2.0}, {"orders-2": 0.0, "orders-3": 0.0})
    assert (findings, errors) == ([], [])


def test_rds002_small_reader_is_no_longer_floored_at_the_writer():
    """The reader that is no target is downsized as any instance (no writer floor note)."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.4xlarge"),
         _db("orders-3", cluster="orders", DBInstanceClass="db.m6g.xlarge")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1), _member("orders-3", False, 1)),
        {"orders-1": 35.0, "orders-2": 35.0, "orders-3": 2.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-3"]
    assert "downsize to db.m6g.large" in findings[0].risk and "failover" not in findings[0].risk


def test_rds001_serverless_reader_capped_below_the_writer_keeps_a_larger_reader():
    """Review (audit 42): writer db.r6g.16xlarge, a Serverless v2 reader of a cluster capped
    at 64 ACUs and an idle db.x2g.4xlarge reader: the x2g reader may be the target, kept."""
    dbs = [_db("o-1", cluster="orders", DBInstanceClass="db.r6g.16xlarge"),
           _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
           _db("o-x", cluster="orders", DBInstanceClass="db.x2g.4xlarge")]
    members = (_member("o-1", True, 1), _member("o-sv", False, 1), _member("o-x", False, 1))
    for extra in ({"ServerlessV2ScalingConfiguration": {"MinCapacity": 0.5, "MaxCapacity": 64.0}}, {}):
        findings, errors = _idle_run(dbs, _cluster(*members, **extra), {"o-1": 35.0, "o-x": 2.0}, {"o-x": 0.0})
        assert (findings, errors) == ([], [])
    findings, errors = _idle_run(
        dbs, _cluster(*members, ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 256.0}),
        {"o-1": 35.0, "o-x": 2.0}, {"o-x": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-x"]


def test_rds002_serverless_reader_capped_below_the_writer_keeps_the_floor():
    """rds-002 reads the same MaxCapacity: the x2g reader stays floored at the writer's class."""
    dbs = [_db("o-1", cluster="orders", DBInstanceClass="db.r6g.16xlarge"),
           _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
           _db("o-x", cluster="orders", DBInstanceClass="db.x2g.4xlarge")]
    members = (_member("o-1", True, 1), _member("o-sv", False, 1), _member("o-x", False, 1))
    findings, errors = _oversized_run(
        dbs, _cluster(*members, ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 64.0}),
        {"o-1": 35.0, "o-x": 2.0})
    assert (findings, errors) == ([], [])
    findings, errors = _oversized_run(
        dbs, _cluster(*members, ServerlessV2ScalingConfiguration={"MinCapacity": 0.5, "MaxCapacity": 256.0}),
        {"o-1": 35.0, "o-x": 2.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-x"]
