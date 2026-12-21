"""Regression tests for lot 163 (3.13.1, audit 41, cost):

1. (M1) rds-001 / rds-002 judged each Aurora instance alone: the reader a
   failover promotes (an ordinary cluster's standby: busy writer, reader without
   client) was "Idle database: its whole cost is the saving" and "downsize".
2. (M2) rds-001 / rds-003 could not tell the green environment of an RDS
   Blue/Green deployment: deleting a green instance breaks the deployment.
3. (L1) `audit --profiles --output json|csv` showed "[p] ✓ Completed: ..., $X/month"
   (stderr) with no "Pricing basis" line.
4. (L2) apigateway-001 asked for the Count metric's Sum; the API Gateway docs:
   "The SampleCount statistic represents this metric".

Offline: botocore Stubber (StubbedAWS), the multi-profile runner patched.
"""

from unittest.mock import ANY, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data
from tests.test_regress_lot131_cost import NO_GLOBAL, _aws, _db, _dims, _run

# --------------------------------------------------------------------------
# 1. rds-001 / rds-002: the failover reader of an Aurora cluster
# --------------------------------------------------------------------------


def _member(name, writer=False, tier=None):
    member = {"DBInstanceIdentifier": name, "IsClusterWriter": writer}
    if tier is not None:
        member["PromotionTier"] = tier
    return member


def _cluster(*members, name="orders", **extra):
    return {"DBClusters": [dict({"DBClusterIdentifier": name, "Engine": "aurora-postgresql",
                                 "DBClusterMembers": list(members)}, **extra)]}


def _no_bg():
    return {"BlueGreenDeployments": []}


def _idle_run(dbs, clusters, cpu, conns, blue_green=None, clusters_error=None):
    """rds-001 on *dbs*; *cpu* {name: avg}; *conns* {name: max} for the low-CPU ones;
    *blue_green*: the DescribeBlueGreenDeployments answer when asked."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws, rds = _aws(dbs, global_clusters=NO_GLOBAL, clusters=clusters, clusters_error=clusters_error)
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims(n)) for n in cpu],
                     [[v] for v in cpu.values()], 3600, "Average")
    if conns:
        stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in conns],
                         [[v] for v in conns.values()], 3600, "Maximum")
    if blue_green is not None:
        rds.add_response("describe_blue_green_deployments", blue_green, {})
    return _run(check_idle_instances, aws)


def test_rds001_failover_reader_of_a_busy_writer_is_not_idle():
    """Bug (audit 41): the cluster's only reader (no client, the writer busy) was
    reported HIGH "Idle database: its whole cost is the saving"."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0}, {"orders-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_writer_in_use_by_connections_keeps_its_reader():
    """A writer at low CPU serving connections is in use: its failover reader stays."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 2.0, "orders-2": 2.0}, {"orders-1": 12.0, "orders-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_idle_writer_and_reader_are_both_reported():
    """The whole cluster idle: no standby to keep, both instances are reported."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 2.0, "orders-2": 2.0}, {"orders-1": 0.0, "orders-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-1", "orders-2"]
    assert not any("failover" in f.risk or "Aurora writer" in f.risk or "Aurora reader" in f.risk for f in findings)


def test_rds001_second_idle_reader_is_reported_with_the_kept_target():
    """Promotion tier first (0 is the highest priority): the tier-0 reader is the
    failover target; the tier-1 reader, idle, is reported, its risk naming the kept one."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-3", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-3", False, 1), _member("orders-2", False, 0)),
        {"orders-1": 35.0, "orders-3": 2.0, "orders-2": 2.0}, {"orders-3": 0.0, "orders-2": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-3"]
    assert "(Aurora reader: orders-2 stays the cluster's failover target)" in findings[0].risk
    assert findings[0].monthly_savings > 0


def test_rds001_same_tier_largest_reader_is_the_target():
    """Same tier: AWS promotes the largest; the smaller idle reader is reported."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.large"),
         _db("orders-3", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1), _member("orders-3", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0, "orders-3": 2.0}, {"orders-2": 0.0, "orders-3": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]
    assert "orders-3 stays the cluster's failover target" in findings[0].risk


def test_rds001_same_tier_same_size_keeps_one():
    """Same tier and size: AWS promotes an arbitrary one; one is kept, the other reported."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-3", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-3", False, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-3": 2.0, "orders-2": 2.0}, {"orders-3": 0.0, "orders-2": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-3"]


def test_rds001_reader_not_judged_can_be_the_target():
    """A larger reader of the same tier that rds-001 does not judge (being
    modified) is the failover target: the idle smaller one is reported."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.large"),
         _db("orders-3", cluster="orders", DBInstanceStatus="modifying")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1), _member("orders-3", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0}, {"orders-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]


def test_rds001_promotion_tier_of_the_instance_when_the_member_has_none():
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-3", cluster="orders", PromotionTier=0),
         _db("orders-2", cluster="orders", PromotionTier=4)],
        _cluster(_member("orders-1", True), _member("orders-3"), _member("orders-2")),
        {"orders-1": 35.0, "orders-3": 2.0, "orders-2": 2.0}, {"orders-3": 0.0, "orders-2": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]


def test_rds001_default_tier_is_1():
    """A member without tier (instance without either) ranks at tier 1, AWS's default:
    a tier-2 reader loses to it."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders"),
         _db("orders-3", cluster="orders")],
        _cluster(_member("orders-1", True), _member("orders-2", False, 2), _member("orders-3")),
        {"orders-1": 35.0, "orders-2": 2.0, "orders-3": 2.0}, {"orders-2": 0.0, "orders-3": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]


@pytest.mark.parametrize("explicit_tier, reported", [(2, "orders-3"), (1, "orders-2")])
def test_rds001_missing_tier_ranks_as_1(explicit_tier, reported):
    """No tier on the member or the instance: tier 1, AWS's default. A smaller
    reader at tier 1 beats a larger one at tier 2, loses to a larger one at tier 1."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.large"),
         _db("orders-3", cluster="orders")],
        _cluster(_member("orders-1", True), _member("orders-2"), _member("orders-3", False, explicit_tier)),
        {"orders-1": 35.0, "orders-2": 2.0, "orders-3": 2.0}, {"orders-2": 0.0, "orders-3": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == [reported]


def test_rds001_serverless_target_leaves_the_provisioned_reader_judged():
    """A Serverless v2 reader at tier 0 is the failover target: the idle
    provisioned reader at tier 1 is a further reader, reported."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-sv", cluster="orders", DBInstanceClass="db.serverless"),
         _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-sv", False, 0), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0}, {"orders-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]
    assert "orders-sv stays the cluster's failover target" in findings[0].risk


def test_rds001_serverless_reader_same_tier_keeps_the_provisioned_one():
    """Same tier, a size kosty cannot compare (db.serverless): the provisioned
    reader may be the target, it is kept (conservative)."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-sv", cluster="orders", DBInstanceClass="db.serverless"),
         _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-sv", False, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0}, {"orders-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_serverless_writer_keeps_its_reader():
    """A Serverless v2 writer is not judged (it scales itself): in use, its reader stays."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders", DBInstanceClass="db.serverless"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-2": 2.0}, {"orders-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_cluster_without_writer_or_reader_is_judged_as_before():
    """No writer listed (a cluster being modified) or the writer alone: nothing to keep."""
    findings, errors = _idle_run(
        [_db("orders-2", cluster="orders")], _cluster(_member("orders-2", False, 1)),
        {"orders-2": 2.0}, {"orders-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders")], _cluster(_member("orders-1", True, 1)),
        {"orders-1": 2.0}, {"orders-1": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-1"]


def test_rds001_clusters_unreadable_judges_as_before():
    """DescribeDBClusters fails: the error is recorded and every instance is judged."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders")], None,
        {"orders-1": 35.0, "orders-2": 2.0}, {"orders-2": 0.0}, blue_green=_no_bg(),
        clusters_error="Throttling")
    assert [f.resource_id for f in findings] == ["orders-2"]
    assert len(errors) == 1 and "Throttling" in errors[0]


def test_rds001_other_cluster_reader_is_not_kept():
    """The target of one cluster does not protect an instance of another of the same name pattern."""
    clusters = {"DBClusters": _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1))["DBClusters"]
                + _cluster(_member("billing-2", False, 1), name="billing")["DBClusters"]}
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders"), _db("billing-2", cluster="billing")],
        clusters, {"orders-1": 35.0, "orders-2": 2.0, "billing-2": 2.0}, {"orders-2": 0.0, "billing-2": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["billing-2"]


def _oversized_run(dbs, clusters, cpu, blue_green=None, bg_error=None, global_clusters=NO_GLOBAL):
    """rds-002; *blue_green*: the DescribeBlueGreenDeployments answer when asked
    (a database that can be in a deployment would be downsized)."""
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    aws, rds = _aws(dbs, global_clusters=global_clusters, clusters=clusters, orderable=True)
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "CPUUtilization", _dims(n)) for n in cpu],
                     [[v] for v in cpu.values()], 3600, "Average")
    if bg_error:
        rds.add_client_error("describe_blue_green_deployments", bg_error, expected_params={})
    elif blue_green is not None:
        rds.add_response("describe_blue_green_deployments", blue_green, {})
    return _run(check_oversized_instances, aws)


def test_rds002_failover_reader_not_below_the_writer():
    """Bug (audit 41): the failover reader of a busy writer (same class) was "downsize
    to db.r6g.xlarge": after a failover it takes the writer's load."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0})
    assert (findings, errors) == ([], [])


def test_rds002_failover_reader_larger_than_the_writer_downsizes_to_it():
    """A 4xlarge reader of a 2xlarge writer: downsizing it to 2xlarge keeps it able."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.4xlarge")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]
    assert "downsize to db.r6g.2xlarge" in findings[0].risk
    assert "(Aurora failover target: not below writer orders-1's db.r6g.2xlarge)" in findings[0].risk


def test_rds002_failover_reader_follows_the_writer_downsizing():
    """Writer and reader both low: the writer goes to xlarge, the reader may too
    (judged after the writer, whatever the listing order)."""
    findings, errors = _oversized_run(
        [_db("orders-2", cluster="orders"), _db("orders-1", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-2": 2.0, "orders-1": 2.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-1", "orders-2"]
    assert "downsize to db.r6g.xlarge" in findings[1].risk
    assert "not below writer orders-1's db.r6g.xlarge" in findings[1].risk


def test_rds002_further_reader_still_downsized():
    """A reader that is not the failover target is judged as before (no note)."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders"), _db("orders-3", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 0), _member("orders-3", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0, "orders-3": 2.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-3"]
    assert "failover" not in findings[0].risk


def test_rds002_serverless_writer_keeps_its_reader_size():
    """The writer's capacity cannot be compared (db.serverless): the reader is not downsized."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders", DBInstanceClass="db.serverless"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-2": 2.0})
    assert (findings, errors) == ([], [])


def test_rds002_writer_of_unknown_size_keeps_its_reader_size():
    """A writer class kosty cannot size (bare metal) is not compared: the reader is kept."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders", DBInstanceClass="db.r6g.metal"),
         _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.4xlarge")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0})
    assert (findings, errors) == ([], [])


def test_rds002_writer_not_judged_is_still_the_floor():
    """The writer is the smallest class of its family (not a candidate): its class
    is the floor all the same; a 2xlarge reader may go to xlarge."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders", DBInstanceClass="db.r6g.large"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-2": 2.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["orders-2"]
    assert "not below writer orders-1's db.r6g.large" in findings[0].risk


def test_rds002_failover_reader_with_unknown_target_is_not_downsized():
    """A reader whose next smaller class is unknown ("a smaller class"): not compared, no error."""
    findings, errors = _oversized_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders", DBInstanceClass="db.r6g.huge")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0})
    assert (findings, errors) == ([], [])


def test_aurora_failover_readers_ignores_other_shapes():
    from kosty.providers.aws.services.rds._engines import aurora_failover_readers
    dbs = [_db("w"), _db("r"), _db("a"), _db("b")]
    assert aurora_failover_readers({"c": [_member("w", True, 1), _member("r", False, 1)]}, dbs) == {
        "c": (frozenset({"r"}), "w")}
    assert aurora_failover_readers({"c": [_member("w", True, 1)]}, dbs) == {}
    assert aurora_failover_readers({"c": [_member("r", False, 1)]}, dbs) == {}
    # a member without identifier is no candidate; an unlisted reader still ranks by tier
    assert aurora_failover_readers({"c": [_member("w", True), {"IsClusterWriter": False}, _member("r", False, 1),
                                          _member("x", False, 0)]}, dbs) == {"c": (frozenset({"x"}), "w")}
    # a tier that is no number counts as tier 1 (no crash comparing it); same size: the first id
    odd = {"DBInstanceIdentifier": "a", "IsClusterWriter": False, "PromotionTier": None}
    assert aurora_failover_readers({"c": [_member("w", True), odd, _member("b", False, 1)]}, dbs) == {
        "c": (frozenset({"a"}), "w")}
    assert aurora_failover_readers({"c": [_member("w", True), odd, _member("b", False, 0)]}, dbs) == {
        "c": (frozenset({"b"}), "w")}
    assert aurora_failover_readers({"c": [_member("w", True), odd, _member("b", False, 2)]}, dbs) == {
        "c": (frozenset({"a"}), "w")}


# --------------------------------------------------------------------------
# 2. rds-001 / rds-003: RDS Blue/Green deployments
# --------------------------------------------------------------------------

ARN = f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:"


def _deployment(source, target, status="AVAILABLE", members=None):
    deployment = {"BlueGreenDeploymentIdentifier": "bgd-1", "Status": status,
                  "Source": ARN + source, "Target": ARN + target}
    if members is not None:
        deployment["SwitchoverDetails"] = [{"SourceMember": ARN + s, "TargetMember": ARN + t, "Status": "AVAILABLE"}
                                           for s, t in members]
    return deployment


def _rds001(dbs, blue_green=None, bg_error=None, pages=None):
    """rds-001; every instance at 2% CPU without connection."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    names = [db["DBInstanceIdentifier"] for db in dbs]
    aws, rds = _aws(dbs, global_clusters=None)
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims(n)) for n in names], [[2.0]] * len(names),
                     3600, "Average")
    stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in names], [[0.0]] * len(names),
                     3600, "Maximum")
    if bg_error:
        rds.add_client_error("describe_blue_green_deployments", bg_error, expected_params={})
    if pages is None:
        pages = [] if blue_green is None else [blue_green]
    for i, page in enumerate(pages):
        rds.add_response("describe_blue_green_deployments", page, {} if i == 0 else {"Marker": f"m{i}"})
    return _run(check_idle_instances, aws)


def _plain(name, **kw):
    return _db(name, engine="mysql", cluster=None, **kw)


def test_rds001_green_instance_is_not_idle():
    """Bug (audit 41): the green copy of a Blue/Green deployment (no client until
    switchover) was "Idle database: its whole cost is the saving"; deleting it
    breaks the deployment."""
    findings, errors = _rds001([_plain("mydb-green-abc123")],
                               {"BlueGreenDeployments": [_deployment("mydb", "mydb-green-abc123")]})
    assert (findings, errors) == ([], [])


def test_rds001_switchover_members_and_blue_are_skipped():
    """Every member of a deployment not switched over (green replica, blue source)."""
    dbs = [_plain("mydb"), _plain("mydb-r1"), _plain("mydb-green-abc"), _plain("mydb-r1-green-def"), _plain("other")]
    findings, errors = _rds001(dbs, {"BlueGreenDeployments": [_deployment(
        "mydb", "mydb-green-abc", members=[("mydb", "mydb-green-abc"), ("mydb-r1", "mydb-r1-green-def")])]})
    assert errors == [] and [f.resource_id for f in findings] == ["other"]


def test_rds001_switched_over_deployment_judges_as_any_database():
    """After SWITCHOVER_COMPLETED the old blue (-old1) is billed until deleted: judged."""
    findings, errors = _rds001([_plain("mydb-old1"), _plain("mydb")], {"BlueGreenDeployments": [
        _deployment("mydb-old1", "mydb", status="SWITCHOVER_COMPLETED", members=[("mydb-old1", "mydb")])]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb-old1", "mydb"]
    assert findings[0].risk.startswith("Idle database: its whole cost is the saving")
    assert not any("failover" in f.risk for f in findings)   # no Aurora note on other databases


def test_rds001_blue_green_unreadable_still_reports_a_multi_az_db_cluster():
    """Multi-AZ DB clusters have no Blue/Green deployment: still reported when the
    deployments cannot be read (the other idle database is not)."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    names = ("mz-1", "mz-2", "mz-3", "plain")
    dbs = [_db(n, engine="postgres", cluster="mz", DBInstanceClass="db.m6gd.large") for n in names[:3]]
    aws, rds = _aws(dbs + [_plain("plain")], global_clusters=None)
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims(n)) for n in names], [[2.0]] * 4, 3600, "Average")
    stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in names], [[0.0]] * 4, 3600, "Maximum")
    rds.add_client_error("describe_blue_green_deployments", "AccessDenied", expected_params={})
    findings, errors = _run(check_idle_instances, aws)
    assert [f.resource_id for f in findings] == ["mz"] and len(errors) == 1


def test_rds001_blue_source_named_by_the_deployment_only():
    """A deployment without SwitchoverDetails: its Source (blue) and Target (green) are skipped."""
    findings, errors = _rds001([_plain("mydb"), _plain("mydb-green-abc"), _plain("other")],
                               {"BlueGreenDeployments": [_deployment("mydb", "mydb-green-abc")]})
    assert errors == [] and [f.resource_id for f in findings] == ["other"]


@pytest.mark.parametrize("status", ["PROVISIONING", "AVAILABLE", "SWITCHOVER_IN_PROGRESS", "SWITCHOVER_FAILED",
                                    "DELETING"])
def test_rds001_deployment_not_switched_over_is_skipped(status):
    findings, errors = _rds001([_plain("mydb-green-abc")],
                               {"BlueGreenDeployments": [_deployment("mydb", "mydb-green-abc", status=status)]})
    assert (findings, errors) == ([], [])


def test_rds001_aurora_green_cluster_members_are_skipped():
    """Aurora Blue/Green: the deployment names the green cluster; its instances are skipped."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    cluster_arn = f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:"
    aws, rds = _aws([_db("g-1", cluster="orders-green-x"), _db("o-1", cluster="other")],
                    global_clusters=NO_GLOBAL, clusters={"DBClusters": []})
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims(n)) for n in ("g-1", "o-1")], [[2.0], [2.0]],
                     3600, "Average")
    stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in ("g-1", "o-1")], [[0.0], [0.0]],
                     3600, "Maximum")
    rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": [{
        "BlueGreenDeploymentIdentifier": "bgd-2", "Status": "AVAILABLE",
        "Source": cluster_arn + "orders", "Target": cluster_arn + "orders-green-x"}]}, {})
    findings, errors = _run(check_idle_instances, aws)
    assert errors == [] and [f.resource_id for f in findings] == ["o-1"]


def test_rds001_blue_green_read_on_every_page():
    findings, errors = _rds001([_plain("a-green"), _plain("b-green"), _plain("c")], pages=[
        {"BlueGreenDeployments": [_deployment("a", "a-green")], "Marker": "m1"},
        {"BlueGreenDeployments": [_deployment("b", "b-green")]}])
    assert errors == [] and [f.resource_id for f in findings] == ["c"]


def test_rds001_blue_green_unreadable_reports_no_idle_database():
    """AccessDenied: recorded (exit 4 names it), and no database is called idle (it
    may be a green copy): conservative, as lambda-001 with CloudFront."""
    findings, errors = _rds001([_plain("mydb")], bg_error="AccessDenied")
    assert findings == []
    assert len(errors) == 1 and "AccessDenied" in errors[0] and "DescribeBlueGreenDeployments" in errors[0], errors


def test_rds001_no_blue_green_call_without_an_idle_database():
    """Read only when a database may be idle (the stub answers no such call)."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws, _rds = _aws([_plain("busy")], global_clusters=None)
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims("busy"))], [[2.0]], 3600, "Average")
    stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims("busy"))], [[5.0]], 3600, "Maximum")
    assert _run(check_idle_instances, aws) == ([], [])


def test_rds001_no_blue_green_call_for_a_multi_az_db_cluster():
    """Multi-AZ DB clusters are not supported by Blue/Green: no call, the cluster is reported."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    names = ("mz-1", "mz-2", "mz-3")
    aws, _rds = _aws([_db(n, engine="postgres", cluster="mz", DBInstanceClass="db.m6gd.large") for n in names],
                     global_clusters=None)
    cw = aws.stub("cloudwatch")
    stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims(n)) for n in names], [[2.0]] * 3, 3600, "Average")
    stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in names], [[0.0]] * 3, 3600, "Maximum")
    findings, errors = _run(check_idle_instances, aws)
    assert errors == [] and [f.resource_id for f in findings] == ["mz"]


def test_rds001_no_blue_green_call_for_a_kept_failover_reader():
    """The failover reader is no idle candidate: no Blue/Green call for it."""
    findings, errors = _idle_run(
        [_db("orders-1", cluster="orders"), _db("orders-2", cluster="orders")],
        _cluster(_member("orders-1", True, 1), _member("orders-2", False, 1)),
        {"orders-1": 35.0, "orders-2": 2.0}, {"orders-2": 0.0})
    assert (findings, errors) == ([], [])


def _rds003(dbs, blue_green=None, bg_error=None, peaks=None):
    from kosty.providers.aws.services.rds.check_unused_read_replicas import check_unused_read_replicas
    replicas = [db["DBInstanceIdentifier"] for db in dbs if db.get("ReadReplicaSourceDBInstanceIdentifier")]
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": dbs}, {})
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in replicas],
                     [[v] for v in (peaks or [0.0] * len(replicas))], 86400, "Maximum")
    if bg_error:
        rds.add_client_error("describe_blue_green_deployments", bg_error, expected_params={})
    elif blue_green is not None:
        rds.add_response("describe_blue_green_deployments", blue_green, {})
    with aws:
        with collect_contained_errors("aws-rds-003", "us-east-1") as errors:
            findings = check_unused_read_replicas(session=aws.session, region=aws.region)
    return findings, errors.messages


def test_rds003_green_replica_is_not_unused():
    """Bug (audit 41): the green copy, a replica of its blue source, was an "Unused read replica"."""
    blue = _plain("mydb", ReadReplicaDBInstanceIdentifiers=["mydb-green-abc123", "mydb-r"])
    green = _plain("mydb-green-abc123", ReadReplicaSourceDBInstanceIdentifier="mydb")
    replica = _plain("mydb-r", ReadReplicaSourceDBInstanceIdentifier="mydb")
    findings, errors = _rds003([blue, green, replica], {"BlueGreenDeployments": [_deployment(
        "mydb", "mydb-green-abc123", members=[("mydb", "mydb-green-abc123")])]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb-r"]


def test_rds003_blue_green_unreadable_reports_no_replica():
    green = _plain("mydb-green-abc123", ReadReplicaSourceDBInstanceIdentifier="mydb")
    findings, errors = _rds003([_plain("mydb"), green], bg_error="AccessDenied")
    assert findings == []
    assert len(errors) == 1 and "DescribeBlueGreenDeployments" in errors[0]


def test_rds003_unknown_metric_leaves_the_others_judged():
    """A replica whose connections are unknown (error recorded) is not unused; the other one is."""
    from kosty.providers.aws.services.rds.check_unused_read_replicas import check_unused_read_replicas
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [
        _plain("mydb"), _plain("r-1", ReadReplicaSourceDBInstanceIdentifier="mydb"),
        _plain("r-2", ReadReplicaSourceDBInstanceIdentifier="mydb")]}, {})
    aws.stub("cloudwatch").add_response("get_metric_data", {"MetricDataResults": [
        {"Id": "q0", "Label": "x", "Timestamps": [], "Values": [], "StatusCode": "Forbidden"},
        {"Id": "q1", "Label": "x", "Timestamps": [], "Values": [], "StatusCode": "Complete"}]})
    rds.add_response("describe_blue_green_deployments", _no_bg(), {})
    with aws:
        with collect_contained_errors("aws-rds-003", "us-east-1") as errors:
            findings = check_unused_read_replicas(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["r-2"] and len(errors.messages) == 1


def test_rds003_no_blue_green_call_without_an_unused_replica():
    green = _plain("mydb-r", ReadReplicaSourceDBInstanceIdentifier="mydb")
    assert _rds003([_plain("mydb"), green], peaks=[3.0]) == ([], [])


# --------------------------------------------------------------------------
# 3. audit --profiles --output json|csv: the pricing basis of the completion lines
# --------------------------------------------------------------------------

def _profiles(tmp_path, monkeypatch, output, savings):
    from kosty.cli import cli
    from kosty.core.multi_profile_runner import MultiProfileRunner
    from tests.test_regress_lot161_core import _runner
    from click.testing import CliRunner

    def run_parallel(self, *args, **kwargs):
        self.results = _runner(tuple(savings)).results
        for name, saving in savings.items():
            self.results[name]['total_savings'] = saving
        return {}

    monkeypatch.chdir(tmp_path)
    (tmp_path / 'kosty.yaml').write_text('profiles:\n' + ''.join(f'  {p}: {{}}\n' for p in savings),
                                         encoding='utf-8')
    with patch.object(MultiProfileRunner, 'run_parallel', run_parallel):
        return CliRunner().invoke(cli, ['--config-file', 'kosty.yaml', 'audit', '--profiles', '--output', output])


@pytest.mark.parametrize("output", ["json", "csv"])
def test_profiles_file_output_prints_the_pricing_basis_once(tmp_path, monkeypatch, output):
    """Bug (audit 41): "[prod] ✓ Completed: 3 issues, $1,234.50/month" (stderr) came
    with no "Pricing basis" line in json / csv mode (only the console summary has it)."""
    from kosty.core.models import PRICING_BASIS_LINE
    result = _profiles(tmp_path, monkeypatch, output, {'a': 1234.5, 'b': 10.0})
    assert result.exit_code == 0, result.output
    assert result.output.count(PRICING_BASIS_LINE) == 1
    if result.stderr_bytes is not None:   # click >= 8.2: stdout and stderr apart
        assert result.stderr.count(PRICING_BASIS_LINE) == 1 and PRICING_BASIS_LINE not in result.stdout


@pytest.mark.parametrize("savings", [{'a': 0.0}, {'a': 0.004}])
def test_profiles_file_output_without_saving_prints_no_basis(tmp_path, monkeypatch, savings):
    """$0.00/month shown: no dollar estimate, no basis line."""
    result = _profiles(tmp_path, monkeypatch, "json", savings)
    assert result.exit_code == 0, result.output
    assert "Pricing basis" not in result.output


@pytest.mark.parametrize("output", ["console", "all"])
def test_profiles_console_summary_prints_it_once(tmp_path, monkeypatch, output):
    """The console summary prints it with its totals: not twice."""
    from kosty.core.models import PRICING_BASIS_LINE
    result = _profiles(tmp_path, monkeypatch, output, {'a': 1234.5})
    assert result.output.count(PRICING_BASIS_LINE) == 1, result.output
    assert PRICING_BASIS_LINE in result.stdout   # the summary's own line


# --------------------------------------------------------------------------
# 4. apigateway-001: the Count metric's SampleCount
# --------------------------------------------------------------------------

def _apigw001(values):
    from kosty.providers.aws.services.apigateway.check_unused_apis import check_unused_apis
    from tests.test_regress_lot157_cost import OLD, _metrics
    aws = StubbedAWS()
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [{"id": "aaa111", "name": "orders",
                                                                      "createdDate": OLD}]})
    aws.stub("cloudwatch").add_response("get_metric_data", _metrics(values), {
        "StartTime": ANY, "EndTime": ANY, "MetricDataQueries": [
            {"Id": "q0", "ReturnData": True, "MetricStat": {"Period": 86400, "Stat": "SampleCount", "Metric": {
                "Namespace": "AWS/ApiGateway", "MetricName": "Count",
                "Dimensions": [{"Name": "ApiName", "Value": "orders"}]}}}]})
    with aws:
        with collect_contained_errors("aws-apigateway-001", "us-east-1") as errors:
            findings = check_unused_apis(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


def test_apigw001_reads_count_sample_count():
    """Bug (audit 41): Count was read with Sum; the docs name SampleCount."""
    assert [f.resource_id for f in _apigw001([])] == ["aaa111"]    # no datapoint: unused, as before
    assert _apigw001([3.0]) == []


# --------------------------------------------------------------------------
# Review of lot 163
# --------------------------------------------------------------------------

def test_rds001_serverless_tier1_reader_is_sized_as_the_writer():
    """Review (repro A): a Serverless v2 reader in tier 0-1 is "at least as large as
    the writer" (Aurora docs): it is the target; the smaller idle r6g.large of the
    same tier is a real saving."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders"), _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
         _db("o-2", cluster="orders", DBInstanceClass="db.r6g.large")],
        _cluster(_member("o-1", True, 1), _member("o-sv", False, 1), _member("o-2", False, 1)),
        {"o-1": 35.0, "o-2": 2.0}, {"o-2": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-2"]
    assert "(Aurora reader: o-sv stays the cluster's failover target)" in findings[0].risk


@pytest.mark.parametrize("tier", [0, 1])
def test_rds001_serverless_low_tier_takes_a_provisioned_writer_size(tier):
    """Tier 0 too; with a writer of another family, a reader that cannot be ordered with it
    (db.r6g.2xlarge: more vCPUs, the same memory as db.x2g.xlarge) is kept (lot 167: one
    smaller in both, db.r6g.large, is reported, tests/test_regress_lot167_cost.py)."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders", DBInstanceClass="db.x2g.xlarge"),
         _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
         _db("o-2", cluster="orders", DBInstanceClass="db.r6g.2xlarge")],
        _cluster(_member("o-1", True, 1), _member("o-sv", False, tier), _member("o-2", False, tier)),
        {"o-1": 35.0, "o-2": 2.0}, {"o-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_serverless_tier2_reader_is_of_unknown_size():
    """Tiers 2-15 "scale independently from the writer": its size is unknown, the
    provisioned reader of that tier may be the target, it is kept."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders"), _db("o-sv", cluster="orders", DBInstanceClass="db.serverless"),
         _db("o-2", cluster="orders", DBInstanceClass="db.r6g.large")],
        _cluster(_member("o-1", True, 1), _member("o-sv", False, 2), _member("o-2", False, 2)),
        {"o-1": 35.0, "o-2": 2.0}, {"o-2": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_readers_of_two_families_are_both_possible_targets():
    """Sizes compare within one family only: the largest r6g and the x2g of the best
    tier may both be promoted; the smaller r6g is reported, the note names both."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders"), _db("o-2", cluster="orders"),
         _db("o-3", cluster="orders", DBInstanceClass="db.x2g.xlarge"),
         _db("o-4", cluster="orders", DBInstanceClass="db.r6g.large")],
        _cluster(_member("o-1", True, 1), _member("o-2", False, 1), _member("o-3", False, 1),
                 _member("o-4", False, 1)),
        {"o-1": 35.0, "o-2": 2.0, "o-3": 2.0, "o-4": 2.0}, {"o-2": 0.0, "o-3": 0.0, "o-4": 0.0},
        blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-4"]
    assert "(Aurora reader: o-2, o-3 stay the cluster's possible failover targets)" in findings[0].risk


def test_rds001_idle_writer_with_a_busy_target_names_the_failover():
    """Review (repro F): the idle writer of a cluster whose failover target serves
    clients: deleting it fails the cluster over, the risk says so."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders"), _db("o-2", cluster="orders"), _db("o-3", cluster="orders")],
        _cluster(_member("o-1", True, 1), _member("o-2", False, 0), _member("o-3", False, 1)),
        {"o-1": 2.0, "o-2": 2.0, "o-3": 2.0}, {"o-1": 0.0, "o-2": 9.0, "o-3": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-1", "o-3"]
    assert "(Aurora writer: deleting it fails the cluster over to o-2, not idle)" in findings[0].risk
    assert "Aurora" not in findings[1].risk.replace("Aurora price", "")   # writer idle: no target kept


def test_rds001_bare_metal_reader_is_of_unknown_size():
    """A bare-metal reader's size is unknown (not compared with its family): both it
    and the largest sized reader of the tier may be promoted, both kept."""
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders"), _db("o-2", cluster="orders", DBInstanceClass="db.r6g.metal"),
         _db("o-3", cluster="orders", DBInstanceClass="db.r6g.large")],
        _cluster(_member("o-1", True, 1), _member("o-2", False, 1), _member("o-3", False, 1)),
        {"o-1": 35.0, "o-2": 2.0, "o-3": 2.0}, {"o-2": 0.0, "o-3": 0.0})
    assert (findings, errors) == ([], [])


def test_rds001_idle_writer_names_only_the_busy_targets():
    findings, errors = _idle_run(
        [_db("o-1", cluster="orders"), _db("o-2", cluster="orders"),
         _db("o-3", cluster="orders", DBInstanceClass="db.x2g.xlarge")],
        _cluster(_member("o-1", True, 1), _member("o-2", False, 1), _member("o-3", False, 1)),
        {"o-1": 2.0, "o-2": 2.0, "o-3": 2.0}, {"o-1": 0.0, "o-2": 9.0, "o-3": 0.0}, blue_green=_no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["o-1", "o-3"]
    assert "(Aurora writer: deleting it fails the cluster over to o-2, not idle)" in findings[0].risk


def test_rds002_cross_family_floor_is_not_claimed():
    """Review (repro E): an x2g writer and an r6g failover reader: db.r6g.2xlarge is
    not "not below" a db.x2g.2xlarge (half its memory): not downsized."""
    findings, errors = _oversized_run(
        [_db("o-1", cluster="orders", DBInstanceClass="db.x2g.2xlarge"),
         _db("o-2", cluster="orders", DBInstanceClass="db.r6g.4xlarge")],
        _cluster(_member("o-1", True, 1), _member("o-2", False, 1)), {"o-1": 35.0, "o-2": 2.0})
    assert (findings, errors) == ([], [])


def test_rds002_every_possible_target_keeps_the_floor():
    """Two families in the best tier: each may be promoted, neither goes below the writer."""
    findings, errors = _oversized_run(
        [_db("o-1", cluster="orders"), _db("o-2", cluster="orders"),
         _db("o-3", cluster="orders", DBInstanceClass="db.x2g.2xlarge")],
        _cluster(_member("o-1", True, 1), _member("o-2", False, 1), _member("o-3", False, 1)),
        {"o-1": 35.0, "o-2": 2.0, "o-3": 2.0})
    assert (findings, errors) == ([], [])


def _rds002_plain(dbs, cpu, blue_green=None, bg_error=None):
    return _oversized_run(dbs, None, cpu, blue_green=blue_green, bg_error=bg_error, global_clusters=None)


def test_rds002_green_copy_is_not_downsized():
    """Review (repro B): the green copy (no client before switchover, CPU of
    replication only) was "downsize to db.r6g.xlarge"; it takes the production load
    after switchover."""
    findings, errors = _rds002_plain(
        [_plain("mydb"), _plain("mydb-green-abc")], {"mydb": 35.0, "mydb-green-abc": 2.0},
        {"BlueGreenDeployments": [_deployment("mydb", "mydb-green-abc")]})
    assert (findings, errors) == ([], [])


@pytest.mark.parametrize("status", ["AVAILABLE", "INVALID_CONFIGURATION", "SWITCHOVER_FAILED"])
def test_rds002_blue_is_still_judged(status):
    """The blue carries the production load: judged; its green (member too) is not."""
    findings, errors = _rds002_plain(
        [_plain("mydb"), _plain("mydb-r"), _plain("mydb-green-abc"), _plain("mydb-r-green-def")],
        {"mydb": 2.0, "mydb-r": 2.0, "mydb-green-abc": 2.0, "mydb-r-green-def": 2.0},
        {"BlueGreenDeployments": [_deployment("mydb", "mydb-green-abc", status=status,
                                              members=[("mydb", "mydb-green-abc"), ("mydb-r", "mydb-r-green-def")])]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb", "mydb-r"]


def test_rds002_switched_over_green_is_judged():
    findings, errors = _rds002_plain(
        [_plain("mydb")], {"mydb": 2.0},
        {"BlueGreenDeployments": [_deployment("mydb-old1", "mydb", status="SWITCHOVER_COMPLETED")]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb"]


def test_rds002_blue_green_unreadable_skips_only_engines_that_can_be_in_one():
    findings, errors = _rds002_plain(
        [_plain("mydb"), _plain("ora", Engine="oracle-ee", LicenseModel="bring-your-own-license")],
        {"mydb": 2.0, "ora": 2.0}, bg_error="AccessDenied")
    assert [f.resource_id for f in findings] == ["ora"]
    assert len(errors) == 1 and "DescribeBlueGreenDeployments" in errors[0]


def test_rds002_no_blue_green_call_without_a_downsized_candidate():
    """No database to downsize (busy, or only engines without Blue/Green): no call."""
    assert _rds002_plain([_plain("mydb")], {"mydb": 35.0}) == ([], [])
    findings, errors = _rds002_plain([_plain("ora", Engine="oracle-ee", LicenseModel="bring-your-own-license")],
                                     {"ora": 2.0})
    assert errors == [] and [f.resource_id for f in findings] == ["ora"]


def test_rds002_blue_green_read_once():
    """Two candidates: one call (the stub answers one)."""
    findings, errors = _rds002_plain([_plain("a"), _plain("b")], {"a": 2.0, "b": 2.0}, _no_bg())
    assert errors == [] and [f.resource_id for f in findings] == ["a", "b"]


@pytest.mark.parametrize("engine", ["oracle-ee", "sqlserver-se", "db2-se", "custom-oracle-ee"])
def test_rds001_blue_green_unreadable_still_reports_engines_without_it(engine):
    """Review (repro C): Blue/Green supports RDS for MariaDB / MySQL / PostgreSQL and
    Aurora only: an idle Oracle / SQL Server / Db2 database is reported when the
    deployments cannot be read; the MySQL one is not."""
    findings, errors = _rds001([_plain("db", Engine=engine, LicenseModel="bring-your-own-license"),
                                _plain("my")], bg_error="AccessDenied")
    assert [f.resource_id for f in findings] == ["db"]
    assert len(errors) == 1 and "DescribeBlueGreenDeployments" in errors[0]


@pytest.mark.parametrize("engine", ["mariadb", "postgres", "aurora-mysql", "aurora"])
def test_rds001_blue_green_unreadable_hides_engines_with_it(engine):
    findings, errors = _rds001([_plain("db", Engine=engine)], bg_error="AccessDenied")
    assert findings == [] and len(errors) == 1


def test_rds001_no_blue_green_call_for_engines_without_it():
    findings, errors = _rds001([_plain("ora", Engine="oracle-ee", LicenseModel="bring-your-own-license")])
    assert errors == [] and [f.resource_id for f in findings] == ["ora"]


def test_rds001_invalid_configuration_green_is_reported_with_the_action():
    """Review (repro D): a deployment in INVALID_CONFIGURATION cannot switch over
    ("Resources in the green environment are invalid"): its idle green copy is a cost,
    reported with the action; its blue stays skipped."""
    findings, errors = _rds001([_plain("mydb"), _plain("mydb-green-abc")], {"BlueGreenDeployments": [
        _deployment("mydb", "mydb-green-abc", status="INVALID_CONFIGURATION")]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb-green-abc"]
    assert ("(green copy of Blue/Green deployment bgd-1, INVALID_CONFIGURATION: switchover isn't possible;"
            " delete the deployment with DeleteBlueGreenDeployment --delete-target)") in findings[0].risk
    assert findings[0].monthly_savings > 0


def test_rds001_invalid_configuration_member_green_is_reported():
    findings, errors = _rds001([_plain("mydb-r"), _plain("mydb-r-green-def")], {"BlueGreenDeployments": [
        _deployment("mydb", "mydb-green-abc", status="INVALID_CONFIGURATION",
                    members=[("mydb-r", "mydb-r-green-def")])]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb-r-green-def"]


def test_rds003_invalid_configuration_green_replica_is_reported_with_the_action():
    green = _plain("mydb-green-abc123", ReadReplicaSourceDBInstanceIdentifier="mydb")
    findings, errors = _rds003([_plain("mydb"), green], {"BlueGreenDeployments": [_deployment(
        "mydb", "mydb-green-abc123", status="INVALID_CONFIGURATION")]})
    assert errors == [] and [f.resource_id for f in findings] == ["mydb-green-abc123"]
    assert "DeleteBlueGreenDeployment --delete-target" in findings[0].risk


def test_rds003_blue_replica_is_skipped():
    """A blue replica (SwitchoverDetails SourceMember) is paired with its green one: skipped."""
    blue = _plain("mydb-r", ReadReplicaSourceDBInstanceIdentifier="mydb")
    other = _plain("other-r", ReadReplicaSourceDBInstanceIdentifier="mydb")
    findings, errors = _rds003([_plain("mydb"), blue, other], {"BlueGreenDeployments": [_deployment(
        "mydb", "mydb-green-abc", members=[("mydb", "mydb-green-abc"), ("mydb-r", "mydb-r-green-def")])]})
    assert errors == [] and [f.resource_id for f in findings] == ["other-r"]


def test_rds003_blue_green_unreadable_reports_engines_without_it():
    ora = _plain("ora-r", Engine="oracle-ee", LicenseModel="bring-your-own-license",
                 ReadReplicaSourceDBInstanceIdentifier="ora")
    findings, errors = _rds003([_plain("ora", Engine="oracle-ee"), ora,
                                _plain("my-r", ReadReplicaSourceDBInstanceIdentifier="my")], bg_error="AccessDenied")
    assert [f.resource_id for f in findings] == ["ora-r"] and len(errors) == 1


def test_rds003_no_blue_green_call_for_engines_without_it():
    ora = _plain("ora-r", Engine="oracle-ee", LicenseModel="bring-your-own-license",
                 ReadReplicaSourceDBInstanceIdentifier="ora")
    findings, errors = _rds003([_plain("ora", Engine="oracle-ee"), ora])
    assert errors == [] and [f.resource_id for f in findings] == ["ora-r"]


def test_blue_green_role_matches_the_cluster_arn_and_ignores_non_capable():
    from kosty.providers.aws.services.rds._engines import blue_green_role
    roles = {f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:orders": ("target", "bgd-9")}
    assert blue_green_role(_db("o-1", cluster="orders"), roles) == ("target", "bgd-9")
    assert blue_green_role(_db("o-1", cluster="other"), roles) == (None, None)
    assert blue_green_role(_plain("solo"), roles) == (None, None)
    assert blue_green_role(_plain("solo"), None) == ("unknown", None)
    assert blue_green_role(_db("m-1", engine="postgres", cluster="maz"), None) == (None, None)   # Multi-AZ DB cluster
    # the instance's own ARN first, its cluster's when it has none
    own = {f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:o-1": ("source", "bgd-8")}
    assert blue_green_role(_db("o-1", cluster="orders"), own) == ("source", "bgd-8")


@pytest.mark.parametrize("first, second, role", [
    (("a", "x", "INVALID_CONFIGURATION"), ("x", "b", "AVAILABLE"), "source"),
    (("x", "b", "AVAILABLE"), ("a", "x", "INVALID_CONFIGURATION"), "source"),
    (("x", "b", "AVAILABLE"), ("a", "x", "AVAILABLE"), "target"),
    (("a", "x", "AVAILABLE"), ("x", "b", "AVAILABLE"), "target"),
])
def test_blue_green_strongest_role_wins_whatever_the_order(first, second, role):
    """A database in two deployments keeps the role that holds it most: green >
    blue > green of an invalid deployment."""
    from kosty.providers.aws.services.rds._engines import blue_green_members, blue_green_role
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": [
        _deployment(*first[:2], status=first[2]), _deployment(*second[:2], status=second[2])]}, {})
    with aws:
        roles = blue_green_members(aws.session.client("rds"))
    assert blue_green_role(_plain("x"), roles)[0] == role
