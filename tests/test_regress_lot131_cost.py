"""Regression tests for lot 131 (3.13.1): rds-001 / rds-002 on the readers of an
Aurora global database's secondary cluster or of an Aurora replica cluster
(disaster recovery), lb-003 on ALBs with long-lived connections (WebSocket,
gRPC streams), and --profiles totals of findings with neither resource id nor
ARN. Offline: botocore Stubber (StubbedAWS), reporters filled by hand."""

from datetime import datetime, timedelta, timezone

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

OLD = datetime.now(timezone.utc) - timedelta(days=400)
CLUSTER_ARN = f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:cluster:orders-dr"
PRIMARY_ARN = f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:cluster:orders"


def _run(check, aws, **kwargs):
    """Run *check* on *aws*; (findings, contained error messages)."""
    with aws:
        with collect_contained_errors("t", "us-east-1") as errors:
            findings = check(session=aws.session, region=aws.region, **kwargs)
    return findings, errors.messages


# --------------------------------------------------------------------------
# 1. rds-001 / rds-002: Aurora DR clusters (global secondary, replica cluster)
# --------------------------------------------------------------------------

def _db(name="orders-dr-1", engine="aurora-postgresql", cluster="orders-dr", **extra):
    db = {"DBInstanceIdentifier": name, "DBInstanceClass": "db.r6g.2xlarge", "Engine": engine,
          "EngineVersion": "15.4", "DBInstanceStatus": "available", "MultiAZ": False,
          "InstanceCreateTime": OLD, "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:{name}"}
    if cluster:
        db["DBClusterIdentifier"] = cluster
    db.update(extra)
    return db


def _global(*members):
    """DescribeGlobalClusters: one global database with *members* (arn, IsWriter)."""
    return {"GlobalClusters": [{"GlobalClusterIdentifier": "orders-global", "Engine": "aurora-postgresql",
                                "GlobalClusterMembers": [dict({"DBClusterArn": arn}, **({} if w is None else {"IsWriter": w}))
                                                         for arn, w in members]}]}


SECONDARY = _global((PRIMARY_ARN, True), (CLUSTER_ARN, False))
PRIMARY = _global((CLUSTER_ARN, True), (f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:cluster:orders-dr2", False))
NO_GLOBAL = {"GlobalClusters": []}


def _clusters(**extra):
    return {"DBClusters": [dict({"DBClusterIdentifier": "orders-dr", "Engine": "aurora-postgresql"}, **extra)]}


def _aws(dbs, global_clusters=NO_GLOBAL, clusters=None, global_error=None, clusters_error=None, orderable=False):
    """The RDS answers in the order the checks ask (Stubber queues are ordered)."""
    aws = StubbedAWS()
    aws.stub("cloudwatch")   # the checks open the client up front
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": dbs}, {})
    if orderable:
        # rds-002 sizes each engine it may judge (a cross-region replica is skipped before)
        # (lot 185: the answer lists every class offered, the smaller class is one of them)
        options = {"OrderableDBInstanceOptions": [{"DBInstanceClass": "db.r6g.large"},
                                                  {"DBInstanceClass": "db.r6g.xlarge"},
                                                  {"DBInstanceClass": "db.r6g.2xlarge"}]}
        for engine, licence in dict.fromkeys((db["Engine"], db.get("LicenseModel")) for db in dbs
                                             if "ReadReplicaSourceDBInstanceIdentifier" not in db
                                             and db["DBInstanceStatus"] == "available"):
            # (lot 185: the request names the instance's licence model)
            rds.add_response("describe_orderable_db_instance_options", options,
                             dict({"Engine": engine, "EngineVersion": "15.4"},
                                  **({"LicenseModel": licence} if licence else {})))
    if global_error:
        rds.add_client_error("describe_global_clusters", global_error, expected_params={})
    elif global_clusters is not None:
        rds.add_response("describe_global_clusters", global_clusters, {})
    if clusters_error:
        rds.add_client_error("describe_db_clusters", clusters_error, expected_params={})
    elif clusters is not None:
        rds.add_response("describe_db_clusters", clusters, {})
    return aws, rds


def _dims(name):
    return [{"Name": "DBInstanceIdentifier", "Value": name}]


def _idle(dbs, judged=(), **kw):
    """rds-001; the *judged* instances are measured: 2% CPU, no connection."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws, rds = _aws(dbs, **kw)
    if judged:
        cw = aws.stub("cloudwatch")
        stub_metric_data(cw, [("AWS/RDS", "CPUUtilization", _dims(n)) for n in judged],
                         [[2.0]] * len(judged), 3600, "Average")
        stub_metric_data(cw, [("AWS/RDS", "DatabaseConnections", _dims(n)) for n in judged],
                         [[0.0]] * len(judged), 3600, "Maximum")
        # an idle database outside a Multi-AZ DB cluster: its Blue/Green
        # deployments are read (lot 163)
        if any(db["DBInstanceIdentifier"] in judged and (not db.get("DBClusterIdentifier")
                                                        or db["Engine"].lower().startswith("aurora")) for db in dbs):
            rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})
    return _run(check_idle_instances, aws)


def _oversized(dbs, judged=(), **kw):
    """rds-002; the *judged* instances are measured at 2% CPU."""
    from kosty.providers.aws.services.rds.check_oversized_instances import check_oversized_instances
    aws, rds = _aws(dbs, orderable=True, **kw)
    if judged:
        stub_metric_data(aws.stub("cloudwatch"), [("AWS/RDS", "CPUUtilization", _dims(n)) for n in judged],
                         [[2.0]] * len(judged), 3600, "Average")
        # a database outside a Multi-AZ DB cluster to downsize: its Blue/Green
        # deployments are read (lot 163)
        if any(db["DBInstanceIdentifier"] in judged and (not db.get("DBClusterIdentifier")
                                                        or db["Engine"].lower().startswith("aurora")) for db in dbs):
            rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})
    return _run(check_oversized_instances, aws)


CHECKS = [_idle, _oversized]


@pytest.mark.parametrize("check", CHECKS)
def test_global_secondary_readers_are_skipped(check):
    """Bug: the readers of a global database's secondary cluster (DR Region,
    no client by design) were "idle: its whole cost is the saving" (rds-001)
    and "oversized" (rds-002); a cross-region read replica was already skipped."""
    findings, errors = check([_db()], global_clusters=SECONDARY, clusters=_clusters())
    assert (findings, errors) == ([], [])


@pytest.mark.parametrize("check", CHECKS)
def test_aurora_replica_cluster_readers_are_skipped(check):
    """A cross-region Aurora replica cluster (ReplicationSourceIdentifier)."""
    findings, errors = check([_db()], clusters=_clusters(ReplicationSourceIdentifier=PRIMARY_ARN))
    assert (findings, errors) == ([], [])


@pytest.mark.parametrize("check", CHECKS)
def test_global_primary_is_still_judged(check):
    """The primary cluster (IsWriter) of a global database serves the clients."""
    findings, errors = check([_db()], judged=["orders-dr-1"], global_clusters=PRIMARY, clusters=_clusters())
    assert ([f.resource_id for f in findings], errors) == (["orders-dr-1"], [])
    assert findings[0].monthly_savings > 0


@pytest.mark.parametrize("check", CHECKS)
def test_regular_aurora_cluster_is_still_judged(check):
    findings, errors = check([_db()], judged=["orders-dr-1"], clusters=_clusters())
    assert ([f.resource_id for f in findings], errors) == (["orders-dr-1"], [])


@pytest.mark.parametrize("check", CHECKS)
def test_only_the_secondary_cluster_is_skipped(check):
    """A secondary elsewhere (headless, or another Region's) skips nothing here;
    the reader of the secondary in this listing is skipped, the other cluster's
    instance judged."""
    other = _db("billing-1", cluster="billing")
    findings, errors = check([_db(), other], judged=["billing-1"], global_clusters=SECONDARY,
                             clusters={"DBClusters": [{"DBClusterIdentifier": "orders-dr"},
                                                      {"DBClusterIdentifier": "billing"}]})
    assert ([f.resource_id for f in findings], errors) == (["billing-1"], [])


@pytest.mark.parametrize("check", CHECKS)
def test_another_clusters_replication_source_skips_nothing(check):
    findings, errors = check([_db("billing-1", cluster="billing")], judged=["billing-1"],
                             clusters={"DBClusters": [
                                 {"DBClusterIdentifier": "orders-dr", "ReplicationSourceIdentifier": PRIMARY_ARN},
                                 {"DBClusterIdentifier": "billing"}]})
    assert ([f.resource_id for f in findings], errors) == (["billing-1"], [])


@pytest.mark.parametrize("check", CHECKS)
def test_member_without_is_writer_is_still_judged(check):
    """IsWriter unknown: not taken for a secondary (conservative)."""
    findings, errors = check([_db()], judged=["orders-dr-1"], global_clusters=_global((CLUSTER_ARN, None)),
                             clusters=_clusters())
    assert ([f.resource_id for f in findings], errors) == (["orders-dr-1"], [])


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("code", ["InternalFailure", "AccessDenied"])
def test_global_clusters_error_is_recorded_and_skips_nothing(check, code):
    findings, errors = check([_db()], judged=["orders-dr-1"], global_error=code, clusters=_clusters())
    assert [f.resource_id for f in findings] == ["orders-dr-1"]
    assert len(errors) == 1 and code in errors[0]


@pytest.mark.parametrize("check", CHECKS)
@pytest.mark.parametrize("code", ["InternalFailure", "AccessDenied"])
def test_db_clusters_error_is_recorded_and_skips_nothing(check, code):
    findings, errors = check([_db()], judged=["orders-dr-1"], clusters_error=code)
    assert [f.resource_id for f in findings] == ["orders-dr-1"]
    assert len(errors) == 1 and code in errors[0]


@pytest.mark.parametrize("check", CHECKS)
def test_both_errors_still_skip_what_the_other_call_proves(check):
    """One failing call does not discard the other's answer."""
    findings, errors = check([_db()], global_error="InternalFailure",
                             clusters=_clusters(ReplicationSourceIdentifier=PRIMARY_ARN))
    assert findings == [] and len(errors) == 1
    findings, errors = check([_db()], global_clusters=SECONDARY, clusters_error="InternalFailure")
    assert findings == [] and len(errors) == 1


@pytest.mark.parametrize("check", CHECKS)
def test_no_cluster_call_without_an_aurora_instance(check):
    """Standalone RDS and Multi-AZ DB cluster members: no DescribeGlobalClusters /
    DescribeDBClusters (StubbedAWS fails on an unstubbed call)."""
    findings, errors = check([_db("app-1", engine="postgres", cluster=None)], judged=["app-1"],
                             global_clusters=None)
    assert ([f.resource_id for f in findings], errors) == (["app-1"], [])
    members = [_db(f"maz-{i}", engine="postgres", cluster="maz") for i in range(2)]
    findings, errors = check(members, judged=["maz-0", "maz-1"], global_clusters=None)
    assert ([f.resource_id for f in findings], errors) == (["maz"], [])


@pytest.mark.parametrize("check", CHECKS)
def test_cross_region_read_replica_unchanged(check):
    """Skipped before any cluster call, as before."""
    replica = _db("app-dr", engine="postgres", cluster=None,
                  ReadReplicaSourceDBInstanceIdentifier=f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:db:app")
    findings, errors = check([replica], global_clusters=None)
    assert (findings, errors) == ([], [])


@pytest.mark.parametrize("check", CHECKS)
def test_unavailable_aurora_instance_makes_no_cluster_call(check):
    """The checks ask only about the Aurora instances they would judge."""
    findings, errors = check([_db(DBInstanceStatus="stopped")], global_clusters=None)
    assert (findings, errors) == ([], [])


def test_aurora_engine_case_is_ignored():
    findings, errors = _idle([_db(engine="Aurora-PostgreSQL")], global_clusters=SECONDARY, clusters=_clusters())
    assert (findings, errors) == ([], [])


# --------------------------------------------------------------------------
# 2. lb-003: ALBs carrying long-lived connections
# --------------------------------------------------------------------------

ALB_ARN = f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/app/ws/abc"
ALB_DIMS = [{"Name": "LoadBalancer", "Value": "app/ws/abc"}]


def _lb_003(requests, processed, connections, status=None, **kwargs):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [
        {"LoadBalancerArn": ALB_ARN, "LoadBalancerName": "ws", "Type": "application", "CreatedTime": OLD}]})
    queries = [("AWS/ApplicationELB", m, ALB_DIMS) for m in ("RequestCount", "ProcessedBytes", "ActiveConnectionCount")]
    if status is None:
        stub_metric_data(aws.stub("cloudwatch"), queries, [requests, processed, connections], 86400, "Sum")
    else:
        from botocore.stub import ANY
        results = [{"Id": f"q{i}", "Values": list(v), "StatusCode": "Complete"}
                   for i, v in enumerate([requests, processed, connections])]
        results[status]["StatusCode"] = "InternalError"
        aws.stub("cloudwatch").add_response("get_metric_data", {"MetricDataResults": results},
                                            {"MetricDataQueries": ANY, "StartTime": ANY, "EndTime": ANY})
    findings, errors = _run(check_underutilized_lbs, aws, **kwargs)
    return [(f.resource_id, f.issue, f.monthly_savings) for f in findings], errors


def test_websocket_alb_with_few_requests_is_not_underutilized():
    """Bug: an ALB was judged by RequestCount alone: 12 WebSocket upgrades held
    open all week (ActiveConnectionCount) looked "Underutilized (12 requests)"."""
    assert _lb_003([12.0], [5e6], [2880.0] * 7) == ([], [])


@pytest.mark.parametrize("connections,flagged", [(10080.0, False), (10079.0, True)])
def test_alb_connection_threshold_is_the_minutes_of_the_window(connections, flagged):
    findings, errors = _lb_003([12.0], [5e6], [connections])
    assert (bool(findings), errors) == (flagged, [])


def test_alb_connection_threshold_follows_the_window():
    findings, _errors = _lb_003([12.0], [], [15000.0], days=14)
    assert findings == [("ws", "Underutilized (12 requests in 14 days)", 16.43)]


@pytest.mark.parametrize("processed,flagged", [(1e9, False), (1e9 - 1, True)])
def test_alb_moving_data_is_not_underutilized(processed, flagged):
    """gRPC / WebSocket streams move bytes (ProcessedBytes counts "traffic over
    Websocket connections"): the NLB rule, 1 GB in the window."""
    findings, errors = _lb_003([3.0], [processed], [])
    assert (bool(findings), errors) == (flagged, [])


def test_idle_alb_still_reported():
    assert _lb_003([3.0, 2.0], [], []) == ([("ws", "Underutilized (5 requests in 7 days)", 16.43)], [])


def test_busy_alb_by_requests_unchanged():
    assert _lb_003([60.0, 600.0], [], []) == ([], [])


@pytest.mark.parametrize("failed", [0, 1, 2])
def test_alb_unknown_metric_is_not_underutilized(failed):
    """A metric CloudWatch could not answer is unknown, not zero: no finding,
    and only that error recorded (no KeyError on the missing metric)."""
    findings, errors = _lb_003([3.0], [], [], status=failed)
    assert findings == [] and len(errors) == 1 and "GetMetricData: no data for 1 metric" in errors[0]


# --------------------------------------------------------------------------
# 3. --profiles totals: findings with neither resource id nor ARN
# --------------------------------------------------------------------------

def _summary(**profiles):
    from tests.test_regress_lot128_cost import _result, _summary as summary
    return summary(**{name: _result(*items) for name, items in profiles.items()})[1]


def _bare(savings=10.0, check="aws-ec2-002"):
    from tests.test_regress_lot128_cost import A, _item
    return _item(resource="", account=A, check=check, savings=savings)


def test_bare_findings_of_one_profile_all_count():
    """Bug: keyed by id() of a temporary dict, two such findings could share a
    key (CPython reuses a freed dict's address): 50 findings, $1,275, summed
    to $105 while the 50 issues were counted."""
    summary = _summary(a=[_bare(savings=float(i)) for i in range(1, 51)])
    assert (summary["total_issues"], summary["total_savings"]) == (50, 1275.0)
    summary = _summary(a=[_bare(), _bare()])
    assert (summary["total_issues"], summary["total_savings"]) == (2, 20.0)


def test_bare_findings_are_each_profiles_own():
    """Two profiles of one account: the issues were deduplicated (one key, no
    resource) and the savings were not (one id() each): 1 issue, $20."""
    summary = _summary(a=[_bare()], b=[_bare()])
    assert (summary["total_issues"], summary["total_savings"]) == (2, 20.0)


def test_identified_findings_still_counted_once():
    from tests.test_regress_lot128_cost import _item
    summary = _summary(a=[_item(), _bare(5.0)], b=[_item()])
    assert (summary["total_issues"], summary["total_savings"]) == (2, 75.08)
