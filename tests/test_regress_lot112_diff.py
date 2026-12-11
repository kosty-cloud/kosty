"""Regression tests for lot 112 (3.13.1, 30th audit: full diff review and cost):
lambda-002 version calls, organization total_accounts, rds-006 cluster order,
Multi-AZ DB cluster members, --profiles total rounding. Neighbouring behaviours
the changes touch are pinned too."""

import json
from unittest.mock import MagicMock, patch

import pytest

from kosty.providers.aws.error_utils import collect_contained_errors

PUBLIC = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "lambda:InvokeFunction",
                                    "Resource": "*"}]})


def _lambda(versions, aliases=(), public_on=(), deep=False):
    from kosty.providers.aws.services.lambda_func import check_functions as mod
    lam = MagicMock()
    lam.get_paginator.return_value.paginate.return_value = [{"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn"}]}]
    lam.get_policy.side_effect = lambda **kw: {"Policy": PUBLIC if kw.get("Qualifier") in public_on else "{}"}

    def items(client, op, key, **kw):
        if op == "list_aliases":
            return iter([{"Name": a, "AliasArn": f"arn:aws:lambda:us-east-1:1:function:fn:{a}"} for a in aliases])
        return iter([{"Version": "$LATEST"}] + [{"Version": str(v)} for v in versions])
    session = MagicMock()
    session.client.return_value = lam
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lambda-002", "us-east-1") as errors:
            findings = mod.check_public_functions(session=session, region="us-east-1", deep=deep)
    assert errors.messages == []
    return findings, lam.get_policy.call_count


def test_lambda002_reads_recent_versions_only():
    """Bug: one GetPolicy per published version (10,050 calls for 50 x 200)."""
    findings, calls = _lambda(range(1, 201), public_on=("200",))
    assert calls == 1 + 10   # the function + its 10 most recent versions
    assert [f.resource_id for f in findings] == ["fn:200"]


def test_lambda002_orders_versions_numerically():
    findings, _ = _lambda([11, 3, 1, 10, 2, 9, 4, 8, 5, 7, 6], public_on=("11", "2", "1"))
    assert sorted(f.resource_id for f in findings) == ["fn:11", "fn:2"]   # 2..11 kept: numeric order, any listing order


def test_lambda002_version_arn_and_alias_versions():
    """Versions an alias routes to are read even when old; each finding has the version's ARN."""
    from kosty.providers.aws.services.lambda_func import check_functions as mod
    lam = MagicMock()
    lam.get_paginator.return_value.paginate.return_value = [{"Functions": [
        {"FunctionName": "fn", "FunctionArn": "arn:aws:lambda:us-east-1:1:function:fn"}]}]
    lam.get_policy.side_effect = lambda **kw: {"Policy": PUBLIC if kw.get("Qualifier") in ("3", "5") else "{}"}

    def items(client, op, key, **kw):
        if op == "list_aliases":
            return iter([{"Name": "prod", "FunctionVersion": "3", "AliasArn": "arn:aws:lambda:us-east-1:1:function:fn:prod",
                          "RoutingConfig": {"AdditionalVersionWeights": {"5": 0.1}}}])
        return iter([{"Version": str(v), "FunctionArn": f"arn:aws:lambda:us-east-1:1:function:fn:{v}"}
                     for v in range(1, 60)])
    session = MagicMock()
    session.client.return_value = lam
    with patch.object(mod, "iter_items", side_effect=items), patch.object(mod, "get_account_id", return_value="1"):
        with collect_contained_errors("aws-lambda-002", "us-east-1"):
            findings = mod.check_public_functions(session=session, region="us-east-1")
    assert {(f.resource_id, f.arn) for f in findings} == {
        ("fn:3", "arn:aws:lambda:us-east-1:1:function:fn:3"), ("fn:5", "arn:aws:lambda:us-east-1:1:function:fn:5")}


@pytest.mark.parametrize("args", [["lambda", "check-public", "--deep"], ["lambda", "audit", "--deep"],
                                  ["lambda", "security-audit", "--deep"]])
def test_lambda_commands_pass_deep(args):
    from click.testing import CliRunner
    from kosty.cli import cli
    from kosty.cli import lambda_commands
    with patch.object(lambda_commands, "execute_engine_command") as run:
        result = CliRunner().invoke(cli, args)
    assert result.exit_code == 0, result.output
    assert run.call_args.kwargs["deep"] is True


def test_lambda002_deep_reads_every_version():
    findings, calls = _lambda(range(1, 31), public_on=("1",), deep=True)
    assert calls == 31 and [f.resource_id for f in findings] == ["fn:1"]


def test_lambda002_aliases_are_always_read():
    findings, _ = _lambda(range(1, 50), aliases=("prod",), public_on=("prod",))
    assert [f.resource_id for f in findings] == ["fn:prod"]


@pytest.mark.parametrize("output", ["json", "all"])
def test_organization_report_counts_scanned_accounts(tmp_path, monkeypatch, output):
    """Bug: with --output all, the console branch overwrote the scanned count
    with the number of accounts not scanned (5 -> 1)."""
    from kosty.cli import utils
    monkeypatch.chdir(tmp_path)
    utils._output_findings([], "EC2", output, save_to=str(tmp_path), organization=True, accounts=5,
                           errors=["111111111111: account not scanned (AccessDenied)"])
    [report] = tmp_path.glob("kosty_EC2_*.json")
    assert json.loads(report.read_text(encoding="utf-8"))["summary"]["total_accounts"] == 5


def test_console_still_counts_accounts_not_scanned(capsys):
    from kosty.cli import utils
    utils._output_findings([], "EC2", "console", organization=True, accounts=5,
                           errors=["111111111111: account not scanned (AccessDenied)"])
    assert "1 account(s) could not run" in capsys.readouterr().out


@pytest.mark.parametrize("order", [["app-test-1", "app-1"], ["app-1", "app-test-1"]])
def test_rds006_cluster_independent_of_member_order(order):
    """Bug: the cluster was marked seen before the name test of its first member."""
    from tests.test_regress_lot90_cost import _db, _run
    dbs = [_db(i, "aurora-mysql", DBClusterIdentifier="app", BackupRetentionPeriod=30) for i in order]
    findings = _run("check_long_backup_retention", "check_long_backup_retention", dbs)
    assert [f.resource_id for f in findings] == ["app"]


def test_rds006_non_production_cluster_name():
    from tests.test_regress_lot90_cost import _db, _run
    dbs = [_db(i, "aurora-mysql", DBClusterIdentifier="staging", BackupRetentionPeriod=30) for i in ("orders-1", "orders-2")]
    findings = _run("check_long_backup_retention", "check_long_backup_retention", dbs)
    assert [f.resource_id for f in findings] == ["staging"]


def test_rds006_production_cluster_and_plain_instance():
    from tests.test_regress_lot90_cost import _db, _run
    dbs = [_db("orders-1", "aurora-mysql", DBClusterIdentifier="orders", BackupRetentionPeriod=30),
           _db("orders-2", "aurora-mysql", DBClusterIdentifier="orders", BackupRetentionPeriod=30),
           _db("dev-db", "mysql", BackupRetentionPeriod=30)]
    findings = _run("check_long_backup_retention", "check_long_backup_retention", dbs)
    assert [f.resource_id for f in findings] == ["dev-db"]


def _stubbed(check, db, metrics=None):
    import importlib
    from tests.aws_stubs import StubbedAWS, stub_metric_data
    from tests.test_regress_lot44_cost import _clean
    mod = importlib.import_module(f"kosty.providers.aws.services.rds.{check}")
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [db]}, {})
    cw = aws.stub("cloudwatch")
    for spec in metrics or []:
        stub_metric_data(cw, *spec)
    with aws:
        return _clean(lambda: getattr(mod, check)(session=aws.session, region=aws.region))


def _member(engine, **extra):
    from tests.aws_stubs import ACCOUNT_ID
    from tests.test_regress_lot44_cost import OLD
    return dict({"DBInstanceIdentifier": "orders-r1", "DBInstanceClass": "db.r5.2xlarge", "Engine": engine,
                 "EngineVersion": "1", "DBInstanceStatus": "available", "InstanceCreateTime": OLD, "MultiAZ": False,
                 "DBClusterIdentifier": "orders",
                 "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:orders-r1"}, **extra)


def _cluster(check, members, busy=()):
    """rds-001 / rds-002 on a listing; *busy* members serve connections at 40% CPU."""
    import importlib
    mod = importlib.import_module(f"kosty.providers.aws.services.rds.{check}")

    def metrics(cw, queries, *args, **kwargs):
        return {q[0]: ([40.0] if q[0] in busy else [0.5]) if q[2] == "CPUUtilization"
                else ([3] if q[0] in busy else [0]) for q in queries}
    with patch.object(mod, "iter_items", return_value=iter(members)), \
            patch.object(mod, "get_account_id", return_value="123456789012"), \
            patch.object(mod, "metric_values", side_effect=metrics):
        with collect_contained_errors(check, "us-east-1") as errors:
            findings = getattr(mod, check)(session=MagicMock(), region="us-east-1")
    assert errors.messages == []
    return findings


def _members(engine="postgres", n=3, cluster="orders"):
    return [_member(engine, DBInstanceIdentifier=f"{cluster}-{i}", DBClusterIdentifier=cluster,
                    DBInstanceArn=f"arn:aws:rds:us-east-1:123456789012:db:{cluster}-{i}") for i in range(n)]


@pytest.mark.parametrize("check,word", [("check_idle_instances", "Idle"), ("check_oversized_instances", "Oversized")])
def test_multi_az_db_cluster_reported_as_a_whole(check, word):
    """Review of lot 112: skipping the members lost the cluster. One finding per
    cluster, its ARN, the sum of its members' savings, the action on the cluster."""
    from kosty.providers.aws.services._pricing import downsize, rds_monthly
    [finding] = _cluster(check, _members())
    assert finding.resource_id == "orders" and finding.arn.endswith(":cluster:orders")
    assert finding.issue.startswith(f"{word} Multi-AZ DB cluster (3 instances")
    assert "DB cluster" in finding.risk and "cannot be" in finding.risk
    # postgres members: PostgreSQL prices (lot 178)
    per_member = (rds_monthly("db.r5.2xlarge", "postgres") if word == "Idle"
                  else downsize("db.r5.2xlarge", lambda klass: rds_monthly(klass, "postgres"))[0])
    assert finding.monthly_savings == pytest.approx(3 * per_member, abs=0.02)


@pytest.mark.parametrize("check", ["check_idle_instances", "check_oversized_instances"])
def test_multi_az_db_cluster_with_a_busy_member_is_not_reported(check):
    assert _cluster(check, _members(), busy=("orders-1",)) == []


@pytest.mark.parametrize("check", ["check_idle_instances", "check_oversized_instances"])
@pytest.mark.parametrize("engine", ["aurora", "aurora-mysql", "aurora-postgresql"])
def test_aurora_members_are_judged_one_by_one(check, engine):
    findings = _cluster(check, _members(engine, n=2))
    assert sorted(f.resource_id for f in findings) == ["orders-0", "orders-1"]


def test_standalone_instance_unchanged():
    db = _member("postgres", DBClusterIdentifier=None)
    [finding] = _cluster("check_idle_instances", [db])
    assert finding.resource_id == "orders-r1" and finding.arn.endswith(":db:orders-r1")


def test_aurora_members_are_still_judged():
    from kosty.providers.aws.services.rds._engines import multi_az_cluster_member
    assert not multi_az_cluster_member(_member("aurora-postgresql"))
    assert not multi_az_cluster_member({"Engine": "postgres"})
    assert multi_az_cluster_member(_member("mysql"))


def test_profiles_summary_total_is_rounded():
    from kosty.core.multi_profile_runner import MultiProfileRunner
    runner = MultiProfileRunner.__new__(MultiProfileRunner)
    runner.profiles = ["a", "b", "c"]
    runner.results = {p: {"total_issues": 1, "total_savings": s, "timestamp": "t"}
                      for p, s in zip("abc", (700.80, 32.85, 0.30))}
    runner.errors = {}
    summary = runner._generate_summary()
    assert summary["total_savings"] == 733.95


# --------------------------------------------------------------------------
# Round 2 review: Multi-AZ doubling, de-duplication key, texts, defaults
# --------------------------------------------------------------------------

def test_cluster_members_are_not_doubled_by_their_multi_az_flag():
    from kosty.providers.aws.services._pricing import rds_monthly
    members = [dict(m, MultiAZ=True) for m in _members()]
    [finding] = _cluster("check_idle_instances", members)
    assert finding.monthly_savings == pytest.approx(3 * rds_monthly("db.r5.2xlarge", "postgres"), abs=0.02)


def test_cluster_savings_counted_per_member_instance():
    """rds-001 + rds-002 on one cluster count each member once (the larger
    saving); a standalone instance named like the cluster adds its own."""
    from kosty.core.models import total_savings_of
    from kosty.providers.aws.services._pricing import rds_monthly
    idle = _cluster("check_idle_instances", _members())
    over = _cluster("check_oversized_instances", _members())
    alone = _cluster("check_idle_instances", [_member("postgres", DBClusterIdentifier=None,
                                                      DBInstanceIdentifier="orders")])
    assert total_savings_of(idle + over) == pytest.approx(3 * rds_monthly("db.r5.2xlarge", "postgres"), abs=0.05)
    assert total_savings_of(idle + over + alone) == pytest.approx(4 * rds_monthly("db.r5.2xlarge", "postgres"), abs=0.05)


def test_dashboard_counts_cluster_members_like_the_cli():
    from tests.test_regress_lot24_docs_tests import _node
    items = [{"AccountId": "1", "Region": "r", "Service": "RDS", "ResourceId": "orders", "monthly_savings": 30,
              "priced_instances": {"orders-0": 10, "orders-1": 10, "orders-2": 10}},
             {"AccountId": "1", "Region": "r", "Service": "RDS", "ResourceId": "orders", "monthly_savings": 15,
              "priced_instances": {"orders-0": 5, "orders-1": 5, "orders-2": 5}},
             {"AccountId": "1", "Region": "r", "Service": "RDS", "ResourceId": "orders", "monthly_savings": 7}]
    assert _node(f"console.log(JSON.stringify(dedupSavings({json.dumps(items)})))") == 37


def test_cluster_texts():
    from kosty.providers.aws.services._pricing import downsize, rds_monthly
    members = [dict(m, LicenseModel="license-included") for m in _members("sqlserver-se")]
    busy_cpu = {"orders-0": 0.5, "orders-1": 3.0, "orders-2": 1.0}
    import importlib
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_oversized_instances")

    def metrics(cw, queries, *args, **kwargs):
        return {q[0]: [busy_cpu[q[0]]] for q in queries}
    with patch.object(mod, "iter_items", return_value=iter(members)), \
            patch.object(mod, "get_account_id", return_value="123456789012"), \
            patch.object(mod, "metric_values", side_effect=metrics):
        with collect_contained_errors("rds-002", "us-east-1"):
            [finding] = mod.check_oversized_instances(session=MagicMock(), region="us-east-1")
    target = downsize("db.r5.2xlarge", rds_monthly)[1]
    assert "3.0% CPU at most" in finding.issue
    assert f"instance class to {target}" in finding.risk
    assert finding.details["instance_class"] == "db.r5.2xlarge" and finding.details["instances"] == 3
    from kosty.providers.aws.services._pricing import engine_price_note
    note = engine_price_note("sqlserver-se", "license-included")
    assert note and note in finding.risk


@pytest.mark.parametrize("check", ["check_idle_instances", "check_oversized_instances"])
def test_cluster_price_unknown_note(check):
    members = [dict(m, DBInstanceClass="db.zz9.2xlarge") for m in _members()]
    findings = _cluster(check, members)
    assert all("price unknown for db.zz9.2xlarge" in f.risk for f in findings)


def test_cluster_idle_text_highest_cpu():
    import importlib
    mod = importlib.import_module("kosty.providers.aws.services.rds.check_idle_instances")
    cpu = {"orders-0": 0.5, "orders-1": 2.5, "orders-2": 1.0}

    def metrics(cw, queries, *args, **kwargs):
        return {q[0]: ([cpu[q[0]]] if q[2] == "CPUUtilization" else [0]) for q in queries}
    with patch.object(mod, "iter_items", return_value=iter(_members())), \
            patch.object(mod, "get_account_id", return_value="123456789012"), \
            patch.object(mod, "metric_values", side_effect=metrics):
        with collect_contained_errors("rds-001", "us-east-1"):
            [finding] = mod.check_idle_instances(session=MagicMock(), region="us-east-1")
    assert "2.5% CPU at most" in finding.issue


def test_check_public_default_is_not_deep():
    from click.testing import CliRunner
    from kosty.cli import cli
    from kosty.cli import lambda_commands
    with patch.object(lambda_commands, "execute_engine_command") as run:
        CliRunner().invoke(cli, ["lambda", "check-public"])
    assert run.call_args.kwargs["deep"] is False


def test_alias_finding_carries_the_alias_arn():
    findings, _ = _lambda(range(1, 5), aliases=("prod",), public_on=("prod",))
    [finding] = findings
    assert finding.arn == "arn:aws:lambda:us-east-1:1:function:fn:prod"


def test_no_s3_upload_after_an_interrupt():
    import asyncio
    import signal
    from kosty.core import interrupts
    from kosty.core.storage import StorageManager
    manager = StorageManager(session=MagicMock())
    interrupts.INTERRUPTED.append(signal.SIGINT)
    with pytest.raises(KeyboardInterrupt):
        asyncio.run(manager._save_to_s3("{}", "r.json", "s3://bucket/prefix/", "json"))
    manager.session.client.return_value.put_object.assert_not_called()


# --------------------------------------------------------------------------
# Round 3 review: de-duplication keys and remaining texts
# --------------------------------------------------------------------------

def test_rds002_priced_instances_are_the_member_savings():
    from kosty.providers.aws.services._pricing import downsize, rds_monthly
    [finding] = _cluster("check_oversized_instances", _members())
    saving = round(downsize("db.r5.2xlarge", lambda klass: rds_monthly(klass, "postgres"))[0], 2)
    assert finding.details["priced_instances"] == {f"orders-{i}": saving for i in range(3)}


def _cluster_item(account, region, savings, resource="orders"):
    return {"AccountId": account, "Region": region, "Service": "RDS", "ResourceId": resource,
            "monthly_savings": 3 * savings, "priced_instances": {f"orders-{i}": savings for i in range(3)}}


def test_same_member_names_in_other_accounts_or_regions_add_up():
    from kosty.core.models import total_savings_of
    from tests.test_regress_lot24_docs_tests import _node
    items = [_cluster_item("1", "us-east-1", 10), _cluster_item("2", "us-east-1", 10),
             _cluster_item("1", "eu-west-1", 10)]
    assert total_savings_of(items) == 90
    assert _node(f"console.log(JSON.stringify(dedupSavings({json.dumps(items)})))") == 90


def test_member_finding_next_to_its_cluster_counts_once():
    """rds-004 on member orders-0 (keyed by the instance) and the cluster's
    priced instance orders-0: one resource, the larger saving."""
    from kosty.core.models import total_savings_of
    from tests.test_regress_lot24_docs_tests import _node
    items = [_cluster_item("1", "us-east-1", 10),
             {"AccountId": "1", "Region": "us-east-1", "Service": "RDS", "ResourceId": "orders-0",
              "monthly_savings": 4}]
    assert total_savings_of(items) == 30
    assert _node(f"console.log(JSON.stringify(dedupSavings({json.dumps(items)})))") == 30


def test_empty_priced_instances_falls_back_to_the_saving():
    from kosty.core.models import total_savings_of
    from tests.test_regress_lot24_docs_tests import _node
    items = [dict(_cluster_item("1", "us-east-1", 10), priced_instances={})]
    assert total_savings_of(items) == 30
    assert _node(f"console.log(JSON.stringify(dedupSavings({json.dumps(items)})))") == 30


def test_rds001_cluster_engine_note():
    from kosty.providers.aws.services._pricing import engine_price_note
    members = [dict(m, LicenseModel="license-included") for m in _members("sqlserver-se")]
    [finding] = _cluster("check_idle_instances", members)
    note = engine_price_note("sqlserver-se", "license-included")
    assert note and note in finding.risk
