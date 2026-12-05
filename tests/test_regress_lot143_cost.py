"""Regression tests for lot 143 (3.13.1, 35th audit, cost / AI): `exclude.arns` on
the DB instances of a Multi-AZ DB cluster (rds-001 / rds-002), route53-001's
hosted zone price tiers, bedrock-011 / bedrock-012 Logs Insights queries that do
not complete, sagemaker-008 on multi-model endpoints, and the account of each
organization "TOP COST SAVINGS" line. Offline: botocore Stubber (StubbedAWS,
RecordingStubber), MagicMock, reporters filled by hand."""

import importlib
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import boto3
import pytest

from kosty.core.config import ConfigManager
from kosty.core.engine_scanner import EngineScanner
from kosty.core.reporter import CostOptimizationReporter
from kosty.providers.aws.error_utils import collect_contained_errors
from tests.aws_stubs import RecordingStubber, StubbedAWS, strict_clients
from tests.test_regress_lot112_diff import _member, _members

RDS_CHECKS = ("check_idle_instances", "check_oversized_instances")


# --------------------------------------------------------------------------
# 1. exclude.arns on the DB instances of a Multi-AZ DB cluster
# --------------------------------------------------------------------------

def _config(tmp_path, arns=(), tags=()):
    lines = ["exclude:"]
    if arns:
        lines += ["  arns:"] + [f'    - "{a}"' for a in arns]
    if tags:
        lines += ["  tags:"] + [f'    - key: "{k}"\n      value: "{v}"' for k, v in tags]
    path = tmp_path / "kosty.yaml"
    path.write_text("\n".join(lines) + "\n")
    return ConfigManager(config_file=str(path))


def _rds(check, members, cm=None, busy=()):
    """rds-001 / rds-002 on a listing, with kosty.yaml's config manager as the engine passes it."""
    mod = importlib.import_module(f"kosty.providers.aws.services.rds.{check}")

    def metrics(cw, queries, *args, **kwargs):
        return {q[0]: ([40.0] if q[0] in busy else [0.5]) if q[2] == "CPUUtilization"
                else ([3] if q[0] in busy else [0]) for q in queries}
    kwargs = {"config_manager": cm} if cm is not None else {}
    with patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter(members)), \
            patch.object(mod, "get_account_id", return_value="123456789012"), \
            patch.object(mod, "metric_values", side_effect=metrics):
        with collect_contained_errors(check, "us-east-1") as errors:
            findings = getattr(mod, check)(session=MagicMock(), region="us-east-1", **kwargs)
    assert errors.messages == []
    return findings


def _scanned(findings, cm):
    """What `kosty audit` keeps (EngineScanner._feed_reporter applies exclude.arns)."""
    scanner = EngineScanner.__new__(EngineScanner)
    scanner.config_manager, scanner.debug, scanner.label = cm, False, ""
    scanner.reporter = CostOptimizationReporter()
    return scanner._feed_reporter(findings)


@pytest.mark.parametrize("check", RDS_CHECKS)
@pytest.mark.parametrize("pattern", ["arn:aws:rds:us-east-1:*:db:*", "arn:aws:rds:*:*:db:orders-*"])
def test_db_pattern_excludes_the_cluster_of_its_instances(tmp_path, check, pattern):
    """Bug (lot 112, unpublished): the cluster finding carries the cluster's ARN, so
    the documented `...:db:*` patterns ("All RDS databases in us-east-1") matched no
    finding: the cluster of excluded DB instances was reported and priced (3.13.0
    reported each instance, which the pattern hid)."""
    cm = _config(tmp_path, arns=[pattern])
    assert all(cm.should_exclude_arn(m["DBInstanceArn"]) for m in _members())
    findings = _rds(check, _members(), cm)
    assert findings == []
    assert _scanned(findings, cm) == []


@pytest.mark.parametrize("check", RDS_CHECKS)
def test_one_excluded_instance_drops_its_cluster_like_a_tag(tmp_path, check):
    """As a tag exclusion of one member: the cluster cannot be deleted / resized without it."""
    by_arn = _rds(check, _members(), _config(tmp_path, arns=["arn:aws:rds:*:*:db:orders-1"]))
    tagged = [dict(m, TagList=[{"Key": "keep", "Value": "yes"}] if m["DBInstanceIdentifier"] == "orders-1" else [])
              for m in _members()]
    by_tag = _rds(check, tagged, _config(tmp_path, tags=[("keep", "yes")]))
    assert by_arn == by_tag == []


@pytest.mark.parametrize("check", RDS_CHECKS)
def test_cluster_arn_pattern_still_excludes_the_cluster(tmp_path, check):
    cm = _config(tmp_path, arns=["arn:aws:rds:us-east-1:*:cluster:orders"])
    [finding] = _rds(check, _members(), cm)   # the check reports it; the scan drops it by its ARN
    assert finding.arn.endswith(":cluster:orders")
    assert _scanned([finding], cm) == []


@pytest.mark.parametrize("check", RDS_CHECKS)
def test_other_patterns_keep_the_cluster(tmp_path, check):
    """No over-correction: patterns of other databases or clusters leave it reported."""
    cm = _config(tmp_path, arns=["arn:aws:rds:*:*:db:prod-*", "arn:aws:rds:eu-west-1:*:db:*",
                                 "arn:aws:rds:*:*:cluster:billing"])
    [finding] = _rds(check, _members(), cm)
    assert finding.resource_id == "orders"
    assert _scanned([finding], cm) == [finding]
    # no config manager (a check called directly): reported as before
    assert [f.resource_id for f in _rds(check, _members())] == ["orders"]


@pytest.mark.parametrize("check", RDS_CHECKS)
def test_two_clusters_one_excluded(tmp_path, check):
    cm = _config(tmp_path, arns=["arn:aws:rds:*:*:db:prod-*"])
    findings = _rds(check, _members(cluster="prod") + _members(cluster="orders"), cm)
    assert [f.resource_id for f in findings] == ["orders"]


@pytest.mark.parametrize("check", RDS_CHECKS)
def test_other_instances_are_left_to_the_scan_filter(tmp_path, check):
    """A standalone or Aurora instance is reported under its own ARN: the scan's
    exclude.arns filter drops it (and counts it in --debug), as before."""
    cm = _config(tmp_path, arns=["arn:aws:rds:*:*:db:*"])
    standalone = _member("postgres", DBClusterIdentifier=None)
    aurora = _members("aurora-postgresql", n=2, cluster="aur")
    findings = _rds(check, [standalone] + aurora, cm)
    assert sorted(f.resource_id for f in findings) == ["aur-0", "aur-1", "orders-r1"]
    assert _scanned(findings, cm) == []


def test_engine_passes_the_exclusions_to_rds_checks(tmp_path):
    """End to end (ScanEngine.run_service, as `kosty rds audit`): the documented pattern hides the cluster."""
    from kosty.core.engine import ScanEngine
    cm = _config(tmp_path, arns=["arn:aws:rds:us-east-1:*:db:*"])
    patches = []
    for check in RDS_CHECKS:
        mod = importlib.import_module(f"kosty.providers.aws.services.rds.{check}")
        patches += [patch.object(mod, "iter_items", side_effect=lambda *a, **k: iter(_members())),
                    patch.object(mod, "get_account_id", return_value="123456789012"),
                    patch.object(mod, "metric_values", side_effect=lambda cw, queries, *a, **k: {
                        q[0]: [0.5] if q[2] == "CPUUtilization" else [0] for q in queries})]
    for p in patches:
        p.start()
    try:
        engine = ScanEngine(max_workers=1)
        found = []
        for check_id in ("aws-rds-001", "aws-rds-002"):
            result = engine.run_service(MagicMock(), ["us-east-1"], check_id=check_id, config_manager=cm)
            found += result.findings
            without = engine.run_service(MagicMock(), ["us-east-1"], check_id=check_id, config_manager=None)
            assert [f.resource_id for f in without.findings] == ["orders"]   # the scenario does report it
    finally:
        for p in patches:
            p.stop()
    assert found == []


def _rds006(dbs, cm=None):
    from tests.test_regress_lot90_cost import _run
    findings = _run("check_long_backup_retention", "check_long_backup_retention", dbs,
                    **({"config_manager": cm} if cm is not None else {}))
    return sorted(f.resource_id for f in findings), findings


def _staging(engine, cluster="staging", n=2):
    from tests.test_regress_lot90_cost import _db
    return [_db(f"{cluster}-{i}", engine, DBClusterIdentifier=cluster, BackupRetentionPeriod=30) for i in range(n)]


@pytest.mark.parametrize("engine", ["aurora-mysql", "postgres"])   # Aurora, Multi-AZ DB cluster
def test_rds006_db_pattern_excludes_the_cluster_of_its_instances(tmp_path, engine):
    """Review of lot 143: rds-006 reports a cluster under its cluster ARN, so the
    documented `...:db:*` pattern did not drop it."""
    cm = _config(tmp_path, arns=["arn:aws:rds:us-east-1:*:db:*"])
    ids, findings = _rds006(_staging(engine), cm)
    assert ids == [] and _scanned(findings, cm) == []
    assert _rds006(_staging(engine))[0] == ["staging"]   # reported without the rule


def test_rds006_member_rule_follows_its_tag_rule(tmp_path):
    """As a member excluded by tags: the cluster is still reported through the
    other member (rds-006's existing per-instance rule)."""
    by_arn = _rds006(_staging("aurora-mysql"), _config(tmp_path, arns=["arn:aws:rds:*:*:db:staging-0"]))[0]
    tagged = [dict(db, TagList=[{"Key": "keep", "Value": "yes"}] if db["DBInstanceIdentifier"] == "staging-0" else [])
              for db in _staging("aurora-mysql")]
    by_tag = _rds006(tagged, _config(tmp_path, tags=[("keep", "yes")]))[0]
    assert by_arn == by_tag == ["staging"]


def test_rds006_cluster_pattern_and_standalone_instances(tmp_path):
    from tests.test_regress_lot90_cost import _db
    cm = _config(tmp_path, arns=["arn:aws:rds:us-east-1:*:cluster:staging", "arn:aws:rds:*:*:db:dev-db"])
    ids, findings = _rds006(_staging("aurora-mysql") + [_db("dev-db", "mysql", BackupRetentionPeriod=30)], cm)
    # the check reports both; the scan drops them by their own ARN, as before
    assert ids == ["dev-db", "staging"] and _scanned(findings, cm) == []


# --------------------------------------------------------------------------
# 2. route53-001: $0.50 for the first 25 hosted zones, $0.10 beyond (Route 53
#    pricing, https://aws.amazon.com/route53/pricing/); consolidated billing
#    counts the tiers over every account of an organization ("Volume discounts",
#    AWS Billing user guide): this account's count gives an upper bound
# --------------------------------------------------------------------------

def _route53(total, empty, linked=(), reverse=False):
    """route53-001 on *total* zones, the first *empty* of them holding only NS / SOA."""
    from kosty.providers.aws.services.route53.check_unused_hosted_zones import check_unused_hosted_zones
    aws = StubbedAWS()
    r53 = aws.stub("route53")
    zones = [dict({"Id": f"/hostedzone/Z{i:03d}", "Name": f"z{i}.example.com.", "CallerReference": str(i)},
                  **({"LinkedService": {"ServicePrincipal": "servicediscovery.amazonaws.com"}} if i in linked else {}))
             for i in range(total)]
    zones = zones[::-1] if reverse else zones
    r53.add_response("list_hosted_zones", {"HostedZones": zones, "IsTruncated": False, "Marker": "", "MaxItems": "100"})
    for zone in zones:
        records = [{"Name": zone["Name"], "Type": "NS"}, {"Name": zone["Name"], "Type": "SOA"}]
        if int(zone["CallerReference"]) >= empty:
            records.append({"Name": "www." + zone["Name"], "Type": "A"})
        r53.add_response("list_resource_record_sets", {"ResourceRecordSets": records, "IsTruncated": False,
                                                       "MaxItems": "10"}, {"HostedZoneId": zone["Id"], "MaxItems": "10"})
    with aws:
        with collect_contained_errors("aws-route53-001", "global") as errors:
            findings = check_unused_hosted_zones(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize("total,empty,price", [(100, 30, 0.1), (26, 2, 0.1), (26, 1, 0.1), (20, 5, 0.5),
                                               (25, 3, 0.5), (3, 3, 0.5)])
def test_route53_each_zone_priced_as_deleted_alone(total, empty, price):
    """Bug: every empty zone was $0.50/mo; in an account with more than 25 hosted zones
    deleting one saves $0.10 (30 empty zones of 100 were $15.00/mo for at most $3.00)."""
    findings = _route53(total, empty)
    assert [f.monthly_savings for f in findings] == [price] * empty
    bound = "At least" if price == 0.1 else "At most"   # review of lot 143: $0.10 is a lower bound
    assert all(f.risk.startswith(f"{bound} ${price:.2f}/mo") and f"{total} hosted zones" in f.risk
               for f in findings)
    assert not any(f.risk.startswith("At most $0.10") for f in findings)


def test_route53_price_does_not_depend_on_the_listing_order():
    """Review of lot 143: with 26 zones and 2 empty, Z000 was $0.10 and Z001 $0.50 (listing
    order); dropping one finding (an exclusion) left the other at the wrong price."""
    forward = {f.resource_id: f.monthly_savings for f in _route53(26, 2)}
    backward = {f.resource_id: f.monthly_savings for f in _route53(26, 2, reverse=True)}
    assert forward == backward == {"Z000": 0.1, "Z001": 0.1}


def test_route53_risk_names_the_tiers_and_the_organization_caveat():
    [low, _other] = _route53(20, 2)
    assert "first 25" in low.risk and "$0.10 for the others" in low.risk and "20 hosted zones" in low.risk
    assert "consolidated billing" in low.risk and "AWS Organizations" in low.risk
    assert "the saving may be $0.10" in low.risk
    high = _route53(30, 1)[0]
    assert "first 25" in high.risk and "30 hosted zones" in high.risk
    assert "consolidated billing" not in high.risk   # already the lowest price


def test_route53_below_the_tier_and_cloud_map_text():
    [finding] = _route53(2, 1, linked=(0,))
    assert finding.monthly_savings == 0.5
    assert finding.risk.startswith("At most $0.50/mo")
    [beyond] = _route53(30, 1, linked=(0,))
    assert beyond.risk.startswith("At least $0.10/mo; created by")
    assert "servicediscovery.amazonaws.com" in finding.risk and "Cloud Map" in finding.risk
    assert "2 hosted zones" in finding.risk and "the saving may be $0.10" in finding.risk


def test_route53_no_empty_zone():
    assert _route53(40, 0) == []


# --------------------------------------------------------------------------
# 3. bedrock-011 / bedrock-012: a Logs Insights query that does not complete
# --------------------------------------------------------------------------

class _Logs:
    def __init__(self, status, rows=()):
        self.status, self.rows, self.calls = status, list(rows), []

    def start_query(self, **kw):
        self.calls.append("start")
        return {"queryId": "q1"}

    def get_query_results(self, queryId):
        self.calls.append("get")
        return {"status": self.status, "results": self.rows}

    def stop_query(self, queryId):
        self.calls.append("stop")
        return {"success": True}


def _bedrock(module, func, logs, log_group="g"):
    mod = importlib.import_module(f"kosty.providers.aws.services.bedrock.{module}")
    bedrock = MagicMock()
    bedrock.get_model_invocation_logging_configuration.return_value = {
        "loggingConfig": {"cloudWatchConfig": {"logGroupName": log_group}}}
    session = MagicMock()
    session.client.side_effect = lambda name, **kw: {"logs": logs, "bedrock": bedrock}[name]
    from kosty.providers.aws.services.bedrock import _usage
    with patch.object(_usage, "bedrock_used", return_value=True), \
            patch.object(mod, "get_account_id", return_value="111111111111"), \
            patch("time.sleep", lambda s: None):
        with collect_contained_errors(func, "us-east-1") as errors:
            findings = getattr(mod, func)(session=session, region="us-east-1", deep=True)
    return findings, list(errors.messages)


BEDROCK = [("check_batch_eligible", "check_on_demand_batch_eligible"),
           ("check_premium_model_sizing", "check_premium_model_for_simple_tasks")]


@pytest.mark.parametrize("module,func", BEDROCK)
@pytest.mark.parametrize("status", ["Failed", "Cancelled", "Timeout"])
def test_bedrock_failed_query_is_recorded(module, func, status):
    """Bug: a Failed / Cancelled / Timeout query returned [] like "nothing found"."""
    findings, errors = _bedrock(module, func, _Logs(status))
    assert findings == []
    assert len(errors) == 1
    assert "Logs Insights" in errors[0] and status in errors[0] and "results may be incomplete" in errors[0]


@pytest.mark.parametrize("module,func", BEDROCK)
def test_bedrock_query_still_running_after_30s_is_recorded(module, func):
    logs = _Logs("Running", rows=[[{"field": "modelId", "value": "x"}]])
    findings, errors = _bedrock(module, func, logs)
    assert findings == []
    assert len(errors) == 1 and "did not complete in 30 s" in errors[0]
    assert logs.calls.count("get") == 30 and logs.calls[-1] == "stop"


@pytest.mark.parametrize("module,func", BEDROCK)
def test_bedrock_no_logs_is_a_clean_result(module, func):
    """A Complete query without rows, or no CloudWatch log group: no finding, no error."""
    assert _bedrock(module, func, _Logs("Complete")) == ([], [])
    logs = _Logs("Complete")
    assert _bedrock(module, func, logs, log_group="") == ([], [])
    assert logs.calls == []


def test_run_query_still_returns_none_and_rows():
    from kosty.providers.aws.services.bedrock._logs_insights import run_query
    rows = [[{"field": "n", "value": "1"}]]
    assert run_query(_Logs("Complete", rows), sleep=lambda s: None, logGroupName="g") == rows
    assert run_query(_Logs("Failed"), sleep=lambda s: None, logGroupName="g") is None
    assert run_query(_Logs("Running"), timeout=2, sleep=lambda s: None, logGroupName="g") is None


# --------------------------------------------------------------------------
# 4. sagemaker-008: multi-model endpoints already share the GPU
# --------------------------------------------------------------------------

NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
SM008 = "kosty.providers.aws.services.sagemaker.check_no_inference_components"
SM_ARN = "arn:aws:sagemaker:us-east-1:123456789012"


def _model(name, mode=None, containers=None):
    body = {"ModelName": name, "ModelArn": f"{SM_ARN}:model/{name}", "CreationTime": NOW,
            "ExecutionRoleArn": "arn:aws:iam::123456789012:role/sm"}
    if containers is not None:
        body["Containers"] = containers
    else:
        body["PrimaryContainer"] = dict({"Image": "img"}, **({"Mode": mode} if mode else {}))
    return body


def _sm_endpoint(stub, name, variants, ics=(), models=None, shadow=()):
    stub.add_response("describe_endpoint", {
        "EndpointName": name, "EndpointArn": f"{SM_ARN}:endpoint/{name}", "EndpointConfigName": f"{name}-cfg",
        "EndpointStatus": "InService", "CreationTime": NOW, "LastModifiedTime": NOW}, {"EndpointName": name})
    config = {"EndpointConfigName": f"{name}-cfg", "EndpointConfigArn": f"{SM_ARN}:endpoint-config/{name}-cfg",
              "CreationTime": NOW,
              "ProductionVariants": [dict({"VariantName": f"v{i}", "InstanceType": itype, "InitialInstanceCount": 1},
                                          **({"ModelName": model} if model else {}))
                                     for i, (model, itype) in enumerate(variants)]}
    if shadow:
        config["ShadowProductionVariants"] = [{"VariantName": f"s{i}", "ModelName": model, "InstanceType": itype,
                                               "InitialInstanceCount": 1} for i, (model, itype) in enumerate(shadow)]
    stub.add_response("describe_endpoint_config", config, {"EndpointConfigName": f"{name}-cfg"})
    if not any(t.startswith(("ml.g", "ml.p")) for _m, t in list(variants) + list(shadow)):
        return
    stub.add_response("list_inference_components", {"InferenceComponents": [
        {"InferenceComponentName": ic, "InferenceComponentArn": f"{SM_ARN}:inference-component/{ic}",
         "EndpointName": name, "EndpointArn": f"{SM_ARN}:endpoint/{name}", "VariantName": "v0", "CreationTime": NOW,
         "LastModifiedTime": NOW} for ic in ics]}, {"EndpointNameEquals": name})
    for model in models or []:
        if isinstance(model, Exception):
            stub.add_client_error("describe_model", "ValidationException", "Could not find model", 400)
        else:
            stub.add_response("describe_model", model, {"ModelName": model["ModelName"]})


def _sagemaker008(endpoints):
    """sagemaker-008 on *endpoints*: [(name, variants, kwargs of _sm_endpoint)]."""
    from kosty.providers.aws.services.sagemaker.check_no_inference_components import check_no_inference_components
    sm = boto3.client("sagemaker", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    stub = RecordingStubber(sm)
    stub.add_response("list_endpoints", {"Endpoints": [
        {"EndpointName": name, "EndpointArn": f"{SM_ARN}:endpoint/{name}", "CreationTime": NOW,
         "LastModifiedTime": NOW, "EndpointStatus": "InService"} for name, _v, _k in endpoints]},
        {"StatusEquals": "InService"})
    for name, variants, kwargs in endpoints:
        _sm_endpoint(stub, name, variants, **kwargs)
    session = MagicMock()
    with patch.object(importlib.import_module(SM008), "get_account_id", return_value="123456789012"):
        session.client.side_effect = strict_clients({"sagemaker": sm})
        with stub:
            with collect_contained_errors("aws-sagemaker-008", "us-east-1") as errors:
                findings = check_no_inference_components(session=session, region="us-east-1")
        stub.assert_no_pending_responses()
    return findings, list(errors.messages)


@pytest.mark.parametrize("model", [
    _model("triton-mme", mode="MultiModel"),
    _model("triton-mme", containers=[{"Image": "img", "Mode": "MultiModel"}]),
])
def test_multi_model_gpu_endpoint_is_not_flagged(model):
    """Bug: a GPU multi-model endpoint (PrimaryContainer.Mode MultiModel), whose
    models already share the GPU instance, was told to pack models with Inference
    Components ("Up to 80% savings")."""
    findings, errors = _sagemaker008([("mme-gpu", [("triton-mme", "ml.g5.2xlarge")], {"models": [model]})])
    assert (findings, errors) == ([], [])


@pytest.mark.parametrize("model", [
    _model("llm", mode="SingleModel"), _model("llm"),
    _model("llm", containers=[{"Image": "a"}, {"Image": "b", "Mode": "SingleModel"}]),
])
def test_single_model_gpu_endpoint_is_flagged_with_a_sourced_saving(model):
    findings, errors = _sagemaker008([("llm-gpu", [("llm", "ml.g5.2xlarge")], {"models": [model]})])
    assert errors == []
    [finding] = findings
    assert finding.resource_id == "llm-gpu" and "ml.g5.2xlarge" in finding.issue
    assert "80%" not in finding.risk
    assert "50% on average" in finding.risk and "AWS" in finding.risk


def test_every_gpu_variant_must_be_multi_model():
    """A single-model GPU variant next to a multi-model one still runs one model per instance."""
    findings, _errors = _sagemaker008([("mixed", [("mme", "ml.g5.xlarge"), ("llm", "ml.g5.2xlarge")],
                                        {"models": [_model("mme", mode="MultiModel"), _model("llm")]})])
    assert [f.resource_id for f in findings] == ["mixed"]
    # a shadow variant too
    findings, _errors = _sagemaker008([("shadowed", [("mme", "ml.g5.xlarge")],
                                        {"shadow": [("llm", "ml.g5.xlarge")],
                                         "models": [_model("mme", mode="MultiModel"), _model("llm")]})])
    assert [f.resource_id for f in findings] == ["shadowed"]


def test_cpu_variant_model_is_not_read():
    """Only the models of GPU variants are read: a CPU multi-model variant does not hide a GPU one."""
    findings, _errors = _sagemaker008([("gpu-and-cpu", [("cpu-mme", "ml.m5.xlarge"), ("llm", "ml.g5.xlarge")],
                                        {"models": [_model("llm")]})])
    assert [f.resource_id for f in findings] == ["gpu-and-cpu"] and _errors == []
    assert "ml.m5.xlarge" not in findings[0].issue


def test_issue_names_the_gpu_types_of_an_instance_pool():
    """A variant's InstancePools may mix CPU and GPU types: the issue names the GPU ones
    (MagicMock: botocore before 1.42 has no InstancePools to validate against)."""
    from kosty.providers.aws.services.sagemaker.check_no_inference_components import check_no_inference_components
    sm = MagicMock()
    sm.get_paginator.return_value.paginate.return_value = [{"Endpoints": [{"EndpointName": "pool"}]}]
    sm.describe_endpoint.return_value = {"EndpointName": "pool", "EndpointConfigName": "pool-cfg"}
    sm.describe_endpoint_config.return_value = {"ProductionVariants": [
        {"VariantName": "v0", "ModelName": "llm",
         "InstancePools": [{"InstanceType": "ml.m5.xlarge"}, {"InstanceType": "ml.g5.xlarge"}]}]}
    sm.list_inference_components.return_value = {"InferenceComponents": []}
    sm.describe_model.return_value = _model("llm")
    session = MagicMock()
    session.client.return_value = sm
    with patch.object(importlib.import_module(SM008), "get_account_id", return_value="123456789012"):
        with collect_contained_errors("aws-sagemaker-008", "us-east-1") as errors:
            [finding] = check_no_inference_components(session=session, region="us-east-1")
    assert errors.messages == []
    assert finding.issue == "GPU endpoint (ml.g5.xlarge) without Inference Components"


def test_gpu_variant_without_model_is_flagged_without_describe_model():
    """No model on the variant (an endpoint built for Inference Components, all deleted): flagged, nothing to read."""
    findings, errors = _sagemaker008([("empty-ic", [(None, "ml.g5.xlarge")], {})])
    assert [f.resource_id for f in findings] == ["empty-ic"] and errors == []


def test_describe_model_only_when_needed():
    """No DescribeModel for a CPU endpoint or one already using Inference Components;
    one per model when two endpoints serve the same model."""
    findings, errors = _sagemaker008([
        ("cpu", [("m-cpu", "ml.m5.large")], {}),
        ("with-ic", [(None, "ml.g5.xlarge")], {"ics": ["ic-1"]}),
        ("a", [("shared", "ml.g5.xlarge")], {"models": [_model("shared", mode="MultiModel")]}),
        ("b", [("shared", "ml.g5.xlarge")], {}),
        ("c", [("llm", "ml.g5.xlarge")], {"models": [_model("llm")]}),
    ])
    assert errors == []
    assert [f.resource_id for f in findings] == ["c"]


def test_endpoint_with_inference_components_reads_no_model():
    """Review of lot 143: an endpoint already using Inference Components is not flagged
    and its model is not read (no DescribeModel, nothing recorded)."""
    findings, errors = _sagemaker008([("with-ic", [("llm", "ml.g5.xlarge")], {"ics": ["ic-1"]})])
    assert (findings, errors) == ([], [])


def test_unreadable_model_is_recorded_and_flagged_as_before():
    findings, errors = _sagemaker008([("gone", [("deleted", "ml.g5.xlarge")],
                                       {"models": [Exception("not found")]})])
    assert [f.resource_id for f in findings] == ["gone"]
    assert len(errors) == 1 and "ValidationException" in errors[0]


# --------------------------------------------------------------------------
# 5. Organization summary: TOP COST SAVINGS names the account
# --------------------------------------------------------------------------

def _summary(accounts):
    reporter = CostOptimizationReporter()
    for account, saving in accounts:
        reporter.add_results("ec2", "audit", [
            {"AccountId": account, "Region": "us-east-1", "Service": "EC2", "ResourceId": f"i-{account}",
             "type": "cost", "severity": "high", "Issue": "Idle", "monthly_savings": saving}], account)
    text = reporter.generate_summary_report()
    return text.split("TOP COST SAVINGS", 1)[1].split("\n\n", 1)[0].splitlines()[2:]


def test_top_cost_savings_name_the_account_of_an_organization():
    """Bug: two accounts both showed "EC2 audit: $X/mo", no way to tell them apart."""
    lines = _summary([("111111111111", 100.0), ("222222222222", 50.0)])
    assert lines == ["  1. 111111111111 EC2 audit: $100.00/mo (1 cost issues)",
                     "  2. 222222222222 EC2 audit: $50.00/mo (1 cost issues)"]


def test_top_cost_savings_of_one_account_unchanged():
    assert _summary([("111111111111", 100.0)]) == ["  1. EC2 audit: $100.00/mo (1 cost issues)"]


@pytest.mark.parametrize("logs", [_Logs("Failed"), _Logs("Running")])
def test_bedrock_incomplete_query_is_a_warning_not_a_failure(logs):
    """Contained (the check continued): a warning, exit code unchanged (0)."""
    from kosty.core.exit_codes import exit_code_for_errors
    _findings, errors = _bedrock("check_batch_eligible", "check_on_demand_batch_eligible", logs)
    assert errors and exit_code_for_errors(errors) == 0
