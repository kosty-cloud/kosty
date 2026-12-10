"""Regression tests for lot 157 (3.13.1, audit 39): cost findings."""

from datetime import datetime, timezone
from unittest.mock import ANY

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS
from kosty.providers.aws.error_utils import collect_contained_errors

OLD = datetime(2024, 1, 1, tzinfo=timezone.utc)


def _metrics(*values):
    """A GetMetricData answer: query q<i> gets values[i]."""
    return {"MetricDataResults": [{"Id": f"q{i}", "Label": "x", "Timestamps": [OLD] * len(v), "Values": list(v),
                                   "StatusCode": "Complete"} for i, v in enumerate(values)]}


# --- rds-003: a replica that feeds other replicas ----------------------------

RDS_ARN = f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:"


def _db(name, **kw):
    d = {"DBInstanceIdentifier": name, "DBInstanceArn": RDS_ARN + name, "DBInstanceClass": "db.r5.large",
         "Engine": "mysql", "DBInstanceStatus": "available", "MultiAZ": False, "InstanceCreateTime": OLD}
    d.update(kw)
    return d


def _rds003(dbs, *values):
    from kosty.providers.aws.services.rds.check_unused_read_replicas import check_unused_read_replicas
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": dbs})
    cloudwatch = aws.stub("cloudwatch")
    if values:
        cloudwatch.add_response("get_metric_data", _metrics(*values))
    if any(not max(v, default=0) for v in values):
        # read when a replica is unused (lot 163: Blue/Green deployments)
        rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})
    with aws:
        with collect_contained_errors("aws-rds-003", "us-east-1") as errors:
            findings = check_unused_read_replicas(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize("downstream", [
    # the source of a cross-Region disaster recovery replica (named by ARN)
    {"ReadReplicaDBInstanceIdentifiers": [f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:db:dr-copy"]},
    # a cascaded replica in the same Region
    {"ReadReplicaDBInstanceIdentifiers": ["leaf"]},
    # the source of an Aurora read replica cluster
    {"ReadReplicaDBClusterIdentifiers": ["aurora-replica"]},
])
def test_rds003_relay_replica_is_not_unused(downstream):
    """Bug: a replica with no connection but replicas of its own (a relay of
    a cascade, the source of a cross-Region DR copy) was 'A replica nobody
    reads from: its whole instance cost is the saving'; deleting it promotes
    its replicas to standalone instances (RDS User Guide, USER_ReadRepl)."""
    relay = _db("relay", ReadReplicaSourceDBInstanceIdentifier="primary", **downstream)
    primary = _db("primary", ReadReplicaDBInstanceIdentifiers=["relay"])
    assert _rds003([primary, relay]) == []


def test_rds003_leaf_replica_still_reported():
    """No over-correction: the leaf of the cascade, and a replica whose
    downstream lists are empty, are judged as before."""
    relay = _db("relay", ReadReplicaSourceDBInstanceIdentifier="primary", ReadReplicaDBInstanceIdentifiers=["leaf"],
                ReadReplicaDBClusterIdentifiers=[])
    leaf = _db("leaf", ReadReplicaSourceDBInstanceIdentifier="relay", ReadReplicaDBInstanceIdentifiers=[],
               ReadReplicaDBClusterIdentifiers=[])
    findings = _rds003([_db("primary", ReadReplicaDBInstanceIdentifiers=["relay"]), relay, leaf], [0.0])
    assert [(f.resource_id, f.monthly_savings > 0) for f in findings] == [("leaf", True)]


# --- lambda-001: Lambda@Edge functions ---------------------------------------

LAMBDA_ARN = f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:"


def _function(name, region="us-east-1"):
    return {"FunctionName": name, "FunctionArn": LAMBDA_ARN.replace("us-east-1", region) + name,
            "LastModified": "2024-01-01T00:00:00.000+0000"}


def _dist(default=(), behaviors=()):
    def assoc(arns):
        return {"Quantity": len(arns), "Items": [{"LambdaFunctionARN": a, "EventType": "viewer-request"}
                                                 for a in arns]}
    behavior = {"TargetOriginId": "o", "ViewerProtocolPolicy": "https-only"}
    return {"Id": "D1", "ARN": f"arn:aws:cloudfront::{ACCOUNT_ID}:distribution/D1", "Status": "Deployed",
            "LastModifiedTime": OLD, "DomainName": "d1.cloudfront.net", "Aliases": {"Quantity": 0},
            "Origins": {"Quantity": 1, "Items": [{"Id": "o", "DomainName": "example.com"}]},
            "DefaultCacheBehavior": dict(behavior, LambdaFunctionAssociations=assoc(list(default))),
            "CacheBehaviors": {"Quantity": len(behaviors), "Items": [
                dict(behavior, PathPattern=f"/p{i}/*", LambdaFunctionAssociations=assoc([a]))
                for i, a in enumerate(behaviors)]},
            "CustomErrorResponses": {"Quantity": 0}, "Comment": "", "PriceClass": "PriceClass_All",
            "Enabled": True, "ViewerCertificate": {},
            "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
            "WebACLId": "", "HttpVersion": "http2", "IsIPV6Enabled": True, "Staging": False}


def _lambda001(functions, values, distributions=None, region="us-east-1", cloudfront_error=None):
    from kosty.providers.aws.services.lambda_func.check_functions import check_unused_functions
    aws = StubbedAWS(region=region)
    aws.stub("lambda").add_response("list_functions", {"Functions": functions})
    aws.stub("cloudwatch").add_response("get_metric_data", _metrics(*values))
    if cloudfront_error:
        aws.stub("cloudfront").add_client_error("list_distributions", cloudfront_error, "denied")
    elif distributions is not None:
        aws.stub("cloudfront").add_response("list_distributions", {"DistributionList": {
            "Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": len(distributions),
            "Items": distributions}})
    with aws:
        with collect_contained_errors("aws-lambda-001", region) as errors:
            findings = check_unused_functions(session=aws.session, region=region)
    return findings, errors.messages


def test_lambda001_edge_function_is_not_dead():
    """Bug: a Lambda@Edge function (us-east-1, replicated by CloudFront) has
    its metrics in the Region where it ran, under another name
    (CloudFront Developer Guide, lambda-edge-testing-debugging): it read
    '0 invocations in 30 days — Dead code' while serving every request. A
    function a distribution of the account runs (default or other cache
    behavior, any version) is not reported."""
    functions = [_function("edge-auth"), _function("edge-rewrite"), _function("dead")]
    findings, errors = _lambda001(functions, [[], [], []], [
        _dist(default=[LAMBDA_ARN + "edge-auth:3"], behaviors=[LAMBDA_ARN + "edge-rewrite:12"])])
    assert errors == []
    assert [f.resource_id for f in findings] == ["dead"]


def test_lambda001_name_prefix_is_not_an_association():
    """Matching is on the whole function ARN: edge-auth:3 is not edge."""
    findings, errors = _lambda001([_function("edge")], [[]], [_dist(default=[LAMBDA_ARN + "edge-auth:3"])])
    assert errors == [] and [f.resource_id for f in findings] == ["edge"]


def test_lambda001_cloudfront_unreadable_calls_nothing_dead():
    """ListDistributions denied: the error is recorded and no us-east-1
    function is called dead (it may be a Lambda@Edge function)."""
    findings, errors = _lambda001([_function("maybe-edge")], [[]], cloudfront_error="AccessDenied")
    assert findings == []
    # exactly the CloudFront error: a crash in the function loop (audit 40: `in None`
    # raised a TypeError, recorded, and also skipped the function) must not pass
    assert len(errors) == 1 and "AccessDenied" in errors[0] and "ListDistributions" in errors[0], errors


def test_lambda001_other_regions_do_not_read_cloudfront():
    """Lambda@Edge functions live in us-east-1 only (CloudFront Developer
    Guide, 'Restrictions on Lambda@Edge'): no CloudFront call elsewhere."""
    findings, errors = _lambda001([_function("dead", "eu-west-1")], [[]], region="eu-west-1")
    assert errors == [] and [f.resource_id for f in findings] == ["dead"]


def test_lambda001_no_cloudfront_call_without_a_zero_invocation_function():
    findings, errors = _lambda001([_function("busy")], [[4.0]])
    assert errors == [] and findings == []


# --- rds-007: classes / engines without Performance Insights -----------------

def _rds007(dbs):
    from kosty.providers.aws.services.rds.check_no_performance_insights import check_no_performance_insights
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [
        {"DBInstanceIdentifier": n, "DBInstanceArn": RDS_ARN + n, "DBInstanceClass": c, "Engine": e,
         "PerformanceInsightsEnabled": False} for n, c, e in dbs]})
    with aws:
        with collect_contained_errors("aws-rds-007", "us-east-1") as errors:
            findings = check_no_performance_insights(session=aws.session, region=aws.region)
    assert errors.messages == []
    return [f.resource_id for f in findings]


@pytest.mark.parametrize("cls,engine", [
    (c, e) for e in ("mysql", "mariadb")
    for c in ("db.t2.micro", "db.t2.small", "db.t3.micro", "db.t3.small", "db.t4g.micro", "db.t4g.small")
] + [("db.r6i.large", "db2-se"), ("db.m6i.xlarge", "db2-ae"),
     ("db.t3.medium", "aurora-mysql"), ("db.t2.medium", "aurora-mysql"), ("db.t4g.small", "aurora-mysql"),
     ("db.t3.small", "aurora")])
def test_rds007_skips_where_performance_insights_cannot_be_enabled(cls, engine):
    """Bug: 'Performance Insights disabled' on instances where it cannot be
    enabled (RDS User Guide, USER_DatabaseInsights.Engines: MySQL / MariaDB
    db.t2/t3/t4g micro and small; RDS for Db2 not supported; Aurora User
    Guide: Aurora MySQL db.t2, db.t3, db.t4g micro and small)."""
    assert _rds007([("db", cls, engine)]) == []


@pytest.mark.parametrize("cls,engine", [
    ("db.t3.medium", "mysql"), ("db.t4g.medium", "mariadb"), ("db.t3.micro", "postgres"),
    ("db.t3.small", "sqlserver-ex"), ("db.t3.small", "oracle-se2"), ("db.t4g.medium", "aurora-mysql"),
    ("db.t3.medium", "aurora-postgresql"), ("db.r6g.large", "mysql"),
])
def test_rds007_still_reports_supported_instances(cls, engine):
    assert _rds007([("db", cls, engine)]) == ["db"]


# --- apigateway-001: REST APIs sharing a name --------------------------------

def _apigw001(apis, *values, names=None):
    from kosty.providers.aws.services.apigateway.check_unused_apis import check_unused_apis
    aws = StubbedAWS()
    aws.stub("apigateway").add_response("get_rest_apis", {"items": [
        {"id": i, "name": n, "createdDate": OLD} for i, n in apis]})
    expected = None if names is None else {"StartTime": ANY, "EndTime": ANY, "MetricDataQueries": [
        {"Id": f"q{i}", "ReturnData": True, "MetricStat": {"Period": 86400, "Stat": "SampleCount", "Metric": {
            "Namespace": "AWS/ApiGateway", "MetricName": "Count",
            "Dimensions": [{"Name": "ApiName", "Value": n}]}}} for i, n in enumerate(names)]}
    aws.stub("cloudwatch").add_response("get_metric_data", _metrics(*values), expected)
    with aws:
        with collect_contained_errors("aws-apigateway-001", "us-east-1") as errors:
            findings = check_unused_apis(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


def test_apigw001_same_named_unused_apis_are_told_apart():
    """Bug: the finding was named by the API name: two unused REST APIs named
    'orders' were two findings with one resource_id and no ARN. Now: the
    API id, its ARN (exclude.arns), the name in the issue."""
    findings = _apigw001([("aaa111", "orders"), ("bbb222", "orders"), ("ccc333", "billing")], [], [])
    assert [(f.resource_id, f.arn) for f in findings] == [
        ("aaa111", "arn:aws:apigateway:us-east-1::/restapis/aaa111"),
        ("bbb222", "arn:aws:apigateway:us-east-1::/restapis/bbb222"),
        ("ccc333", "arn:aws:apigateway:us-east-1::/restapis/ccc333")]
    assert all("orders" in f.issue for f in findings[:2]) and "billing" in findings[2].issue
    # the shared metric is named: zero for the name is zero for each API
    assert all("2 REST APIs whose CloudWatch ApiName is orders" in f.risk for f in findings[:2])
    assert "named" not in findings[2].risk


def test_apigw001_one_query_per_name():
    """The ApiName metric is shared: one query per name, not per API (the
    stub answers two queries; a third would be unanswered)."""
    findings = _apigw001([("aaa111", "orders"), ("bbb222", "orders"), ("ccc333", "billing")], [5.0], [],
                         names=["orders", "billing"])
    assert [f.resource_id for f in findings] == ["ccc333"]


def test_apigw001_traffic_under_a_shared_name_reports_none():
    """CloudWatch sums same-named REST APIs (no API id dimension): traffic
    under the name does not tell which API served it, neither is called
    unused (as before)."""
    assert _apigw001([("aaa111", "orders"), ("bbb222", "orders")], [500.0]) == []


# --- sagemaker-002: a dollar figure with no savings --------------------------

def test_sagemaker002_risk_names_its_price_basis():
    """Bug: the risk text '(ml.t3.medium ≈ $36.50/mo)' is printed with
    monthly_savings 0, so no console path printed the 'Pricing basis' line
    with it (SERVICES.md: the dollar amounts of risk texts are us-east-1
    On-Demand list prices). The risk text names the basis itself."""
    from kosty.providers.aws.services.sagemaker.check_zombie_notebooks import check_zombie_notebooks
    aws = StubbedAWS()
    aws.stub("sagemaker").add_response("list_notebook_instances", {"NotebookInstances": [
        {"NotebookInstanceName": "nb", "NotebookInstanceArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:notebook-instance/nb",
         "InstanceType": "ml.t3.medium"}]}, {"StatusEquals": "InService"})
    with aws:
        with collect_contained_errors("aws-sagemaker-002", "us-east-1") as errors:
            [finding] = check_zombie_notebooks(session=aws.session, region=aws.region)
    assert errors.messages == []
    assert finding.monthly_savings == 0
    assert "$36.50/mo at the us-east-1 On-Demand list price" in finding.risk


def test_every_dollar_risk_without_savings_names_its_basis():
    """Every check whose risk text carries a literal dollar amount either has
    savings (the console then prints the basis) or names the basis itself:
    sagemaker-002 is the one that has none."""
    import pathlib
    import re
    import kosty
    root = pathlib.Path(kosty.__file__).parent / "providers" / "aws" / "services"
    offenders = []
    for path in root.rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        for match in re.finditer(r'risk=\(?f?"([^"]*\$[0-9][^"]*)"', text):
            window = text[match.end():match.end() + 400]
            if "monthly_savings" not in window and "us-east-1 On-Demand" not in match.group(1):
                offenders.append(f"{path.name}: {match.group(1)}")
    assert offenders == []


# --- lot 157 review ----------------------------------------------------------

def _rds001(dbs):
    """rds-001 on *dbs*, each at 1% CPU and no connection."""
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": dbs})
    cloudwatch = aws.stub("cloudwatch")
    if dbs:
        cloudwatch.add_response("get_metric_data", _metrics(*[[1.0, 1.0]] * len(dbs)))   # CPU
        cloudwatch.add_response("get_metric_data", _metrics(*[[0.0]] * len(dbs)))        # connections
        rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})   # lot 163
    with aws:
        with collect_contained_errors("aws-rds-001", "us-east-1") as errors:
            findings = check_idle_instances(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize("source", [{"ReadReplicaSourceDBInstanceIdentifier": "primary"},
                                    {"ReadReplicaSourceDBClusterIdentifier": "mazcluster"}])
def test_rds001_relay_replica_is_not_idle(source):
    """Bug (review): rds-001 reported HIGH "Idle database: its whole cost is
    the saving" for a replica that is the source of a cross-Region DR copy,
    which rds-003 skips: deleting it promotes the copy."""
    relay = _db("relay", Engine="postgres", ReadReplicaDBInstanceIdentifiers=[
        f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:db:dr-copy"], **source)
    # only the CPU query of the leaf runs: the relay is not judged
    leaf = _db("leaf", Engine="postgres", ReadReplicaSourceDBInstanceIdentifier="relay")
    findings = _rds001_two(relay, leaf)
    assert [f.resource_id for f in findings] == ["leaf"]
    assert "read replica" not in findings[0].risk


def _rds001_two(relay, leaf):
    from kosty.providers.aws.services.rds.check_idle_instances import check_idle_instances
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [relay, leaf]})
    cloudwatch = aws.stub("cloudwatch")
    cloudwatch.add_response("get_metric_data", _metrics([1.0, 1.0]))
    cloudwatch.add_response("get_metric_data", _metrics([0.0]))
    rds.add_response("describe_blue_green_deployments", {"BlueGreenDeployments": []}, {})   # lot 163
    with aws:
        with collect_contained_errors("aws-rds-001", "us-east-1") as errors:
            findings = check_idle_instances(session=aws.session, region=aws.region)
    assert errors.messages == []
    return findings


@pytest.mark.parametrize("replicas,text", [
    ({"ReadReplicaDBInstanceIdentifiers": ["r1"]},
     "(source of 1 read replica: deleting it promotes it to a standalone instance"),
    ({"ReadReplicaDBInstanceIdentifiers": ["r1", f"arn:aws:rds:eu-west-1:{ACCOUNT_ID}:db:dr"],
      "ReadReplicaDBClusterIdentifiers": ["aurora-rr"]},
     "(source of 3 read replicas: deleting it promotes them to standalone instances;"),
])
def test_rds001_primary_with_replicas_names_them(replicas, text):
    """A primary with no connection stays reported with its cost, and the risk
    text says its replicas would be promoted (RDS User Guide, "Considerations
    when deleting replicas")."""
    [finding] = _rds001([_db("primary", Engine="postgres", **replicas)])
    assert finding.monthly_savings > 0 and finding.severity.value == "high"
    assert text in finding.risk and "cross-Region PostgreSQL replica stops replicating" in finding.risk


def test_rds001_primary_without_replicas_has_no_note():
    [finding] = _rds001([_db("solo", ReadReplicaDBInstanceIdentifiers=[], ReadReplicaDBClusterIdentifiers=[])])
    assert "read replica" not in finding.risk


@pytest.mark.parametrize("engine", ["custom-oracle-ee", "custom-oracle-ee-cdb", "custom-sqlserver-se",
                                    "custom-sqlserver-web"])
def test_rds007_skips_rds_custom(engine):
    """Bug (review): RDS Custom cannot turn Performance Insights on (RDS Custom
    for Oracle "Unsupported settings", RDS Custom for SQL Server limitations)."""
    assert _rds007([("db", "db.m5.xlarge", engine)]) == []


def _image(name):
    return dict(_function(name), PackageType="Image")


def test_lambda001_container_image_reported_when_cloudfront_is_unreadable():
    """Review: a container image function can never be Lambda@Edge (and its
    package type cannot change): it is reported even when CloudFront cannot
    be read; a .zip function is not."""
    findings, errors = _lambda001([_image("img"), dict(_function("zip"), PackageType="Zip")], [[], []],
                                  cloudfront_error="AccessDenied")
    assert [f.resource_id for f in findings] == ["img"]
    assert any("AccessDenied" in m for m in errors)


def test_lambda001_no_cloudfront_call_when_only_images_are_idle():
    findings, errors = _lambda001([_image("img")], [[]])
    assert errors == [] and [f.resource_id for f in findings] == ["img"]


def test_lambda001_reads_every_page_of_distributions():
    """The association may be on a later ListDistributions page."""
    from kosty.providers.aws.services.lambda_func.check_functions import check_unused_functions
    aws = StubbedAWS()
    aws.stub("lambda").add_response("list_functions", {"Functions": [_function("edge"), _function("dead")]})
    aws.stub("cloudwatch").add_response("get_metric_data", _metrics([], []))
    cloudfront = aws.stub("cloudfront")
    cloudfront.add_response("list_distributions", {"DistributionList": {
        "Marker": "", "NextMarker": "M2", "MaxItems": 1, "IsTruncated": True, "Quantity": 1, "Items": [_dist()]}})
    cloudfront.add_response("list_distributions", {"DistributionList": {
        "Marker": "M2", "MaxItems": 1, "IsTruncated": False, "Quantity": 1,
        "Items": [_dist(default=[LAMBDA_ARN + "edge:7"])]}}, {"Marker": "M2"})
    with aws:
        with collect_contained_errors("aws-lambda-001", "us-east-1") as errors:
            findings = check_unused_functions(session=aws.session, region="us-east-1")
    assert errors.messages == [] and [f.resource_id for f in findings] == ["dead"]


def test_apigw001_queries_the_ascii_api_name():
    """Bug (review): API Gateway removes non-ASCII characters from the ApiName
    dimension, and uses the API id when none is left (API Gateway Developer
    Guide, "Amazon API Gateway dimensions and metrics"): `commandes-été`'s
    traffic is under `commandes-t`, `注文`'s under its id; the raw names were
    queried and found nothing."""
    findings = _apigw001([("aaa111", "commandes-été"), ("bbb222", "注文")], [3.0], [8.0],
                         names=["commandes-t", "bbb222"])
    assert findings == []


def test_apigw001_names_sharing_an_ascii_name_share_one_query():
    """`café` and `caf` publish under one ApiName `caf`: one query, both
    reported when it is zero, the risk names the shared ApiName; the name
    and id stay visible."""
    findings = _apigw001([("aaa111", "café"), ("bbb222", "caf")], [], names=["caf"])
    assert [(f.resource_id, f.resource_name) for f in findings] == [("aaa111", "café"), ("bbb222", "caf")]
    assert all("2 REST APIs whose CloudWatch ApiName is caf share" in f.risk for f in findings)
    assert "API café unused" in findings[0].issue
    assert findings[0].to_dict()["ResourceName"] == "café"


@pytest.mark.parametrize("name,metric", [
    ("orders~v2", "orders~v2"), ("a\x7fb", "a\x7fb"),   # every ASCII character is kept (DEL included)
    ("commandes-été", "commandes-t"), ("注文", "id1"), ("", "id1"),
])
def test_apigw001_metric_name(name, metric):
    from kosty.providers.aws.services.apigateway.check_unused_apis import _metric_name
    assert _metric_name({"id": "id1", "name": name}) == metric


def test_rds001_replica_note_names_postgres_only_for_postgres():
    """Review 2 of lot 157: the cross-Region PostgreSQL clause only for a PostgreSQL source."""
    [mysql] = _rds001([_db("primary", Engine="mysql", ReadReplicaDBInstanceIdentifiers=["r1"])])
    assert "promotes it to a standalone instance)" in mysql.risk and "PostgreSQL" not in mysql.risk
