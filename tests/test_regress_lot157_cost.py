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
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": dbs})
    cloudwatch = aws.stub("cloudwatch")
    if values:
        cloudwatch.add_response("get_metric_data", _metrics(*values))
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
    assert any("AccessDenied" in m for m in errors)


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
        {"Id": f"q{i}", "ReturnData": True, "MetricStat": {"Period": 86400, "Stat": "Sum", "Metric": {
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
    assert all("2 REST APIs named orders" in f.risk for f in findings[:2])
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
