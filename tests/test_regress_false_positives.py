"""Regression tests: false positives, wrong numbers and wrong scopes (Lot 3).

Each test names the bug it pins. Offline: botocore Stubber validates every
request/response against the real API model.
"""

import importlib
import json
from datetime import datetime, timedelta, timezone

import pytest
from botocore.stub import ANY

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data

NOW = datetime.now(timezone.utc)
OLD = NOW - timedelta(days=400)


# --------------------------------------------------------------------------
# CloudTrail
# --------------------------------------------------------------------------

def _trail(name, home, multi=True):
    return {"Name": name, "HomeRegion": home, "IsMultiRegionTrail": multi,
            "TrailARN": f"arn:aws:cloudtrail:{home}:{ACCOUNT_ID}:trail/{name}"}


def _cloudtrail(region, trails, logging=None):
    from kosty.providers.aws.services.cloudtrail.check_not_enabled import check_not_enabled
    aws = StubbedAWS(region=region)
    ct = aws.stub("cloudtrail")
    ct.add_response("describe_trails", {"trailList": trails}, {"includeShadowTrails": True})
    for trail, is_logging in zip(trails, logging or []):
        ct.add_response("get_trail_status", {"IsLogging": is_logging}, {"Name": trail["TrailARN"]})
    logging_trails = [t for t, is_logging in zip(trails, logging or []) if is_logging]
    if logging_trails:
        # the first logging trail records read and write management events (the
        # default selector): it covers the region
        ct.add_response("get_event_selectors", {
            "TrailARN": logging_trails[0]["TrailARN"],
            "EventSelectors": [{"ReadWriteType": "All", "IncludeManagementEvents": True}]},
            {"TrailName": logging_trails[0]["TrailARN"]})
    else:   # no trail logs: the CloudTrail Lake event data stores are read (lot 179), none here
        ct.add_response("list_event_data_stores", {"EventDataStores": []}, {})
    with aws:
        return check_not_enabled(session=aws.session, region=region)


def test_cloudtrail_multi_region_trail_homed_elsewhere_counts():
    """Bug: includeShadowTrails=False hid a multi-region trail homed in us-east-1,
    so every other region got a CRITICAL 'No CloudTrail trail configured'."""
    assert _cloudtrail("eu-west-1", [_trail("org", "us-east-1")], logging=[True]) == []


def test_cloudtrail_stopped_trail_is_reported():
    """Bug: IsLogging was never checked, so a stopped trail passed."""
    findings = _cloudtrail("us-east-1", [_trail("main", "us-east-1")], logging=[False])
    assert len(findings) == 1 and "stopped" in findings[0].issue
    assert findings[0].severity.value == "critical"


def test_cloudtrail_single_region_trail_elsewhere_does_not_cover():
    findings = _cloudtrail("eu-west-1", [_trail("local", "us-east-1", multi=False)])
    assert [f.issue for f in findings] == ["No CloudTrail trail configured"]


# --------------------------------------------------------------------------
# Bedrock
# --------------------------------------------------------------------------

def _custom_model(kms_arn=None):
    from kosty.providers.aws.services.bedrock.check_custom_model_no_kms import check_custom_model_no_kms
    aws = StubbedAWS()
    bedrock = aws.stub("bedrock")
    arn = f"arn:aws:bedrock:us-east-1:{ACCOUNT_ID}:custom-model/m1"
    bedrock.add_response("list_custom_models", {"modelSummaries": [{
        "modelArn": arn, "modelName": "m1", "creationTime": NOW,
        "baseModelArn": "arn:aws:bedrock:us-east-1::foundation-model/x", "baseModelName": "x"}]})
    detail = {"modelArn": arn, "modelName": "m1", "creationTime": NOW}
    if kms_arn:
        detail["modelKmsKeyArn"] = kms_arn
    bedrock.add_response("get_custom_model", detail, {"modelIdentifier": "m1"})
    aws.bedrock_in_use()
    with aws:
        return check_custom_model_no_kms(session=aws.session, region=aws.region)


def test_bedrock_custom_model_with_cmk_is_not_flagged():
    """Bug: the check read 'customModelKmsKeyId', a key GetCustomModel never
    returns (it is modelKmsKeyArn), so every custom model was flagged."""
    assert _custom_model(f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/abc") == []
    assert len(_custom_model()) == 1


def test_bedrock_inference_profiles_ignore_system_profiles():
    """Bug: built-in cross-region profiles made the list non-empty, so 'no
    application inference profiles' was never reported."""
    from kosty.providers.aws.services.bedrock.check_no_inference_profiles import check_no_inference_profiles
    aws = StubbedAWS()
    aws.stub("bedrock").add_response("list_inference_profiles", {"inferenceProfileSummaries": []},
                                     {"typeEquals": "APPLICATION", "maxResults": 1})
    aws.bedrock_in_use()
    with aws:
        assert len(check_no_inference_profiles(session=aws.session, region=aws.region)) == 1


def test_bedrock_prompt_caching_advisory_runs_once_as_info():
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import check_no_prompt_caching
    aws = StubbedAWS(region="eu-west-1")
    with aws:
        assert check_no_prompt_caching(session=aws.session, region="eu-west-1",
                                       primary_region="us-east-1") == []


# --------------------------------------------------------------------------
# SageMaker idle endpoints
# --------------------------------------------------------------------------

def test_sagemaker_idle_queries_variant_dimension():
    """Bug: Invocations is published per (EndpointName, VariantName); querying with
    EndpointName alone returned nothing, so every endpoint looked idle (CRITICAL)."""
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    arn = f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint/ep"
    sm.add_response("list_endpoints", {"Endpoints": [{
        "EndpointName": "ep", "EndpointArn": arn, "CreationTime": OLD,
        "LastModifiedTime": NOW, "EndpointStatus": "InService"}]}, {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {
        "EndpointName": "ep", "EndpointArn": arn, "EndpointConfigName": "cfg",
        "EndpointStatus": "InService", "CreationTime": NOW, "LastModifiedTime": NOW,
        "ProductionVariants": [{"VariantName": "blue"}]}, {"EndpointName": "ep"})
    stub_metric_data(aws.stub("cloudwatch"), [(
        "AWS/SageMaker", "Invocations",
        [{"Name": "EndpointName", "Value": "ep"}, {"Name": "VariantName", "Value": "blue"}])], [[42.0]], 86400, "Sum")
    with aws:
        assert check_idle_endpoints(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# Load balancers
# --------------------------------------------------------------------------

def _lb(name, lb_type):
    prefix = {"application": "app", "network": "net", "gateway": "gwy"}[lb_type]
    return {"LoadBalancerName": name, "Type": lb_type,
            "LoadBalancerArn": f"arn:aws:elasticloadbalancing:us-east-1:{ACCOUNT_ID}:loadbalancer/{prefix}/{name}/abc"}


def test_nlb_uses_network_metrics_and_gwlb_is_skipped():
    """Bug: every LB was measured with AWS/ApplicationELB RequestCount, so all
    NLBs and GWLBs were 'Underutilized (0 requests)' at $16.43."""
    from kosty.providers.aws.services.lb.check_lb_advanced import check_underutilized_lbs
    aws = StubbedAWS()
    aws.stub("elbv2").add_response("describe_load_balancers", {"LoadBalancers": [
        _lb("nlb", "network"), _lb("gwlb", "gateway")]})
    nlb = [{"Name": "LoadBalancer", "Value": "net/nlb/abc"}]
    # NLBs are judged on new flows and processed bytes (lot 22)
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/NetworkELB", "NewFlowCount", nlb),
                                              ("AWS/NetworkELB", "ProcessedBytes", nlb)],
                     [[5000.0], [1e12]], 86400, "Sum")
    with aws:
        assert check_underutilized_lbs(session=aws.session, region=aws.region) == []


@pytest.mark.parametrize("policy", ["ELBSecurityPolicy-FS-2018-06", "ELBSecurityPolicy-TLS13-1-1-2021-06",
                                    "ELBSecurityPolicy-2015-05"])
def test_more_deprecated_tls_policies_are_flagged(policy):
    from kosty.providers.aws.services.lb.check_lb_advanced import check_deprecated_tls
    aws = StubbedAWS()
    elb = aws.stub("elbv2")
    lb = _lb("web", "application")
    elb.add_response("describe_load_balancers", {"LoadBalancers": [lb]})
    elb.add_response("describe_listeners", {"Listeners": [{"SslPolicy": policy, "Port": 443}]},
                     {"LoadBalancerArn": lb["LoadBalancerArn"]})
    aws.no_classic_load_balancers()
    with aws:
        assert len(check_deprecated_tls(session=aws.session, region=aws.region)) == 1


# --------------------------------------------------------------------------
# global vs regional scope
# --------------------------------------------------------------------------

@pytest.mark.parametrize("module,check_id,scope", [
    ("kosty.providers.aws.services.route53.check_unused_hosted_zones", "aws-route53-001", "global"),
    ("kosty.providers.aws.services.bedrock.check_no_budget_limits", "aws-bedrock-002", "global"),
    ("kosty.providers.aws.services.iam.check_misc", "aws-iam-016", "regional"),
])
def test_check_region_scope(module, check_id, scope):
    """Bug: account-global checks ran once per region (N duplicate findings and
    N x the Route53 savings), while the per-region Lambda role check ran only
    on the first region."""
    from kosty.core.registry import registry
    importlib.import_module(module)
    assert registry.get_check(check_id)['metadata'].region_scope == scope


# --------------------------------------------------------------------------
# savings numbers
# --------------------------------------------------------------------------

def test_scan_result_counts_each_resource_once():
    """Bug: idle (100%) + oversized (50%) on one instance reported 150% savings."""
    from kosty.core.models import Finding, FindingType, ScanResult, Severity

    def finding(check_id, savings, resource="i-1"):
        return Finding(check_id=check_id, service="EC2", resource_id=resource, region="us-east-1",
                       account_id=ACCOUNT_ID, issue="x", severity=Severity.LOW,
                       finding_type=FindingType.COST, monthly_savings=savings)

    result = ScanResult(findings=[finding("aws-ec2-002", 100.0), finding("aws-ec2-003", 50.0),
                                  finding("aws-ec2-002", 30.0, resource="i-2")])
    assert result.total_savings == 130.0


def test_family_price_fallback_scales_with_size():
    """Bug: an unknown size returned the first sibling's price (c5.24xlarge priced
    as c5.large)."""
    from kosty.providers.aws.services._pricing import EC2_HOURLY, HOURS_PER_MONTH, ec2_monthly
    large = EC2_HOURLY['c5.large']
    # c5.24xlarge is in the price list table since lot 190: a size it does not list
    assert 'c5.48xlarge' not in EC2_HOURLY
    assert ec2_monthly('c5.48xlarge') == pytest.approx(large * 96 * HOURS_PER_MONTH, rel=1e-3)
    assert ec2_monthly('c5.metal') >= max(p for t, p in EC2_HOURLY.items() if t.startswith('c5.')) * HOURS_PER_MONTH - 0.01


@pytest.mark.parametrize("volume,expected", [
    ({"VolumeType": "sc1", "Size": 1000}, 15.0),
    ({"VolumeType": "io1", "Size": 100, "Iops": 1000}, 12.5 + 65.0),
    ({"VolumeType": "gp3", "Size": 100, "Iops": 3000, "Throughput": 125}, 8.0),
    ({"VolumeType": "gp2", "Size": 100}, 10.0),
])
def test_ebs_volume_pricing_per_type(volume, expected):
    """Bug: every volume type was priced at $0.10/GB (sc1 6x too high, IOPS ignored)."""
    from kosty.providers.aws.services._pricing import ebs_volume_monthly
    assert ebs_volume_monthly(volume) == pytest.approx(expected)


def _snap(snap_id, volume_id, start, size=1000):
    return {"SnapshotId": snap_id, "VolumeId": volume_id, "VolumeSize": size, "StartTime": start,
            "State": "completed", "OwnerId": ACCOUNT_ID, "Progress": "100%", "Description": "",
            "Encrypted": False}


def _old_snapshots(snapshots, ami_snapshot_ids=()):
    from kosty.providers.aws.services.snapshots_svc.check_old_snapshots import check_old_snapshots
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_snapshots", {"Snapshots": snapshots}, {"OwnerIds": [ACCOUNT_ID]})
    images = [{"ImageId": f"ami-{n}", "BlockDeviceMappings": [{"DeviceName": "/dev/xvda",
                                                                "Ebs": {"SnapshotId": sid}}]}
              for n, sid in enumerate(ami_snapshot_ids)]
    ec2.add_response("describe_images", {"Images": images}, {"Owners": ["self"], "IncludeDisabled": True})
    with aws:
        return check_old_snapshots(session=aws.session, region=aws.region)


def test_snapshot_chain_savings_counted_once():
    """Bug: each of 30 daily snapshots of a 1 TB volume claimed 1 TB x $0.05,
    i.e. ~$1,500/mo, although snapshots are incremental."""
    findings = _old_snapshots([_snap(f"snap-{n}", "vol-1", OLD - timedelta(days=n)) for n in range(30)])
    assert len(findings) == 30
    assert sum(f.monthly_savings for f in findings) == pytest.approx(1000 * 0.05)


def test_snapshot_with_newer_snapshot_claims_no_savings():
    findings = _old_snapshots([_snap("snap-old", "vol-1", OLD), _snap("snap-new", "vol-1", NOW)])
    assert [(f.resource_id, f.monthly_savings) for f in findings] == [("snap-old", 0.0)]


def test_snapshot_backing_an_ami_is_skipped():
    assert _old_snapshots([_snap("snap-ami", "vol-1", OLD)], ami_snapshot_ids=["snap-ami"]) == []


# --------------------------------------------------------------------------
# Lambda
# --------------------------------------------------------------------------

def _lambda_public(policy):
    from kosty.providers.aws.services.lambda_func.check_functions import check_public_functions
    aws = StubbedAWS()
    lam = aws.stub("lambda")
    lam.add_response("list_functions", {"Functions": [{
        "FunctionName": "fn", "FunctionArn": f"arn:aws:lambda:us-east-1:{ACCOUNT_ID}:function:fn"}]})
    # no alias, no published version: only the unqualified policy is read
    lam.add_response("list_aliases", {"Aliases": []}, {"FunctionName": "fn"})
    lam.add_response("list_versions_by_function", {"Versions": [{"FunctionName": "fn", "Version": "$LATEST"}]},
                     {"FunctionName": "fn"})
    lam.add_response("get_policy", {"Policy": json.dumps(policy)}, {"FunctionName": "fn"})
    with aws:
        return check_public_functions(session=aws.session, region=aws.region)


def _stmt(effect="Allow", principal="*", condition=None):
    stmt = {"Effect": effect, "Principal": principal, "Action": "lambda:InvokeFunction", "Resource": "*"}
    if condition:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


@pytest.mark.parametrize("policy", [
    _stmt(condition={"ArnLike": {"AWS:SourceArn": "arn:aws:s3:::my-bucket"}}),
    _stmt(condition={"StringEquals": {"aws:PrincipalOrgID": "o-123"}}),
    _stmt(effect="Deny"),
    _stmt(principal={"Service": "s3.amazonaws.com"},
          condition={"StringEquals": {"AWS:SourceAccount": "*"}}),
])
def test_lambda_restricted_or_deny_policies_are_not_public(policy):
    """Bug: '"*" in policy' flagged Deny statements, conditioned principals and
    any '*' inside a condition as 'Publicly accessible function'."""
    assert _lambda_public(policy) == []


def test_lambda_open_policy_is_public():
    assert len(_lambda_public(_stmt(principal={"AWS": "*"}))) == 1


@pytest.mark.parametrize("runtime", ["python3.8", "python3.9", "nodejs16.x", "nodejs18.x", "java8",
                                     "dotnet6", "provided"])
def test_lambda_deprecated_runtimes(runtime):
    from kosty.providers.aws.services.lambda_func.check_functions import DEPRECATED_RUNTIMES
    assert runtime in DEPRECATED_RUNTIMES


# --------------------------------------------------------------------------
# KMS, DynamoDB, ElastiCache, Secrets
# --------------------------------------------------------------------------

@pytest.mark.parametrize("extra", [{"Origin": "EXTERNAL"}, {"Origin": "AWS_CLOUDHSM"},
                                   {"MultiRegion": True, "MultiRegionConfiguration": {"MultiRegionKeyType": "REPLICA"}}])
def test_kms_keys_that_cannot_auto_rotate_are_skipped(extra):
    """Bug: imported-material / custom key store keys (rotation not supported)
    and multi-region replicas were reported as missing rotation."""
    from kosty.providers.aws.services.kms.check_no_key_rotation import check_no_key_rotation
    aws = StubbedAWS()
    kms = aws.stub("kms")
    kms.add_response("list_keys", {"Keys": [{"KeyId": "k1", "KeyArn": "arn:aws:kms:us-east-1:1:key/k1"}]})
    meta = {"KeyId": "k1", "Arn": "arn:aws:kms:us-east-1:1:key/k1", "KeyManager": "CUSTOMER",
            "KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", **extra}
    kms.add_response("describe_key", {"KeyMetadata": meta}, {"KeyId": "k1"})
    with aws:
        assert check_no_key_rotation(session=aws.session, region=aws.region) == []


def test_dynamodb_write_heavy_table_is_not_idle():
    """Bug: only ConsumedReadCapacityUnits was read, so ingest/log tables were 'idle'."""
    from kosty.providers.aws.services.dynamodb.check_idle_tables import check_idle_tables
    aws = StubbedAWS()
    ddb = aws.stub("dynamodb")
    ddb.add_response("list_tables", {"TableNames": ["logs"]})
    ddb.add_response("describe_table", {"Table": {"TableName": "logs",
                                                  "BillingModeSummary": {"BillingMode": "PROVISIONED"}}},
                     {"TableName": "logs"})
    dims = [{"Name": "TableName", "Value": "logs"}]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/DynamoDB", "ConsumedReadCapacityUnits", dims),
                                              ("AWS/DynamoDB", "ConsumedWriteCapacityUnits", dims)],
                     [[0.0], [90000.0]], 86400, "Sum")
    with aws:
        assert check_idle_tables(session=aws.session, region=aws.region) == []


def test_elasticache_preferred_transit_mode_is_flagged():
    """Bug: TransitEncryptionMode='preferred' (plaintext still accepted) passed."""
    from kosty.providers.aws.services.elasticache.check_no_encryption_in_transit import \
        check_no_encryption_in_transit
    aws = StubbedAWS()
    aws.stub("elasticache").add_response("describe_replication_groups", {"ReplicationGroups": [
        {"ReplicationGroupId": "rg", "TransitEncryptionEnabled": True, "TransitEncryptionMode": "preferred"},
        {"ReplicationGroupId": "ok", "TransitEncryptionEnabled": True, "TransitEncryptionMode": "required"},
    ]})
    # the groups' nodes only (no standalone cluster): already read through their group
    aws.stub("elasticache").add_response("describe_cache_clusters", {"CacheClusters": [
        {"CacheClusterId": "rg-001", "ReplicationGroupId": "rg"},
        {"CacheClusterId": "ok-001", "ReplicationGroupId": "ok"},
    ]})
    with aws:
        findings = check_no_encryption_in_transit(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["rg"]


def test_new_never_accessed_secret_is_not_unused():
    """Bug: a secret created yesterday (no LastAccessedDate) was 'unused 90+ days'."""
    from kosty.providers.aws.services.secretsmanager.check_unused_secrets import check_unused_secrets
    aws = StubbedAWS()
    aws.stub("secretsmanager").add_response("list_secrets", {"SecretList": [
        {"Name": "new", "ARN": "arn:aws:secretsmanager:us-east-1:1:secret:new", "CreatedDate": NOW - timedelta(days=1)},
        {"Name": "stale", "ARN": "arn:aws:secretsmanager:us-east-1:1:secret:stale", "CreatedDate": OLD},
    ]})
    with aws:
        findings = check_unused_secrets(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["stale"]


# --------------------------------------------------------------------------
# IAM keys
# --------------------------------------------------------------------------

def _keys(check, keys, last_used=None):
    aws = StubbedAWS()
    iam = aws.stub("iam")
    iam.add_response("list_users", {"Users": [{"UserName": "bob", "UserId": "AIDABOBBOBBOBBOBBOB1",
                                               "Arn": f"arn:aws:iam::{ACCOUNT_ID}:user/bob",
                                               "Path": "/", "CreateDate": OLD}]})
    iam.add_response("list_access_keys", {"AccessKeyMetadata": keys}, {"UserName": "bob"})
    for key in keys:
        if last_used is not None and key["Status"] == "Active":
            iam.add_response("get_access_key_last_used", {"UserName": "bob", "AccessKeyLastUsed": last_used},
                             {"AccessKeyId": key["AccessKeyId"]})
    with aws:
        return check(session=aws.session, region=aws.region)


def test_inactive_old_key_is_not_critical():
    """Bug: aws-iam-005 flagged Inactive keys as CRITICAL stale credentials."""
    from kosty.providers.aws.services.iam.check_access_keys import check_old_access_keys
    keys = [{"UserName": "bob", "AccessKeyId": "AKIAOLDOLDOLDOLDOLD1", "Status": "Inactive", "CreateDate": OLD}]
    assert _keys(check_old_access_keys, keys) == []


def test_brand_new_unused_key_is_not_dormant():
    """Bug: a key created today and not yet used was 'unused for 90+ days'."""
    from kosty.providers.aws.services.iam.check_access_keys import check_unused_access_keys
    keys = [{"UserName": "bob", "AccessKeyId": "AKIANEWNEWNEWNEWNEW1", "Status": "Active", "CreateDate": NOW}]
    assert _keys(check_unused_access_keys, keys,
                 last_used={"ServiceName": "N/A", "Region": "N/A"}) == []


# --------------------------------------------------------------------------
# API Gateway
# --------------------------------------------------------------------------

def test_options_preflight_is_not_unauthenticated_endpoint():
    """Bug: CORS OPTIONS methods (which must have no auth) were flagged HIGH."""
    from kosty.providers.aws.services.apigateway.check_no_authorization import check_no_authorization
    aws = StubbedAWS()
    apigw = aws.stub("apigateway")
    apigw.add_response("get_rest_apis", {"items": [{"id": "a1", "name": "api"}]})
    apigw.add_response("get_resources", {"items": [{"id": "r1", "path": "/x", "resourceMethods": {
        "OPTIONS": {"httpMethod": "OPTIONS", "authorizationType": "NONE"},
        "GET": {"httpMethod": "GET", "authorizationType": "AWS_IAM"}}}]},
        {"restApiId": "a1", "embed": ["methods"]})
    with aws:
        assert check_no_authorization(session=aws.session, region=aws.region) == []


@pytest.mark.parametrize("routes", [
    [{"RouteKey": "GET /x", "AuthorizationType": "CUSTOM", "AuthorizerId": "lambda-auth"}],
    [{"RouteKey": "GET /x", "AuthorizationType": "AWS_IAM"},
     {"RouteKey": "OPTIONS /x", "AuthorizationType": "NONE"}],  # CORS preflight is public by design
])
def test_http_api_with_lambda_or_iam_auth_is_protected(routes):
    """Bug: any HTTP API without a *JWT* authorizer was flagged, including APIs
    protected by a Lambda authorizer or IAM auth. (Since 3.10 the routes say
    which authorization applies: an authorizer attached to no route protects
    nothing, see test_regress_lot15_security.)"""
    from kosty.providers.aws.services.apigateway.check_http_api_no_jwt import check_http_api_no_jwt
    aws = StubbedAWS()
    v2 = aws.stub("apigatewayv2")
    v2.add_response("get_apis", {"Items": [{"ApiId": "h1", "Name": "http", "ProtocolType": "HTTP",
                                            "RouteSelectionExpression": "$request.method $request.path"}]})
    v2.add_response("get_routes", {"Items": routes}, {"ApiId": "h1"})
    with aws:
        assert check_http_api_no_jwt(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# S3: permission errors are errors, not findings
# --------------------------------------------------------------------------

def test_s3_lifecycle_access_denied_is_an_error_not_a_finding():
    """Bug: AccessDenied on GetBucketLifecycleConfiguration produced a HIGH
    'No lifecycle policy' finding on every bucket."""
    from kosty.core.engine import ScanEngine
    importlib.import_module("kosty.providers.aws.services.s3.check_cost")
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    s3.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"}, {"Bucket": "b1"})
    s3.add_client_error("get_bucket_lifecycle_configuration", "AccessDenied", http_status_code=403,
                        expected_params={"Bucket": "b1"})
    with aws:
        result = ScanEngine(max_workers=1).run_service(aws.session, ["us-east-1"], check_id="aws-s3-003")
    assert result.findings == []
    assert any("AccessDenied" in e for e in result.errors)


def test_s3_wildcard_policy_with_vpce_condition_is_not_public():
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy
    aws = StubbedAWS()
    s3 = aws.stub("s3")
    s3.add_response("list_buckets", {"Buckets": [{"Name": "b1", "CreationDate": NOW}]})
    s3.add_response("get_bucket_policy", {"Policy": json.dumps({"Statement": [{
        "Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b1/*",
        "Condition": {"StringEquals": {"aws:SourceVpce": "vpce-123"}}}]})}, {"Bucket": "b1"})
    aws.no_account_public_access_block()
    with aws:
        assert check_wildcard_policy(session=aws.session, region=aws.region) == []


# --------------------------------------------------------------------------
# RDS
# --------------------------------------------------------------------------

def _db(engine, version="16.3", group="pg"):
    return {"DBInstanceIdentifier": "db1", "Engine": engine, "EngineVersion": version,
            "DBInstanceArn": f"arn:aws:rds:us-east-1:{ACCOUNT_ID}:db:db1",
            "DBParameterGroups": [{"DBParameterGroupName": group, "ParameterApplyStatus": "in-sync"}]}


@pytest.mark.parametrize("engine,param,value,flagged", [
    ("postgres", "rds.force_ssl", "1", False),
    ("postgres", "rds.force_ssl", "0", True),
    ("mysql", "require_secure_transport", "ON", False),
    ("mysql", "require_secure_transport", "OFF", True),
])
def test_rds_ssl_enforcement_reads_parameter_group(engine, param, value, flagged):
    """Bug: aws-rds-016 flagged every database without looking at rds.force_ssl /
    require_secure_transport."""
    from kosty.providers.aws.services.rds.check_no_ssl_enforcement import check_no_ssl_enforcement
    aws = StubbedAWS()
    rds = aws.stub("rds")
    rds.add_response("describe_db_instances", {"DBInstances": [_db(engine)]})
    rds.add_response("describe_db_parameters", {"Parameters": [{"ParameterName": param, "ParameterValue": value}]},
                     {"DBParameterGroupName": "pg"})
    with aws:
        findings = check_no_ssl_enforcement(session=aws.session, region=aws.region)
    assert bool(findings) is flagged


@pytest.mark.parametrize("engine,version,flagged", [
    ("mysql", "5.7.44", True),
    ("mysql", "8.4.3", False),
    ("postgres", "13.12", True),
    ("postgres", "16.4", False),
    ("aurora-mysql", "5.7.mysql_aurora.2.11.2", True),
    ("aurora-mysql", "8.0.mysql_aurora.3.05.2", False),
])
def test_rds_outdated_engine_versions(engine, version, flagged):
    """Bug: prefixes '5.7.0' / '11.0' missed MySQL 5.7.x and PostgreSQL 11.x-13."""
    from kosty.providers.aws.services.rds.check_outdated_engine import check_outdated_engine
    aws = StubbedAWS()
    aws.stub("rds").add_response("describe_db_instances", {"DBInstances": [_db(engine, version)]})
    with aws:
        assert bool(check_outdated_engine(session=aws.session, region=aws.region)) is flagged


# --------------------------------------------------------------------------
# EC2 backups, AWS Backup, CloudWatch, WAF
# --------------------------------------------------------------------------

def test_ec2_recent_ami_via_source_instance_id_counts_as_backup():
    """Bug: aws-ec2-012 looked for a 'SourceInstanceId' tag CreateImage never sets,
    so nearly every instance was 'No AMI backup'."""
    from kosty.providers.aws.services.ec2.check_security import check_no_recent_backup
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("describe_images", {"Images": [{
        "ImageId": "ami-1", "SourceInstanceId": "i-1", "State": "available",
        "CreationDate": NOW.strftime('%Y-%m-%dT%H:%M:%S.000Z')}]}, {"Owners": ["self"]})
    ec2.add_response("describe_instances", {"Reservations": [{"Instances": [{"InstanceId": "i-1"}]}]},
                     {"Filters": [{"Name": "instance-state-name",
                                   "Values": ["pending", "running", "stopping", "stopped"]}]})
    with aws:
        assert check_no_recent_backup(session=aws.session, region=aws.region) == []


def test_backup_same_region_copy_is_not_cross_region():
    from kosty.providers.aws.services.backup.check_cross_region_backup_dev_test import \
        check_cross_region_backup_dev_test
    aws = StubbedAWS()
    backup = aws.stub("backup")
    backup.add_response("list_backup_plans", {"BackupPlansList": [{"BackupPlanName": "dev-daily",
                                                                   "BackupPlanId": "p1"}]})
    backup.add_response("get_backup_plan", {"BackupPlan": {"BackupPlanName": "dev-daily", "Rules": [{
        "RuleName": "r", "TargetBackupVaultName": "v",
        "CopyActions": [{"DestinationBackupVaultArn": f"arn:aws:backup:us-east-1:{ACCOUNT_ID}:backup-vault:copy"}]}]}},
        {"BackupPlanId": "p1"})
    with aws:
        assert check_cross_region_backup_dev_test(session=aws.session, region="us-east-1") == []


def test_cloudwatch_custom_metric_used_by_alarm_is_kept():
    """Bug: ListMetrics only returns metrics with data in the last two weeks, so the
    '30 days without datapoints' test could never fire. The check now reports
    published custom metrics that no alarm uses."""
    from kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics import check_unused_custom_metrics
    aws = StubbedAWS()
    cw = aws.stub("cloudwatch")
    cw.add_response("describe_alarms", {"MetricAlarms": [{"AlarmName": "a", "Namespace": "App",
                                                          "MetricName": "Errors"}]})
    cw.add_response("list_metrics", {"Metrics": [
        {"Namespace": "App", "MetricName": "Errors", "Dimensions": []},
        {"Namespace": "App", "MetricName": "Debug", "Dimensions": [{"Name": "Host", "Value": "h1"}]},
        {"Namespace": "AWS/EC2", "MetricName": "CPUUtilization", "Dimensions": []},
    ]})
    with aws:
        findings = check_unused_custom_metrics(session=aws.session, region=aws.region)
    assert [f.resource_id for f in findings] == ["App/Debug[Host=h1]"]


def test_waf_firewall_manager_groups_and_rule_count_overrides():
    """Bug: managed groups pushed by Firewall Manager were ignored (ACL reported as
    missing them), and Count set per rule via RuleActionOverrides was missed."""
    from kosty.providers.aws.services.waf._acls import managed_group_names
    from kosty.providers.aws.services.waf.check_default_count_action import check_default_count_action
    web_acl = {"Rules": [], "PreProcessFirewallManagerRuleGroups": [{
        "Name": "fms", "Priority": 1, "OverrideAction": {"None": {}},
        "FirewallManagerStatement": {"ManagedRuleGroupStatement": {
            "VendorName": "AWS", "Name": "AWSManagedRulesCommonRuleSet",
            "RuleActionOverrides": [{"Name": "SizeRestrictions_BODY", "ActionToUse": {"Count": {}}}]}},
        "VisibilityConfig": {"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True, "MetricName": "m"}}]}
    assert "AWSManagedRulesCommonRuleSet" in managed_group_names(web_acl)

    aws = StubbedAWS(region="eu-west-1")
    waf = aws.stub("wafv2")
    acl = {"Name": "a", "Id": "id-a", "Description": "d", "LockToken": "t",
           "ARN": f"arn:aws:wafv2:eu-west-1:{ACCOUNT_ID}:regional/webacl/a/id-a"}
    waf.add_response("list_web_acls", {"WebACLs": [acl]}, {"Scope": "REGIONAL"})
    detail = dict(web_acl, Name="a", Id="id-a", ARN=acl["ARN"], DefaultAction={"Allow": {}},
                  VisibilityConfig={"SampledRequestsEnabled": True, "CloudWatchMetricsEnabled": True,
                                    "MetricName": "m"})
    waf.add_response("get_web_acl", {"WebACL": detail, "LockToken": "t"},
                     {"Name": "a", "Scope": "REGIONAL", "Id": "id-a"})
    with aws:
        findings = check_default_count_action(session=aws.session, region="eu-west-1",
                                              primary_region="us-east-1")
    assert len(findings) == 1 and "overridden to Count" in findings[0].issue
