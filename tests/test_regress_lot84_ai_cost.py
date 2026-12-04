"""Regression tests for lot 84 (3.13.1, 21st audit): AI and cost findings."""

import json
from datetime import datetime, timezone
from unittest.mock import MagicMock, patch

import pytest

from tests.aws_stubs import ACCOUNT_ID, StubbedAWS, stub_metric_data, strict_clients

OLD = datetime(2025, 1, 1, tzinfo=timezone.utc)


# --------------------------------------------------------------------------
# 1. bedrock-003: a guardrail enforced for some models only
# --------------------------------------------------------------------------

@pytest.mark.parametrize("enforcement,covers", [
    (None, True), ({}, True), ({"includedModels": ["ALL"], "excludedModels": []}, True),
    ({"includedModels": ["amazon.nova-micro-v1:0"], "excludedModels": []}, False),
    ({"includedModels": ["ALL"], "excludedModels": ["anthropic.claude-opus-4-1-v1:0"]}, False),
    ({"included_models": {"@@assign": ["ALL"]}}, True),
    ({"included_models": {"@@assign": ["meta.llama3"]}}, False),
])
def test_guardrail_model_enforcement(enforcement, covers):
    """Bug: a guardrail enforced on one model was "enforced at account level" (INFO)."""
    from kosty.providers.aws.services.bedrock.check_no_guardrails import _assigned, _covers_all
    assert _covers_all(_assigned(enforcement)) is covers


def test_partial_guardrail_is_medium():
    from kosty.providers.aws.services.bedrock import check_no_guardrails as mod
    from kosty.providers.aws.error_utils import collect_contained_errors
    config = {"guardrailId": "g1", "guardrailVersion": "1",
              "modelEnforcement": {"includedModels": ["amazon.nova-micro-v1:0"], "excludedModels": []}}
    with patch.object(mod, "bedrock_used", return_value=True), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID), \
            patch.object(mod, "iter_items", return_value=iter([{"id": "g1"}])), \
            patch.object(mod, "_account_enforced_configs", return_value=[config]), \
            patch.object(mod, "_organization_enforced_identifiers", return_value=([], None, [])):
        with collect_contained_errors("aws-bedrock-003", "us-east-1"):
            [finding] = mod.check_no_guardrails(session=MagicMock(), region="us-east-1")
    assert finding.severity.value == "medium" and "some models" in finding.issue


# --------------------------------------------------------------------------
# 2. bedrock-005: no Bedrock endpoint in the region = not used
# --------------------------------------------------------------------------

def test_region_without_bedrock_is_not_used():
    from botocore.exceptions import EndpointConnectionError
    from kosty.providers.aws.services.bedrock._usage import bedrock_used
    session = MagicMock()
    session.get_credentials.return_value = None   # no cache
    session.get_available_regions.return_value = ["us-east-1"]   # botocore: no Bedrock in ap-east-1
    session.get_available_partitions.return_value = ["aws"]
    cw, bedrock = MagicMock(), MagicMock()
    cw.list_metrics.return_value = {"Metrics": []}
    bedrock.list_custom_models.side_effect = EndpointConnectionError(endpoint_url="https://bedrock.ap-east-1")
    session.client.side_effect = strict_clients({"cloudwatch": cw, "bedrock": bedrock})
    assert bedrock_used(session, "ap-east-1") is False


# --------------------------------------------------------------------------
# 3. bedrock-002: a budget that excludes Bedrock does not track it
# --------------------------------------------------------------------------

@pytest.mark.parametrize("expression,tracked", [
    ({"Dimensions": {"Key": "SERVICE", "Values": ["Amazon Bedrock"]}}, True),
    ({"Not": {"Dimensions": {"Key": "SERVICE", "Values": ["Amazon Bedrock"]}}}, False),
])
def test_budget_excluding_bedrock(expression, tracked):
    from kosty.providers.aws.services.bedrock.check_no_budget_limits import _without_not
    assert ("bedrock" in json.dumps(_without_not(expression)).lower()) is tracked


# --------------------------------------------------------------------------
# 4. bedrock-007: models that support prompt caching
# --------------------------------------------------------------------------

@pytest.mark.parametrize("model_id,modalities,expected", [
    ("anthropic.claude-sonnet-4-5-20250929-v1:0", ["TEXT"], False),   # lot 88: not in the AWS table
    ("anthropic.claude-sonnet-4-6", ["TEXT"], True),
    ("amazon.nova-lite-v1:0", ["TEXT"], True),
    ("openai.gpt-oss-120b-1:0", ["TEXT"], False),
    ("openai.gpt-5.6-sol", ["TEXT"], True),
    ("amazon.titan-embed-text-v2:0", ["EMBEDDING"], False),
    ("amazon.nova-canvas-v1:0", ["IMAGE"], False),
    ("amazon.titan-text-express-v1", ["TEXT"], False),
    ("anthropic.claude-v2:1", ["TEXT"], False),
])
def test_prompt_caching_models(model_id, modalities, expected):
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import supports_prompt_caching
    assert supports_prompt_caching({"modelId": model_id, "outputModalities": modalities}) is expected


def test_prompt_caching_advisory_needs_bedrock_in_use():
    from kosty.providers.aws.services.bedrock import _usage
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import check_no_prompt_caching
    with patch.object(_usage, "bedrock_used", return_value=False):
        assert check_no_prompt_caching(session=MagicMock(), region="us-east-1", primary_region="us-east-1") == []


# --------------------------------------------------------------------------
# 5. One finding per global resource across regions (bedrock-010)
# --------------------------------------------------------------------------

def test_global_resource_findings_are_not_repeated_per_region():
    from kosty.core.engine import _without_global_duplicates
    from kosty.core.models import Finding, FindingType, Severity

    def finding(region, arn):
        return Finding(check_id="aws-bedrock-010", service="Bedrock", resource_id="train", region=region,
                       account_id=ACCOUNT_ID, issue="shared", severity=Severity.HIGH,
                       finding_type=FindingType.SECURITY, risk="r", arn=arn)
    bucket = "arn:aws:s3:::train"
    regional = "arn:aws:sagemaker:us-east-1:123456789012:endpoint/e"
    kept = _without_global_duplicates([finding("us-east-1", bucket), finding("us-west-2", bucket),
                                       finding("us-east-1", regional), finding("us-east-1", regional), finding("x", "")])
    assert [f.arn for f in kept] == [bucket, regional, regional, ""]


def test_bedrock_010_sets_the_bucket_arn():
    import inspect
    from kosty.providers.aws.services.bedrock import check_cross_account_model_access as mod
    assert 'arn=f"arn:{partition_of(region)}:s3:::{bucket}"' in inspect.getsource(mod)


# --------------------------------------------------------------------------
# 6. sagemaker-001: HIGH, shadow variants; sagemaker-003: warm pools
# --------------------------------------------------------------------------

def _endpoint(name):
    return {"EndpointName": name, "EndpointArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint/{name}",
            "CreationTime": OLD, "LastModifiedTime": OLD, "EndpointStatus": "InService"}


def test_idle_endpoint_with_a_running_shadow_variant():
    """Bug: production at 0 instances, shadow running 1: skipped as "scaled to zero"."""
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints
    aws = StubbedAWS()
    sm = aws.stub("sagemaker")
    sm.add_response("list_endpoints", {"Endpoints": [_endpoint("e")]}, {"StatusEquals": "InService"})
    sm.add_response("describe_endpoint", {**_endpoint("e"), "EndpointConfigName": "c",
                                          "ProductionVariants": [{"VariantName": "main", "CurrentInstanceCount": 0}],
                                          "ShadowProductionVariants": [{"VariantName": "shadow",
                                                                        "CurrentInstanceCount": 1}]})
    dims = [[{"Name": "EndpointName", "Value": "e"}, {"Name": "VariantName", "Value": v}] for v in ("main", "shadow")]
    stub_metric_data(aws.stub("cloudwatch"), [("AWS/SageMaker", "Invocations", d) for d in dims], [[0.0], [0.0]],
                     86400, "Sum")
    sm.add_response("describe_endpoint_config", {
        "EndpointConfigName": "c", "EndpointConfigArn": f"arn:aws:sagemaker:us-east-1:{ACCOUNT_ID}:endpoint-config/c",
        "CreationTime": OLD,
        "ProductionVariants": [{"VariantName": "main", "ModelName": "m", "InstanceType": "ml.m5.large"}],
        "ShadowProductionVariants": [{"VariantName": "shadow", "ModelName": "m", "InstanceType": "ml.g5.xlarge",
                                      "InitialInstanceCount": 1}]})
    with aws, collect_contained_errors("aws-sagemaker-001", "us-east-1") as errors:
        [finding] = check_idle_endpoints(aws.session, "us-east-1")
    assert errors.messages == []
    assert finding.severity.value == "high" and "ml.g5.xlarge" in finding.issue and "ml.m5.large" not in finding.issue


def test_warm_pool_training_is_not_told_to_use_spot():
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.sagemaker import check_no_spot_training as mod
    sm = MagicMock()
    sm.describe_training_job.return_value = {"TrainingTimeInSeconds": 7200, "EnableManagedSpotTraining": False,
                                             "ResourceConfig": {"KeepAlivePeriodInSeconds": 1800}}
    session = MagicMock()
    session.client.return_value = sm
    with patch.object(mod, "iter_items", return_value=iter([{"TrainingJobName": "j"}])), \
            patch.object(mod, "get_account_id", return_value=ACCOUNT_ID):
        with collect_contained_errors("aws-sagemaker-003", "us-east-1"):
            assert mod.check_no_spot_training(session=session, region="us-east-1") == []


# --------------------------------------------------------------------------
# 7. cloudwatch-003: metrics read by Metrics Insights alarms
# --------------------------------------------------------------------------

@pytest.mark.parametrize("expression,pairs", [
    ("SELECT MAX(Latency) FROM SCHEMA(MyApp, Service)", {("MyApp", "Latency")}),
    ('SELECT AVG("Queue Depth") FROM "Jobs" WHERE Env = \'prod\'', {("Jobs", "Queue Depth")}),
    ("SELECT SUM(Errors) FROM Api GROUP BY Route", {("Api", "Errors")}),
    ("m1 / m2", set()),
])
def test_insights_metrics(expression, pairs):
    from kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics import _insights_metrics
    assert _insights_metrics(expression) == pairs


def test_apigateway_text_mentions_the_cache():
    import inspect
    from kosty.providers.aws.services.apigateway import check_unused_apis
    assert "cache" in inspect.getsource(check_unused_apis)
