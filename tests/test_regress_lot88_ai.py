"""Regression tests for lot 88 (3.13.1, 22nd audit): AI checks."""

import importlib
from unittest.mock import MagicMock, patch

import pytest
from botocore.exceptions import EndpointConnectionError
from tests.aws_stubs import strict_clients


# --------------------------------------------------------------------------
# 1. bedrock-007: Bedrock used in any scanned region; models per the AWS table
# --------------------------------------------------------------------------

def test_prompt_caching_advisory_when_bedrock_is_used_in_another_region():
    """Bug (lot 84): gated on the primary region only: Bedrock used in
    eu-west-1 alone gave nothing."""
    from kosty.providers.aws.services.bedrock import _usage
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import check_no_prompt_caching
    bedrock = MagicMock()
    bedrock.list_foundation_models.return_value = {"modelSummaries": [{"modelId": "anthropic.claude-sonnet-4-6"}]}
    session = MagicMock()
    session.client.return_value = bedrock
    with patch.object(_usage, "bedrock_used", side_effect=lambda s, r: r == "eu-west-1"), \
            patch.object(importlib.import_module("kosty.providers.aws.services.bedrock.check_no_prompt_caching"),
                         "get_account_id", return_value="123456789012"):
        findings = check_no_prompt_caching(session=session, region="us-east-1", primary_region="us-east-1",
                                           scan_regions=("us-east-1", "eu-west-1"))
    assert len(findings) == 1
    session.client.assert_called_with("bedrock", region_name="eu-west-1")


@pytest.mark.parametrize("model_id,expected", [
    ("anthropic.claude-opus-4-5-20251101-v1:0", True), ("anthropic.claude-opus-4-1-20250805-v1:0", False),
    ("anthropic.claude-haiku-4-5-20251001-v1:0", True), ("anthropic.claude-sonnet-4-6", True),
    ("anthropic.claude-sonnet-5", True), ("anthropic.claude-fable-5-2", True), ("anthropic.claude-opus-5", True),
    ("anthropic.claude-3-haiku-20240307-v1:0", False), ("anthropic.claude-3-5-sonnet-20240620-v1:0", False),
    ("amazon.nova-premier-v1:0", False), ("amazon.nova-2-sonic-v1:0", False), ("amazon.nova-2-lite-v1:0", True),
    ("amazon.ergo-1.0", True), ("openai.gpt-6-sol", True), ("openai.gpt-5.5-terra", False),
])
def test_prompt_caching_models_follow_the_aws_table(model_id, expected):
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import supports_prompt_caching
    assert supports_prompt_caching({"modelId": model_id}) is expected


def test_context_variants_are_one_model():
    from kosty.providers.aws.services.bedrock import _usage
    from kosty.providers.aws.services.bedrock.check_no_prompt_caching import check_no_prompt_caching
    bedrock = MagicMock()
    bedrock.list_foundation_models.return_value = {"modelSummaries": [
        {"modelId": "amazon.nova-pro-v1:0"}, {"modelId": "amazon.nova-pro-v1:0:300k"}]}
    session = MagicMock()
    session.client.return_value = bedrock
    with patch.object(_usage, "bedrock_used", return_value=True), \
            patch.object(importlib.import_module("kosty.providers.aws.services.bedrock.check_no_prompt_caching"),
                         "get_account_id", return_value="123456789012"):
        [finding] = check_no_prompt_caching(session=session, region="us-east-1", primary_region="us-east-1")
    assert finding.issue.startswith("1 cache-compatible")


# --------------------------------------------------------------------------
# 2. bedrock-003: excluding embedding models leaves every text model guarded
# --------------------------------------------------------------------------

def test_aws_example_policy_excluding_embeddings_covers_all():
    from kosty.providers.aws.services.bedrock.check_no_guardrails import _covers_all
    assert _covers_all({"included_models": ["ALL"],
                        "excluded_models": ["amazon.titan-embed-text-v2:0", "cohere.embed-english-v3"]})
    assert not _covers_all({"included_models": ["ALL"], "excluded_models": ["anthropic.claude-opus-5"]})


# --------------------------------------------------------------------------
# 3. No Bedrock endpoint vs an endpoint that did not answer
# --------------------------------------------------------------------------

def _probe(region, available):
    from kosty.providers.aws.error_utils import collect_contained_errors
    from kosty.providers.aws.services.bedrock._usage import bedrock_used
    session = MagicMock()
    session.get_credentials.return_value = None
    session.get_available_regions.return_value = available
    session.get_available_partitions.return_value = ["aws"]
    cw, bedrock = MagicMock(), MagicMock()
    cw.list_metrics.return_value = {"Metrics": []}
    bedrock.list_custom_models.side_effect = EndpointConnectionError(endpoint_url="https://bedrock")
    session.client.side_effect = strict_clients({"cloudwatch": cw, "bedrock": bedrock})
    with collect_contained_errors("t", region) as errors:
        return bedrock_used(session, region), errors.messages


def test_endpoint_failure_where_bedrock_exists_is_an_error():
    """Bug (lot 84): any EndpointConnectionError meant "not used", silently."""
    used, messages = _probe("us-east-1", ["us-east-1", "eu-west-1"])
    assert used is True and any("EndpointConnectionError" in m for m in messages)


def test_no_endpoint_in_the_region_is_not_used():
    assert _probe("ap-east-1", ["us-east-1"]) == (False, [])


@pytest.mark.parametrize("module,function", [
    ("check_custom_model_no_kms", "check_custom_model_no_kms"),
    ("check_cross_account_model_access", "check_cross_account_model_access"),
])
def test_custom_model_checks_skip_regions_without_bedrock(module, function):
    """Bug: bedrock-006 / 010 recorded EndpointConnectionError in ap-east-1."""
    from kosty.providers.aws.services.bedrock import _usage
    check = getattr(importlib.import_module(f"kosty.providers.aws.services.bedrock.{module}"), function)
    session = MagicMock()
    with patch.object(_usage, "bedrock_used", return_value=False):
        assert check(session=session, region="ap-east-1") == []
    session.client.assert_not_called()


# --------------------------------------------------------------------------
# 4. cloudwatch-003: quoted metric names with parentheses
# --------------------------------------------------------------------------

def test_quoted_metric_name_with_parentheses():
    from kosty.providers.aws.services.cloudwatch.check_unused_custom_metrics import _insights_metrics
    assert _insights_metrics('SELECT AVG("Latency (ms)") FROM MyApp') == {("MyApp", "Latency (ms)")}
    assert _insights_metrics('SELECT MAX(Latency) FROM SCHEMA("My.App", Service)') == {("My.App", "Latency")}


# --------------------------------------------------------------------------
# 5. sagemaker-008: shadow variants' instance types
# --------------------------------------------------------------------------

def test_endpoint_instance_types_include_shadow_variants():
    from kosty.providers.aws.services.sagemaker._endpoints import endpoint_instance_types
    sm = MagicMock()
    sm.describe_endpoint_config.return_value = {
        "ProductionVariants": [{"VariantName": "main", "InstanceType": "ml.m5.large"}],
        "ShadowProductionVariants": [{"VariantName": "shadow", "InstanceType": "ml.g5.xlarge"}]}
    assert endpoint_instance_types(sm, {"EndpointConfigName": "c"}) == ["ml.m5.large", "ml.g5.xlarge"]
