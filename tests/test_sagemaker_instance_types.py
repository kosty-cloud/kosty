"""Offline tests for SageMaker endpoint instance types and the idle-endpoint text.

describe_endpoint returns no instance type in ProductionVariants; the type is
in describe_endpoint_config. Driven by botocore Stubber (fake credentials, no
network).
"""

from datetime import datetime, timezone

import boto3
import pytest
from botocore.stub import ANY
from unittest.mock import MagicMock

from kosty.providers.aws import session_utils
from tests.aws_stubs import stub_metric_data, strict_clients, RecordingStubber

REGION = "us-east-1"
ACCOUNT_ID = "123456789012"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
ARN = f"arn:aws:sagemaker:{REGION}:{ACCOUNT_ID}:endpoint/ep-one"


@pytest.fixture(autouse=True)
def _clear_account_cache():
    session_utils._cache.clear()
    yield
    session_utils._cache.clear()


def _client(service):
    return boto3.client(service, region_name=REGION,
                        aws_access_key_id="x", aws_secret_access_key="y")


def _sagemaker(instance_type):
    """SageMaker client stubbed for one InService endpoint of instance_type."""
    sm = _client("sagemaker")
    stub = RecordingStubber(sm)
    stub.add_response("list_endpoints", {"Endpoints": [{
        "EndpointName": "ep-one", "EndpointArn": ARN, "CreationTime": NOW,
        "LastModifiedTime": NOW, "EndpointStatus": "InService"}]},
        {"StatusEquals": "InService"})
    stub.add_response("describe_endpoint", {
        "EndpointName": "ep-one", "EndpointArn": ARN, "EndpointConfigName": "ep-one-config",
        "EndpointStatus": "InService", "CreationTime": NOW, "LastModifiedTime": NOW,
        "ProductionVariants": [{"VariantName": "AllTraffic", "CurrentInstanceCount": 1}]},
        {"EndpointName": "ep-one"})
    stub.add_response("describe_endpoint_config", {
        "EndpointConfigName": "ep-one-config",
        "EndpointConfigArn": f"arn:aws:sagemaker:{REGION}:{ACCOUNT_ID}:endpoint-config/ep-one-config",
        "CreationTime": NOW,
        "ProductionVariants": [{"VariantName": "AllTraffic", "ModelName": "m",
                                "InitialInstanceCount": 1, "InstanceType": instance_type}]},
        {"EndpointConfigName": "ep-one-config"})
    return sm, stub


def _session(clients):
    sts = _client("sts")
    sts_stub = RecordingStubber(sts)
    sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                                  "Arn": "arn:aws:iam::x:user/x"})
    clients = dict(clients, sts=sts)
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    return session, sts_stub


def _idle_findings(instance_type):
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints

    sm, sm_stub = _sagemaker(instance_type)
    cw = _client("cloudwatch")
    cw_stub = RecordingStubber(cw)
    stub_metric_data(cw_stub, [("AWS/SageMaker", "Invocations", [{"Name": "EndpointName", "Value": "ep-one"},
                                                                 {"Name": "VariantName", "Value": "AllTraffic"}])],
                     [[]], 86400, "Sum")
    session, sts_stub = _session({"sagemaker": sm, "cloudwatch": cw})
    with sm_stub, cw_stub, sts_stub:
        return check_idle_endpoints(session=session, region=REGION)


def test_idle_cpu_endpoint_has_no_gpu_or_price_text():
    """A CPU instance type does not produce 'GPU' or a dollar range in the risk text."""
    findings = _idle_findings("ml.m5.large")

    assert len(findings) == 1
    assert "ml.m5.large" in findings[0].issue
    assert "GPU" not in findings[0].risk
    assert "$" not in findings[0].risk


def test_idle_gpu_endpoint_mentions_gpu():
    """A GPU instance type keeps 'GPU' in the risk text, still without an invented price."""
    findings = _idle_findings("ml.g5.xlarge")

    assert len(findings) == 1
    assert "ml.g5.xlarge" in findings[0].issue
    assert "GPU" in findings[0].risk
    assert "$" not in findings[0].risk


def test_gpu_endpoint_without_inference_components_is_flagged():
    """aws-sagemaker-008 sees the GPU type from the endpoint config and flags it."""
    from kosty.providers.aws.services.sagemaker.check_no_inference_components import (
        check_no_inference_components,
    )

    sm, stub = _sagemaker("ml.g5.xlarge")
    stub.add_response("list_inference_components", {"InferenceComponents": []},
                      {"EndpointNameEquals": "ep-one"})
    # a single-model model (no MultiModel container mode): flagged (lot 143)
    stub.add_response("describe_model", {"ModelName": "m", "ModelArn": f"arn:aws:sagemaker:{REGION}:{ACCOUNT_ID}:model/m",
                                         "CreationTime": NOW, "PrimaryContainer": {"Image": "img"}},
                      {"ModelName": "m"})
    session, sts_stub = _session({"sagemaker": sm})

    with stub, sts_stub:
        findings = check_no_inference_components(session=session, region=REGION)

    assert [f.resource_id for f in findings] == ["ep-one"]
    assert "ml.g5.xlarge" in findings[0].issue


@pytest.mark.parametrize("instance_type,expected", [
    ("ml.g4dn.xlarge", True), ("ml.g5.xlarge", True), ("ml.g6e.2xlarge", True),
    ("ml.p4d.24xlarge", True), ("ml.p6-b200.48xlarge", True),
    ("ml.m5.large", False), ("ml.c6i.xlarge", False), ("ml.inf2.xlarge", False),
    ("ml.trn1.2xlarge", False), ("", False), (None, False),
])
def test_is_gpu_instance(instance_type, expected):
    from kosty.providers.aws.services.sagemaker._endpoints import is_gpu_instance
    assert is_gpu_instance(instance_type) is expected
