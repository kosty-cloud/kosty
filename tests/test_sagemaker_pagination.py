"""Offline tests: SageMaker endpoint checks process every list_endpoints page.

Driven by botocore Stubber on real SageMaker/CloudWatch clients (fake
credentials, no network). Page 1 carries a NextToken, so a single
list_endpoints call would miss the endpoint on page 2.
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


@pytest.fixture(autouse=True)
def _clear_account_cache():
    session_utils._cache.clear()
    yield
    session_utils._cache.clear()


def _client(service):
    return boto3.client(service, region_name=REGION,
                        aws_access_key_id="x", aws_secret_access_key="y")


def _endpoint(name):
    return {"EndpointName": name,
            "EndpointArn": f"arn:aws:sagemaker:{REGION}:{ACCOUNT_ID}:endpoint/{name}",
            "CreationTime": NOW, "LastModifiedTime": NOW, "EndpointStatus": "InService"}


def _page(name, next_token=None):
    page = {"Endpoints": [_endpoint(name)]}
    if next_token:
        page["NextToken"] = next_token
    return page


def _describe(name):
    return {"EndpointName": name, "EndpointArn": _endpoint(name)["EndpointArn"],
            "EndpointConfigName": f"{name}-config", "EndpointStatus": "InService",
            "CreationTime": NOW, "LastModifiedTime": NOW,
            "ProductionVariants": [{"VariantName": "AllTraffic"}]}


def _config(name):
    """The endpoint's configuration: one CPU variant (not a GPU, not serverless)."""
    return {"EndpointConfigName": f"{name}-config",
            "EndpointConfigArn": f"arn:aws:sagemaker:{REGION}:{ACCOUNT_ID}:endpoint-config/{name}-config",
            "ProductionVariants": [{"VariantName": "AllTraffic", "ModelName": "m",
                                    "InstanceType": "ml.m5.large", "InitialInstanceCount": 1}],
            "CreationTime": NOW}


def _session(clients):
    sts = _client("sts")
    sts_stub = RecordingStubber(sts)
    sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                                  "Arn": "arn:aws:iam::x:user/x"})
    clients = dict(clients, sts=sts)
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    return session, sts_stub


def test_no_inference_components_reads_all_pages():
    """aws-sagemaker-008 describes the endpoints on both pages."""
    from kosty.providers.aws.services.sagemaker.check_no_inference_components import (
        check_no_inference_components,
    )

    sm = _client("sagemaker")
    stub = RecordingStubber(sm)
    stub.add_response("list_endpoints", _page("ep-one", "page-2"), {"StatusEquals": "InService"})
    stub.add_response("describe_endpoint", _describe("ep-one"), {"EndpointName": "ep-one"})
    stub.add_response("describe_endpoint_config", _config("ep-one"), {"EndpointConfigName": "ep-one-config"})
    stub.add_response("list_endpoints", _page("ep-two"),
                      {"StatusEquals": "InService", "NextToken": "page-2"})
    stub.add_response("describe_endpoint", _describe("ep-two"), {"EndpointName": "ep-two"})
    stub.add_response("describe_endpoint_config", _config("ep-two"), {"EndpointConfigName": "ep-two-config"})
    session, sts_stub = _session({"sagemaker": sm})

    with stub, sts_stub:
        check_no_inference_components(session=session, region=REGION)

    stub.assert_no_pending_responses()


def test_idle_endpoints_reads_all_pages():
    """aws-sagemaker-001 flags the idle endpoints on both pages."""
    from kosty.providers.aws.services.sagemaker.check_idle_endpoints import check_idle_endpoints

    sm = _client("sagemaker")
    cw = _client("cloudwatch")
    sm_stub = RecordingStubber(sm)
    cw_stub = RecordingStubber(cw)
    metric_params = {"Namespace": "AWS/SageMaker", "MetricName": "Invocations",
                     "Dimensions": ANY, "StartTime": ANY, "EndTime": ANY,
                     "Period": 86400, "Statistics": ["Sum"]}
    sm_stub.add_response("list_endpoints", _page("ep-one", "page-2"), {"StatusEquals": "InService"})
    sm_stub.add_response("describe_endpoint", _describe("ep-one"), {"EndpointName": "ep-one"})
    sm_stub.add_response("list_endpoints", _page("ep-two"),
                         {"StatusEquals": "InService", "NextToken": "page-2"})
    sm_stub.add_response("describe_endpoint", _describe("ep-two"), {"EndpointName": "ep-two"})
    # both endpoints' invocations in one batched GetMetricData
    stub_metric_data(cw_stub, [("AWS/SageMaker", "Invocations", [{"Name": "EndpointName", "Value": name},
                                                                 {"Name": "VariantName", "Value": "AllTraffic"}])
                               for name in ("ep-one", "ep-two")], [[], []], 86400, "Sum")
    # idle: their configurations name the billed instances
    for name in ("ep-one", "ep-two"):
        sm_stub.add_response("describe_endpoint_config", _config(name), {"EndpointConfigName": f"{name}-config"})
    session, sts_stub = _session({"sagemaker": sm, "cloudwatch": cw})

    with sm_stub, cw_stub, sts_stub:
        findings = check_idle_endpoints(session=session, region=REGION)

    assert sorted(f.resource_id for f in findings) == ["ep-one", "ep-two"]
    sm_stub.assert_no_pending_responses()
