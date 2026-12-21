"""Offline tests for aws-bedrock-003: guardrail presence and enforcement states.

The check reports one of three states per region:
- no guardrail and no enforcement (HIGH),
- guardrails present but none enforced at account or organization level (MEDIUM),
- a guardrail enforced at account or organization level (INFO).

Driven by botocore Stubber on Bedrock, Organizations and STS (fake
credentials, no network). APIs, confirmed in the boto3 docs:
- Bedrock.Client.list_enforced_guardrails_configuration -> guardrailsConfig[]
- Organizations.Client.describe_effective_policy(PolicyType='BEDROCK_POLICY', TargetId=...)
"""

import json
from datetime import datetime, timezone

import boto3
import pytest
from unittest.mock import MagicMock

from kosty.core.models import Severity
from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients, RecordingStubber

REGION = "us-east-1"
ACCOUNT_ID = "123456789012"
NOW = datetime(2026, 1, 1, tzinfo=timezone.utc)
GUARDRAIL_ARN = f"arn:aws:bedrock:{REGION}:{ACCOUNT_ID}:guardrail/gr-1"
ORG_GUARDRAIL_ARN = f"arn:aws:bedrock:{REGION}:999999999999:guardrail/org-gr"
EFFECTIVE_POLICY_PARAMS = {"PolicyType": "BEDROCK_POLICY", "TargetId": ACCOUNT_ID}


@pytest.fixture(autouse=True)
def _clear_account_cache():
    session_utils._cache.clear()
    yield
    session_utils._cache.clear()


def _client(service):
    return boto3.client(service, region_name=REGION,
                        aws_access_key_id="x", aws_secret_access_key="y")


def _guardrail():
    return {"id": "gr-1", "arn": GUARDRAIL_ARN, "status": "READY", "name": "pii",
            "version": "DRAFT", "createdAt": NOW, "updatedAt": NOW}


def _model_requires_one_config(client) -> bool:
    shape = client.meta.service_model.operation_model('ListEnforcedGuardrailsConfiguration').output_shape
    return shape.members['guardrailsConfig'].metadata.get('min', 0) >= 1


def _run(guardrails, enforced_configs, org_response=None, org_error=None):
    """Run the check with the given list_guardrails / enforcement / org responses."""
    from kosty.providers.aws.services.bedrock.check_no_guardrails import check_no_guardrails

    bedrock = _client("bedrock")
    if not enforced_configs and _model_requires_one_config(bedrock):
        # Older botocore models (e.g. 1.41.x) marked guardrailsConfig as required with
        # exactly one entry; the Stubber refused the empty answer this test needs. The
        # declared minimum (1.43.1, lot 148) has min 0: kept for older local installs.
        pytest.skip("this botocore model rejects an empty guardrailsConfig in stubbed answers")
    bedrock_stub = RecordingStubber(bedrock)
    bedrock_stub.add_response("list_guardrails", {"guardrails": guardrails})
    bedrock_stub.add_response("list_enforced_guardrails_configuration",
                              {"guardrailsConfig": enforced_configs})
    org = _client("organizations")
    org_stub = RecordingStubber(org)
    if org_error:
        org_stub.add_client_error("describe_effective_policy", service_error_code=org_error,
                                  http_status_code=400, expected_params=EFFECTIVE_POLICY_PARAMS)
    elif org_response is not None:
        org_stub.add_response("describe_effective_policy", org_response, EFFECTIVE_POLICY_PARAMS)
    sts = _client("sts")
    sts_stub = RecordingStubber(sts)
    sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                                  "Arn": "arn:aws:iam::x:user/x"})
    # Bedrock is used in the region (invocation metrics): the check reports
    cloudwatch = _client("cloudwatch")
    cloudwatch_stub = RecordingStubber(cloudwatch)
    cloudwatch_stub.add_response("list_metrics", {"Metrics": [
        {"Namespace": "AWS/Bedrock", "MetricName": "Invocations", "Dimensions": []}]}, {"Namespace": "AWS/Bedrock"})
    clients = {"bedrock": bedrock, "organizations": org, "sts": sts, "cloudwatch": cloudwatch}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)

    with bedrock_stub, org_stub, sts_stub, cloudwatch_stub:
        findings = check_no_guardrails(session=session, region=REGION)
    bedrock_stub.assert_no_pending_responses()
    org_stub.assert_no_pending_responses()
    return findings


def _org_policy(region):
    content = {"bedrock": {"guardrail_inference": {region: {"config_1": {
        "identifier": f"{ORG_GUARDRAIL_ARN}:1"}}}}}
    return {"EffectivePolicy": {"PolicyContent": json.dumps(content), "TargetId": ACCOUNT_ID,
                                "PolicyType": "BEDROCK_POLICY", "LastUpdatedTimestamp": NOW}}


def test_no_guardrail_no_enforcement_is_high():
    findings = _run([], [], org_error="AWSOrganizationsNotInUseException")

    assert len(findings) == 1
    assert findings[0].check_id == "aws-bedrock-003"
    assert findings[0].severity == Severity.HIGH
    assert findings[0].issue == "No Bedrock Guardrails configured"
    assert findings[0].details["guardrail_state"] == "none"


def test_guardrails_present_but_not_enforced_is_medium():
    findings = _run([_guardrail()], [], org_error="EffectivePolicyNotFoundException")

    assert len(findings) == 1
    assert findings[0].severity == Severity.MEDIUM
    assert "none is enforced" in findings[0].issue
    assert findings[0].details["guardrail_state"] == "not_enforced"


def test_account_level_enforcement_is_info():
    config = {"configId": "cfg-1", "guardrailArn": GUARDRAIL_ARN, "guardrailId": "gr-1",
              "guardrailVersion": "1", "owner": "ACCOUNT"}
    findings = _run([_guardrail()], [config], org_error="EffectivePolicyNotFoundException")

    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert "account level" in findings[0].issue
    assert findings[0].details["guardrail_state"] == "enforced"
    assert findings[0].details["enforced_by"] == ["account"]


def test_organization_level_enforcement_is_info():
    findings = _run([], [], org_response=_org_policy(REGION))

    assert len(findings) == 1
    assert findings[0].severity == Severity.INFO
    assert "organization level" in findings[0].issue
    assert findings[0].details["enforced_by"] == ["organization"]


def test_organization_policy_for_another_region_does_not_count():
    findings = _run([_guardrail()], [], org_response=_org_policy("eu-west-1"))

    assert findings[0].severity == Severity.MEDIUM


def test_organization_lookup_denied_keeps_account_result():
    """Without organizations:DescribeEffectivePolicy the account-level state is still reported."""
    findings = _run([_guardrail()], [], org_error="AccessDeniedException")

    assert findings[0].severity == Severity.MEDIUM
    assert findings[0].details["organization_enforcement"] == "not verified (AccessDeniedException)"
