"""Offline tests: errors a check contains are recorded in ScanResult.errors.

handle_check_error re-raises permission errors and lets the check continue on
any other error. Those contained errors must still show up in
ScanResult.errors (with check ID and region) so a partial result is not
mistaken for a clean one. "Absent configuration" errors (NoSuch*, *NotFound*)
are a normal answer and are not recorded. No AWS call is made.
"""

import boto3
from botocore.exceptions import ClientError
from unittest.mock import MagicMock

from kosty.core.engine import ScanEngine
from kosty.core.models import CheckMetadata, Finding, FindingType, Severity
from kosty.providers.aws import session_utils
from kosty.providers.aws.error_utils import handle_check_error
from tests.aws_stubs import strict_clients, RecordingStubber

REGION = "us-east-1"


def _client_error(code, operation="DescribeThings"):
    return ClientError({"Error": {"Code": code, "Message": f"{code} message"}}, operation)


def _register(registry, check_id, func):
    registry._checks[check_id] = {
        'metadata': CheckMetadata(check_id=check_id, service="EC2", provider="aws",
                                  finding_type=FindingType.COST),
        'func': func,
    }


def _finding(check_id):
    return Finding(check_id=check_id, service="EC2", resource_id="i-1", region=REGION,
                   account_id="123456789012", issue="x", severity=Severity.LOW,
                   finding_type=FindingType.COST)


def test_contained_client_error_is_recorded(clean_registry):
    """A non-permission ClientError swallowed by a check lands in ScanResult.errors."""
    def check(session, region, **kwargs):
        findings = [_finding("aws-ec2-950")]
        try:
            raise _client_error("ThrottlingException")
        except Exception as exc:
            handle_check_error(exc)
        return findings

    _register(clean_registry, "aws-ec2-950", check)

    result = ScanEngine(max_workers=1).run_service(MagicMock(), [REGION, "eu-west-1"],
                                                   check_id="aws-ec2-950")

    assert len(result.findings) == 2
    assert len(result.errors) == 2
    assert any("aws-ec2-950 [us-east-1]" in e and "ThrottlingException" in e for e in result.errors)
    assert any("aws-ec2-950 [eu-west-1]" in e for e in result.errors)


def test_absent_configuration_errors_are_not_recorded(clean_registry):
    """NoSuch*/NotFound errors mean 'nothing configured' and are not check failures."""
    def check(session, region, **kwargs):
        for code in ("NoSuchBucketPolicy", "ResourceNotFoundException",
                     "ServerSideEncryptionConfigurationNotFoundError", "WAFNonexistentItemException"):
            try:
                raise _client_error(code)
            except Exception as exc:
                handle_check_error(exc)
        return []

    _register(clean_registry, "aws-ec2-951", check)

    result = ScanEngine(max_workers=1).run_service(MagicMock(), [REGION], check_id="aws-ec2-951")

    assert result.errors == []


def test_repeated_error_is_recorded_once_per_check_and_region(clean_registry):
    """The same contained error in a per-item loop is recorded once, not per item."""
    def check(session, region, **kwargs):
        for _ in range(5):
            try:
                raise _client_error("InternalError")
            except Exception as exc:
                handle_check_error(exc)
        return []

    _register(clean_registry, "aws-ec2-952", check)

    result = ScanEngine(max_workers=1).run_service(MagicMock(), [REGION], check_id="aws-ec2-952")

    assert len(result.errors) == 1
    assert "aws-ec2-952 [us-east-1]" in result.errors[0]


def test_permission_error_is_recorded_once(clean_registry, monkeypatch):
    """A permission error is still re-raised and recorded once, as before."""
    from kosty.providers.aws.services.bedrock import check_no_guardrails  # noqa: F401
    # Bedrock counts as used in the region (lot 15: account-level Bedrock checks only run there).
    monkeypatch.setattr(check_no_guardrails, 'bedrock_used', lambda session, region: True)

    session_utils._cache.clear()
    bedrock = boto3.client("bedrock", region_name=REGION,
                           aws_access_key_id="x", aws_secret_access_key="y")
    stub = RecordingStubber(bedrock)
    stub.add_client_error("list_guardrails", service_error_code="AccessDeniedException",
                          http_status_code=403)
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}
    clients = {"bedrock": bedrock, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)

    with stub:
        result = ScanEngine(max_workers=1).run_service(session, [REGION], check_id="aws-bedrock-003")

    assert len(result.errors) == 1
    assert "AccessDeniedException" in result.errors[0]


def test_real_check_contained_error_is_recorded(clean_registry, monkeypatch):
    """A Bedrock throttling error, swallowed by aws-bedrock-003, is reported."""
    from kosty.providers.aws.services.bedrock import check_no_guardrails  # noqa: F401
    # Bedrock counts as used in the region (lot 15: account-level Bedrock checks only run there).
    monkeypatch.setattr(check_no_guardrails, 'bedrock_used', lambda session, region: True)

    session_utils._cache.clear()
    bedrock = boto3.client("bedrock", region_name=REGION,
                           aws_access_key_id="x", aws_secret_access_key="y")
    stub = RecordingStubber(bedrock)
    stub.add_client_error("list_guardrails", service_error_code="ThrottlingException",
                          http_status_code=429)
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": "123456789012"}
    clients = {"bedrock": bedrock, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)

    with stub:
        result = ScanEngine(max_workers=1).run_service(session, [REGION], check_id="aws-bedrock-003")

    assert result.findings == []
    assert len(result.errors) == 1
    assert "aws-bedrock-003 [us-east-1]" in result.errors[0]
    assert "ThrottlingException" in result.errors[0]


def test_handle_check_error_outside_engine_is_silent():
    """Called outside a scan (no collector), a contained error is simply swallowed."""
    handle_check_error(_client_error("ThrottlingException"))
