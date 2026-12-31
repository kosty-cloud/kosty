"""Lot 217 (3.15, theme 1 — account posture): Security Hub enablement.

New service `securityhub` with aws-securityhub-001: Security Hub must be enabled
in each region. `describe_hub` answers for an enabled hub; a not-subscribed
account raises InvalidAccessException (and some SDKs ResourceNotFoundException) —
that is the "not enabled" signal, turned into one HIGH finding per region, not an
error. A genuine permission error (AccessDenied) must still surface (re-raised by
handle_check_error), never a silent clean result. Maps FSBP SecurityHub.1.

Offline: botocore Stubber via StubbedAWS; no network.
"""

import pytest

from kosty.core.models import Severity, FindingType
from tests.aws_stubs import StubbedAWS


def _run_enabled():
    from kosty.providers.aws.services.securityhub.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    sh = aws.stub("securityhub")
    sh.add_response("describe_hub",
                    {"HubArn": "arn:aws:securityhub:us-east-1:123456789012:hub/default",
                     "AutoEnableControls": True},
                    {})
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def _run_error(code):
    from kosty.providers.aws.services.securityhub.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    sh = aws.stub("securityhub")
    sh.add_client_error("describe_hub", service_error_code=code,
                        service_message=f"{code} raised by describe_hub")
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def test_enabled_is_clean():
    assert _run_enabled() == []


def test_not_subscribed_is_flagged():
    findings = _run_error("InvalidAccessException")
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-securityhub-001"
    assert f.service == "SecurityHub"
    assert f.severity == Severity.HIGH
    assert f.finding_type == FindingType.SECURITY
    assert "not enabled" in f.issue.lower()


def test_resource_not_found_is_flagged():
    # Some SDK versions report a not-subscribed account this way.
    assert len(_run_error("ResourceNotFoundException")) == 1


def test_permission_error_surfaces():
    # A real permission error must be re-raised, not swallowed into a clean scan.
    with pytest.raises(Exception):
        _run_error("AccessDeniedException")


def test_maps_to_fsbp_securityhub_1():
    from kosty.core import _compliance_data as data
    assert list(data.COMPLIANCE_MAP["aws-securityhub-001"]["FSBP"]) == ["SecurityHub.1"]
