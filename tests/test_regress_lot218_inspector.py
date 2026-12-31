"""Lot 218 (3.15, theme 1 — account posture): Amazon Inspector enablement.

New service `inspector` with aws-inspector-001: Amazon Inspector v2 must be
enabled for the account in each region. inspector2:BatchGetAccountStatus returns
an account-level state; ENABLED is clean, anything else (DISABLED, SUSPENDED, a
transitional state, or no account row at all) is the "not enabled" signal, turned
into one HIGH finding per region, not an error. A genuine permission error
(AccessDenied) must still surface (re-raised by handle_check_error), never a
silent clean result. Deliberately not mapped to a compliance control.

Offline: botocore Stubber via StubbedAWS; no network.
"""

import pytest

from kosty.core.models import Severity, FindingType
from tests.aws_stubs import StubbedAWS, ACCOUNT_ID as _ACCT

_PARAMS = {"accountIds": [_ACCT]}


def _state(status):
    # BatchGetAccountStatus marks errorCode/errorMessage required on every state.
    return {"status": status, "errorCode": "ALREADY_ENABLED", "errorMessage": "n/a"}


def _run_status(status):
    from kosty.providers.aws.services.inspector.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    insp = aws.stub("inspector2")
    insp.add_response(
        "batch_get_account_status",
        {"accounts": [{"accountId": _ACCT,
                       "state": _state(status),
                       "resourceState": {"ec2": _state(status),
                                         "ecr": _state(status)}}],
         "failedAccounts": []},
        _PARAMS,
    )
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def _run_no_accounts():
    from kosty.providers.aws.services.inspector.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    insp = aws.stub("inspector2")
    insp.add_response("batch_get_account_status",
                      {"accounts": [], "failedAccounts": []}, _PARAMS)
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def _run_error(code):
    from kosty.providers.aws.services.inspector.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    insp = aws.stub("inspector2")
    insp.add_client_error("batch_get_account_status", service_error_code=code,
                          service_message=f"{code} raised by batch_get_account_status")
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def test_enabled_is_clean():
    assert _run_status("ENABLED") == []


def test_enabling_is_not_flagged():
    # Activation in progress is transient: no HIGH finding that self-resolves next run.
    assert _run_status("ENABLING") == []


def test_disabled_is_flagged():
    findings = _run_status("DISABLED")
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-inspector-001"
    assert f.service == "Inspector"
    assert f.severity == Severity.HIGH
    assert f.finding_type == FindingType.SECURITY
    assert "not enabled" in f.issue.lower()


def test_suspended_is_flagged():
    assert len(_run_status("SUSPENDED")) == 1


def test_no_account_row_is_flagged():
    findings = _run_no_accounts()
    assert len(findings) == 1
    assert findings[0].check_id == "aws-inspector-001"


def test_permission_error_surfaces():
    # A real permission error must be re-raised, not swallowed into a clean scan.
    with pytest.raises(Exception):
        _run_error("AccessDeniedException")


def test_not_mapped_to_a_control():
    from kosty.core import _compliance_data as data
    assert "aws-inspector-001" not in data.COMPLIANCE_MAP
