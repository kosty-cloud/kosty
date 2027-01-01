"""Lot 219 (3.15, theme 1 — account posture): IAM Access Analyzer.

New service `accessanalyzer` with two checks:

* aws-accessanalyzer-001 — a region must have an ACTIVE external-access analyzer
  (type ACCOUNT or ORGANIZATION). None → one HIGH finding. UNUSED_ACCESS /
  INTERNAL_ACCESS analyzers and non-ACTIVE ones do not count. Maps CIS 1.20 /
  FSBP IAM.28.
* aws-accessanalyzer-002 — each ACTIVE external-access finding is reported
  (isPublic → HIGH, cross-account → MEDIUM). With no analyzer it is silent
  (001 reports the gap). Not mapped to a control.

A genuine permission error (AccessDenied) must surface (re-raised by
handle_check_error), never a silent clean result.

Offline: botocore Stubber via StubbedAWS; no network.
"""

import datetime

import pytest

from kosty.core.models import Severity, FindingType
from tests.aws_stubs import StubbedAWS, ACCOUNT_ID as _ACCT

_NOW = datetime.datetime(2027, 1, 1, tzinfo=datetime.timezone.utc)
_ARN = f"arn:aws:access-analyzer:us-east-1:{_ACCT}:analyzer/ext"


def _analyzer(atype="ACCOUNT", status="ACTIVE", name="ext"):
    return {"arn": f"arn:aws:access-analyzer:us-east-1:{_ACCT}:analyzer/{name}",
            "name": name, "type": atype, "createdAt": _NOW, "status": status}


def _finding(fid, resource_type="AWS::S3::Bucket", is_public=False,
             resource="arn:aws:s3:::example"):
    f = {"id": fid, "resourceType": resource_type, "condition": {},
         "createdAt": _NOW, "analyzedAt": _NOW, "updatedAt": _NOW,
         "status": "ACTIVE", "resourceOwnerAccount": _ACCT,
         "isPublic": is_public}
    if resource is not None:
        f["resource"] = resource
    return f


# -- check 001: analyzer enabled -------------------------------------------

def _run_001(analyzers):
    from kosty.providers.aws.services.accessanalyzer.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    aa = aws.stub("accessanalyzer")
    aa.add_response("list_analyzers", {"analyzers": analyzers}, {})
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def _run_001_error(code):
    from kosty.providers.aws.services.accessanalyzer.check_not_enabled import check_not_enabled
    aws = StubbedAWS()
    aa = aws.stub("accessanalyzer")
    aa.add_client_error("list_analyzers", service_error_code=code,
                        service_message=f"{code} raised by list_analyzers")
    with aws:
        return check_not_enabled(session=aws.session, region=aws.region)


def test_001_active_external_analyzer_is_clean():
    assert _run_001([_analyzer("ACCOUNT", "ACTIVE")]) == []


def test_001_org_analyzer_is_clean():
    assert _run_001([_analyzer("ORGANIZATION", "ACTIVE")]) == []


def test_001_no_analyzer_is_flagged():
    findings = _run_001([])
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-accessanalyzer-001"
    assert f.service == "AccessAnalyzer"
    assert f.severity == Severity.HIGH
    assert f.finding_type == FindingType.SECURITY


def test_001_only_unused_or_internal_is_flagged():
    # UNUSED_ACCESS / INTERNAL_ACCESS analyzers are not external-access coverage.
    findings = _run_001([_analyzer("ACCOUNT_UNUSED_ACCESS", "ACTIVE"),
                         _analyzer("ACCOUNT_INTERNAL_ACCESS", "ACTIVE")])
    assert len(findings) == 1


def test_001_inactive_external_analyzer_is_flagged():
    assert len(_run_001([_analyzer("ACCOUNT", "CREATING")])) == 1
    assert len(_run_001([_analyzer("ACCOUNT", "DISABLED")])) == 1


def test_001_permission_error_surfaces():
    with pytest.raises(Exception):
        _run_001_error("AccessDeniedException")


def test_001_maps_to_cis_1_20_and_fsbp_iam_28():
    from kosty.core import _compliance_data as data
    entry = data.COMPLIANCE_MAP["aws-accessanalyzer-001"]
    assert list(entry["CIS"]) == ["1.20"]
    assert list(entry["FSBP"]) == ["IAM.28"]


# -- check 002: external-access findings -----------------------------------

def _run_002(analyzers, findings_list=None, findings_error=None):
    from kosty.providers.aws.services.accessanalyzer.check_external_findings import (
        check_external_findings)
    aws = StubbedAWS()
    aa = aws.stub("accessanalyzer")
    aa.add_response("list_analyzers", {"analyzers": analyzers}, {})
    expect = {"analyzerArn": _ARN, "filter": {"status": {"eq": ["ACTIVE"]}}}
    if findings_error is not None:
        aa.add_client_error("list_findings", service_error_code=findings_error,
                            service_message="denied", expected_params=expect)
    elif findings_list is not None:
        aa.add_response("list_findings", {"findings": findings_list}, expect)
    with aws:
        return check_external_findings(session=aws.session, region=aws.region)


def test_002_no_analyzer_is_silent():
    # No external-access analyzer: 002 defers to 001, makes no list_findings call.
    assert _run_002([], findings_list=None) == []


def test_002_no_findings_is_clean():
    assert _run_002([_analyzer("ACCOUNT", "ACTIVE")], findings_list=[]) == []


def test_002_public_is_high_crossaccount_is_medium():
    findings = _run_002(
        [_analyzer("ACCOUNT", "ACTIVE")],
        findings_list=[_finding("f-public", "AWS::S3::Bucket", is_public=True),
                       _finding("f-xacct", "AWS::KMS::Key", is_public=False)])
    assert len(findings) == 2
    by_sev = {f.severity for f in findings}
    assert by_sev == {Severity.HIGH, Severity.MEDIUM}
    assert all(f.check_id == "aws-accessanalyzer-002" for f in findings)
    assert all(f.finding_type == FindingType.SECURITY for f in findings)
    public = next(f for f in findings if f.severity == Severity.HIGH)
    assert "public" in public.issue.lower()


def test_002_permission_error_surfaces():
    with pytest.raises(Exception):
        _run_002([_analyzer("ACCOUNT", "ACTIVE")], findings_error="AccessDeniedException")


def test_002_not_mapped_to_a_control():
    from kosty.core import _compliance_data as data
    assert "aws-accessanalyzer-002" not in data.COMPLIANCE_MAP
