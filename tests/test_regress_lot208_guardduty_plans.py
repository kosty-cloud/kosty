"""Lot 208 (3.14, axis C — G2): GuardDuty protection plans.

guardduty-001 checks GuardDuty is enabled. New check aws-guardduty-002 looks one
level deeper: among the broadly-recommended protection plans (S3 Protection and
Malware Protection for EC2 — both apply to nearly every account), it reports any
that are explicitly DISABLED on an active detector. One LOW finding per detector
listing the gaps. Advisory and composite, so no compliance id (it would
over-attribute to several per-plan FSBP controls). Plans absent from the
detector's feature list are not flagged (unsupported / unknown, not a gap).

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

DID = "12abc34d567e8f90"


def _run(features):
    from kosty.providers.aws.services.guardduty.check_protection_plans import check_protection_plans
    aws = StubbedAWS()
    gd = aws.stub("guardduty")
    gd.add_response("list_detectors", {"DetectorIds": [DID]}, {})
    gd.add_response("get_detector",
                    {"Status": "ENABLED",
                     "ServiceRole": f"arn:aws:iam::{ACCOUNT_ID}:role/aws-service-role/guardduty",
                     "Features": [{"Name": n, "Status": s} for n, s in features]},
                    {"DetectorId": DID})
    with aws:
        return check_protection_plans(session=aws.session, region=aws.region)


def test_disabled_recommended_plans_are_listed():
    findings = _run([("S3_DATA_EVENTS", "DISABLED"),
                     ("EBS_MALWARE_PROTECTION", "DISABLED"),
                     ("RUNTIME_MONITORING", "DISABLED")])  # not in the recommended set
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-guardduty-002"
    assert f.severity == Severity.LOW
    assert "S3 Protection" in f.issue
    assert "Malware Protection" in f.issue
    # a non-recommended plan being off is not named
    assert "Runtime" not in f.issue


def test_all_recommended_enabled_is_clean():
    assert _run([("S3_DATA_EVENTS", "ENABLED"),
                 ("EBS_MALWARE_PROTECTION", "ENABLED")]) == []


def test_absent_plan_is_not_flagged():
    # recommended plans not present in the feature list at all -> not a gap
    assert _run([("RUNTIME_MONITORING", "ENABLED")]) == []


def test_only_one_recommended_plan_off():
    findings = _run([("S3_DATA_EVENTS", "DISABLED"),
                     ("EBS_MALWARE_PROTECTION", "ENABLED")])
    assert len(findings) == 1
    assert "S3 Protection" in findings[0].issue
    assert "Malware Protection" not in findings[0].issue


def test_not_mapped_to_any_framework():
    from kosty.core import _compliance_data as data
    assert "aws-guardduty-002" not in data.COMPLIANCE_MAP
