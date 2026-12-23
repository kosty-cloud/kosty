"""Lot 210 (3.14, axis C — G2): AWS Config recorder not recording all resources.

config-001 flags a region with no recorder or one not recording. New check
aws-config-002 goes one level deeper: a recorder that IS recording but whose
recordingGroup only covers a subset of resource types (allSupported false)
leaves blind spots — changes to the excluded types are not tracked. Flagged LOW.
No exact CIS/FSBP control (Config.1 is about being enabled), so no compliance id.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _run(recording_group, recording=True, name="default"):
    from kosty.providers.aws.services.config.check_recording_all import check_recording_all
    aws = StubbedAWS()
    cfg = aws.stub("config")
    cfg.add_response("describe_configuration_recorders",
                     {"ConfigurationRecorders": [
                         {"name": name, "roleARN": f"arn:aws:iam::{ACCOUNT_ID}:role/config",
                          "recordingGroup": recording_group}]}, {})
    cfg.add_response("describe_configuration_recorder_status",
                     {"ConfigurationRecordersStatus": [{"name": name, "recording": recording,
                                                        "lastStatus": "SUCCESS"}]}, {})
    with aws:
        return check_recording_all(session=aws.session, region=aws.region)


def test_subset_recording_is_flagged():
    findings = _run({"allSupported": False, "includeGlobalResourceTypes": False,
                     "resourceTypes": ["AWS::EC2::Instance"]})
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-config-002"
    assert f.severity == Severity.LOW
    assert "subset" in f.issue.lower() or "all" in f.issue.lower()


def test_all_supported_is_clean():
    assert _run({"allSupported": True, "includeGlobalResourceTypes": True}) == []


def test_not_recording_is_not_doubled():
    # config-001 already reports a non-recording recorder; config-002 stays quiet
    assert _run({"allSupported": False}, recording=False) == []


def test_not_mapped_to_any_framework():
    from kosty.core import _compliance_data as data
    assert "aws-config-002" not in data.COMPLIANCE_MAP
