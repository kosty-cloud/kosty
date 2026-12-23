"""Lot 207 (3.14, axis C — G2 detection/account hardening): EBS encryption by
default.

New check aws-ebs-008: EBS encryption by default is a per-region account
setting. When it is off, a new volume created without an explicit encryption
flag is unencrypted — a silent gap no per-volume check prevents. Flagged MEDIUM.
Maps to CIS 2.2.1 and FSBP EC2.7. Regional (one finding per region where it is
off).

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS


def _run(enabled):
    from kosty.providers.aws.services.ebs.check_default_encryption import check_default_encryption
    aws = StubbedAWS()
    ec2 = aws.stub("ec2")
    ec2.add_response("get_ebs_encryption_by_default", {"EbsEncryptionByDefault": enabled}, {})
    with aws:
        return check_default_encryption(session=aws.session, region=aws.region)


def test_default_encryption_off_is_flagged():
    findings = _run(False)
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-ebs-008"
    assert f.severity == Severity.MEDIUM
    assert f.region == "us-east-1"
    assert "default" in f.issue.lower()


def test_default_encryption_on_is_clean():
    assert _run(True) == []


def test_mapped_to_cis_2_2_1_and_fsbp_ec2_7():
    from kosty.core import _compliance_data as data
    entry = data.COMPLIANCE_MAP.get("aws-ebs-008", {})
    assert entry.get("CIS") == ("2.2.1",)
    assert entry.get("FSBP") == ("EC2.7",)
    assert "2.2.1" in data.CONTROLS["CIS"]
    assert "EC2.7" in data.CONTROLS["FSBP"]
