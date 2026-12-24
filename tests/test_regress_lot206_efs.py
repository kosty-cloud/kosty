"""Lot 206 (3.14, axis C — G1): EFS encryption at rest.

New service EFS, new check aws-efs-001: an Elastic File System not encrypted at
rest exposes file data if the storage layer is compromised, and encryption
cannot be turned on after creation. Flagged HIGH. Maps to CIS 2.4.1 and FSBP
EFS.1. EFS is not covered by aws-exposure-001.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

FS_ID = "fs-0123456789abcdef0"
ARN = f"arn:aws:elasticfilesystem:us-east-1:{ACCOUNT_ID}:file-system/{FS_ID}"


def _run(*filesystems):
    from kosty.providers.aws.services.efs.check_no_encryption import check_no_encryption
    aws = StubbedAWS()
    efs = aws.stub("efs")
    efs.add_response("describe_file_systems", {"FileSystems": list(filesystems)}, {})
    with aws:
        return check_no_encryption(session=aws.session, region=aws.region)


def _fs(encrypted, name="data"):
    # the stub validates the full DescribeFileSystems response shape
    from datetime import datetime, timezone
    fs = {"OwnerId": ACCOUNT_ID, "CreationToken": "tok", "FileSystemId": FS_ID,
          "FileSystemArn": ARN, "CreationTime": datetime(2026, 1, 1, tzinfo=timezone.utc),
          "LifeCycleState": "available", "NumberOfMountTargets": 1,
          "SizeInBytes": {"Value": 6144}, "PerformanceMode": "generalPurpose",
          "Encrypted": encrypted, "Tags": []}
    if name:
        fs["Name"] = name
    return fs


def test_unencrypted_filesystem_is_flagged():
    findings = _run(_fs(encrypted=False))
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-efs-001"
    assert f.arn == ARN
    assert f.severity == Severity.HIGH
    assert "encrypt" in f.issue.lower()


def test_encrypted_filesystem_is_clean():
    assert _run(_fs(encrypted=True)) == []


def test_resource_id_uses_name_then_id():
    assert _run(_fs(encrypted=False, name="shared"))[0].resource_id == "shared"
    assert _run(_fs(encrypted=False, name=None))[0].resource_id == FS_ID


def test_mapped_to_cis_2_4_1_and_fsbp_efs_1():
    from kosty.core import _compliance_data as data
    entry = data.COMPLIANCE_MAP.get("aws-efs-001", {})
    assert entry.get("CIS") == ("2.4.1",)
    assert entry.get("FSBP") == ("EFS.1",)
    assert "2.4.1" in data.CONTROLS["CIS"]
    assert "EFS.1" in data.CONTROLS["FSBP"]
