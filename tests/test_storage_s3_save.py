"""Offline end-to-end tests for saving reports to s3:// through StorageManager.

Every save path builds a fresh StorageManager, so the S3 client created during
validation never reaches the save. These tests go through the real save_file
(no mock on it) with boto3 replaced by a stub whose client() returns a
MagicMock S3 client, so no AWS call or network I/O happens.
"""

from unittest.mock import MagicMock, patch

from kosty.core import storage
from kosty.core.models import Finding, FindingType, Severity
from kosty.core.reporter import CostOptimizationReporter


def _fake_boto3():
    """Return (boto3 stand-in, s3 client mock) for patching kosty.core.storage."""
    s3_client = MagicMock()
    fake = MagicMock()
    fake.client.return_value = s3_client
    return fake, s3_client


def test_persist_report_uploads_to_s3():
    """The per-service path (_persist_report) uploads with the expected bucket and key."""
    from kosty.cli.utils import _persist_report

    fake, s3_client = _fake_boto3()
    with patch.object(storage, "boto3", fake):
        dest = _persist_report("{}", "kosty_ec2.json", "s3://audit-bucket/reports/", "json", False)

    s3_client.put_object.assert_called_once()
    kwargs = s3_client.put_object.call_args.kwargs
    assert kwargs["Bucket"] == "audit-bucket"
    assert kwargs["Key"] == "reports/kosty_ec2.json"
    assert kwargs["ContentType"] == "application/json"
    assert kwargs["ServerSideEncryption"] == "AES256"
    assert dest == "s3://audit-bucket/reports/kosty_ec2.json"


def test_save_json_report_uploads_to_s3():
    """The full-audit path (save_json_report) uploads with the expected bucket and key."""
    reporter = CostOptimizationReporter()
    finding = Finding(
        check_id="aws-ec2-001", service="EC2", resource_id="i-abc",
        region="us-east-1", account_id="123456789012", issue="Stopped",
        severity=Severity.HIGH, finding_type=FindingType.COST,
    )
    reporter.add_results("ec2", "audit", [finding.to_dict()], "123456789012")

    fake, s3_client = _fake_boto3()
    with patch.object(storage, "boto3", fake):
        dest = reporter.save_json_report(filename="full.json", save_to="s3://audit-bucket")

    s3_client.put_object.assert_called_once()
    kwargs = s3_client.put_object.call_args.kwargs
    assert kwargs["Bucket"] == "audit-bucket"
    assert kwargs["Key"] == "full.json"
    assert dest == "s3://audit-bucket/full.json"


def test_validation_probe_puts_and_deletes_test_object():
    """The validation probe writes then deletes kosty_access_test.txt (needs s3:DeleteObject)."""
    import asyncio

    fake, s3_client = _fake_boto3()
    with patch.object(storage, "boto3", fake):
        ok = asyncio.run(storage.StorageManager().validate_save_location("s3://audit-bucket/reports"))

    assert ok is True
    s3_client.put_object.assert_called_once()
    s3_client.delete_object.assert_called_once_with(
        Bucket="audit-bucket", Key="reports/kosty_access_test.txt")
