"""Offline test: the public-exposure scan reports each public S3 bucket once.

S3 bucket listing is account-wide, but aws-exposure-001 is a regional check.
The other resource scans are patched to return nothing so only the S3 part
runs; the S3 client is a MagicMock describing one bucket open to AllUsers.
"""

import importlib
from unittest.mock import MagicMock, patch

from botocore.exceptions import ClientError

from kosty.core.engine import ScanEngine
from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients

ACCOUNT_ID = "123456789012"
OTHER_SCANS = [
    "_check_load_balancers", "_check_ec2_public_ips", "_check_rds_public",
    "_check_rds_snapshots_public", "_check_ebs_snapshots_public", "_check_apigateway",
    "_check_lambda_urls", "_check_cloudfront", "_check_opensearch", "_check_redshift",
    "_check_eks", "_check_ecr_public", "_check_sns_public", "_check_sqs_public",
]


def _no_block(operation):
    return ClientError({"Error": {"Code": "NoSuchPublicAccessBlockConfiguration",
                                  "Message": "none"}}, operation)


def _session():
    s3 = MagicMock()
    s3.list_buckets.return_value = {"Buckets": [{"Name": "public-assets"}]}
    s3.get_public_access_block.side_effect = _no_block("GetPublicAccessBlock")
    s3.get_bucket_acl.return_value = {"Grants": [{
        "Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
        "Permission": "READ",
    }]}
    s3.get_bucket_location.return_value = {"LocationConstraint": "eu-west-1"}
    s3control = MagicMock()
    s3control.get_public_access_block.side_effect = _no_block("GetPublicAccessBlock")
    cloudfront = MagicMock()
    cloudfront.list_distributions.return_value = {"DistributionList": {}}
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": ACCOUNT_ID}
    clients = {"s3": s3, "s3control": s3control, "cloudfront": cloudfront, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)
    return session


def test_public_bucket_reported_once_across_regions(clean_registry):
    """A two-region scan with one public bucket yields one finding."""
    session_utils._cache.clear()
    importlib.import_module("kosty.providers.aws.services.public_exposure.check_public_exposure")
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService

    with patch.multiple(PublicExposureService, **{name: MagicMock(return_value=[])
                                                  for name in OTHER_SCANS}):
        result = ScanEngine(max_workers=2).run_service(
            _session(), ["us-east-1", "eu-west-1"], check_id="aws-exposure-001")

    s3_findings = [f for f in result.findings if f.resource_id == "public-assets"]
    assert len(s3_findings) == 1
    assert s3_findings[0].region == "eu-west-1"


def test_service_called_directly_still_scans_s3():
    """Outside the engine (no primary_region), audit() still scans S3."""
    session_utils._cache.clear()
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService

    with patch.multiple(PublicExposureService, **{name: MagicMock(return_value=[])
                                                  for name in OTHER_SCANS}):
        results = PublicExposureService().audit(_session(), "us-east-1")

    assert [r["ResourceId"] for r in results] == ["public-assets"]
