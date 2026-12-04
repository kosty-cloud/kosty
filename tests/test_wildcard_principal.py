"""Offline tests for wildcard-principal detection in resource policies.

Covers the shared is_wildcard_principal helper and the S3 wildcard-policy
check (aws-s3-009) driven by botocore Stubber; no AWS call is made.
"""

import json

import boto3
import pytest
from unittest.mock import MagicMock

from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients, RecordingStubber

REGION = "us-east-1"
ACCOUNT_ID = "123456789012"
WILDCARD_FORMS = ["*", {"AWS": "*"}, {"AWS": ["*"]}]


@pytest.fixture(autouse=True)
def _clear_account_cache():
    session_utils._cache.clear()
    yield
    session_utils._cache.clear()


@pytest.mark.parametrize("principal", WILDCARD_FORMS + [{"AWS": ["111122223333", "*"]}])
def test_is_wildcard_principal_true(principal):
    from kosty.providers.aws.policy_utils import is_wildcard_principal
    assert is_wildcard_principal(principal) is True


@pytest.mark.parametrize("principal", [
    None, {}, "111122223333", {"AWS": "arn:aws:iam::111122223333:root"},
    {"AWS": ["111122223333"]}, {"Service": "s3.amazonaws.com"}, {"CanonicalUser": "*"},
])
def test_is_wildcard_principal_false(principal):
    from kosty.providers.aws.policy_utils import is_wildcard_principal
    assert is_wildcard_principal(principal) is False


def _run_s3_check(statement):
    """Run aws-s3-009 against one bucket whose policy holds a single statement."""
    from kosty.providers.aws.services.s3.check_wildcard_policy import check_wildcard_policy

    s3 = boto3.client("s3", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="y")
    s3_stub = RecordingStubber(s3)
    s3_stub.add_response("list_buckets", {"Buckets": [{"Name": "data-bucket"}]})
    s3_stub.add_response(
        "get_bucket_policy",
        {"Policy": json.dumps({"Version": "2012-10-17", "Statement": [statement]})},
        {"Bucket": "data-bucket"},
    )
    # Queued for Deny too, so a Deny finding cannot be hidden by a missing stub:
    # no bucket Block Public Access, then the bucket's region.
    s3_stub.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                             expected_params={"Bucket": "data-bucket"})
    s3_stub.add_response("get_bucket_location", {"LocationConstraint": "eu-west-1"},
                         {"Bucket": "data-bucket"})
    # no account Block Public Access either
    s3control = boto3.client("s3control", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="y")
    s3control_stub = RecordingStubber(s3control)
    s3control_stub.add_client_error("get_public_access_block", "NoSuchPublicAccessBlockConfiguration",
                                    expected_params={"AccountId": ACCOUNT_ID})

    sts = boto3.client("sts", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="y")
    sts_stub = RecordingStubber(sts)
    sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                                  "Arn": "arn:aws:iam::x:user/x"})
    clients = {"s3": s3, "sts": sts, "s3control": s3control}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)

    with s3_stub, sts_stub, s3control_stub:
        return check_wildcard_policy(session=session, region=REGION)


@pytest.mark.parametrize("principal", WILDCARD_FORMS)
def test_s3_wildcard_policy_flags_allow(principal):
    """All three wildcard forms in an Allow statement produce a finding."""
    findings = _run_s3_check({"Effect": "Allow", "Principal": principal,
                              "Action": "s3:GetObject", "Resource": "arn:aws:s3:::data-bucket/*"})
    assert [f.resource_id for f in findings] == ["data-bucket"]
    assert findings[0].region == "eu-west-1"


def test_s3_wildcard_policy_ignores_deny():
    """A Deny statement with a wildcard principal is not reported."""
    findings = _run_s3_check({"Effect": "Deny", "Principal": "*", "Action": "s3:*",
                              "Resource": "arn:aws:s3:::data-bucket/*",
                              "Condition": {"Bool": {"aws:SecureTransport": "false"}}})
    assert findings == []


@pytest.mark.parametrize("principal", WILDCARD_FORMS)
def test_public_exposure_sqs_flags_all_forms(principal):
    """The public-exposure SQS scan uses the same helper for every form."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService

    sqs = MagicMock()
    sqs.list_queues.return_value = {"QueueUrls": ["https://sqs.us-east-1.amazonaws.com/1/q"]}
    sqs.get_queue_attributes.return_value = {"Attributes": {"Policy": json.dumps(
        {"Statement": [{"Effect": "Allow", "Principal": principal, "Action": "sqs:SendMessage"}]})}}
    sts = MagicMock()
    sts.get_caller_identity.return_value = {"Account": ACCOUNT_ID}
    clients = {"sqs": sqs, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)

    results = PublicExposureService()._check_sqs_public(session, REGION)

    assert [r["ResourceId"] for r in results] == ["q"]
