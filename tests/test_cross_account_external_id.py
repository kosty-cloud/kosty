"""Offline tests for aws-iam-012: cross-account trust without sts:ExternalId.

Drives the real check through a botocore Stubber on IAM (list_roles via the
paginator) and STS; no AWS call is made.
"""

import json
from datetime import datetime, timezone

import boto3
import pytest
from unittest.mock import MagicMock

from kosty.providers.aws import session_utils
from tests.aws_stubs import strict_clients, RecordingStubber

REGION = "us-east-1"
ACCOUNT_ID = "123456789012"
OTHER_ACCOUNT = "111122223333"


@pytest.fixture(autouse=True)
def _clear_account_cache():
    session_utils._cache.clear()
    yield
    session_utils._cache.clear()


def _role(name, principal, condition=None):
    statement = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}
    if condition:
        statement["Condition"] = condition
    return {
        "Path": "/", "RoleName": name, "RoleId": "AROA" + name.upper().replace("-", "").ljust(16, "X"),
        "Arn": f"arn:aws:iam::{ACCOUNT_ID}:role/{name}",
        "CreateDate": datetime(2025, 1, 1, tzinfo=timezone.utc),
        "AssumeRolePolicyDocument": json.dumps({"Version": "2012-10-17", "Statement": [statement]}),
    }


def _flagged(roles):
    """Return the role names aws-iam-012 flags for the given list_roles page."""
    from kosty.providers.aws.services.iam.check_cross_account_no_external_id import (
        check_cross_account_no_external_id,
    )

    iam = boto3.client("iam", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="y")
    iam_stub = RecordingStubber(iam)
    iam_stub.add_response("list_roles", {"Roles": roles, "IsTruncated": False})
    sts = boto3.client("sts", region_name=REGION, aws_access_key_id="x", aws_secret_access_key="y")
    sts_stub = RecordingStubber(sts)
    sts_stub.add_response("get_caller_identity", {"Account": ACCOUNT_ID, "UserId": "AIDA",
                                                  "Arn": "arn:aws:iam::x:user/x"})
    clients = {"iam": iam, "sts": sts}
    session = MagicMock()
    session.client.side_effect = strict_clients(clients)

    with iam_stub, sts_stub:
        findings = check_cross_account_no_external_id(session=session, region=REGION)
    return sorted(f.resource_id for f in findings)


def test_other_account_arn_without_external_id_is_flagged():
    assert _flagged([_role("arn-other", f"arn:aws:iam::{OTHER_ACCOUNT}:root")]) == ["arn-other"]


def test_other_account_bare_id_without_external_id_is_flagged():
    assert _flagged([_role("bare-other", OTHER_ACCOUNT)]) == ["bare-other"]


def test_same_account_is_not_flagged():
    roles = [
        _role("arn-same", f"arn:aws:iam::{ACCOUNT_ID}:root"),
        _role("bare-same", ACCOUNT_ID),
        _role("role-same", f"arn:aws:iam::{ACCOUNT_ID}:role/deployer"),
    ]
    assert _flagged(roles) == []


def test_external_id_condition_is_not_flagged():
    condition = {"StringEquals": {"sts:ExternalId": "partner-123"}}
    roles = [
        _role("arn-ext", f"arn:aws:iam::{OTHER_ACCOUNT}:root", condition),
        _role("bare-ext", [OTHER_ACCOUNT], condition),
    ]
    assert _flagged(roles) == []
