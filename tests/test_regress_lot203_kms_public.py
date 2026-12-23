"""Lot 203 (3.14, axis C — G1 data/secrets exposure): KMS key policy public access.

New check aws-kms-002: a customer-managed KMS key whose key policy grants use to
every principal (Principal "*") without pinning the caller is publicly usable —
anyone could encrypt/decrypt with it. Maps to FSBP KMS.5 ("KMS keys should not
be publicly accessible"). Not redundant with aws-exposure-001, which does not
look at KMS.

The default KMS key policy (root of the account) and a wildcard policy pinned by
kms:CallerAccount / aws:SourceAccount are NOT public. AWS-managed keys, disabled
and pending-deletion keys are skipped (nothing to fix).

Offline: botocore Stubber via StubbedAWS; no network.
"""

import json

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/k1"

ROOT_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Sid": "Enable IAM", "Effect": "Allow",
     "Principal": {"AWS": f"arn:aws:iam::{ACCOUNT_ID}:root"},
     "Action": "kms:*", "Resource": "*"}]}

PUBLIC_POLICY = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": ["kms:Decrypt", "kms:Encrypt"],
     "Resource": "*"}]}

PUBLIC_PINNED_BY_CALLERACCOUNT = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "kms:Decrypt", "Resource": "*",
     "Condition": {"StringEquals": {"kms:CallerAccount": ACCOUNT_ID}}}]}


def _run(policy_doc, *, key_manager="CUSTOMER", state="Enabled"):
    from kosty.providers.aws.services.kms.check_public_key_policy import check_public_key_policy
    aws = StubbedAWS()
    kms = aws.stub("kms")
    kms.add_response("list_keys", {"Keys": [{"KeyId": "k1", "KeyArn": ARN}]}, {})
    kms.add_response("describe_key", {"KeyMetadata": {
        "KeyId": "k1", "Arn": ARN, "KeyManager": key_manager, "KeyState": state}},
        {"KeyId": "k1"})
    # get_key_policy is only called for a customer-managed, enabled key; the
    # alias lookup only when the policy turns out public (a finding is emitted).
    if key_manager == "CUSTOMER" and state == "Enabled":
        kms.add_response("get_key_policy", {"Policy": json.dumps(policy_doc)},
                         {"KeyId": "k1", "PolicyName": "default"})
        from kosty.providers.aws.policy_utils import public_statements
        if public_statements(policy_doc):
            kms.add_response("list_aliases", {"Aliases": []}, {"KeyId": "k1"})
    with aws:
        return check_public_key_policy(session=aws.session, region=aws.region)


def test_public_key_policy_is_flagged():
    findings = _run(PUBLIC_POLICY)
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-kms-002"
    assert f.arn == ARN
    assert f.severity == Severity.HIGH
    assert "public" in f.issue.lower()


def test_root_policy_is_not_public():
    assert _run(ROOT_POLICY) == []


def test_wildcard_pinned_by_calleraccount_is_not_public():
    assert _run(PUBLIC_PINNED_BY_CALLERACCOUNT) == []


def test_aws_managed_key_is_skipped():
    # no get_key_policy stub added -> a call would raise (strict stubber)
    assert _run(PUBLIC_POLICY, key_manager="AWS") == []


def test_pending_deletion_key_is_skipped():
    assert _run(PUBLIC_POLICY, state="PendingDeletion") == []


def test_mapped_to_fsbp_kms_5():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-kms-002", {}).get("FSBP") == ("KMS.5",)
    assert "KMS.5" in data.CONTROLS["FSBP"]
