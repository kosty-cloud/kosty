"""Lot 204 (3.14, axis C — G1 data/secrets exposure): public Secrets Manager
resource policy.

New check aws-secretsmanager-003: a secret whose resource policy allows
Principal "*" without pinning the caller is readable by any AWS principal — a
direct credential leak. Flagged CRITICAL (a secret, unlike a KMS key, holds the
plaintext). There is no CIS/FSBP control for this exactly, so it carries no
compliance id. Not redundant with aws-exposure-001 (which does not inspect
Secrets Manager).

Offline: botocore Stubber via StubbedAWS; no network.
"""

import json

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:secretsmanager:us-east-1:{ACCOUNT_ID}:secret:app/db-AbCdEf"

PUBLIC = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue",
     "Resource": "*"}]}

PINNED = {"Version": "2012-10-17", "Statement": [
    {"Effect": "Allow", "Principal": "*", "Action": "secretsmanager:GetSecretValue",
     "Resource": "*", "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}}}]}


def _run(resource_policy):
    from kosty.providers.aws.services.secretsmanager.check_public_policy import check_public_policy
    aws = StubbedAWS()
    sm = aws.stub("secretsmanager")
    sm.add_response("list_secrets", {"SecretList": [{"ARN": ARN, "Name": "app/db"}]}, {})
    resp = {"ARN": ARN, "Name": "app/db"}
    if resource_policy is not None:
        resp["ResourcePolicy"] = json.dumps(resource_policy)
    sm.add_response("get_resource_policy", resp, {"SecretId": ARN})
    with aws:
        return check_public_policy(session=aws.session, region=aws.region)


def test_public_secret_policy_is_flagged_critical():
    findings = _run(PUBLIC)
    assert len(findings) == 1
    f = findings[0]
    assert f.check_id == "aws-secretsmanager-003"
    assert f.arn == ARN
    assert f.severity == Severity.CRITICAL
    assert "public" in f.issue.lower()


def test_no_resource_policy_is_clean():
    assert _run(None) == []


def test_org_pinned_policy_is_not_public():
    assert _run(PINNED) == []


def test_not_mapped_to_any_framework():
    from kosty.core import _compliance_data as data
    assert "aws-secretsmanager-003" not in data.COMPLIANCE_MAP
