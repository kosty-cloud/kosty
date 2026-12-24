"""Lot 205 (3.14, axis C — G1): DynamoDB security posture.

DynamoDB had no security check (dynamodb-001 is a cost check). Two added:
- aws-dynamodb-002: deletion protection disabled (FSBP DynamoDB.6) — a table
  can be deleted by accident or by an attacker with the permission. LOW.
- aws-dynamodb-003: table encrypted with the AWS owned key (no SSEType KMS) —
  not encrypted with a KMS key the account controls (no CloudTrail on key use,
  no revoke). LOW. No exact CIS/FSBP control, so no compliance id.

Offline: botocore Stubber via StubbedAWS; no network.
"""

from kosty.core.models import Severity
from tests.aws_stubs import ACCOUNT_ID, StubbedAWS

ARN = f"arn:aws:dynamodb:us-east-1:{ACCOUNT_ID}:table/orders"


def _table(deletion_protection=True, sse_kms=True):
    t = {"TableName": "orders", "TableArn": ARN,
         "DeletionProtectionEnabled": deletion_protection}
    if sse_kms:
        t["SSEDescription"] = {"Status": "ENABLED", "SSEType": "KMS",
                               "KMSMasterKeyArn": f"arn:aws:kms:us-east-1:{ACCOUNT_ID}:key/k1"}
    return t


def _run(check_name, **table_kwargs):
    import importlib
    mod = importlib.import_module(f"kosty.providers.aws.services.dynamodb.{check_name}")
    func = getattr(mod, check_name)  # module and function share the name
    aws = StubbedAWS()
    ddb = aws.stub("dynamodb")
    ddb.add_response("list_tables", {"TableNames": ["orders"]}, {})
    ddb.add_response("describe_table", {"Table": _table(**table_kwargs)}, {"TableName": "orders"})
    with aws:
        return func(session=aws.session, region=aws.region)


# deletion protection (dynamodb-002)

def test_deletion_protection_disabled_is_flagged():
    findings = _run("check_deletion_protection", deletion_protection=False)
    assert len(findings) == 1
    assert findings[0].check_id == "aws-dynamodb-002"
    assert findings[0].arn == ARN
    assert findings[0].severity == Severity.LOW


def test_deletion_protection_enabled_is_clean():
    assert _run("check_deletion_protection", deletion_protection=True) == []


# KMS encryption (dynamodb-003)

def test_aws_owned_key_is_flagged():
    findings = _run("check_no_kms_encryption", sse_kms=False)
    assert len(findings) == 1
    assert findings[0].check_id == "aws-dynamodb-003"
    assert "kms" in findings[0].issue.lower() or "owned" in findings[0].issue.lower()


def test_kms_encryption_is_clean():
    assert _run("check_no_kms_encryption", sse_kms=True) == []


# compliance mapping

def test_deletion_protection_maps_to_fsbp_dynamodb_6():
    from kosty.core import _compliance_data as data
    assert data.COMPLIANCE_MAP.get("aws-dynamodb-002", {}).get("FSBP") == ("DynamoDB.6",)
    assert "DynamoDB.6" in data.CONTROLS["FSBP"]
    assert "aws-dynamodb-003" not in data.COMPLIANCE_MAP
