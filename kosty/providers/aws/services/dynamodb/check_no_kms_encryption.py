from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-dynamodb-003",
    service="DynamoDB",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find DynamoDB tables encrypted with the AWS owned key instead of KMS",
)
def check_no_kms_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag tables not encrypted with an AWS KMS key.

    DynamoDB is always encrypted at rest, but a table with no
    ``SSEDescription.SSEType == 'KMS'`` uses the AWS *owned* key: its use is not
    logged in the account's CloudTrail and it cannot be disabled or scoped by
    key policy. Enabling KMS (AWS-managed or customer-managed) gives that
    control. LOW.
    """
    ddb = session.client('dynamodb', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for name in (n for page in ddb.get_paginator('list_tables').paginate()
                     for n in page['TableNames']):
            try:
                table = ddb.describe_table(TableName=name)['Table']
                if (table.get('SSEDescription') or {}).get('SSEType') == 'KMS':
                    continue
                findings.append(Finding(
                    check_id="aws-dynamodb-003", service="DynamoDB",
                    resource_id=name, region=region, account_id=account_id,
                    issue="Table uses the AWS owned key (not AWS KMS)",
                    severity=Severity.LOW, finding_type=FindingType.SECURITY,
                    risk="Key use is not in your CloudTrail and the key cannot be scoped or disabled",
                    arn=table.get('TableArn', ''),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
