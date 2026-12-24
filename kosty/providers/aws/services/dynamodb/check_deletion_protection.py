from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-dynamodb-002",
    service="DynamoDB",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find DynamoDB tables without deletion protection",
)
def check_deletion_protection(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag tables that can be deleted without deletion protection.

    Without ``DeletionProtectionEnabled`` a table (and its data) can be removed
    by an accidental or malicious ``DeleteTable`` with no extra safeguard. FSBP
    DynamoDB.6.
    """
    ddb = session.client('dynamodb', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for name in (n for page in ddb.get_paginator('list_tables').paginate()
                     for n in page['TableNames']):
            try:
                table = ddb.describe_table(TableName=name)['Table']
                if table.get('DeletionProtectionEnabled'):
                    continue
                findings.append(Finding(
                    check_id="aws-dynamodb-002", service="DynamoDB",
                    resource_id=name, region=region, account_id=account_id,
                    issue="Deletion protection not enabled",
                    severity=Severity.LOW, finding_type=FindingType.SECURITY,
                    risk="The table can be deleted by an accidental or malicious DeleteTable",
                    arn=table.get('TableArn', ''),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
