from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-dynamodb-001",
    service="DynamoDB",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find DynamoDB tables with near-zero consumed capacity",
)
def check_idle_tables(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag provisioned tables with minimal read/write activity."""
    from datetime import datetime, timedelta, timezone
    dynamodb = session.client('dynamodb', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        tables = [t for page in dynamodb.get_paginator('list_tables').paginate()
                  for t in page.get('TableNames', [])]
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)

        provisioned = []
        for table_name in tables:
            try:
                table = dynamodb.describe_table(TableName=table_name)['Table']
            except Exception as _exc:
                handle_check_error(_exc)
                continue
            if table.get('BillingModeSummary', {}).get('BillingMode') != 'PAY_PER_REQUEST':
                if not created_after(table.get('CreationDateTime'), start):  # too new to judge
                    provisioned.append((table_name, table))

        # Reads and writes: a write-heavy table (logs, ingest) with few reads
        # is not idle. All tables in one batched GetMetricData.
        # Global secondary indexes publish their own consumption (a table
        # queried through an index is not idle).
        metrics = ('ConsumedReadCapacityUnits', 'ConsumedWriteCapacityUnits')
        queries, keys_of = [], {}
        for name, table in provisioned:
            sources = [(None, [{'Name': 'TableName', 'Value': name}])] + [
                (index['IndexName'], [{'Name': 'TableName', 'Value': name},
                                      {'Name': 'GlobalSecondaryIndexName', 'Value': index['IndexName']}])
                for index in table.get('GlobalSecondaryIndexes', []) or [] if index.get('IndexName')]
            for index, dims in sources:
                for metric in metrics:
                    key = (name, index, metric)
                    queries.append((key, 'AWS/DynamoDB', metric, dims))
                    keys_of.setdefault(name, []).append(key)
        consumed = metric_values(cw, queries, start, end, 86400, 'Sum') if provisioned else {}
        for table_name, table in provisioned:
            try:
                if any(key not in consumed for key in keys_of[table_name]):
                    continue  # metric unknown (error recorded), not idle
                total_rcu = sum(sum(consumed[k]) for k in keys_of[table_name] if k[2] == metrics[0])
                total_wcu = sum(sum(consumed[k]) for k in keys_of[table_name] if k[2] == metrics[1])

                if total_rcu < 100 and total_wcu < 100:
                    findings.append(Finding(
                        check_id="aws-dynamodb-001", service="DynamoDB",
                        resource_id=table_name, region=region, account_id=account_id,
                        issue=(f"Idle provisioned table ({int(total_rcu)} RCU / {int(total_wcu)} WCU"
                               f" consumed in {days} days)"),
                        severity=Severity.MEDIUM, finding_type=FindingType.COST,
                        risk="Consider switching to on-demand billing",
                        arn=table.get('TableArn', ''),
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
