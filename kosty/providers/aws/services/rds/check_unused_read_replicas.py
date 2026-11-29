from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List


@register_check(check_id="aws-rds-003", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find unused read replicas")
def check_unused_read_replicas(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag replicas with near-zero read traffic."""
    rds = session.client('rds', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        for db in iter_items(rds, 'describe_db_instances', 'DBInstances'):
            if excluded_by_tags(db, kwargs):
                continue
            source = db.get('ReadReplicaSourceDBInstanceIdentifier')
            if not source:
                continue
            if source.startswith('arn:'):
                continue  # cross-region replica: usually kept for disaster recovery
            try:
                # ReadIOPS is disk I/O (a replica served from cache looks idle);
                # connections say whether any client uses the replica.
                metrics = cw.get_metric_statistics(
                    Namespace='AWS/RDS', MetricName='DatabaseConnections',
                    Dimensions=[{'Name': 'DBInstanceIdentifier', 'Value': db['DBInstanceIdentifier']}],
                    StartTime=start, EndTime=end, Period=86400, Statistics=['Maximum']
                )
                peak = max((dp['Maximum'] for dp in metrics.get('Datapoints', [])), default=0)
                if peak == 0:
                    findings.append(Finding(
                        check_id="aws-rds-003", service="RDS",
                        resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                        issue=f"Unused read replica (no connection in {days} days)",
                        severity=Severity.HIGH, finding_type=FindingType.COST,
                        risk="$100-500/mo for a replica nobody reads from", arn=db['DBInstanceArn'],
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
