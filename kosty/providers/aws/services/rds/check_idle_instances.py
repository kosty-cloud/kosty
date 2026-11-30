from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.core.config import resolve_threshold
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from kosty.providers.aws.services._pricing import rds_monthly
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-001", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find idle RDS instances (<5% CPU)")
def check_idle_instances(session: 'boto3.Session', region: str, cpu_threshold=5, **kwargs) -> List[Finding]:
    """Flag databases burning money with near-zero utilization."""
    rds = session.client('rds', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    days = resolve_threshold(kwargs, 'days', 'idle_days', 7)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        dbs = [db for db in iter_items(rds, 'describe_db_instances', 'DBInstances')
               if not excluded_by_tags(db, kwargs) and db['DBInstanceStatus'] == 'available'
               and db.get('DBInstanceClass') != 'db.serverless'
               and not created_after(db.get('InstanceCreateTime'), start)]  # too new to judge  # Serverless v2 scales itself
        cpu = metric_values(cw, [(db['DBInstanceIdentifier'], 'AWS/RDS', 'CPUUtilization',
                                  [{'Name': 'DBInstanceIdentifier', 'Value': db['DBInstanceIdentifier']}])
                                 for db in dbs], start, end, 3600, 'Average') if dbs else {}
        for db in dbs:
            try:
                values = cpu.get(db['DBInstanceIdentifier'], [])
                if values:
                    avg = sum(values) / len(values)
                    if avg < cpu_threshold:
                        findings.append(Finding(
                            check_id="aws-rds-001", service="RDS",
                            resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                            issue=f"Idle ({round(avg, 1)}% CPU, {db['DBInstanceClass']})",
                            severity=Severity.HIGH, finding_type=FindingType.COST,
                            risk=("Idle database: its whole cost is the saving"
                                  + ("" if rds_monthly(db['DBInstanceClass'])
                                     else f" (price unknown for {db['DBInstanceClass']})")),
                            arn=db['DBInstanceArn'],
                            monthly_savings=rds_monthly(db['DBInstanceClass']),
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
