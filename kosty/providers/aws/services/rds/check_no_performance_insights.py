from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import rds_only
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-007", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find instances without Performance Insights")
def check_no_performance_insights(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases with no query-level visibility."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # DocumentDB instance-based clusters support Performance Insights (DocumentDB
        # Developer Guide, "Monitoring with Performance Insights"); Neptune does not
        # (PerformanceInsightsEnabled "(Not supported by Neptune)", Neptune API reference)
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'), judged=('docdb',)):
            if excluded_by_tags(db, kwargs):
                continue
            if not _supported(db, region):
                continue   # it cannot be enabled there: nothing to fix
            if not db.get('PerformanceInsightsEnabled', False):
                findings.append(Finding(
                    check_id="aws-rds-007", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue="Performance Insights disabled", severity=Severity.LOW,
                    finding_type=FindingType.COST, risk="No visibility into query bottlenecks", arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


# Instance classes where Performance Insights (Database Insights) cannot be
# enabled. RDS User Guide, "Amazon RDS DB engine, Region, and instance class
# support for Database Insights" (reviewed 2026-12): RDS for MySQL and MariaDB
# not on db.t2/db.t3/db.t4g micro and small; "available for all RDS DB engines,
# except RDS for Db2". Aurora User Guide, same page: Aurora MySQL not on db.t2,
# db.t3, db.t4g.micro and db.t4g.small.
# RDS Custom (engines custom-oracle-*, custom-sqlserver-*) does not support it
# (RDS Custom for Oracle "Unsupported settings", RDS Custom for SQL Server
# requirements and limitations).
_SMALL = ('db.t2.micro', 'db.t2.small', 'db.t3.micro', 'db.t3.small', 'db.t4g.micro', 'db.t4g.small')


def _supported(db, region: str) -> bool:
    """Whether Performance Insights can be enabled on DB instance *db* in *region*."""
    engine = str(db.get('Engine', '')).lower()
    cls = str(db.get('DBInstanceClass', '')).lower()
    if engine.startswith('docdb'):
        # "Performance Insights in the AWS GovCloud (US-East) and AWS GovCloud (US-West)
        # Regions are not available" (DocumentDB Developer Guide, same page)
        return not str(region).startswith('us-gov-')
    if engine.startswith(('db2', 'custom-')):
        return False
    if engine in ('mysql', 'mariadb'):
        return cls not in _SMALL
    if engine in ('aurora', 'aurora-mysql'):   # 'aurora': Aurora MySQL 5.6
        return not cls.startswith(('db.t2.', 'db.t3.')) and cls not in _SMALL
    return True
