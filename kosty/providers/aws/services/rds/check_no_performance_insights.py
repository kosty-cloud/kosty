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
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')):
            if excluded_by_tags(db, kwargs):
                continue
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
