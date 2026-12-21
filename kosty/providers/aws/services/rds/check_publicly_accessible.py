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


@register_check(check_id="aws-rds-008", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find publicly accessible databases")
def check_publicly_accessible(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases reachable from the internet."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # Neptune instances can be public ("Public endpoint setting is available on the
        # Neptune instance", Neptune User Guide, "Neptune Public Endpoints"); DocumentDB's
        # PubliclyAccessible is "Not supported ... always false" (DocumentDB API reference)
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'), judged=('neptune',)):
            if excluded_by_tags(db, kwargs):
                continue
            if db.get('PubliclyAccessible', False):
                findings.append(Finding(
                    check_id="aws-rds-008", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=f"Publicly accessible ({db['Engine']})", severity=Severity.CRITICAL,
                    finding_type=FindingType.SECURITY, risk="Direct internet access to database", arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
