from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import multi_az_cluster_member, rds_only
from kosty.providers.aws.services._pricing import (engine_price_note, rds_standby_monthly, standby_windows_monthly,
                                                    standby_windows_note)
from kosty.providers.aws.services._naming import looks_non_production
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-004", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find Multi-AZ on dev/test")
def check_multi_az_non_prod(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag Multi-AZ on non-production — double cost for no benefit."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')):
            if excluded_by_tags(db, kwargs):
                continue
            if not db.get('MultiAZ') or multi_az_cluster_member(db):
                continue   # (a Multi-AZ DB cluster's instances: judged as a whole by rds-001 / rds-002)
            name = db['DBInstanceIdentifier'].lower()
            if looks_non_production(name):
                # the standby's cost (SQL Server's licence fees counted for the active instance only)
                monthly = rds_standby_monthly(db.get('DBInstanceClass', ''), db.get('Engine'), db.get('LicenseModel'),
                                              db.get('ProcessorFeatures'))
                findings.append(Finding(
                    check_id="aws-rds-004", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue="Multi-AZ on non-production", severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    risk="The standby doubles the instance cost for dev/test HA: Single-AZ saves one instance"
                         + engine_price_note(db.get('Engine'), db.get('LicenseModel'), db.get('DBInstanceClass'),
                                           db.get('ProcessorFeatures'))
                         + standby_windows_note(standby_windows_monthly(
                             db.get('DBInstanceClass', ''), db.get('Engine'), db.get('LicenseModel'),
                             db.get('ProcessorFeatures')))
                         + ("" if monthly else f" (price unknown for {db.get('DBInstanceClass')})"),
                    arn=db['DBInstanceArn'], monthly_savings=monthly,
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
