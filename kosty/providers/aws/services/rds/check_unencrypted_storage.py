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


@register_check(check_id="aws-rds-009", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find unencrypted RDS storage")
def check_unencrypted_storage(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases storing data without encryption at rest."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # DocumentDB instances carry StorageEncrypted ("Specifies whether or not the instance
        # is encrypted", DocumentDB API reference, DBInstance); on a Neptune instance it is
        # "Not supported: The encryption for DB instances is managed by the DB cluster"
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'), judged=('docdb',)):
            if excluded_by_tags(db, kwargs):
                continue
            if not db.get('StorageEncrypted', False):
                findings.append(Finding(
                    check_id="aws-rds-009", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue="Storage not encrypted", severity=Severity.CRITICAL,
                    finding_type=FindingType.SECURITY, risk="Data breach if storage compromised", arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
