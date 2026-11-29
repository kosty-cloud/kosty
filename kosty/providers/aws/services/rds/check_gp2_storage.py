from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-005", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find gp2 storage")
def check_gp2_storage(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag gp2 storage: gp3 costs the same on RDS and gives 3,000 IOPS from any size.

    Unlike EBS, RDS gp2 and gp3 storage have the same per-GB price, so no
    saving is claimed; gp3 removes gp2's size-bound IOPS (3 IOPS/GB) for free.
    """
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for db in iter_items(rds, 'describe_db_instances', 'DBInstances'):
            if excluded_by_tags(db, kwargs):
                continue
            if db.get('StorageType') == 'gp2':
                findings.append(Finding(
                    check_id="aws-rds-005", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=f"gp2 storage ({db.get('AllocatedStorage', 0)}GB) — gp3 costs the same", severity=Severity.LOW,
                    finding_type=FindingType.COST,
                    risk="gp3 gives 3,000 baseline IOPS at the same price (gp2: 3 IOPS/GB)",
                    arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
