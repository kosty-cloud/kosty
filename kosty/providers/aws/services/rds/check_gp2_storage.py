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
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')):
            if excluded_by_tags(db, kwargs):
                continue
            if db.get('StorageType') == 'gp2':
                size = int(db.get('AllocatedStorage', 0) or 0)
                gp2, gp3 = baseline_iops(str(db.get('Engine', '')), size)
                if gp3 >= gp2:
                    issue = f"gp2 storage ({size}GB) — gp3 costs the same"
                    risk = f"gp3 gives {gp3:,} baseline IOPS at the same price per GB (gp2 here: {gp2:,})"
                else:
                    issue = f"gp2 storage ({size}GB) — gp3 costs the same per GB but has a lower baseline"
                    risk = (f"gp3 gives {gp3:,} baseline IOPS here (gp2: {gp2:,}); matching gp2 means paying for "
                            f"{gp2 - gp3:,} extra gp3 IOPS: compare before migrating")
                findings.append(Finding(
                    check_id="aws-rds-005", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=issue, severity=Severity.LOW, finding_type=FindingType.COST, risk=risk,
                    arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def baseline_iops(engine: str, size_gb: int):
    """(gp2, gp3) baseline IOPS of RDS storage (RDS user guide, "Amazon RDS DB
    instance storage"): gp2 3 IOPS/GiB (min 100; max 16,000 on SQL Server,
    64,000 striped elsewhere); gp3 3,000, or 12,000 from 400 GiB (200 GiB on
    Oracle) except on SQL Server (3,000 at any size)."""
    engine = engine.lower()
    sqlserver = 'sqlserver' in engine   # sqlserver-* and RDS Custom custom-sqlserver-*
    gp2 = min(max(100, 3 * size_gb), 16000 if sqlserver else 64000)
    threshold = 200 if engine.startswith('oracle') else 400
    gp3 = 3000 if sqlserver or size_gb < threshold else 12000
    return gp2, gp3
