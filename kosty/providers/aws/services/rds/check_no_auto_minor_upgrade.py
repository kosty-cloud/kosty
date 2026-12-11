import re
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


@register_check(check_id="aws-rds-014", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find instances without auto minor version upgrade")
def check_no_auto_minor_upgrade(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases missing automatic security patches."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # DocumentDB: "Does not apply ... does not perform minor version upgrades regardless of
        # the value set" (DocumentDB API reference, DBInstance). Neptune: its writer's setting
        # (_neptune_judged).
        writers = {}   # Neptune cluster id -> the writer whose setting counts, or None
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'), judged=('neptune',)):
            if excluded_by_tags(db, kwargs):
                continue
            if str(db.get('Engine', '')).lower().startswith('custom-'):
                # RDS Custom (custom-oracle-*, custom-sqlserver-*): "If you create an RDS
                # Custom DB instance, you must set AutoMinorVersionUpgrade to false"
                # (RDS API Reference, CreateDBInstance); it is patched through custom
                # engine versions, not reported (lot 175)
                continue
            if not db.get('AutoMinorVersionUpgrade', True) and _neptune_judged(rds, db, writers):
                findings.append(Finding(
                    check_id="aws-rds-014", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue="Auto minor version upgrade disabled", severity=Severity.MEDIUM,
                    finding_type=FindingType.SECURITY, risk=_risk(db), arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _risk(db) -> str:
    """Neptune installs patch releases whatever the setting ("Patch releases (*.*.*.1,
    *.*.*.2, etc.) are always installed automatically during your next maintenance window,
    regardless of how the AutoMinorVersionUpgrade parameter is set", same page as below):
    only new minor versions wait (review of lot 162)."""
    if str(db.get('Engine', '')).lower().startswith('neptune'):
        return "New minor engine versions are not applied automatically (patch releases still are)"
    return "Missing security patches"


# Neptune User Guide, "Managing engine updates to your Neptune DB cluster":
# "AutoMinorVersionUpgrade is only effective for minor version upgrades above engine
# release 1.3.0.0"; "Automatic minor version upgrades don't apply to Neptune clusters that
# are part of a global database"; the setting read is the writer's ("If you have the
# AutoMinorVersionUpgrade field set to false in the writer instance of your DB cluster, they
# are applied only if you explicitly install them").
_NEPTUNE_FROM = (1, 3)


def _neptune_judged(rds, db, writers) -> bool:
    """False for a Neptune instance whose setting has no effect: not the writer of its
    cluster, a cluster of a global database or on an engine release before 1.3.0.0. Each
    cluster is read once (*writers*); an error is recorded and skips its instances."""
    if not str(db.get('Engine', '')).lower().startswith('neptune'):
        return True
    version = re.match(r'(\d+)\.(\d+)(\.|$)', str(db.get('EngineVersion', '')))   # 1.4.6.0, 1.2.1.0.R7
    if not version or (int(version[1]), int(version[2])) < _NEPTUNE_FROM:
        return False
    cluster = db.get('DBClusterIdentifier')
    if not cluster:
        return False   # (every Neptune instance belongs to a cluster)
    if cluster not in writers:
        writers[cluster] = None
        try:
            for found in rds.describe_db_clusters(DBClusterIdentifier=cluster)['DBClusters']:
                if not found.get('GlobalClusterIdentifier'):
                    writers[cluster] = next((m.get('DBInstanceIdentifier') for m in found.get('DBClusterMembers') or []
                                             if m.get('IsClusterWriter')), None)
        except Exception as _exc:
            handle_check_error(_exc)
    return writers[cluster] == db.get('DBInstanceIdentifier')
