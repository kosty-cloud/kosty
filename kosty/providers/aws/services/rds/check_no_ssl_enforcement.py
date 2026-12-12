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


@register_check(check_id="aws-rds-016", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find databases without SSL enforcement")
def check_no_ssl_enforcement(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag databases whose parameter group does not force TLS connections.

    PostgreSQL / SQL Server: rds.force_ssl must be 1. MySQL / MariaDB:
    require_secure_transport must be ON. Aurora reads the cluster parameter
    group. Engines without such a parameter (Oracle, Db2) are not reported.
    The check used to flag every database unconditionally.
    """
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    cache = {}
    try:
        for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')):
            if excluded_by_tags(db, kwargs):
                continue
            engine = db.get('Engine', '').lower()
            param = _ssl_parameter(engine)
            if param is None:
                continue
            try:
                value, apply_type = _parameter(rds, db, param, cache)
            except Exception as _exc:
                handle_check_error(_exc)
                continue
            enforced = value is not None and str(value).lower() in ('1', 'on', 'true')
            if enforced and _waits_for_reboot(db, apply_type):
                findings.append(Finding(
                    check_id="aws-rds-016", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=(f"SSL/TLS may not be enforced yet ({param}={value} waits for a reboot:"
                           " parameter group pending-reboot)"),
                    severity=Severity.LOW,
                    finding_type=FindingType.SECURITY, risk="Man-in-the-middle attacks on DB connections",
                    arn=db['DBInstanceArn'],
                ))
            elif not enforced:
                findings.append(Finding(
                    check_id="aws-rds-016", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=f"SSL/TLS not enforced ({param}={value if value is not None else 'default (off)'})",
                    severity=Severity.MEDIUM,
                    finding_type=FindingType.SECURITY, risk="Man-in-the-middle attacks on DB connections",
                    arn=db['DBInstanceArn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _ssl_parameter(engine: str):
    if 'postgres' in engine or engine.startswith('sqlserver'):
        return 'rds.force_ssl'
    if 'mysql' in engine or 'mariadb' in engine:
        return 'require_secure_transport'
    return None


def _waits_for_reboot(db, apply_type) -> bool:
    """A static parameter (rds.force_ssl of SQL Server: "you must reboot", RDS User Guide, SQL
    Server SSL) of a DB instance whose parameter group is "pending-reboot": its value may not be in
    effect yet (lot 188: an instance never rebooted since rds.force_ssl=1 was clean). Which of the
    group's changes waits is not said: the finding says "may". Aurora / Multi-AZ cluster members
    read the cluster group, whose TLS parameters are dynamic: not judged."""
    if db.get('DBClusterIdentifier') or str(apply_type or '').lower() != 'static':
        return False
    groups = db.get('DBParameterGroups') or [{}]
    return groups[0].get('ParameterApplyStatus') == 'pending-reboot'


def _parameter(rds, db, name, cache):
    """(value, ApplyType) of parameter *name* for *db* (cluster group for Aurora), cached per group."""
    if db.get('DBClusterIdentifier'):
        # Aurora and Multi-AZ DB clusters read TLS settings from the cluster group.
        cluster_key = ('cluster-of', db['DBClusterIdentifier'])
        if cluster_key not in cache:
            cache[cluster_key] = rds.describe_db_clusters(
                DBClusterIdentifier=db['DBClusterIdentifier'])['DBClusters'][0].get('DBClusterParameterGroup')
        group = cache[cluster_key]
        key = ('cluster', group)
        if key not in cache:
            cache[key] = {p['ParameterName']: (p.get('ParameterValue'), p.get('ApplyType'))
                          for p in iter_items(rds, 'describe_db_cluster_parameters', 'Parameters',
                                              DBClusterParameterGroupName=group)}
    else:
        groups = db.get('DBParameterGroups') or [{}]
        group = groups[0].get('DBParameterGroupName')
        key = ('instance', group)
        if key not in cache:
            cache[key] = {p['ParameterName']: (p.get('ParameterValue'), p.get('ApplyType'))
                          for p in iter_items(rds, 'describe_db_parameters', 'Parameters',
                                              DBParameterGroupName=group)}
    return cache[key].get(name, (None, None))
