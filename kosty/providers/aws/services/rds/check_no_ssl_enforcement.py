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
                value = _parameter_value(rds, db, param, cache)
            except Exception as _exc:
                handle_check_error(_exc)
                continue
            if value is None or str(value).lower() not in ('1', 'on', 'true'):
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


def _parameter_value(rds, db, name, cache):
    """Value of parameter *name* for *db* (cluster group for Aurora), cached per group."""
    if db.get('DBClusterIdentifier'):
        # Aurora and Multi-AZ DB clusters read TLS settings from the cluster group.
        cluster_key = ('cluster-of', db['DBClusterIdentifier'])
        if cluster_key not in cache:
            cache[cluster_key] = rds.describe_db_clusters(
                DBClusterIdentifier=db['DBClusterIdentifier'])['DBClusters'][0].get('DBClusterParameterGroup')
        group = cache[cluster_key]
        key = ('cluster', group)
        if key not in cache:
            cache[key] = {p['ParameterName']: p.get('ParameterValue')
                          for p in iter_items(rds, 'describe_db_cluster_parameters', 'Parameters',
                                              DBClusterParameterGroupName=group)}
    else:
        groups = db.get('DBParameterGroups') or [{}]
        group = groups[0].get('DBParameterGroupName')
        key = ('instance', group)
        if key not in cache:
            cache[key] = {p['ParameterName']: p.get('ParameterValue')
                          for p in iter_items(rds, 'describe_db_parameters', 'Parameters',
                                              DBParameterGroupName=group)}
    return cache[key].get(name)
