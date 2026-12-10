from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import excluded_cluster_member, rds_only
from kosty.providers.aws.services._naming import looks_non_production
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-006", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find long backup retention on dev/test")
def check_long_backup_retention(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag excessive retention on non-production databases."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    clusters = set()   # retention is a cluster setting on Aurora: one finding per cluster
    try:
        # Neptune and DocumentDB clusters too: their retention (1 to 35 days) is a cluster
        # setting, as on Aurora, and backup storage past the free allowance is billed
        # (Neptune User Guide, "Backing up and restoring"; DocumentDB Developer Guide; their pricing pages)
        listed = list(rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'), judged=('neptune', 'docdb')))
        retention_of = _cluster_retention(rds, listed)
        for db in listed:
            # a member excluded by ARN, as one excluded by tags: a cluster whose
            # members are all excluded (`...:db:*`) is not reported
            if excluded_by_tags(db, kwargs) or excluded_cluster_member(db, kwargs, engines='any'):
                continue
            retention = retention_of.get(db.get('DBClusterIdentifier'), db.get('BackupRetentionPeriod', 0))
            if retention <= 7:
                continue
            cluster = db.get('DBClusterIdentifier')
            if cluster and cluster in clusters:
                continue   # reported once per cluster
            name = (cluster or db['DBInstanceIdentifier']).lower()
            # a cluster is non-production when its name or any member's name says
            # so: marked as reported only then, whatever order the members come in
            if looks_non_production(name) or looks_non_production(db['DBInstanceIdentifier'].lower()):
                if cluster:
                    clusters.add(cluster)
                resource = cluster or db['DBInstanceIdentifier']
                arn = (db['DBInstanceArn'].rsplit(':db:', 1)[0] + f":cluster:{cluster}") if cluster else db['DBInstanceArn']
                findings.append(Finding(
                    check_id="aws-rds-006", service="RDS",
                    resource_id=resource, region=region, account_id=account_id,
                    issue=f"Backup retention {retention} days on dev/test", severity=Severity.LOW,
                    finding_type=FindingType.COST, risk="Unnecessary backup storage cost", arn=arn,
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _cluster_retention(rds, instances) -> dict:
    """{cluster id: BackupRetentionPeriod} of the DB clusters (DescribeDBClusters, one listing
    per region, only when an instance belongs to a cluster): the cluster's value is the one
    that counts ("The retention period for automated backups is managed by the DB cluster",
    Neptune API reference, ModifyDBInstance; a cluster setting on Aurora too). An error is
    recorded and the instances' own values are read, as before (review of lot 162)."""
    if not any(db.get('DBClusterIdentifier') for db in instances):
        return {}
    try:
        return {cluster['DBClusterIdentifier']: cluster['BackupRetentionPeriod']
                for cluster in iter_items(rds, 'describe_db_clusters', 'DBClusters')
                if cluster.get('BackupRetentionPeriod') is not None}
    except Exception as _exc:
        handle_check_error(_exc)
        return {}
