from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import cluster_arn, excluded_cluster_member, rds_only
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
        # An RDS / Aurora instance's StorageEncrypted "Indicates whether the DB instance is
        # encrypted" (RDS API reference, DBInstance), a DocumentDB one's "Specifies whether or
        # not the instance is encrypted" (DocumentDB API reference): read on the instance. On a
        # Neptune instance it is "Not supported: The encryption for DB instances is managed by
        # the DB cluster" (Neptune API reference, DBInstance): judged on the cluster below.
        listed = list(rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'), judged=('neptune', 'docdb')))
        neptune = [db for db in listed if str(db.get('Engine', '')).lower().startswith('neptune')]
        for db in listed:
            if str(db.get('Engine', '')).lower().startswith('neptune') or excluded_by_tags(db, kwargs):
                continue
            if not db.get('StorageEncrypted', False):
                findings.append(Finding(
                    check_id="aws-rds-009", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue="Storage not encrypted", severity=Severity.CRITICAL,
                    finding_type=FindingType.SECURITY, risk="Data breach if storage compromised", arn=db['DBInstanceArn'],
                ))
        findings.extend(_unencrypted_neptune_clusters(rds, neptune, region, account_id, kwargs))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _unencrypted_neptune_clusters(rds, instances, region, account_id, kwargs) -> List[Finding]:
    """One finding per Neptune DB cluster whose StorageEncrypted ("Specifies whether the DB
    cluster is encrypted", Neptune API reference, DBCluster) is false, under the cluster's ARN
    as rds-006 reports a cluster: one DescribeDBClusters listing per region, only when a
    Neptune instance is listed. A member excluded by tags or by ARN is skipped as rds-006 skips
    it; a cluster missing from the listing is not judged. An error is recorded and the Neptune
    clusters are not judged (the other databases' findings are kept)."""
    members = {}
    for db in instances:
        if db.get('DBClusterIdentifier') and not (excluded_by_tags(db, kwargs)
                                                  or excluded_cluster_member(db, kwargs, engines='any')):
            members.setdefault(db['DBClusterIdentifier'], db)
    if not members:
        return []
    findings = []
    try:
        for cluster in iter_items(rds, 'describe_db_clusters', 'DBClusters'):
            db = members.get(cluster.get('DBClusterIdentifier'))
            if db is None or cluster.get('StorageEncrypted', True):
                continue
            findings.append(Finding(
                check_id="aws-rds-009", service="RDS",
                resource_id=cluster['DBClusterIdentifier'], region=region, account_id=account_id,
                issue="Storage not encrypted", severity=Severity.CRITICAL,
                finding_type=FindingType.SECURITY, risk="Data breach if storage compromised",
                arn=cluster.get('DBClusterArn') or cluster_arn(db),
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
