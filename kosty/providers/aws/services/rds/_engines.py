"""Engines DescribeDBInstances returns that are not RDS databases."""

# Neptune and DocumentDB instances come back from the RDS API too (Neptune API
# reference, DescribeDBInstances: "can also return information for Amazon RDS
# instances and Amazon DocDB instances"): they are not RDS and are priced and
# configured differently. A check judges them only where the setting it reads
# applies to them as to RDS (lot 162: skipping them all lost a public Neptune
# instance, "Neptune Public Endpoints"). Judged: rds-006 and rds-011 (both),
# rds-008 / rds-014 (Neptune), rds-007 / rds-009 (DocumentDB); the checks'
# comments give the reasons, and why the others skip them.
_NOT_RDS = ('neptune', 'docdb')


def rds_only(instances, judged=()):
    """The DB instances of a DescribeDBInstances listing a check judges: the RDS
    ones, and the Neptune / DocumentDB ones whose engine starts with one of
    *judged* (a tuple of 'neptune' / 'docdb')."""
    for db in instances:
        engine = str(db.get('Engine', '')).lower()
        if not engine.startswith(_NOT_RDS) or engine.startswith(judged):
            yield db


def read_replicas(db) -> list:
    """The read replicas *db* is the source of: DB instances (an ARN for a
    cross-Region one) and Aurora read replica clusters."""
    return list(db.get('ReadReplicaDBInstanceIdentifiers') or []) + list(db.get('ReadReplicaDBClusterIdentifiers') or [])


def relay_replica(db) -> bool:
    """A read replica that has read replicas of its own (the relay of a
    cascade, the source of a cross-Region DR copy or of an Aurora read replica
    cluster): it feeds them, and deleting it promotes them to standalone
    instances (RDS User Guide, "Considerations when deleting replicas")."""
    return bool((db.get('ReadReplicaSourceDBInstanceIdentifier') or db.get('ReadReplicaSourceDBClusterIdentifier'))
                and read_replicas(db))


def replica_note(db) -> str:
    """Risk-text note for a source DB instance that has read replicas: deleting
    it "promotes each replica in the same AWS Region to a standalone DB
    instance" (RDS User Guide, "Considerations when deleting replicas"); a
    cross-Region PostgreSQL replica is not promoted, its replication is
    terminated ("Cross-Region replication considerations")."""
    count = len(read_replicas(db))
    if not count:
        return ""
    postgres = 'postgres' in str(db.get('Engine', '')).lower()
    return (f" (source of {count} read replica{'s' if count > 1 else ''}: deleting it promotes"
            f" {'them to standalone instances' if count > 1 else 'it to a standalone instance'}"
            f"{'; a cross-Region PostgreSQL replica stops replicating instead' if postgres else ''})")


def multi_az_cluster_member(db) -> bool:
    """A DB instance of a Multi-AZ DB cluster (not Aurora): it cannot be
    modified or deleted alone, only rebooted ("All modifications must be done
    at the DB cluster level", RDS User Guide)."""
    return bool(db.get('DBClusterIdentifier')) and not str(db.get('Engine', '')).lower().startswith('aurora')


def cluster_members(instances) -> dict:
    """{cluster id: [members]} of the Multi-AZ DB clusters in a listing."""
    members = {}
    for db in instances:
        if multi_az_cluster_member(db):
            members.setdefault(db['DBClusterIdentifier'], []).append(db)
    return members


def excluded_cluster_member(db, kwargs, engines='multi-az') -> bool:
    """A member of a DB cluster whose own ARN matches kosty.yaml's exclude.arns.
    The cluster is reported under the cluster's ARN, the one the scan's
    exclude.arns filter reads: a pattern of its DB instances
    (`arn:aws:rds:us-east-1:*:db:*`, "All RDS databases in us-east-1" in
    docs/CONFIGURATION.md) did not hide it. The check skips such a member as one
    excluded by tags. *engines*: 'multi-az' for the members of a Multi-AZ DB
    cluster only (rds-001 / rds-002, which judge Aurora instances one by one,
    under their own ARN), 'any' for Aurora members too (rds-006). Other
    instances are reported under their own ARN: the scan's filter drops them."""
    config_manager = kwargs.get('config_manager')
    member = multi_az_cluster_member(db) if engines == 'multi-az' else bool(db.get('DBClusterIdentifier'))
    return (bool(config_manager) and member
            and config_manager.should_exclude_arn(str(db.get('DBInstanceArn') or '')))


def cluster_arn(db) -> str:
    """The ARN of the DB cluster of member *db*."""
    return db['DBInstanceArn'].rsplit(':db:', 1)[0] + f":cluster:{db['DBClusterIdentifier']}"


def aurora_dr_clusters(rds, instances) -> set:
    """Ids of the Aurora clusters of *instances* kept for disaster recovery:
    the secondary cluster of a global database (a DescribeGlobalClusters
    member with IsWriter false; IsWriter: "the primary cluster (that is, has
    read-write capability)") or an Aurora replica of another cluster
    (DescribeDBClusters ReplicationSourceIdentifier). Their readers serve no
    connection by design, as a cross-region read replica. DescribeGlobalClusters
    lists the global databases of every Region: a member is matched by its
    cluster ARN. No call when no Aurora instance is listed; an error is
    recorded and skips nothing (the cluster is still judged)."""
    from kosty.providers.aws.error_utils import handle_check_error
    from kosty.providers.aws.pagination import iter_items
    aurora = [db for db in instances
              if db.get('DBClusterIdentifier') and str(db.get('Engine', '')).lower().startswith('aurora')]
    if not aurora:
        return set()
    dr = set()
    try:
        secondary = {member.get('DBClusterArn')
                     for global_cluster in iter_items(rds, 'describe_global_clusters', 'GlobalClusters')
                     for member in global_cluster.get('GlobalClusterMembers') or []
                     if member.get('IsWriter') is False}
        dr.update(db['DBClusterIdentifier'] for db in aurora if cluster_arn(db) in secondary)
    except Exception as _exc:
        handle_check_error(_exc)
    try:
        ids = {db['DBClusterIdentifier'] for db in aurora}
        dr.update(cluster['DBClusterIdentifier']
                  for cluster in iter_items(rds, 'describe_db_clusters', 'DBClusters')
                  if cluster.get('DBClusterIdentifier') in ids and cluster.get('ReplicationSourceIdentifier'))
    except Exception as _exc:
        handle_check_error(_exc)
    return dr
