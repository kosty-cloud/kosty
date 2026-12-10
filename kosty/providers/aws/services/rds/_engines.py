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


def aurora_dr_clusters(rds, instances, members=None) -> set:
    """Ids of the Aurora clusters of *instances* kept for disaster recovery:
    the secondary cluster of a global database (a DescribeGlobalClusters
    member with IsWriter false; IsWriter: "the primary cluster (that is, has
    read-write capability)") or an Aurora replica of another cluster
    (DescribeDBClusters ReplicationSourceIdentifier). Their readers serve no
    connection by design, as a cross-region read replica. DescribeGlobalClusters
    lists the global databases of every Region: a member is matched by its
    cluster ARN. No call when no Aurora instance is listed; an error is
    recorded and skips nothing (the cluster is still judged). *members*, a
    dict, receives {cluster id: DBClusterMembers} of the other Aurora clusters
    of *instances* (aurora_failover_readers), from the same listing."""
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
        for cluster in iter_items(rds, 'describe_db_clusters', 'DBClusters'):
            if cluster.get('DBClusterIdentifier') not in ids:
                continue
            if cluster.get('ReplicationSourceIdentifier'):
                dr.add(cluster['DBClusterIdentifier'])
            elif members is not None:
                members[cluster['DBClusterIdentifier']] = cluster.get('DBClusterMembers') or []
    except Exception as _exc:
        handle_check_error(_exc)
    return dr


def aurora_failover_readers(members, instances) -> dict:
    """{cluster id: (targets, writer id)}: the readers of each Aurora cluster a
    failover may promote. "If the primary instance fails, Amazon RDS promotes
    the Aurora Replica with the highest priority" (promotion tier 0 the
    highest, 15 the lowest), and among replicas of one tier "the replica that
    is largest in size", an arbitrary one when they are the same size (Aurora
    User Guide, "High availability for Amazon Aurora", "Fault tolerance for an
    Aurora DB cluster"). With a replica, service "is typically restored in less
    than 60 seconds"; without one the writer is recovered in place, "typically
    ... less than 10 minutes": that reader is the cluster's standby, as the
    standby of a Multi-AZ DB instance, not an idle database.

    *members*: {cluster id: DBClusterMembers} (aurora_dr_clusters);
    *instances*: the DescribeDBInstances listing (classes). Sizes are compared
    within one instance family only (db.x2g has twice db.r6g's memory per
    size): the largest reader of each family of the best tier may be the
    target, and so may a reader whose size kosty cannot read (bare metal, a
    Serverless v2 reader in tiers 2-15, which "scale independently from the
    writer"). A Serverless v2 reader in tier 0 or 1 is "at least as large as
    the writer" (its minimum capacity is the writer's, or "the ACU equivalent
    of the writer's memory size" for a provisioned writer; Aurora User Guide,
    "How Aurora Serverless v2 works"): sized as the writer. Same family and
    size: AWS promotes an arbitrary one, the first identifier is kept (the
    other is no standby)."""
    by_id = {db.get('DBInstanceIdentifier'): db for db in instances}
    readers = {}
    for cluster, cluster_members in members.items():
        writer = next((m.get('DBInstanceIdentifier') for m in cluster_members if m.get('IsClusterWriter')), None)
        candidates = [m for m in cluster_members if not m.get('IsClusterWriter') and m.get('DBInstanceIdentifier')]
        if not writer or not candidates:
            continue

        def tier(member):
            value = member.get('PromotionTier', (by_id.get(member['DBInstanceIdentifier']) or {}).get('PromotionTier', 1))
            return value if isinstance(value, int) else 1
        best = min(tier(m) for m in candidates)
        largest = {}   # family (None: size unknown, each its own) -> (size, id)
        for m in sorted((m for m in candidates if tier(m) == best), key=lambda m: m['DBInstanceIdentifier']):
            klass = (by_id.get(m['DBInstanceIdentifier']) or {}).get('DBInstanceClass')
            if klass == 'db.serverless' and best <= 1:
                klass = (by_id.get(writer) or {}).get('DBInstanceClass')   # follows the writer
            size = size_units(klass)
            family = instance_family(klass) if size else None
            key = family or m['DBInstanceIdentifier']
            if key not in largest or size > largest[key][0]:
                largest[key] = (size or 0, m['DBInstanceIdentifier'])
        readers[cluster] = (frozenset(name for _size, name in largest.values()), writer)
    return readers


def size_units(instance_class):
    """The size of a DB instance class in 'large' units (db.r6g.2xlarge: 4), or
    None (db.serverless, bare metal ...)."""
    from kosty.providers.aws.services._pricing import _size_units
    return _size_units(str(instance_class or '').rpartition('.')[2])


def instance_family(instance_class) -> str:
    """'db.r6g' for db.r6g.2xlarge: sizes compare within one family only."""
    return str(instance_class or '').rpartition('.')[0]


# "Currently, Blue/Green Deployments are supported for RDS for MariaDB, RDS for
# MySQL, and RDS for PostgreSQL only" (RDS User Guide, "Using Amazon RDS
# Blue/Green Deployments for database updates"), and for Aurora MySQL / Aurora
# PostgreSQL (Aurora User Guide); not for Multi-AZ DB cluster deployments
# ("Limitations and considerations"). Oracle, SQL Server, Db2 and RDS Custom
# are never in one.
_BLUE_GREEN_ENGINES = ('mysql', 'mariadb', 'postgres', 'aurora')


def blue_green_capable(db) -> bool:
    """*db* can be part of an RDS Blue/Green deployment."""
    return (str(db.get('Engine', '')).lower().startswith(_BLUE_GREEN_ENGINES)
            and not multi_az_cluster_member(db))


def blue_green_members(rds):
    """{ARN: (role, deployment id)} of the DB instances and clusters of the RDS
    Blue/Green deployments not switched over yet (DescribeBlueGreenDeployments,
    every page), or None when they cannot be read (error recorded). Role:
    'source' (blue), 'target' (green), 'invalid' (green of a deployment in
    INVALID_CONFIGURATION).

    Green: "When you delete a DB instance in the green environment of a
    blue/green deployment, you can't create a new DB instance to replace it in
    the blue/green deployment" (RDS User Guide, "Limitations and considerations
    for Amazon RDS blue/green deployments"); the green copy serves no client
    until switchover by design, and goes with DeleteBlueGreenDeployment
    `--delete-target` ("Deleting a blue/green deployment"), unless the
    deployment is in INVALID_CONFIGURATION: "Resources in the green
    environment are invalid, so switchover isn't possible" (API reference,
    BlueGreenDeployment; a green promoted by hand, replication broken): an idle
    green copy is then a cost to delete with its deployment. A switchover that
    failed is "rolled back" and may be retried: still held. Blue: the
    production database the green replicates from; its switchover pairs it
    with its green member (SwitchoverDetails): deleting it alone is no action
    the deployment takes. After SWITCHOVER_COMPLETED the deployment no longer
    holds them ("--delete-target" is refused): the new production and the old
    blue (`-old1`, "still incurs charges ... until you delete it") are judged
    as any database."""
    from kosty.providers.aws.error_utils import handle_check_error
    from kosty.providers.aws.pagination import iter_items
    # a database in several deployments keeps its strongest role: a green copy
    # (held, not downsized), a blue one (held), an invalid deployment's green
    rank = {'invalid': 0, 'source': 1, 'target': 2}
    try:
        roles = {}
        for deployment in iter_items(rds, 'describe_blue_green_deployments', 'BlueGreenDeployments'):
            status = deployment.get('Status')
            if status == 'SWITCHOVER_COMPLETED':
                continue
            name = deployment.get('BlueGreenDeploymentIdentifier')
            details = deployment.get('SwitchoverDetails') or []
            target = 'invalid' if status == 'INVALID_CONFIGURATION' else 'target'
            for role, arns in (('source', [deployment.get('Source')] + [d.get('SourceMember') for d in details]),
                               (target, [deployment.get('Target')] + [d.get('TargetMember') for d in details])):
                for arn in filter(None, arns):
                    if arn not in roles or rank[role] > rank[roles[arn][0]]:
                        roles[arn] = (role, name)
        return roles
    except Exception as _exc:
        handle_check_error(_exc)
        return None


def blue_green_role(db, roles):
    """(role, deployment id) of *db* (or of its DB cluster) in *roles*
    (blue_green_members), ('unknown', None) when they could not be read and
    *db* may be in a deployment, else (None, None)."""
    if not blue_green_capable(db):
        return None, None
    if roles is None:
        return 'unknown', None
    found = roles.get(db.get('DBInstanceArn'))
    if not found and db.get('DBClusterIdentifier'):
        found = roles.get(cluster_arn(db))
    return found or (None, None)


def invalid_green_note(deployment) -> str:
    """Risk-text note for the green copy of a deployment in INVALID_CONFIGURATION."""
    return (f" (green copy of Blue/Green deployment {deployment}, INVALID_CONFIGURATION: switchover isn't"
            f" possible; delete the deployment with DeleteBlueGreenDeployment --delete-target)")
