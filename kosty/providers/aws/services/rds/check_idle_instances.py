from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity, plain_sum
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.core.config import resolve_threshold
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import (aurora_dr_clusters, aurora_failover_readers,
                                                        blue_green_capable, blue_green_members, blue_green_role,
                                                        cluster_arn, cluster_members, excluded_cluster_member,
                                                        invalid_green_note, multi_az_cluster_member, rds_only,
                                                        relay_replica, replica_note)
from kosty.providers.aws.cloudwatch_utils import metric_values, metric_window_days
from kosty.providers.aws.services._age import created_after
from kosty.providers.aws.services._pricing import (rds_cluster_monthly, rds_monthly, engine_price_note,
                                                    standby_windows_monthly, standby_windows_note)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-001", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find idle RDS instances (<5% CPU and no connection)")
def check_idle_instances(session: 'boto3.Session', region: str, cpu_threshold=5, **kwargs) -> List[Finding]:
    """Flag databases burning money with near-zero utilization."""
    rds = session.client('rds', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    days = resolve_threshold(kwargs, 'days', 'idle_days', 7)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        days = metric_window_days(days)   # at most the 455 days CloudWatch keeps
        start = end - timedelta(days=days)
        listed = list(rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')))
        members = cluster_members(listed)   # Multi-AZ DB clusters: judged as a whole
        idle_members = {}
        dbs = [db for db in listed
               if not excluded_by_tags(db, kwargs) and not excluded_cluster_member(db, kwargs)
               and db['DBInstanceStatus'] == 'available'
               and db.get('DBInstanceClass') != 'db.serverless'
               and db.get('ReplicaMode') != 'mounted'   # Oracle mounted replica: no connection by design
               # a cross-region replica (source given as an ARN) is kept for
               # disaster recovery: unused by design, as rds-003 also assumes
               and not str(db.get('ReadReplicaSourceDBInstanceIdentifier', '')).startswith('arn:')
               # a replica feeding replicas of its own is in use as their
               # source (as rds-003); a primary with replicas stays judged
               and not relay_replica(db)
               and not created_after(db.get('InstanceCreateTime'), start)]  # too new to judge  # Serverless v2 scales itself
        # the readers of an Aurora global database's secondary cluster or of an
        # Aurora replica cluster: disaster recovery too
        aurora, max_acus, min_acus = {}, {}, {}
        dr = aurora_dr_clusters(rds, dbs, members=aurora, max_acus=max_acus, min_acus=min_acus)
        dbs = [db for db in dbs if db.get('DBClusterIdentifier') not in dr]
        # the reader a failover promotes is the standby of its writer
        # (_engines.aurora_failover_readers): not idle while the writer is used
        failover = aurora_failover_readers(aurora, listed, max_acus, min_acus)
        cpu = metric_values(cw, [(db['DBInstanceIdentifier'], 'AWS/RDS', 'CPUUtilization',
                                  [{'Name': 'DBInstanceIdentifier', 'Value': db['DBInstanceIdentifier']}])
                                 for db in dbs], start, end, 3600, 'Average') if dbs else {}
        low_cpu = [db for db in dbs if cpu.get(db['DBInstanceIdentifier'])
                   and sum(cpu[db['DBInstanceIdentifier']]) / len(cpu[db['DBInstanceIdentifier']]) < cpu_threshold]
        # Low CPU is not idle: a database serving connections is in use (a busy
        # OLTP database often sits at a few % CPU).
        connections = metric_values(cw, [(db['DBInstanceIdentifier'], 'AWS/RDS', 'DatabaseConnections',
                                          [{'Name': 'DBInstanceIdentifier', 'Value': db['DBInstanceIdentifier']}])
                                         for db in low_cpu], start, end, 3600, 'Maximum') if low_cpu else {}
        # unknown (None), or connections seen: not idle
        idle_ids = {db['DBInstanceIdentifier'] for db in low_cpu
                    if connections.get(db['DBInstanceIdentifier']) is not None
                    and max(connections[db['DBInstanceIdentifier']] or [0]) == 0}

        def failover_target(db):
            """A possible failover target of a writer in use (or not judged)."""
            kept, writer = failover.get(db.get('DBClusterIdentifier'), ((), None))
            return db['DBInstanceIdentifier'] in kept and writer not in idle_ids
        judged = [db for db in low_cpu if db['DBInstanceIdentifier'] in idle_ids and not failover_target(db)]
        # the databases of a Blue/Green deployment (_engines.blue_green_members),
        # read once when one that can be in a deployment may be idle
        blue_green = blue_green_members(rds) if any(blue_green_capable(db) for db in judged) else {}
        for db in judged:
            try:
                values = cpu[db['DBInstanceIdentifier']]
                role, deployment = blue_green_role(db, blue_green)
                if role in ('source', 'target', 'unknown'):
                    continue  # part of a Blue/Green deployment (or unreadable: error recorded)
                kept, writer = failover.get(db.get('DBClusterIdentifier'), ((), None))
                names = ', '.join(sorted(kept))
                avg = sum(values) / len(values)
                monthly = rds_monthly(db['DBInstanceClass'], db.get('Engine'), db.get('LicenseModel'),
                                      db.get('ProcessorFeatures'), multi_az=bool(db.get('MultiAZ')))
                if multi_az_cluster_member(db):
                    # its instances cannot be deleted alone: the cluster is
                    # reported once every member is idle (each member is one
                    # instance: no Multi-AZ doubling)
                    idle_members.setdefault(db['DBClusterIdentifier'], []).append(
                        (db, avg, rds_monthly(db['DBInstanceClass'], db.get('Engine'), db.get('LicenseModel'))))
                    continue
                findings.append(Finding(
                    check_id="aws-rds-001", service="RDS",
                    resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                    issue=f"Idle ({round(avg, 1)}% CPU, no connection in {days} days, {db['DBInstanceClass']})",
                    severity=Severity.HIGH, finding_type=FindingType.COST,
                    risk=("Idle database: its whole cost is the saving"
                          + (" (Multi-AZ: both instances)" if db.get('MultiAZ') else "")
                          + replica_note(db)
                          + (invalid_green_note(deployment) if role == 'invalid' else "")
                          # the targets themselves are kept while the writer is in use
                          + (f" (Aurora reader: {names} {'stays' if len(kept) == 1 else 'stay'} the cluster's"
                             f" {'' if len(kept) == 1 else 'possible '}failover"
                             f" target{'' if len(kept) == 1 else 's'})"
                             if kept and writer not in idle_ids else "")
                          # deleting a writer promotes a reader (failover): the cluster stays
                          + (f" (Aurora writer: deleting it fails the cluster over to"
                             f" {', '.join(sorted(set(kept) - idle_ids))}, not idle)"
                             if writer == db['DBInstanceIdentifier'] and set(kept) - idle_ids else "")
                          + engine_price_note(db.get('Engine'), db.get('LicenseModel'), db['DBInstanceClass'],
                                              db.get('ProcessorFeatures'))
                          + (standby_windows_note(standby_windows_monthly(
                              db['DBInstanceClass'], db.get('Engine'), db.get('LicenseModel'),
                              db.get('ProcessorFeatures'))) if db.get('MultiAZ') else "")
                          + ("" if monthly else f" (price unknown for {db['DBInstanceClass']})")),
                    arn=db['DBInstanceArn'],
                    monthly_savings=round(monthly, 2),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
        for cluster, idle in idle_members.items():
            if len(idle) != len(members.get(cluster, ())):
                continue   # a member serves connections, or could not be judged
            db = idle[0][0]
            # the cluster's own price (readable standbys) when listed, else
            # the sum of its instances
            monthly = rds_cluster_monthly(db['DBInstanceClass']) or plain_sum(m for _db, _avg, m in idle)
            share = round(monthly / len(idle), 2)
            last = round(monthly - share * (len(idle) - 1), 2)   # the shares add up to the total
            findings.append(Finding(
                check_id="aws-rds-001", service="RDS",
                resource_id=cluster, region=region, account_id=account_id,
                issue=(f"Idle Multi-AZ DB cluster ({len(idle)} instances, {round(max(a for _db, a, _m in idle), 1)}%"
                       f" CPU at most, no connection in {days} days, {db['DBInstanceClass']})"),
                severity=Severity.HIGH, finding_type=FindingType.COST,
                risk=("Idle database cluster: its whole cost is the saving (delete the DB cluster: its"
                      " instances cannot be deleted alone)"
                      + engine_price_note(db.get('Engine'), db.get('LicenseModel'))
                      + ("" if monthly else f" (price unknown for {db['DBInstanceClass']})")),
                arn=cluster_arn(db),
                monthly_savings=round(monthly, 2),
                details={'priced_instances': {m['DBInstanceIdentifier']: (last if i == len(idle) - 1 else share)
                                              for i, (m, _a, _cost) in enumerate(idle)}},
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
