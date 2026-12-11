from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import (downsize, downsized_processor_features, engine_price_note,
                                                    fits_burst_baseline, rds_cluster_monthly, rds_monthly,
                                                    standby_windows_monthly, standby_windows_note)
from kosty.core.tag_utils import excluded_by_tags
from kosty.core.config import resolve_threshold
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import (aurora_dr_clusters, aurora_failover_readers,
                                                        blue_green_capable, blue_green_members, blue_green_role,
                                                        cluster_arn, cluster_members, excluded_cluster_member,
                                                        instance_family, multi_az_cluster_member, rds_only,
                                                        size_units)
from kosty.providers.aws.cloudwatch_utils import metric_values, metric_window_days
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-002", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find oversized RDS instances (<20% CPU)")
def check_oversized_instances(session: 'boto3.Session', region: str, days=14, **kwargs) -> List[Finding]:
    """Flag databases consistently underutilizing allocated compute. Skips smallest available instance per engine."""
    rds = session.client('rds', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    cpu_threshold = resolve_threshold(kwargs, 'cpu_threshold', 'rds_cpu', 20)
    findings = []
    size_order = ['nano', 'micro', 'small', 'medium', 'large', 'xlarge', '2xlarge', '4xlarge', '8xlarge',
                  '12xlarge', '16xlarge', '24xlarge', '32xlarge']
    min_cache = {}
    try:
        end = datetime.now(timezone.utc)
        days = metric_window_days(days)   # at most the 455 days CloudWatch keeps
        start = end - timedelta(days=days)
        candidates = []
        listed = list(rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')))
        members = cluster_members(listed)   # Multi-AZ DB clusters: resized as a whole
        low_members = {}
        for db in listed:
            if excluded_by_tags(db, kwargs) or excluded_cluster_member(db, kwargs):
                continue
            if db['DBInstanceStatus'] != 'available':
                continue
            if db.get('DBInstanceClass') == 'db.serverless':
                continue  # Aurora Serverless v2 scales itself: no fixed size to cut
            if db.get('ReplicaMode') == 'mounted' or str(db.get('ReadReplicaSourceDBInstanceIdentifier', '')).startswith('arn:'):
                continue  # DR standby (Oracle mounted, cross-region replica): sized like its primary
            if created_after(db.get('InstanceCreateTime'), start):
                continue  # created inside the window: not enough history to judge
            engine, version = db['Engine'], db.get('EngineVersion', '')
            instance_class = db['DBInstanceClass']
            cache_key = f"{engine}:{version}"
            if cache_key not in min_cache:
                # Smallest orderable class of each family (db.t3, db.t4g, db.r6g
                # ...): a db.t4g.micro is the smallest of its family even when
                # db.t3.micro is listed first.
                try:
                    smallest = {}
                    for page in rds.get_paginator('describe_orderable_db_instance_options').paginate(Engine=engine, EngineVersion=version):
                        for opt in page['OrderableDBInstanceOptions']:
                            family, _, size = opt['DBInstanceClass'].rpartition('.')
                            rank = size_order.index(size) if size in size_order else 999
                            if rank < smallest.get(family, (999, None))[0]:
                                smallest[family] = (rank, opt['DBInstanceClass'])
                    min_cache[cache_key] = {family: klass for family, (_, klass) in smallest.items()}
                except Exception as _exc:
                    handle_check_error(_exc)  # recorded; fall back to the family rule below
                    min_cache[cache_key] = None
            smallest_of_family = (min_cache[cache_key] or {}).get(instance_class.rpartition('.')[0])
            if smallest_of_family == instance_class:
                continue
            # Orderable answer unknown, or without this (previous-generation)
            # family: the family rule decides.
            if smallest_of_family is None and _smallest_rds_size(instance_class, engine):
                continue
            candidates.append(db)
        # the readers of an Aurora global database's secondary cluster or of an
        # Aurora replica cluster: DR, sized like their primary too
        aurora, max_acus, min_acus = {}, {}, {}
        dr = aurora_dr_clusters(rds, candidates, members=aurora, max_acus=max_acus, min_acus=min_acus)
        candidates = [db for db in candidates if db.get('DBClusterIdentifier') not in dr]
        # The reader a failover promotes takes the writer's load
        # (_engines.aurora_failover_readers): never sized below the writer's
        # class, the one rds-002 suggests for the writer when it does (the
        # failover readers are judged last for that); sizes compare within one
        # family only (db.x2g has twice db.r6g's memory per size).
        failover = {reader: writer for readers, writer in aurora_failover_readers(aurora, listed, max_acus, min_acus).values()
                    for reader in readers}
        classes = {db['DBInstanceIdentifier']: db.get('DBInstanceClass') for db in listed}
        # RDS Blue/Green deployments (_engines.blue_green_members), read once
        # when a database that can be in one would be downsized: the green copy
        # replicates without clients until switchover, its CPU is no production
        # load. The blue one carries the production load: judged.
        blue_green = []
        cpu = metric_values(cw, [(db['DBInstanceIdentifier'], 'AWS/RDS', 'CPUUtilization',
                                  [{'Name': 'DBInstanceIdentifier', 'Value': db['DBInstanceIdentifier']}])
                                 for db in candidates], start, end, 3600, 'Average') if candidates else {}
        for db in sorted(candidates, key=lambda db: db['DBInstanceIdentifier'] in failover):
            instance_class = db['DBInstanceClass']
            try:
                values = cpu.get(db['DBInstanceIdentifier'], [])
                if values:
                    avg = sum(values) / len(values)
                    if avg < cpu_threshold:
                        # The difference with the next smaller class (25-50%), both
                        # instances of a Multi-AZ deployment. The instance's own processor
                        # features (SQL Server's licence fees per vCPU); the smaller class
                        # with as many vCPUs as it allows, up to the instance's (Optimize
                        # CPU), else its defaults.
                        def features(klass):
                            if klass == instance_class:
                                return db.get('ProcessorFeatures')
                            return downsized_processor_features(instance_class, klass, db.get('ProcessorFeatures'))

                        def monthly(klass, multi_az=False):
                            return rds_monthly(klass, db.get('Engine'), db.get('LicenseModel'), features(klass), multi_az)
                        saving, target = downsize(instance_class, monthly)
                        saving = max(saving, 0.0)   # a dearer smaller class saves nothing (_no_saving_note)
                        if not fits_burst_baseline(instance_class, target, avg):
                            continue  # above the smaller class's CPU baseline: surplus credits billed
                        writer = failover.get(db['DBInstanceIdentifier'])
                        floor = classes.get(writer)
                        if writer and not (size_units(target) and size_units(floor)
                                           and instance_family(target) == instance_family(floor)
                                           and size_units(target) >= size_units(floor)):
                            continue  # below the writer's class, or a size not comparable
                        if blue_green_capable(db):
                            if not blue_green:
                                blue_green.append(blue_green_members(rds))
                            if blue_green_role(db, blue_green[0])[0] in ('target', 'invalid', 'unknown'):
                                continue  # green copy (or deployments unreadable: error recorded)
                        savings = (max(downsize(instance_class, lambda klass: monthly(klass, True))[0], 0.0)
                                   if db.get('MultiAZ') else saving)
                        # Multi-AZ: the standby's Windows licence fee is not counted (rds_monthly)
                        windows = (round(standby_windows_monthly(instance_class, db.get('Engine'), db.get('LicenseModel'),
                                                                 features(instance_class))
                                         - standby_windows_monthly(target, db.get('Engine'), db.get('LicenseModel'),
                                                                   features(target)), 2)
                                   if db.get('MultiAZ') and target and savings else 0.0)
                        if multi_az_cluster_member(db):
                            # its instances cannot be modified alone: the cluster is
                            # reported once every member is oversized
                            low_members.setdefault(db['DBClusterIdentifier'], []).append((db, avg, saving, target))
                            continue
                        findings.append(Finding(
                            check_id="aws-rds-002", service="RDS",
                            resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                            issue=f"Oversized ({round(avg, 1)}% CPU, {instance_class})",
                            severity=Severity.HIGH, finding_type=FindingType.COST,
                            risk=f"Low CPU — downsize to {target or 'a smaller class'}"
                                 + (" (Multi-AZ: both instances)" if db.get('MultiAZ') else "")
                                 + (f" (Aurora failover target: not below writer {writer}'s {floor})"
                                    if writer else "")
                                 + engine_price_note(db.get('Engine'), db.get('LicenseModel'), db['DBInstanceClass'],
                                                     db.get('ProcessorFeatures'))
                                 + standby_windows_note(windows, lower=True)
                                 + ("" if savings else _no_saving_note(instance_class, target, monthly)),
                            arn=db['DBInstanceArn'],
                            monthly_savings=savings,
                            details={'instance_class': instance_class, 'avg_cpu': round(avg, 1)},
                        ))
                        if target:
                            classes[db['DBInstanceIdentifier']] = target   # a writer's suggested class
            except Exception as _exc:
                handle_check_error(_exc)
                continue
        for cluster, low in low_members.items():
            if len(low) != len(members.get(cluster, ())):
                continue   # a member is busy, or could not be judged
            db, _avg, _saving, target = low[0]
            # the cluster's own prices (readable standbys) when listed, else the
            # sum of its instances' savings
            cluster_saving, cluster_target = downsize(db['DBInstanceClass'], rds_cluster_monthly)
            if cluster_saving:
                savings, target = cluster_saving, cluster_target
            else:
                savings = round(sum(s for _db, _a, s, _t in low), 2)
            share = round(savings / len(low), 2)
            last = round(savings - share * (len(low) - 1), 2)   # the shares add up to the total
            findings.append(Finding(
                check_id="aws-rds-002", service="RDS",
                resource_id=cluster, region=region, account_id=account_id,
                issue=(f"Oversized Multi-AZ DB cluster ({len(low)} instances, {round(max(a for _db, a, _s, _t in low), 1)}%"
                       f" CPU at most, {db['DBInstanceClass']})"),
                severity=Severity.HIGH, finding_type=FindingType.COST,
                risk=(f"Low CPU — modify the DB cluster's instance class to {target or 'a smaller class'}"
                      " (its instances cannot be modified alone)"
                      + engine_price_note(db.get('Engine'), db.get('LicenseModel'))
                      + ("" if savings else f" (price unknown for {db['DBInstanceClass']})")),
                arn=cluster_arn(db),
                monthly_savings=savings,
                details={'instance_class': db['DBInstanceClass'], 'instances': len(low),
                         'priced_instances': {m['DBInstanceIdentifier']: (last if i == len(low) - 1 else share)
                                              for i, (m, _a, _s, _t) in enumerate(low)}},
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _no_saving_note(instance_class, target, monthly) -> str:
    """Why a downsize carries no saving: the class is not priced, kosty knows no
    smaller class of its family (Oracle's db.r5.2xlarge.tpc2.mem4x ...), the
    smaller class is not priced, or it costs the same (Oracle BYOL's db.r6i.metal
    and db.r6i.24xlarge, price list) or more (never a negative saving). Like the
    other zero-saving cases, the low CPU is still reported, the note says why
    nothing is saved."""
    if not monthly(instance_class):
        return f" (price unknown for {instance_class})"
    if not target:
        return " (no smaller class known in its family: no saving computed)"
    if not monthly(target):
        return f" (price unknown for {target})"
    if monthly(target) > monthly(instance_class):
        return f" ({target} costs more than {instance_class}: no saving)"
    return f" ({target} costs the same as {instance_class}: no saving)"


# Families that start elsewhere for one engine than the rule below says: the
# smallest Single-AZ / Multi-AZ class of each engine and family in the AmazonRDS
# us-east-1 price list (2026-12-10; SQL Server editions with every licence model,
# Oracle's with both, Aurora with I/O-Optimized), derived from the bulk file
# (tests/test_regress_lot178_cost.py lists each). Oracle's db.t2 has a micro, its
# db.t3 not; SQL Server Enterprise has no large on most families, Standard Developer's
# db.x2m starts at xlarge (sqlserver-dev-se: botocore's engine names).
_ENGINE_SMALLEST = {
    'aurora': {'db.t2': 'small', 'db.t3': 'small', 'db.t4g': 'medium'},
    'aurora-mysql': {'db.t2': 'small', 'db.t3': 'small', 'db.t4g': 'medium'},
    'aurora-postgresql': {'db.r6gd': 'xlarge', 'db.r6id': '24xlarge', 'db.r8gd': 'xlarge', 'db.t3': 'medium',
        'db.t4g': 'medium'},
    'custom-oracle-ee': {'db.t3': 'medium'},
    'custom-oracle-ee-cdb': {'db.t3': 'medium'},
    'custom-oracle-se2': {'db.t3': 'medium'},
    'custom-oracle-se2-cdb': {'db.t3': 'medium'},
    'custom-sqlserver-dev': {'db.m5': 'xlarge', 'db.m6i': 'xlarge', 'db.r5': 'xlarge', 'db.r5b': 'xlarge',
        'db.r6i': 'xlarge'},
    'custom-sqlserver-ee': {'db.r5b': 'xlarge'},
    'db2-ae': {'db.m6idn': '2xlarge', 'db.r6idn': '2xlarge', 'db.t3': 'small'},
    'db2-ce': {'db.t3': 'small'},
    'db2-se': {'db.t3': 'small'},
    'oracle-ee': {'db.t3': 'small'},
    'oracle-ee-cdb': {'db.t3': 'small'},
    'oracle-se2': {'db.t3': 'small'},
    'oracle-se2-cdb': {'db.t3': 'small'},
    'sqlserver-dev-ee': {'db.m6i': 'xlarge', 'db.m7i': 'xlarge', 'db.r6i': 'xlarge', 'db.r7i': 'xlarge',
        'db.x2m': 'xlarge'},
    'sqlserver-dev-se': {'db.x2m': 'xlarge'},
    'sqlserver-ee': {'db.m4': 'xlarge', 'db.m5': 'xlarge', 'db.m5d': 'xlarge', 'db.m6i': 'xlarge',
        'db.m7i': 'xlarge', 'db.m8a': 'xlarge', 'db.m8i': 'xlarge', 'db.m8id': 'xlarge', 'db.r4': 'xlarge',
        'db.r5': 'xlarge', 'db.r5b': 'xlarge', 'db.r5d': 'xlarge', 'db.r6i': 'xlarge', 'db.r7i': 'xlarge',
        'db.r8a': 'xlarge', 'db.r8i': 'xlarge', 'db.r8id': 'xlarge', 'db.t3': 'xlarge', 'db.x2m': 'xlarge',
        'db.z1d': 'xlarge'},
    'sqlserver-se': {'db.t3': 'xlarge', 'db.x2m': 'xlarge'},
    'sqlserver-web': {'db.t2': 'small', 'db.t3': 'small'},
}


def _smallest_rds_size(instance_class: str, engine=None) -> bool:
    """Smallest size of an RDS family when the orderable options are unknown.

    Burstable classes (db.t3, db.t4g) start at micro, the others at large,
    except the families below and the engine's own (_ENGINE_SMALLEST: Oracle's
    and Db2's db.t3 at small, SQL Server Enterprise at xlarge ...). Every family
    of the price tables (_pricing RDS_HOURLY / RDS_CLUSTER_HOURLY /
    RDS_ORACLE_BYOL_HOURLY) and of each engine in the price list must start
    where this says (tests/test_regress_lot128_cost.py, tests/test_regress_lot178_cost.py).
    """
    family, _, size = str(instance_class).rpartition('.')
    engine_smallest = _ENGINE_SMALLEST.get(str(engine or '').strip().lower(), {}).get(family)
    if engine_smallest:
        return size == engine_smallest
    # memory families without a large size (RDS: db.x2iedn and db.x1e start at
    # xlarge, Oracle's db.x2iezn at 2xlarge, db.x1 and db.x2idn at 16xlarge);
    # db.c6gd (Multi-AZ DB clusters) starts at medium; the previous
    # generation db.m1 / db.m2 / db.m3 at small / xlarge / medium (price list)
    return size == {'db.x2iedn': 'xlarge', 'db.x1e': 'xlarge', 'db.x1': '16xlarge', 'db.c6gd': 'medium',
                    'db.x2idn': '16xlarge', 'db.x2iezn': '2xlarge',
                    'db.m1': 'small', 'db.m2': 'xlarge', 'db.m3': 'medium'}.get(
        family, 'micro' if family.startswith('db.t') else 'large')
