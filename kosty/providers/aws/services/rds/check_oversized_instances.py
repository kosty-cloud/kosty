from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import (_METAL_UNITS, _size_units, downsize_to,
                                                    downsized_processor_features, engine_price_note, fits_burst_baseline,
                                                    next_smaller_size, rds_cluster_monthly, rds_monthly)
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
    offered_cache = {}
    targets = {}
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
            licence = db.get('LicenseModel')
            cache_key = (engine, version, licence)
            if cache_key not in offered_cache:
                # The classes the engine version offers with the instance's licence model,
                # per family (DescribeOrderableDBInstanceOptions, LicenseModel filter: without
                # it every licence model's classes came back, and an Oracle SE2
                # licence-included db.x2iedn.4xlarge, the only size of that family it offers,
                # was moved to the bring-your-own-license db.x2iedn.2xlarge). A class is
                # (Multi-AZ capable, offered for Multi-AZ DB clusters) when one of its options
                # (one per storage type ...) is.
                try:
                    families = {}
                    params = {'Engine': engine, 'EngineVersion': version}
                    if licence:
                        params['LicenseModel'] = licence
                    for page in rds.get_paginator('describe_orderable_db_instance_options').paginate(**params):
                        for opt in page['OrderableDBInstanceOptions']:
                            klass = opt['DBInstanceClass']
                            offered = families.setdefault(instance_family(klass), {})
                            multi_az, clusters = offered.get(klass, (False, False))
                            offered[klass] = (multi_az or opt.get('MultiAZCapable') is not False,
                                              clusters or opt.get('SupportsClusters') is not False)
                    offered_cache[cache_key] = families
                except Exception as _exc:
                    handle_check_error(_exc)  # recorded; the price list's classes below
                    offered_cache[cache_key] = None
            family = (offered_cache[cache_key] or {}).get(instance_family(instance_class))
            if family is not None:
                if multi_az_cluster_member(db):
                    # a Multi-AZ DB cluster's instance moves to a class offered for Multi-AZ DB
                    # clusters (SupportsClusters), whatever its MultiAZ says: MultiAZCapable is
                    # the Multi-AZ DB instance deployment's (db.c6gd is offered for clusters only)
                    usable = [klass for klass, (_multi_az, clusters) in family.items() if clusters]
                else:
                    # a Multi-AZ instance moves to a class offered Multi-AZ
                    usable = [klass for klass, (multi_az, _clusters) in family.items()
                              if multi_az or not db.get('MultiAZ')]
                target = _largest_smaller(instance_class, usable)
            elif _smallest_rds_size(instance_class, engine):
                continue
            else:
                # Orderable answer unknown, or without this (previous-generation) family:
                # the price list's classes of the engine and licence model
                target = _price_list_target(instance_class, engine, licence)
            if target == _SMALLEST:
                continue   # the smallest class offered: nothing smaller to move to
            targets[db['DBInstanceIdentifier']] = target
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
                        target = targets[db['DBInstanceIdentifier']]
                        saving = max(downsize_to(instance_class, target, monthly), 0.0)   # a dearer smaller
                        # class saves nothing (_no_saving_note)
                        if not fits_burst_baseline(instance_class, target, avg):
                            continue  # above the smaller class's CPU baseline: surplus credits billed
                        units, target_units = _class_units(instance_class), _class_units(target)
                        if (target != next_smaller_size(instance_class) and units and target_units
                                and avg * units / target_units >= 2 * cpu_threshold):
                            # a class several sizes down (the next ones not offered): it would run
                            # above twice the threshold, more than the next size (half) is allowed.
                            # Not the family's next size, even 2.5x smaller (db.m4.10xlarge to
                            # db.m4.4xlarge): the step the check has always suggested
                            continue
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
                        savings = (max(downsize_to(instance_class, target, lambda klass: monthly(klass, True)), 0.0)
                                   if db.get('MultiAZ') else saving)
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
                                 + _skipped_sizes_note(db, target)
                                 + (f" (Aurora failover target: not below writer {writer}'s {floor})"
                                    if writer else "")
                                 + engine_price_note(db.get('Engine'), db.get('LicenseModel'), db['DBInstanceClass'],
                                                     db.get('ProcessorFeatures'))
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
            # sum of its instances' savings; to the smaller class checked for its
            # instances (offered for clusters, CPU), not the family's next size
            cluster_saving = downsize_to(db['DBInstanceClass'], target, rds_cluster_monthly)
            savings = cluster_saving or round(sum(s for _db, _a, s, _t in low), 2)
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
                      + _skipped_sizes_note(db, target)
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


def _skipped_sizes_note(db, target) -> str:
    """Say why the smaller class is not the family's next size: the next ones are not offered
    for the instance's engine and licence model (Multi-AZ, Multi-AZ DB clusters)."""
    if not target or target == next_smaller_size(db['DBInstanceClass']):
        return ''
    licence = db.get('LicenseModel')
    if multi_az_cluster_member(db):
        return f" (the next smaller class {db.get('Engine')} offers for Multi-AZ DB clusters)"
    return (f" (the next smaller {'Multi-AZ ' if db.get('MultiAZ') else ''}class {db.get('Engine')} offers"
            + (f" with {licence})" if licence else ")"))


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


# Families whose sizes, for an engine and licence model, skip sizes of the family ladder
# (_pricing.next_smaller_size) other than at the bottom (_smallest_rds_size): the sizes
# offered, from the AmazonRDS us-east-1 price list (2026-12-10; Single-AZ and Multi-AZ rows,
# both offer the same sizes). Oracle SE2 bring-your-own-license offers up to 4xlarge, then
# 32xlarge / metal only; SE2 licence-included only db.x2iedn.4xlarge in its family. Every
# other engine and licence model of the price list offers its families' ladders
# (tests/test_regress_lot185_cost.py checks each offered class).
_SE2_METAL = ('large', 'xlarge', '2xlarge', '4xlarge', 'metal')
_ENGINE_SIZES = {
    ('oracle-se2', 'bring-your-own-license'): {
        'db.m6i': _SE2_METAL[:4] + ('32xlarge', 'metal'), 'db.r6i': _SE2_METAL[:4] + ('32xlarge', 'metal'),
        'db.m6id': _SE2_METAL, 'db.r6id': _SE2_METAL,
        'db.m7i': _SE2_METAL[:4] + ('metal-24xl', 'metal-48xl'), 'db.r7i': _SE2_METAL[:4] + ('metal-24xl', 'metal-48xl'),
        'db.m8i': _SE2_METAL[:4] + ('metal-48xl', 'metal-96xl'), 'db.r8i': _SE2_METAL[:4] + ('metal-48xl', 'metal-96xl'),
        'db.x2idn': ('metal',), 'db.x2iedn': _SE2_METAL[1:], 'db.x2iezn': ('2xlarge', '4xlarge', 'metal'),
    },
    ('oracle-se2', 'license-included'): {'db.x2iedn': ('4xlarge',)},
}

# _largest_smaller: no smaller class offered
_SMALLEST = 'smallest'


def _class_units(instance_class):
    """Size of a class in 'large' units (a bare metal one: its family's largest size), or None."""
    family, _, size = str(instance_class or '').rpartition('.')
    units = _size_units(size)
    if units is None and size == 'metal':
        units = _METAL_UNITS.get(family.split('.')[-1])
    return units


def _largest_smaller(instance_class, offered):
    """The largest class of *offered* smaller than *instance_class* (at one size, the
    virtualized class rather than the metal one), _SMALLEST when none is, None when its size
    cannot be compared (Oracle's db.r5.2xlarge.tpc2.mem4x ...)."""
    units = _class_units(instance_class)
    if units is None:
        return None
    smaller = [(_class_units(klass), 'metal' not in klass.rpartition('.')[2], klass) for klass in offered
               if (_class_units(klass) or units) < units]
    return max(smaller)[2] if smaller else _SMALLEST


def _price_list_target(instance_class, engine, licence):
    """The smaller class to move to when the orderable classes are unknown: the largest one
    the price list offers for the engine and licence model in _ENGINE_SIZES (the -cdb engine
    as its engine; no licence model: licence-included, as _pricing prices it), else the
    family's next size."""
    engine = str(engine or '').strip().lower()
    engine = engine[:-len('-cdb')] if engine.endswith('-cdb') else engine
    model = str(licence or '').strip().lower() or 'license-included'
    family = str(instance_class).rpartition('.')[0]
    sizes = _ENGINE_SIZES.get((engine, model), {}).get(family)
    if sizes is None:
        return next_smaller_size(instance_class)
    return _largest_smaller(instance_class, [f"{family}.{size}" for size in sizes])
