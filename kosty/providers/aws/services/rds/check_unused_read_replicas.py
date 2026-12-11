from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import (blue_green_capable, blue_green_members, blue_green_role,
                                                        invalid_green_note, rds_only, relay_replica)
from kosty.providers.aws.services._pricing import (engine_price_note, rds_monthly, standby_windows_monthly,
                                                    standby_windows_note)
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-003", service="RDS", provider="aws", finding_type=FindingType.COST, description="Find unused read replicas")
def check_unused_read_replicas(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag replicas with near-zero read traffic."""
    rds = session.client('rds', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        # cross-region replicas (source is an ARN) are usually kept for disaster recovery;
        # the source is a DB instance or a Multi-AZ DB cluster
        def source(db):
            return str(db.get('ReadReplicaSourceDBInstanceIdentifier')
                       or db.get('ReadReplicaSourceDBClusterIdentifier') or '')
        replicas = [db for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'))
                    if not excluded_by_tags(db, kwargs) and source(db)
                    and not created_after(db.get('InstanceCreateTime'), start)
                    and not source(db).startswith('arn:')
                    # an Oracle mounted replica accepts no connection by design (DR standby)
                    and db.get('ReplicaMode') != 'mounted'
                    # a replica that feeds replicas of its own: deleting it
                    # promotes them (_engines.relay_replica). Its leaves are judged.
                    and not relay_replica(db)]
        # ReadIOPS is disk I/O (a replica served from cache looks idle);
        # connections say whether any client uses the replica.
        connections = metric_values(cw, [(db['DBInstanceIdentifier'], 'AWS/RDS', 'DatabaseConnections',
                                          [{'Name': 'DBInstanceIdentifier', 'Value': db['DBInstanceIdentifier']}])
                                         for db in replicas], start, end, 86400, 'Maximum') if replicas else {}
        # metric unknown (error recorded): not unused
        unused = [db for db in replicas if db['DBInstanceIdentifier'] in connections
                  and max(connections[db['DBInstanceIdentifier']], default=0) == 0]
        # the green copy of a Blue/Green deployment replicates from its blue
        # source and serves no client before switchover
        # (_engines.blue_green_members): read once when a replica that can be
        # in a deployment is unused
        blue_green = blue_green_members(rds) if any(blue_green_capable(db) for db in unused) else {}
        for db in unused:
            try:
                role, deployment = blue_green_role(db, blue_green)
                if role not in ('source', 'target', 'unknown'):
                    monthly = rds_monthly(db.get('DBInstanceClass', ''), db.get('Engine'), db.get('LicenseModel'),
                                          db.get('ProcessorFeatures'), multi_az=bool(db.get('MultiAZ')))
                    findings.append(Finding(
                        check_id="aws-rds-003", service="RDS",
                        resource_id=db['DBInstanceIdentifier'], region=region, account_id=account_id,
                        issue=f"Unused read replica (no connection in {days} days)",
                        severity=Severity.HIGH, finding_type=FindingType.COST,
                        risk="A replica nobody reads from: its whole instance cost is the saving"
                             + (" (Multi-AZ: both instances)" if db.get('MultiAZ') else "")
                             + (invalid_green_note(deployment) if role == 'invalid' else "")
                             + engine_price_note(db.get('Engine'), db.get('LicenseModel'), db.get('DBInstanceClass'),
                                                 db.get('ProcessorFeatures'))
                             + (standby_windows_note(standby_windows_monthly(
                                 db.get('DBInstanceClass'), db.get('Engine'), db.get('LicenseModel'),
                                 db.get('ProcessorFeatures'))) if db.get('MultiAZ') else "")
                             + ("" if monthly else f" (price unknown for {db.get('DBInstanceClass')})"),
                        arn=db['DBInstanceArn'], monthly_savings=monthly,
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
