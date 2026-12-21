from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.rds._engines import rds_only
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-rds-015", service="RDS", provider="aws", finding_type=FindingType.SECURITY, description="Find missing RDS event subscriptions")
def check_no_event_subscription(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts with no alerting on database events."""
    rds = session.client('rds', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # instance events concern DB instances (Neptune / DocumentDB are not RDS)
        instances = [db['DBInstanceIdentifier'] for db in rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances'))
                     if db.get('DBInstanceIdentifier')]
        if not instances:
            return findings
        # RDS.20: maintenance, configuration change and failure events; an event
        # reaching any subscription is notified, so categories add up. An empty
        # category list means every category; SourceIdsList limits the instances.
        wanted = {'maintenance', 'configuration change', 'failure'}
        instance_subs = [s for s in iter_items(rds, 'describe_event_subscriptions', 'EventSubscriptionsList')
                         if s.get('SourceType') in ('db-instance', None)]
        subs = [s for s in instance_subs if s.get('Enabled')
                and s.get('Status') not in ('no-permission', 'topic-not-exist', 'deleting')]   # cannot deliver
        missing = {}
        for identifier in instances:
            categories = set()
            for sub in subs:
                if sub.get('SourceIdsList') and identifier not in sub['SourceIdsList']:
                    continue
                categories |= {str(c).lower() for c in sub.get('EventCategoriesList') or wanted}
            if not wanted <= categories:
                missing[identifier] = sorted(wanted - categories)
        if missing:
            if not subs and instance_subs:
                issue = "RDS event subscriptions for instance events are disabled or cannot deliver"
            elif not subs:
                issue = "No RDS event subscription for instance events"
            else:
                lacking = sorted({c for cats in missing.values() for c in cats})
                issue = (f"RDS event subscriptions miss {', '.join(lacking)} events "
                         f"for {len(missing)} of {len(instances)} instance(s)")
            findings.append(Finding(
                check_id="aws-rds-015", service="RDS",
                resource_id="rds-event-subscriptions", region=region, account_id=account_id,
                issue=issue, severity=Severity.MEDIUM,
                finding_type=FindingType.SECURITY, risk="Failovers and config changes go unnoticed",
                details={'instances_not_covered': sorted(missing)[:50]},
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
