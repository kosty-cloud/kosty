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
        # no database in this region: nothing to be notified about
        # (lazy: one page at most; Neptune / DocumentDB instances are not RDS)
        if next(rds_only(iter_items(rds, 'describe_db_instances', 'DBInstances')), None) is None \
                and next(rds_only(iter_items(rds, 'describe_db_clusters', 'DBClusters')), None) is None:
            return findings
        subs = list(iter_items(rds, 'describe_event_subscriptions', 'EventSubscriptionsList'))
        # RDS.20: maintenance, configuration change and failure events (an empty
        # category list means every category)
        wanted = {'maintenance', 'configuration change', 'failure'}
        has_sub = any(s.get('SourceType') in ['db-instance', None] and s.get('Enabled')
                      and (not s.get('EventCategoriesList') or wanted <= set(s['EventCategoriesList']))
                      for s in subs)
        if not has_sub:
            findings.append(Finding(
                check_id="aws-rds-015", service="RDS",
                resource_id="rds-event-subscriptions", region=region, account_id=account_id,
                issue="No RDS event subscription for instance events", severity=Severity.MEDIUM,
                finding_type=FindingType.SECURITY, risk="Failovers and config changes go unnoticed",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
