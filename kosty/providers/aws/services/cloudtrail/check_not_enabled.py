from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-cloudtrail-001",
    service="CloudTrail",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Verify CloudTrail is enabled with multi-region coverage",
)
def check_not_enabled(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts without a multi-region CloudTrail trail."""
    ct = session.client('cloudtrail', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        # Shadow trails included: a multi-region trail homed in another region,
        # or an organization trail owned by the management account, still
        # covers this region and must count.
        trails = ct.describe_trails(includeShadowTrails=True)['trailList']
        covering = [t for t in trails
                    if t.get('IsMultiRegionTrail') or t.get('HomeRegion') == region]

        if not covering:
            findings.append(Finding(
                check_id="aws-cloudtrail-001", service="CloudTrail",
                resource_id="cloudtrail", region=region, account_id=account_id,
                issue="No CloudTrail trail configured",
                severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                # Not "blind": the Event history keeps the last 90 days of management
                # events of each region, always on, separate from any trail (CloudTrail
                # User Guide, "Working with CloudTrail event history") (lot 176).
                risk=_EVENT_HISTORY_ONLY,
            ))
        else:
            logging = [t for t in covering if _is_logging(ct, t)]
            # (read, write) management events of a logging trail: read lazily
            # (the first complete trail is enough), once per trail
            cache = {}

            def coverage(index):
                if index not in cache:
                    cache[index] = _management_coverage(ct, logging[index])
                return cache[index]

            def complete(index):
                return all(coverage(index))

            indexes = range(len(logging))
            if not logging:
                findings.append(Finding(
                    check_id="aws-cloudtrail-001", service="CloudTrail",
                    resource_id=covering[0].get('Name', 'cloudtrail'), region=region,
                    account_id=account_id,
                    issue="CloudTrail trail(s) exist but logging is stopped",
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk=_EVENT_HISTORY_ONLY,
                    arn=covering[0].get('TrailARN', ''),
                ))
            elif not any(complete(i) for i in indexes):
                # data events only (IncludeManagementEvents: false), or read and
                # write split over trails: CloudTrail.1 wants one trail with both
                partial = any(any(coverage(i)) for i in indexes)
                findings.append(Finding(
                    check_id="aws-cloudtrail-001", service="CloudTrail",
                    resource_id=logging[0].get('Name', 'cloudtrail'), region=region, account_id=account_id,
                    issue="CloudTrail trail(s) record no read and write management events",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk=("No single trail records both read and write management events (CloudTrail.1)"
                          if partial else "Control-plane API activity (IAM, security groups ...) is not recorded"),
                    arn=logging[0].get('TrailARN', ''),
                ))
            elif any(t.get('IsMultiRegionTrail') for t in logging) and not any(
                    logging[i].get('IsMultiRegionTrail') and complete(i) for i in indexes):
                # a multi-region trail exists, but none records read and write events
                multi = next(t for t in logging if t.get('IsMultiRegionTrail'))
                findings.append(Finding(
                    check_id="aws-cloudtrail-001", service="CloudTrail",
                    resource_id=multi.get('Name', 'cloudtrail'), region=region, account_id=account_id,
                    issue="Multi-region CloudTrail trail records no read and write management events",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Activity in other regions is only partly logged (CloudTrail.1: read and write)",
                    arn=multi.get('TrailARN', ''),
                ))
            elif not any(logging[i].get('IsMultiRegionTrail') and complete(i) for i in indexes):
                # A stopped multi-region trail covers nothing: only the
                # trails that log count.
                findings.append(Finding(
                    check_id="aws-cloudtrail-001", service="CloudTrail",
                    resource_id="cloudtrail", region=region, account_id=account_id,
                    issue="No multi-region CloudTrail trail",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Activity in other regions goes unlogged",
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings


_EVENT_HISTORY_ONLY = ("No trail records API activity: only the 90-day Event history of management events"
                       " remains (no data events, nothing kept beyond 90 days or delivered to S3 / CloudWatch Logs)")


def _is_logging(ct, trail) -> bool:
    """True unless GetTrailStatus says the trail is not logging.

    A status that cannot be read for a non-permission reason (e.g. an
    organization trail seen from a member account) is treated as logging so
    the check does not report on a guess.
    """
    try:
        status = ct.get_trail_status(Name=trail.get('TrailARN') or trail['Name'])
    except Exception as exc:
        handle_check_error(exc)
        return True
    return bool(status.get('IsLogging', True))


def _management_coverage(ct, trail):
    """(read, write): the management events the trail records (the default:
    both), from its basic or advanced event selectors; unreadable selectors
    count as both."""
    try:
        response = ct.get_event_selectors(TrailName=trail.get('TrailARN') or trail.get('Name'))
    except Exception as exc:
        handle_check_error(exc)   # recorded (throttling, endpoint, permission ...): then assumed yes
        return True, True
    basic = response.get('EventSelectors') or []
    advanced = response.get('AdvancedEventSelectors') or []
    if not basic and not advanced:
        return True, True   # no selectors: the default records read and write management events
    # CloudTrail.1: read AND write management events (a ReadOnly trail misses
    # every call that changes the account). An event matching any selector is
    # logged: read and write may come from different selectors.
    read = write = False
    for s in basic:
        if s.get('IncludeManagementEvents', True):
            mode = s.get('ReadWriteType', 'All')
            read = read or mode in ('All', 'ReadOnly')
            write = write or mode in ('All', 'WriteOnly')
    for selector in advanced:
        fields = selector.get('FieldSelectors') or []
        if not any(f.get('Field') == 'eventCategory' and 'Management' in (f.get('Equals') or []) for f in fields):
            continue
        values = [v for f in fields if f.get('Field') == 'readOnly' for v in (f.get('Equals') or [])]
        read = read or not values or 'true' in values
        write = write or not values or 'false' in values
    return read, write
