from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error, is_absent_resource_error
from kosty.providers.aws.pagination import iter_items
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
            severity, risk = _without_trail(ct, region)
            findings.append(Finding(
                check_id="aws-cloudtrail-001", service="CloudTrail",
                resource_id="cloudtrail", region=region, account_id=account_id,
                issue="No CloudTrail trail configured",
                severity=severity, finding_type=FindingType.SECURITY, risk=risk,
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
                severity, risk = _without_trail(ct, region)
                findings.append(Finding(
                    check_id="aws-cloudtrail-001", service="CloudTrail",
                    resource_id=covering[0].get('Name', 'cloudtrail'), region=region,
                    account_id=account_id,
                    issue="CloudTrail trail(s) exist but logging is stopped",
                    severity=severity, finding_type=FindingType.SECURITY, risk=risk,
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


# Not "blind": the Event history keeps the last 90 days of management events of each
# region, always on, separate from any trail (CloudTrail User Guide, "Working with
# CloudTrail event history") (lot 176). A CloudTrail Lake event data store records events
# too, kept up to 3,653 days (CloudTrail User Guide, "Working with AWS CloudTrail Lake"),
# but ListEventDataStores "returns information about all event data stores in the account,
# in the current Region" (CloudTrail API Reference): a multi-region store of another
# region is not seen from here (lot 179). Nor is an organization event data store from a
# member account: "Member accounts can't see the organization event data store" (CloudTrail
# User Guide, "Understanding organization event data stores"), so the text names it without
# claiming it absent (lot 182). An organization trail is listed in member accounts
# ("Creating a trail for an organization": they see it with describe-trails) and counts above.
_ORGANIZATION_STORE = "an organization event data store (member accounts do not see it)"
_EVENT_HISTORY_ONLY = ("No trail or CloudTrail Lake event data store of this region records management events:"
                       f" unless a multi-region event data store of another region or {_ORGANIZATION_STORE} does,"
                       " only the 90-day Event history of management events remains (no data events, nothing kept"
                       " beyond 90 days or delivered to S3 / CloudWatch Logs)")
_LAKE_UNKNOWN = ("No trail records API activity and the CloudTrail Lake event data stores could not be read:"
                 f" unless one of them or {_ORGANIZATION_STORE} records management events, only the 90-day Event"
                 " history of them remains (no data events, nothing kept beyond 90 days or delivered to S3 /"
                 " CloudWatch Logs)")


def _without_trail(ct, region):
    """(severity, risk) when no trail logs in the region, from the CloudTrail Lake
    event data stores of the region that ingest (Status ENABLED) and select
    management events (lot 179): every read and write one (in one store or
    across several), MEDIUM (the events are kept and queryable; no trail
    delivers them to S3 / CloudWatch Logs, which CloudTrail.1 wants); only part
    of them (read or write only, or narrowed by event name, source, user ...),
    HIGH; none, CRITICAL; a store that cannot be read (error recorded),
    CRITICAL, the text saying they could not be read, unless the others record
    them all; one deleted meanwhile (EventDataStoreNotFoundException) is
    skipped. ListEventDataStores no longer returns a store's Status nor its
    selectors (botocore's model: "no longer returned by ListEventDataStores"):
    each store listed is read with GetEventDataStore. A store counts for
    *region* when MultiRegionEnabled is true or its ARN names *region*: the
    store "includes events from all Regions, or only from the Region in which
    the event data store is created" (CloudTrail API Reference,
    CreateEventDataStore, MultiRegionEnabled)."""
    stores, unreadable = [], False
    try:
        for listed in iter_items(ct, 'list_event_data_stores', 'EventDataStores'):
            try:
                store = ct.get_event_data_store(EventDataStore=listed.get('EventDataStoreArn') or listed['Name'])
            except Exception as exc:
                if is_absent_resource_error(exc):
                    continue   # deleted since it was listed: records nothing
                handle_check_error(exc)
                unreadable = True
                continue
            if store.get('Status') == 'ENABLED' and (
                    store.get('MultiRegionEnabled') is True
                    or _arn_region(store.get('EventDataStoreArn')) == region):
                stores.append(store)
    except Exception as exc:
        handle_check_error(exc)
        return Severity.CRITICAL, _LAKE_UNKNOWN
    covered = [(store, _store_coverage(store.get('AdvancedEventSelectors') or [])) for store in stores]
    if any(read for _, (read, _w, _s) in covered) and any(write for _, (_r, write, _s) in covered):
        # (all read events in one store, all write events in another: both are kept)
        return Severity.MEDIUM, (
            "No trail delivers API activity to S3 or CloudWatch Logs (CloudTrail.1 wants a multi-region trail);"
            f" CloudTrail Lake event data store(s) {_names([store for store, (r, w, _s) in covered if r or w])}"
            " record the read and write management events")
    if unreadable:
        return Severity.CRITICAL, _LAKE_UNKNOWN
    partial = [(store, 'all read events' if read else 'all write events' if write else 'selected events only')
               for store, (read, write, some) in covered if some]
    if partial:
        return Severity.HIGH, (
            "No trail records API activity; CloudTrail Lake event data store(s) "
            + ', '.join(f"{_names([store])} ({kind})" for store, kind in partial)
            + " record part of the management events (CloudTrail.1: read and write)")
    return Severity.CRITICAL, _EVENT_HISTORY_ONLY


def _arn_region(arn) -> str:
    """The region field of *arn* ('' when it is no ARN)."""
    parts = str(arn or '').split(':', 5)
    return parts[3] if len(parts) == 6 and parts[0] == 'arn' else ''


def _names(stores) -> str:
    return ', '.join(str(store.get('Name') or store.get('EventDataStoreArn')) for store in stores)


# The fields an event data store selector may hold and still select every management
# event (of one readOnly side): any other (eventName, eventSource, eventType,
# userIdentity.arn, sessionCredentialFromConsole ...: CloudTrail API Reference,
# "AdvancedFieldSelector") or operator (StartsWith, NotEquals ...) narrows it (lot 179).
_WHOLE_FIELDS = ('eventCategory', 'readOnly')


def _store_coverage(advanced):
    """(read, write, some): whether these event data store selectors select every
    read / every write management event, and some management events at all."""
    read = write = some = False
    for selector in advanced:
        fields = selector.get('FieldSelectors') or []
        if not any(f.get('Field') == 'eventCategory' and 'Management' in (f.get('Equals') or []) for f in fields):
            continue
        some = True
        if any(f.get('Field') not in _WHOLE_FIELDS or set(f) - {'Field', 'Equals'} for f in fields):
            continue   # narrowed: part of the management events
        values = [v for f in fields if f.get('Field') == 'readOnly' for v in (f.get('Equals') or [])]
        read = read or not values or 'true' in values
        write = write or not values or 'false' in values
    return read, write, some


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
    advanced_read, advanced_write = _selected_management(advanced)
    return read or advanced_read, write or advanced_write


def _selected_management(advanced):
    """(read, write): the management events these advanced event selectors of a
    trail select; none selected without selectors."""
    read = write = False
    for selector in advanced:
        fields = selector.get('FieldSelectors') or []
        if not any(f.get('Field') == 'eventCategory' and 'Management' in (f.get('Equals') or []) for f in fields):
            continue
        values = [v for f in fields if f.get('Field') == 'readOnly' for v in (f.get('Equals') or [])]
        read = read or not values or 'true' in values
        write = write or not values or 'false' in values
    return read, write
