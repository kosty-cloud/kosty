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
                risk="Zero audit trail — blind to all API activity",
            ))
        else:
            logging = [t for t in covering if _is_logging(ct, t)]
            if not logging:
                findings.append(Finding(
                    check_id="aws-cloudtrail-001", service="CloudTrail",
                    resource_id=covering[0].get('Name', 'cloudtrail'), region=region,
                    account_id=account_id,
                    issue="CloudTrail trail(s) exist but logging is stopped",
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk="No API activity is being recorded",
                    arn=covering[0].get('TrailARN', ''),
                ))
            elif not any(t.get('IsMultiRegionTrail') for t in logging):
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
