from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

ZONE_PRICE = 0.50         # $ per hosted zone a month, the first 25 of an account
EXTRA_ZONE_PRICE = 0.10   # $ per hosted zone a month beyond them
FULL_PRICE_ZONES = 25


@register_check(
    check_id="aws-route53-001",
    service="Route53",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find hosted zones with no record sets beyond NS/SOA",
    region_scope="global",
)
def check_unused_hosted_zones(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag hosted zones that contain only the default NS and SOA records."""
    route53 = session.client('route53')
    account_id = get_account_id(session)
    findings = []

    try:
        zones = list(iter_items(route53, 'list_hosted_zones', 'HostedZones'))
        empty = []
        for zone in zones:
            try:
                records = route53.list_resource_record_sets(
                    HostedZoneId=zone['Id'], MaxItems='10'
                )
                apex = zone['Name']
                # NS records below the apex delegate a subdomain: the zone is in use.
                non_default = [r for r in records['ResourceRecordSets']
                               if r['Type'] not in ('NS', 'SOA') or (r['Type'] == 'NS' and r['Name'] != apex)]
                if not non_default:
                    empty.append(zone)
            except Exception as _exc:
                handle_check_error(_exc)
                continue
        # Route 53 bills $0.50 per hosted zone a month for the first 25 hosted
        # zones and $0.10 for each additional one
        # (https://aws.amazon.com/route53/pricing/): deleting the empty zones
        # first removes the zones beyond 25, the $0.10 ones.
        cheap = min(len(empty), max(len(zones) - FULL_PRICE_ZONES, 0))
        total = round(cheap * EXTRA_ZONE_PRICE + (len(empty) - cheap) * ZONE_PRICE, 2)
        tiers = (f"Route 53 bills ${ZONE_PRICE:.2f}/mo for each of an account's first {FULL_PRICE_ZONES} hosted"
                 f" zones and ${EXTRA_ZONE_PRICE:.2f} for the others; this account has {len(zones)} hosted zones,"
                 f" deleting the {len(empty)} empty zone(s) saves ${total:.2f}/mo")
        for i, zone in enumerate(empty):
            price = EXTRA_ZONE_PRICE if i < cheap else ZONE_PRICE
            linked = zone.get('LinkedService')
            findings.append(Finding(
                check_id="aws-route53-001", service="Route53",
                # Zones can share a name (public and private, or a zone
                # re-created): the zone id tells them apart.
                resource_id=str(zone['Id']).rsplit('/', 1)[-1],
                resource_name=zone['Name'].rstrip('.') + (' (private)' if (zone.get('Config') or {}).get('PrivateZone') else ''),
                region='global', account_id=account_id,
                issue=f"Hosted zone with no custom records",
                severity=Severity.LOW, finding_type=FindingType.COST,
                risk=(f"${price:.2f}/mo: {tiers}" if not linked else
                      f"${price:.2f}/mo; created by {linked.get('ServicePrincipal', 'another service')}"
                      f": it goes away with that service's resource (a Cloud Map namespace). {tiers}"),
                monthly_savings=price,
            ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
