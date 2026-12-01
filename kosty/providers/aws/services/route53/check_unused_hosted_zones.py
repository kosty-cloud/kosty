from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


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
                    findings.append(Finding(
                        check_id="aws-route53-001", service="Route53",
                        # Zones can share a name (public and private, or a zone
                        # re-created): the zone id tells them apart.
                        resource_id=str(zone['Id']).rsplit('/', 1)[-1],
                        resource_name=zone['Name'].rstrip('.') + (' (private)' if (zone.get('Config') or {}).get('PrivateZone') else ''),
                        region='global', account_id=account_id,
                        issue=f"Hosted zone with no custom records",
                        severity=Severity.LOW, finding_type=FindingType.COST,
                        risk=("$0.50/mo per unused hosted zone" if not zone.get('LinkedService') else
                              f"$0.50/mo; created by {zone['LinkedService'].get('ServicePrincipal', 'another service')}"
                              f": it goes away with that service's resource (a Cloud Map namespace)"),
                        monthly_savings=0.50,
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
