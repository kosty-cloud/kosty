from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-route53-002",
    service="Route53",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find public hosted zones without DNSSEC signing",
    region_scope="global",
)
def check_dnssec(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag public hosted zones that do not sign their records with DNSSEC.

    Without DNSSEC a resolver cannot verify that an answer for the zone is
    authentic, so the domain is open to DNS spoofing / cache poisoning. Private
    zones are not checked — DNSSEC does not apply to them. Advisory (LOW).
    """
    route53 = session.client('route53')
    account_id = get_account_id(session)
    findings = []
    try:
        for zone in iter_items(route53, 'list_hosted_zones', 'HostedZones'):
            try:
                if (zone.get('Config') or {}).get('PrivateZone'):
                    continue
                status = route53.get_dnssec(HostedZoneId=zone['Id'])
                if (status.get('Status') or {}).get('ServeSignature') == 'SIGNING':
                    continue
                name = zone['Name'].rstrip('.')
                findings.append(Finding(
                    check_id="aws-route53-002", service="Route53",
                    resource_id=name or zone['Id'], region=region, account_id=account_id,
                    issue=f"Public hosted zone {name} has DNSSEC signing disabled",
                    severity=Severity.LOW, finding_type=FindingType.SECURITY,
                    risk="The domain is open to DNS spoofing / cache poisoning without DNSSEC",
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
