from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-nat-001",
    service="NAT",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find NAT Gateways with zero traffic",
)
def check_unused_nat_gateways(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag NAT Gateways processing no bytes over the analysis period."""
    from datetime import datetime, timedelta, timezone
    ec2 = session.client('ec2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        gateways = list(iter_items(ec2, 'describe_nat_gateways', 'NatGateways',
                                   Filters=[{'Name': 'state', 'Values': ['available']}]))
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)

        gateways = [gw for gw in gateways if not excluded_by_tags(gw, kwargs)
                    and not created_after(gw.get('CreateTime'), start)]  # too new to judge
        # A regional NAT gateway publishes its metrics per AZ (NatGatewayId +
        # AvailabilityZone, VPC user guide); a NatGatewayId-only query returned
        # nothing and made it "idle". Its series are listed (ListMetrics) rather
        # than guessed from its addresses: every AZ it used in the window, in the
        # form CloudWatch uses. No series: traffic unknown, not judged.
        series = {}
        for gw in gateways:
            gid = gw['NatGatewayId']
            if gw.get('AvailabilityMode') == 'regional':
                found = []
                try:
                    for metric in iter_items(cw, 'list_metrics', 'Metrics', Namespace='AWS/NATGateway',
                                             MetricName='BytesOutToDestination',
                                             Dimensions=[{'Name': 'NatGatewayId', 'Value': gid}]):
                        dims = sorted(metric.get('Dimensions') or [], key=lambda d: d.get('Name', ''))
                        found.append(((gid,) + tuple(d.get('Value') for d in dims), dims))
                except Exception as _exc:
                    # This gateway's traffic is unknown; the others are still judged.
                    handle_check_error(_exc)
                    found = []
                series[gid] = sorted(found, key=lambda entry: entry[0])
            else:
                series[gid] = [(gid, [{'Name': 'NatGatewayId', 'Value': gid}])]

        def query(gateway_ids):
            return [(key, 'AWS/NATGateway', 'BytesOutToDestination', dims)
                    for gid in gateway_ids for key, dims in series[gid]]
        regional_ids = {gw['NatGatewayId'] for gw in gateways if gw.get('AvailabilityMode') == 'regional'}
        zonal = query([gw['NatGatewayId'] for gw in gateways if gw['NatGatewayId'] not in regional_ids])
        regional = query(sorted(regional_ids))
        # ListMetrics only lists series with data in the last 14 days: an AZ a
        # regional gateway left earlier is not listed, so it is judged on 14 days.
        regional_days = min(days, 14)
        traffic = metric_values(cw, zonal, start, end, 86400, 'Sum') if zonal else {}
        if regional:
            traffic.update(metric_values(cw, regional, max(start, end - timedelta(days=regional_days)), end,
                                         86400, 'Sum'))
        for gw in gateways:
            try:
                keys = [key for key, _dims in series[gw['NatGatewayId']]]
                if not keys or any(key not in traffic for key in keys):
                    continue  # metric unknown (error recorded, or no AZ yet), not zero traffic
                total = sum(sum(traffic[key]) for key in keys)
                if total == 0:
                    # A regional NAT gateway is billed per AZ it is active in
                    # (addresses associated or being associated).
                    zones = {a.get('AvailabilityZone') for a in gw.get('NatGatewayAddresses') or []
                             if a.get('AvailabilityZone') and a.get('Status', 'succeeded') in ('succeeded', 'associating')
                             } if gw.get('AvailabilityMode') == 'regional' else set()
                    if gw.get('AvailabilityMode') == 'regional' and not zones:
                        continue  # active in no AZ: no hourly charge
                    monthly = round(32.85 * max(1, len(zones)), 2)
                    findings.append(Finding(
                        check_id="aws-nat-001", service="NAT",
                        resource_id=gw['NatGatewayId'], region=region, account_id=account_id,
                        issue=f"NAT Gateway unused ({regional_days if gw['NatGatewayId'] in regional_ids else days}"
                              " days, 0 bytes)",
                        severity=Severity.HIGH, finding_type=FindingType.COST,
                        risk=(f"Waste ${monthly:,.2f}/mo ($32.85 per AZ, {len(zones)} AZs)" if len(zones) > 1
                              else "Waste $32.85/mo per idle NAT Gateway"),
                        monthly_savings=monthly,
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
