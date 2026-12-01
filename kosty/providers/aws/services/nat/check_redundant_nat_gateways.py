from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from datetime import datetime, timedelta, timezone
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-nat-002", service="NAT", provider="aws", finding_type=FindingType.COST, description="Find redundant NAT Gateways in same AZ")
def check_redundant_nat_gateways(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag multiple NAT Gateways in the same AZ — one is enough per AZ.

    The gateway carrying the most traffic is the one to keep; the others are
    reported. An idle extra gateway is then the same resource aws-nat-001
    reports, so its saving is counted once.
    """
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        gateways = list(iter_items(ec2, 'describe_nat_gateways', 'NatGateways', Filters=[{'Name': 'state', 'Values': ['available']}]))
        gateways = [gw for gw in gateways if not excluded_by_tags(gw, kwargs)
                    and gw.get('ConnectivityType', 'public') == 'public']
        subnet_ids = sorted({gw['SubnetId'] for gw in gateways if gw.get('SubnetId')})
        subnet_az = {}
        for start in range(0, len(subnet_ids), 200):
            for subnet in iter_items(ec2, 'describe_subnets', 'Subnets', SubnetIds=subnet_ids[start:start + 200]):
                subnet_az[subnet['SubnetId']] = subnet.get('AvailabilityZone', '')
        # Group per (VPC, AZ): one public NAT per AZ is enough.
        by_az = {}
        for gw in gateways:
            if gw.get('AvailabilityMode') == 'regional' or not gw.get('SubnetId'):
                continue  # a regional NAT gateway spans the AZs: not "same AZ"
            key = (gw.get('VpcId', ''), subnet_az.get(gw.get('SubnetId'), gw.get('SubnetId', '')))
            by_az.setdefault(key, []).append(gw)
        redundant = [gw for group in by_az.values() if len(group) > 1 for gw in group]
        end = datetime.now(timezone.utc)
        traffic = metric_values(session.client('cloudwatch', region_name=region), [
            (gw['NatGatewayId'], 'AWS/NATGateway', 'BytesOutToDestination',
             [{'Name': 'NatGatewayId', 'Value': gw['NatGatewayId']}]) for gw in redundant],
            end - timedelta(days=days), end, 86400, 'Sum') if redundant else {}

        def keep_order(gw):
            # Kept first: known busy (busiest first), then unknown traffic, then
            # known idle (nat-001 reports those); ties: the oldest.
            values = traffic.get(gw['NatGatewayId'])
            total = sum(values) if values is not None else None
            rank = (1, 0) if total is None else ((0, -total) if total > 0 else (2, 0))
            return (rank, str(gw.get('CreateTime', '')), gw['NatGatewayId'])

        for (vpc, az), group in by_az.items():
            for extra in sorted(group, key=keep_order)[1:]:
                findings.append(Finding(
                    check_id="aws-nat-002", service="NAT",
                    resource_id=extra['NatGatewayId'], region=region, account_id=account_id,
                    issue=f"{len(group)} NAT Gateways in {az or 'the same AZ'} ({vpc})",
                    severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    risk="$32.85/mo for a redundant gateway in the same AZ",
                    monthly_savings=32.85,
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
