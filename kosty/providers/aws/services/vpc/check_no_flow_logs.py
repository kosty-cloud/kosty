from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-vpc-001",
    service="VPC",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find VPCs without Flow Logs enabled",
)
def check_no_flow_logs(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag VPCs with no network traffic visibility."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        vpcs = list(iter_items(ec2, 'describe_vpcs', 'Vpcs'))
        flow_logs = list(iter_items(ec2, 'describe_flow_logs', 'FlowLogs'))
        logged = {fl['ResourceId'] for fl in flow_logs if fl.get('ResourceId', '').startswith('vpc-')}

        for vpc in vpcs:
            # A VPC shared through RAM: participants can describe it but cannot
            # see or create its flow logs (the owner account is checked).
            if vpc.get('OwnerId') and vpc['OwnerId'] != account_id:
                continue
            if vpc['VpcId'] not in logged:
                name = next((t['Value'] for t in vpc.get('Tags', []) if t['Key'] == 'Name'), vpc['VpcId'])
                findings.append(Finding(
                    check_id="aws-vpc-001", service="VPC",
                    resource_id=vpc['VpcId'], resource_name=name,
                    region=region, account_id=account_id,
                    issue="VPC Flow Logs not enabled",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="No network traffic visibility — blind to lateral movement",
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
