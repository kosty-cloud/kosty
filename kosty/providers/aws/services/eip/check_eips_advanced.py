from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.sg_utils import covered_ports, is_world_open
from kosty.providers.aws.pagination import iter_items
from typing import List


@register_check(check_id="aws-eip-002", service="EIP", provider="aws", finding_type=FindingType.COST, description="Find EIPs attached to stopped instances")
def check_eips_on_stopped_instances(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag EIPs billing on instances that aren't running."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for addr in ec2.describe_addresses().get('Addresses', []):
            if excluded_by_tags(addr, kwargs):
                continue
            instance_id = addr.get('InstanceId')
            if not instance_id:
                continue
            try:
                instances = ec2.describe_instances(InstanceIds=[instance_id])
                for res in instances['Reservations']:
                    for inst in res['Instances']:
                        if inst['State']['Name'] != 'running':
                            findings.append(Finding(
                                check_id="aws-eip-002", service="EIP",
                                resource_id=addr.get('AllocationId', addr.get('PublicIp', '')),
                                region=region, account_id=account_id,
                                issue=f"EIP on stopped instance {instance_id}",
                                severity=Severity.MEDIUM, finding_type=FindingType.COST,
                                risk="$3.60/mo — EIP billed when instance is stopped",
                                monthly_savings=3.60,
                            ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-eip-003", service="EIP", provider="aws", finding_type=FindingType.SECURITY, description="Find EIPs on instances with dangerous SG rules")
def check_eips_with_dangerous_sg(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag public IPs on instances with SSH/RDP open to the world."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for addr in ec2.describe_addresses().get('Addresses', []):
            if excluded_by_tags(addr, kwargs):
                continue
            instance_id = addr.get('InstanceId')
            if not instance_id:
                continue
            try:
                for res in iter_items(ec2, 'describe_instances', 'Reservations', InstanceIds=[instance_id]):
                    for inst in res['Instances']:
                        group_ids = [sg['GroupId'] for sg in inst.get('SecurityGroups', [])]
                        if not group_ids:
                            continue
                        open_ports = []
                        for sg_detail in ec2.describe_security_groups(GroupIds=group_ids)['SecurityGroups']:
                            for rule in sg_detail.get('IpPermissions', []):
                                if is_world_open(rule):
                                    open_ports.extend(p for p in covered_ports(rule, (22, 3389))
                                                      if p not in open_ports)
                        if open_ports:
                            port = '/'.join(str(p) for p in sorted(open_ports))
                            findings.append(Finding(
                                check_id="aws-eip-003", service="EIP",
                                resource_id=addr.get('PublicIp', ''),
                                region=region, account_id=account_id,
                                issue=f"EIP {addr.get('PublicIp')} on instance with port {port} open to internet",
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk="Public IP + open admin port = brute force target",
                            ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
