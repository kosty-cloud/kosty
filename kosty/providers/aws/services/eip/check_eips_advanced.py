from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.sg_utils import covered_ports, is_world_open, security_groups_contained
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
        addresses = [a for a in ec2.describe_addresses().get('Addresses', [])
                     if a.get('InstanceId') and not excluded_by_tags(a, kwargs)]
        # Batched lookups: one DescribeInstances per 500 instances and one
        # DescribeSecurityGroups per 200 groups, not one of each per address.
        instance_ids = sorted({a['InstanceId'] for a in addresses})
        instances = {}

        def describe(ids):
            for res in iter_items(ec2, 'describe_instances', 'Reservations', InstanceIds=ids):
                for inst in res['Instances']:
                    instances[inst['InstanceId']] = inst

        for start in range(0, len(instance_ids), 500):
            chunk = instance_ids[start:start + 500]
            try:
                describe(chunk)
            except Exception as exc:
                if error_code(exc) != 'InvalidInstanceID.NotFound':
                    raise
                # An instance terminated since DescribeAddresses fails the whole
                # call: describe the batch one instance at a time.
                for instance_id in chunk:
                    try:
                        describe([instance_id])
                    except Exception as single:
                        if error_code(single) != 'InvalidInstanceID.NotFound':
                            handle_check_error(single)
        groups = security_groups_contained(
            ec2, [sg['GroupId'] for inst in instances.values() for sg in inst.get('SecurityGroups', [])])
        for addr in addresses:
            try:
                for inst in [instances[addr['InstanceId']]] if addr['InstanceId'] in instances else []:
                    group_ids = [sg['GroupId'] for sg in inst.get('SecurityGroups', [])]
                    if not group_ids:
                        continue
                    open_ports = []
                    for sg_detail in (groups[g] for g in group_ids if g in groups):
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
