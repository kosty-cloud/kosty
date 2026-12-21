import re
from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.sg_utils import WORLD_IPV4, security_groups_contained, world_open_port_sources
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services._pricing import PUBLIC_IPV4_MONTHLY, is_byoip
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-eip-002", service="EIP", provider="aws", finding_type=FindingType.COST, description="Find EIPs attached to stopped instances")
def check_eips_on_stopped_instances(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag EIPs billing on instances that aren't running."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        addresses = [a for a in ec2.describe_addresses().get('Addresses', [])
                     if a.get('InstanceId') and not excluded_by_tags(a, kwargs)]
        instances = _instances_by_id(ec2, [a['InstanceId'] for a in addresses])
        cutoff = datetime.now(timezone.utc) - timedelta(hours=1)
        for addr in addresses:
            inst = instances.get(addr['InstanceId'])
            if inst is None or (inst.get('State') or {}).get('Name') != 'stopped':
                continue  # running, or stopping / starting: not a parked address
            stopped_at = _stopped_at(inst)
            if stopped_at is not None and stopped_at > cutoff:
                continue  # stopped a moment ago (reboot, maintenance)
            findings.append(Finding(
                check_id="aws-eip-002", service="EIP",
                resource_id=addr.get('AllocationId', addr.get('PublicIp', '')),
                region=region, account_id=account_id,
                issue=f"EIP on stopped instance {addr['InstanceId']}",
                severity=Severity.MEDIUM, finding_type=FindingType.COST,
                risk=("BYOIP address: no IPv4 charge, but held by a stopped instance" if is_byoip(addr)
                      else "$3.65/mo — the public IPv4 is billed while the instance is stopped"),
                monthly_savings=0 if is_byoip(addr) else PUBLIC_IPV4_MONTHLY,
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _stopped_at(inst):
    """When the instance stopped, from StateTransitionReason '... (YYYY-MM-DD HH:MM:SS GMT)'."""
    match = re.search(r'\((\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) GMT\)', inst.get('StateTransitionReason', ''))
    if not match:
        return None
    return datetime.strptime(match.group(1), '%Y-%m-%d %H:%M:%S').replace(tzinfo=timezone.utc)


def _instances_by_id(ec2, instance_ids):
    """{InstanceId: instance}, one DescribeInstances per 500 ids.

    An instance terminated since DescribeAddresses (InvalidInstanceID.NotFound)
    fails the whole call: the batch is then read one instance at a time.
    """
    ids = sorted(set(instance_ids))
    instances = {}

    def describe(chunk):
        for res in iter_items(ec2, 'describe_instances', 'Reservations', InstanceIds=chunk):
            for inst in res['Instances']:
                instances[inst['InstanceId']] = inst

    for start in range(0, len(ids), 500):
        chunk = ids[start:start + 500]
        try:
            describe(chunk)
        except Exception as exc:
            if error_code(exc) != 'InvalidInstanceID.NotFound':
                raise
            for instance_id in chunk:
                try:
                    describe([instance_id])
                except Exception as single:
                    if error_code(single) != 'InvalidInstanceID.NotFound':
                        handle_check_error(single)
    return instances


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
        instances = _instances_by_id(ec2, [a['InstanceId'] for a in addresses])
        groups = security_groups_contained(
            ec2, [g for addr in addresses if addr['InstanceId'] in instances
                  for g in _address_group_ids(addr, instances[addr['InstanceId']])])
        for addr in addresses:
            try:
                for inst in [instances[addr['InstanceId']]] if addr['InstanceId'] in instances else []:
                    group_ids = _address_group_ids(addr, inst)
                    if not group_ids:
                        continue
                    # The rules of all the interface's groups together (0.0.0.0/1 in one
                    # + 128.0.0.0/1 in another is the internet). An Elastic IP is IPv4:
                    # ::/0 rules do not expose it.
                    rules = [rule for g in group_ids if g in groups for rule in groups[g].get('IpPermissions', [])]
                    open_ports = [port for port, sources in world_open_port_sources(rules, (22, 3389)).items()
                                  if WORLD_IPV4 in sources]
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


def _address_group_ids(addr, inst) -> list:
    """The security groups guarding Elastic IP *addr*: those of the interface it is
    associated with (an instance's interfaces may have different groups), else the
    instance's."""
    for eni in inst.get('NetworkInterfaces') or []:
        if addr.get('NetworkInterfaceId') and eni.get('NetworkInterfaceId') == addr['NetworkInterfaceId'] \
                and 'Groups' in eni:
            return [g['GroupId'] for g in eni.get('Groups') or [] if g.get('GroupId')]
    return [sg['GroupId'] for sg in inst.get('SecurityGroups', [])]
