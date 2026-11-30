from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_instances, iter_items
from kosty.providers.aws.sg_utils import covered_ports, is_world_open, world_sources
from typing import Dict, Iterable, List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

DB_PORTS = (3306, 5432, 1433, 27017)


def _world_open_groups(ec2, ports: Iterable[int]) -> Dict[str, List[str]]:
    """Map GroupId -> internet sources for SGs opening any of *ports*.

    Handles port ranges, all-traffic (protocol -1) rules and IPv6 ::/0.
    """
    ports = tuple(ports)
    open_groups: Dict[str, List[str]] = {}
    for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
        for rule in sg.get('IpPermissions', []):
            if covered_ports(rule, ports) and is_world_open(rule):
                sources = open_groups.setdefault(sg['GroupId'], [])
                for source in world_sources(rule):
                    if source not in sources:
                        sources.append(source)
    return open_groups


def _instances_behind(ec2, open_groups, kwargs):
    """Yield (instance, sources) for instances attached to an open group."""
    if not open_groups:
        return
    for inst in iter_instances(ec2):
        if excluded_by_tags(inst, kwargs) or not _reachable(inst):
            continue
        # A rule for an address family the instance does not have exposes
        # nothing: ::/0 on an IPv4-only instance, 0.0.0.0/0 on an IPv6-only one.
        reachable_from = _public_families(inst)
        sources = []
        for sg in inst.get('SecurityGroups', []):
            for source in open_groups.get(sg['GroupId'], []):
                if source not in sources and source in reachable_from:
                    sources.append(source)
        if sources:
            yield inst, ' and '.join(sources)


def _public_families(inst):
    """The internet sources that can reach *inst*: '0.0.0.0/0' and/or '::/0'."""
    enis = inst.get('NetworkInterfaces', []) or []
    families = set()
    if inst.get('PublicIpAddress') or any((eni.get('Association') or {}).get('PublicIp') for eni in enis):
        families.add('0.0.0.0/0')
    if inst.get('Ipv6Address') or any(eni.get('Ipv6Addresses') for eni in enis):
        families.add('::/0')
    return families


def _reachable(inst) -> bool:
    """Running (or starting) with a public IPv4 or an IPv6 address.

    A stopped instance or one in a private subnet is not reachable from the
    internet whatever its security group says (sg-001/002/004 report the
    group itself).
    """
    if (inst.get('State') or {}).get('Name', 'running') not in ('running', 'pending'):
        return False
    if inst.get('PublicIpAddress'):
        return True
    for eni in inst.get('NetworkInterfaces', []) or []:
        if (eni.get('Association') or {}).get('PublicIp') or eni.get('Ipv6Addresses'):
            return True
    return False


def _open_port_findings(session, region, kwargs, ports, check_id, label, risk):
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        open_groups = _world_open_groups(ec2, ports)
        for inst, sources in _instances_behind(ec2, open_groups, kwargs):
            findings.append(Finding(
                check_id=check_id, service="EC2",
                resource_id=inst['InstanceId'], region=region, account_id=account_id,
                issue=f"{label} open to {sources}",
                severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                risk=risk,
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-ec2-005", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances with SSH open to 0.0.0.0/0")
def check_ssh_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag instances reachable on port 22 from the entire internet."""
    return _open_port_findings(session, region, kwargs, (22,), "aws-ec2-005",
                               "SSH port 22", "Brute force attacks (38k/day avg)")


@register_check(check_id="aws-ec2-006", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances with RDP open to 0.0.0.0/0")
def check_rdp_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag instances reachable on port 3389 from the entire internet."""
    return _open_port_findings(session, region, kwargs, (3389,), "aws-ec2-006",
                               "RDP port 3389", "Brute force and ransomware vector")


@register_check(check_id="aws-ec2-007", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find instances with database ports open to internet")
def check_database_ports_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag instances exposing MySQL/PostgreSQL/MSSQL/MongoDB to the world."""
    return _open_port_findings(session, region, kwargs, DB_PORTS, "aws-ec2-007",
                               "Database ports", "Unauthorized database access from internet")
