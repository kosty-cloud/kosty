from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.sg_utils import (WORLD_IPV4, WORLD_IPV6, covered_ports, describe_sources, is_world_open,
                                          port_sources_text, rule_is_all_ports, world_open_port_sources,
                                          world_open_runs)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

ADMIN_PORTS = (22, 3389)


@register_check(check_id="aws-sg-001", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find security groups with SSH/RDP open to 0.0.0.0/0")
def check_ssh_rdp_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag SGs allowing admin port access from the internet."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            for rule in sg.get('IpPermissions', []):
                ports = covered_ports(rule, ADMIN_PORTS)
                if ports and is_world_open(rule):
                    port = '/'.join(str(p) for p in ports)
                    findings.append(Finding(
                        check_id="aws-sg-001", service="SG",
                        resource_id=sg['GroupId'], region=region, account_id=account_id,
                        issue=f"Port {port} open to {describe_sources(rule)}",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Brute force attacks from the internet",
                        resource_name=sg.get('GroupName', ''),
                    ))
                    break
            else:
                # No rule alone, several together: 0.0.0.0/1 + 128.0.0.0/1 on the port
                open_ports = world_open_port_sources(sg.get('IpPermissions', []), ADMIN_PORTS)
                if open_ports:
                    findings.append(Finding(
                        check_id="aws-sg-001", service="SG",
                        resource_id=sg['GroupId'], region=region, account_id=account_id,
                        issue=f"Port {'/'.join(str(p) for p in sorted(open_ports))} open to "
                              f"{port_sources_text(open_ports)} (several rules together)",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Brute force attacks from the internet",
                        resource_name=sg.get('GroupName', ''),
                    ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-sg-002", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find security groups with all ports open to 0.0.0.0/0")
def check_all_ports_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag SGs with unrestricted inbound access."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            for rule in sg.get('IpPermissions', []):
                if rule_is_all_ports(rule) and is_world_open(rule):
                    what = "All traffic" if str(rule.get('IpProtocol')) == '-1' else f"All {rule.get('IpProtocol')} ports"
                    findings.append(Finding(
                        check_id="aws-sg-002", service="SG",
                        resource_id=sg['GroupId'], region=region, account_id=account_id,
                        issue=f"{what} open to {describe_sources(rule)}",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Entire instance exposed to the internet",
                        resource_name=sg.get('GroupName', ''),
                    ))
                    break
            else:
                # No rule alone, several together (0.0.0.0/1 + 128.0.0.0/1 on every port)
                for protocol in ('tcp', 'udp'):
                    sources = [w for w in (WORLD_IPV4, WORLD_IPV6)
                               if any(start <= 1 and end >= 65535
                                      for start, end in world_open_runs(sg.get('IpPermissions', []), protocol, w))]
                    if sources:
                        findings.append(Finding(
                            check_id="aws-sg-002", service="SG",
                            resource_id=sg['GroupId'], region=region, account_id=account_id,
                            issue=f"All {protocol} ports open to {' and '.join(sources)} (several rules together)",
                            severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                            risk="Entire instance exposed to the internet",
                            resource_name=sg.get('GroupName', ''),
                        ))
                        break
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-sg-003", service="SG", provider="aws", finding_type=FindingType.COST, description="Find security groups not attached to any resource")
def check_unused_security_groups(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag orphaned SGs adding clutter and confusion."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        all_sgs = {sg['GroupId']: sg for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups')}
        attached = set()
        for eni in iter_items(ec2, 'describe_network_interfaces', 'NetworkInterfaces'):
            for sg in eni.get('Groups', []):
                attached.add(sg['GroupId'])
        # The other groups of the account each group's rules reference (a rule of the group
        # on itself does not count; a peered VPC's stale rule in another account is not
        # listed here, nor does it block deletion).
        references = {sg_id: {pair['GroupId']
                              for rule in (sg.get('IpPermissions') or []) + (sg.get('IpPermissionsEgress') or [])
                              for pair in rule.get('UserIdGroupPairs') or []
                              if pair.get('GroupId') and pair['GroupId'] != sg_id}
                      for sg_id, sg in all_sgs.items()}
        # In use: attached to a network interface, or referenced by a group in use (in turn).
        # A referenced group cannot be deleted while the rule exists ("The security group
        # can't be referenced by a rule in another security group", Amazon VPC User Guide,
        # "Delete a security group"; DependencyViolation), but a rule of an unused group
        # carries no traffic: the pair of unattached groups whose rules reference each other
        # (web's egress to db, db's ingress from web) is unused, the risk names the rules
        # to remove first.
        used_sgs = set(attached)
        pending = list(attached)
        while pending:
            for ref in references.get(pending.pop(), ()):
                if ref not in used_sgs:
                    used_sgs.add(ref)
                    pending.append(ref)
        for sg_id in sorted(set(all_sgs) - used_sgs):
            sg_detail = all_sgs[sg_id]
            if excluded_by_tags(sg_detail, kwargs):
                continue
            if sg_detail['GroupName'] == 'default':
                continue
            referrers = sorted(other for other, refs in references.items() if sg_id in refs)
            findings.append(Finding(
                check_id="aws-sg-003", service="SG",
                resource_id=sg_id, region=region, account_id=account_id,
                issue="Security group not attached to any ENI",
                severity=Severity.LOW, finding_type=FindingType.COST,
                # Launch templates (an Auto Scaling group at zero capacity) and launch
                # configurations are not read: their versions carry user data, which the
                # documented policy does not grant (ec2:DescribeLaunchTemplateVersions)
                risk=("Not attached to any network interface nor referenced by a group in use: likely"
                      " unused, adds confusion during audits (launch templates and launch configurations"
                      " are not read: check them before deleting it)"
                      + (f" (referenced by rules of unused groups: {_first_ids(referrers)}; remove those"
                         " rules before deleting it)" if referrers else "")),
                resource_name=sg_detail.get('GroupName', ''),
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _first_ids(ids, shown=3) -> str:
    """The first *shown* of *ids*, and how many more."""
    return ', '.join(ids[:shown]) + (f" and {len(ids) - shown} more" if len(ids) > shown else "")
