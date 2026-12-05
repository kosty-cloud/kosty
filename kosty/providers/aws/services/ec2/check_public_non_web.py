from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_instances
from kosty.providers.aws.sg_utils import (WORLD_IPV4, covered_ports, public_interfaces, public_ipv4,
                                          rule_is_all_ports, security_groups_contained)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ec2-008", service="EC2", provider="aws", finding_type=FindingType.SECURITY, description="Find public IPs on non-web instances")
def check_public_non_web(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag instances with public IPs that don't serve web traffic — unnecessary exposure."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    web_ports = (80, 443, 8080, 8443)
    try:
        # A public IPv4 on any interface or private IP (an Elastic IP on eth1 too),
        # read with the groups of the interfaces that carry one.
        instances = [i for i in iter_instances(ec2) if public_ipv4(i) and not excluded_by_tags(i, kwargs)]
        groups_by_id = security_groups_contained(ec2, [g for i in instances for g in _ipv4_group_ids(i)])
        for inst in instances:
            # A "web" instance has a rule opening a web port. An all-ports
            # rule (protocol -1 / 0-65535) technically covers 80/443 but is not
            # evidence of a web server — it is the exposure this check reports.
            has_web = False
            group_ids = _ipv4_group_ids(inst)
            if any(g not in groups_by_id for g in group_ids):
                continue  # a group could not be described: unknown, not "non-web"
            if group_ids:
                groups = [groups_by_id[g] for g in group_ids]
                has_web = any(
                    covered_ports(rule, web_ports) and not rule_is_all_ports(rule)
                    for detail in groups for rule in detail.get('IpPermissions', [])
                )
            if not has_web:
                findings.append(Finding(
                    check_id="aws-ec2-008", service="EC2",
                    resource_id=inst['InstanceId'], region=region, account_id=account_id,
                    issue=f"Public IP ({public_ipv4(inst)}) on non-web instance",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Unnecessary attack surface",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _ipv4_group_ids(inst) -> list:
    """The security groups of the interfaces of *inst* that carry a public IPv4, once each."""
    found = []
    for group_ids, families in public_interfaces(inst):
        if WORLD_IPV4 in families:
            found.extend(g for g in group_ids if g not in found)
    return found
