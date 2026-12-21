import ipaddress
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
            group_ids = _ipv4_group_ids(inst)
            if any(g not in groups_by_id for g in group_ids):
                continue  # a group could not be described: unknown, not "non-web"
            if not _serves_web(inst, groups_by_id, web_ports):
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


# IPv4 ranges no internet client comes from: the IANA IPv4 Special-Purpose Address Registry's
# "globally reachable: false" blocks (RFC 6890 / 8190: this network, RFC 1918, carrier-grade
# NAT, loopback, link-local, IETF assignments, TEST-NETs, benchmarking, reserved), plus
# multicast (never a source address). Listed explicitly: ipaddress.is_global changed
# across Python versions.
_NOT_GLOBAL = tuple(ipaddress.ip_network(cidr) for cidr in (
    '0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
    '192.0.0.0/24', '192.0.2.0/24', '192.168.0.0/16', '198.18.0.0/15', '198.51.100.0/24',
    '203.0.113.0/24', '224.0.0.0/4', '240.0.0.0/4'))


def _public_source(cidr) -> bool:
    """True when IPv4 *cidr* holds an address outside every non-global range."""
    try:
        network = ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return False
    if network.version != 4 or any(network.subnet_of(n) for n in _NOT_GLOBAL):
        return False
    # 224.0.0.0/3 is multicast + reserved: covered by two ranges together
    inside = [n for n in _NOT_GLOBAL if n.subnet_of(network)]
    return list(ipaddress.collapse_addresses(inside)) != [network]


def _serves_web(inst, groups_by_id, web_ports) -> bool:
    """True when an interface of *inst* with a public IPv4 has a TCP web port open to a
    public IPv4 source through its security groups: the whole internet, a CDN's ranges
    (Cloudflare, CloudFront written as CIDRs), a partner's address all serve the web.

    A web port open to private or other non-global ranges, another security group or
    ::/0 only serves no web traffic to the public IPv4. An all-ports rule (protocol -1 /
    0-65535) technically covers 80/443 but is not evidence of a web server: it is the
    exposure this check reports. A web port open to a prefix list counts: its entries are
    not read, and the CloudFront origin-facing list on 443 is how an origin serves the web
    through CloudFront (CloudFront Developer Guide, "Restrict access to custom origins with
    the CloudFront managed prefix list"): unknown, not "non-web"."""
    for group_ids, families in public_interfaces(inst):
        if WORLD_IPV4 not in families:
            continue
        for g in group_ids:
            for rule in groups_by_id[g].get('IpPermissions', []):
                if rule_is_all_ports(rule) or not covered_ports(rule, web_ports):
                    continue
                if rule.get('PrefixListIds') or any(_public_source(r.get('CidrIp', ''))
                                                    for r in rule.get('IpRanges', []) or []):
                    return True
    return False
