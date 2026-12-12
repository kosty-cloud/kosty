from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.sg_utils import (WORLD_IPV4, WORLD_IPV6, covered_ports, format_ranges,
                                          is_world_open, merge_ranges, rule_port_range, wide_cidrs,
                                          world_open_port_sources, world_sources)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-sg-004", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find SGs with database ports open to 0.0.0.0/0")
def check_database_ports_open(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag SGs exposing MySQL, PostgreSQL, MSSQL, MongoDB to the internet."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    db_ports = [3306, 5432, 1433, 27017]
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            # every rule opening a database port to the internet, not the first one only (lot 188:
            # MySQL to 0.0.0.0/0 hid PostgreSQL to ::/0 in a second rule), and every database port
            # open only through several rules together (0.0.0.0/1 + 128.0.0.0/1), named with them:
            # that was looked for only when no rule alone was open (lot 191)
            rules = sg.get('IpPermissions', [])
            open_rules = [rule for rule in rules if covered_ports(rule, db_ports) and is_world_open(rule)]
            open_ports = world_open_port_sources(rules, db_ports)
            if open_rules or open_ports:
                findings.append(Finding(
                    check_id="aws-sg-004", service="SG",
                    resource_id=sg['GroupId'], region=region, account_id=account_id,
                    issue=f"Database ports open to {_ports_by_source(open_rules, open_ports)}",
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk="Direct database access from the internet",
                    resource_name=sg.get('GroupName', ''),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-sg-005", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find SGs with wide CIDR rules (>=/16)")
def check_wide_cidr_rules(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag overly permissive CIDR ranges granting access to huge IP blocks."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            # One finding per group listing every wide range (IPv4 /16 or
            # wider, IPv6 /48 or wider); the internet itself is sg-001/002/004.
            # (sg_utils.wide_cidrs: the public-exposure rating reads the same threshold)
            wide = []
            for rule in sg.get('IpPermissions', []):
                for cidr, _world in wide_cidrs(rule):
                    if cidr not in wide:
                        wide.append(cidr)
            if wide:
                findings.append(Finding(
                    check_id="aws-sg-005", service="SG",
                    resource_id=sg['GroupId'], region=region, account_id=account_id,
                    issue=f"Wide CIDR rule(s): {', '.join(wide)}",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="65K+ IPs can reach this resource",
                    resource_name=sg.get('GroupName', ''),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-sg-006", service="SG", provider="aws", finding_type=FindingType.SECURITY, description="Find overly complex security groups (50+ rules)")
def check_complex_security_groups(session: 'boto3.Session', region: str, rule_threshold=50, **kwargs) -> List[Finding]:
    """Flag SGs with too many rules — hard to audit and likely misconfigured."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for sg in iter_items(ec2, 'describe_security_groups', 'SecurityGroups'):
            if excluded_by_tags(sg, kwargs):
                continue
            # One rule per CIDR / group reference / prefix-list reference of
            # each permission entry, not per entry. (AWS counts a referenced
            # prefix list as its maximum entries: not read here, so a group
            # using prefix lists may be under-counted.)
            total_rules = sum(
                max(1, len(p.get('IpRanges') or []) + len(p.get('Ipv6Ranges') or [])
                    + len(p.get('UserIdGroupPairs') or []) + len(p.get('PrefixListIds') or []))
                for p in (sg.get('IpPermissions') or []) + (sg.get('IpPermissionsEgress') or []))
            if total_rules >= rule_threshold:
                findings.append(Finding(
                    check_id="aws-sg-006", service="SG",
                    resource_id=sg['GroupId'], region=region, account_id=account_id,
                    issue=f"Complex SG with {total_rules} rules",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Difficult to audit — likely contains stale or conflicting rules",
                    resource_name=sg.get('GroupName', ''),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _ports_by_source(rules, open_ports) -> str:
    """'0.0.0.0/0 and ::/0 (ports 3306)', or each source with its own ports when they differ
    ('0.0.0.0/0 (ports 3306) and ::/0 (ports 5432)': review of lot 188): the ports of the world-open
    *rules* (each opening them alone), then the database ports *open_ports* (world_open_port_sources)
    opens to that source only through several rules together, said for that source alone
    ('0.0.0.0/0 (ports 3306; several rules together: ports 5432)', '::/0 (several rules together)
    (ports 5432)': lot 191)."""
    by_source = {}
    for source in (WORLD_IPV4, WORLD_IPV6):
        ranges = merge_ranges(rule_port_range(rule) for rule in rules if source in world_sources(rule))
        together = ', '.join(str(port) for port in sorted(open_ports) if source in open_ports[port]
                             and not any(start <= port <= end for start, end in ranges))
        if ranges and together:
            by_source[source] = f"(ports {format_ranges(ranges)}; several rules together: ports {together})"
        elif ranges:
            by_source[source] = f"(ports {format_ranges(ranges)})"
        elif together:
            by_source[source] = f"(several rules together) (ports {together})"
    if len(set(by_source.values())) == 1:
        return f"{' and '.join(by_source)} {next(iter(by_source.values()))}"
    return ' and '.join(f"{source} {text}" for source, text in by_source.items())
