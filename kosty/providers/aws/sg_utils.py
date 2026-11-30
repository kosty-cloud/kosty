"""Helpers for reading EC2 security-group rules in check plugins.

Every check that asks "is port X reachable from the internet?" goes through
these functions so they all agree on the tricky cases the API allows:

* ``IpProtocol == '-1'`` means all protocols and all ports; such rules carry no
  ``FromPort``/``ToPort`` at all.
* A rule may cover a *range* (tcp 20-30, tcp 0-65535), not only one port.
* The internet is ``0.0.0.0/0`` in ``IpRanges`` **and** ``::/0`` in
  ``Ipv6Ranges``.
* ICMP rules reuse ``FromPort``/``ToPort`` for ICMP type/code, so they never
  count as opening a TCP/UDP port.
"""

from typing import Any, Dict, Iterable, List, Optional, Tuple

WORLD_IPV4 = '0.0.0.0/0'
WORLD_IPV6 = '::/0'

ALL_PORTS = (0, 65535)

# IpProtocol values meaning "all traffic" ('-1' is what the API returns).
_ALL_PROTOCOLS = {'-1', 'all'}
# Protocols whose FromPort/ToPort are real ports.
_PORT_PROTOCOLS = {'tcp', 'udp', '6', '17'}
_TCP = {'tcp', '6'}


def _covers_everything(cidrs: Iterable[str], world: str) -> bool:
    """True when the CIDRs together cover the whole address space.

    0.0.0.0/1 + 128.0.0.0/1 (or ::/1 + 8000::/1) is the internet as much as
    0.0.0.0/0 is; only the literal form was recognised before.
    """
    import ipaddress
    networks = []
    for cidr in cidrs:
        if cidr == world:
            return True
        try:
            networks.append(ipaddress.ip_network(str(cidr), strict=False))
        except ValueError:
            continue
    try:
        return any(str(n) == world for n in ipaddress.collapse_addresses(networks))
    except (TypeError, ValueError):
        return False


def world_sources(rule: Dict[str, Any]) -> List[str]:
    """Return the internet-wide sources of *rule* ('0.0.0.0/0' and/or '::/0')."""
    sources = []
    if _covers_everything((r.get('CidrIp', '') for r in rule.get('IpRanges', []) or []), WORLD_IPV4):
        sources.append(WORLD_IPV4)
    if _covers_everything((r.get('CidrIpv6', '') for r in rule.get('Ipv6Ranges', []) or []), WORLD_IPV6):
        sources.append(WORLD_IPV6)
    return sources


def is_world_open(rule: Dict[str, Any]) -> bool:
    """True when *rule* admits traffic from 0.0.0.0/0 or ::/0."""
    return bool(world_sources(rule))


def describe_sources(rule: Dict[str, Any]) -> str:
    """Human-readable source list for finding text, e.g. '0.0.0.0/0 and ::/0'."""
    return ' and '.join(world_sources(rule)) or 'the internet'


def rule_port_range(rule: Dict[str, Any], tcp_only: bool = False) -> Optional[Tuple[int, int]]:
    """Return the (from, to) port range a rule opens, or None if it opens no port.

    All-traffic rules (protocol -1) and port protocols without explicit ports
    open 0-65535. ICMP and other port-less protocols return None. With
    ``tcp_only`` a UDP rule returns None.
    """
    protocol = str(rule.get('IpProtocol', '')).lower()
    if protocol in _ALL_PROTOCOLS:
        return ALL_PORTS
    if protocol not in _PORT_PROTOCOLS:
        return None
    if tcp_only and protocol not in _TCP:
        return None
    from_port = rule.get('FromPort')
    to_port = rule.get('ToPort')
    if from_port is None or to_port is None or from_port < 0 or to_port < 0:
        return ALL_PORTS
    return (int(from_port), int(to_port))


def rule_covers_port(rule: Dict[str, Any], port: int, tcp_only: bool = True) -> bool:
    """True when *rule* opens *port* (TCP, or all traffic, by default)."""
    port_range = rule_port_range(rule, tcp_only=tcp_only)
    return port_range is not None and port_range[0] <= port <= port_range[1]


def rule_is_all_ports(rule: Dict[str, Any]) -> bool:
    """True for all-traffic rules and TCP/UDP rules spanning every port."""
    port_range = rule_port_range(rule)
    return port_range is not None and port_range[0] <= 1 and port_range[1] >= 65535


def covered_ports(rule: Dict[str, Any], ports: Iterable[int], tcp_only: bool = True) -> List[int]:
    """Return the members of *ports* that *rule* opens, in the given order."""
    return [p for p in ports if rule_covers_port(rule, p, tcp_only=tcp_only)]


def public_families(inst: Dict[str, Any]) -> set:
    """The internet sources that can reach instance *inst*: '0.0.0.0/0' and/or '::/0'.

    A rule for an address family the instance does not have exposes nothing:
    ::/0 on an IPv4-only instance, 0.0.0.0/0 on an IPv6-only one.
    """
    enis = inst.get('NetworkInterfaces', []) or []
    families = set()
    if inst.get('PublicIpAddress') or any((eni.get('Association') or {}).get('PublicIp') for eni in enis):
        families.add(WORLD_IPV4)
    if inst.get('Ipv6Address') or any(eni.get('Ipv6Addresses') for eni in enis):
        families.add(WORLD_IPV6)
    return families


def world_open_ranges(rules: Iterable[Dict[str, Any]], families=None) -> List[Tuple[int, int]]:
    """Port ranges opened to the internet by *rules* (ICMP-only rules skipped).

    *families*: only count rules open to these sources (see public_families).
    """
    ranges = []
    for rule in rules or []:
        sources = world_sources(rule)
        if not sources or (families is not None and not set(sources) & set(families)):
            continue
        port_range = rule_port_range(rule)
        if port_range is not None:
            ranges.append(port_range)
    return ranges


def ranges_within(ranges: Iterable[Tuple[int, int]], allowed: Iterable[int]) -> bool:
    """True when every port in every range belongs to *allowed*."""
    allowed = set(allowed)
    for start, end in ranges:
        if end - start + 1 > len(allowed):
            return False
        if any(p not in allowed for p in range(start, end + 1)):
            return False
    return True


def format_ranges(ranges: Iterable[Tuple[int, int]], limit: int = 5) -> str:
    """'22, 80-90, all' style rendering of port ranges for finding text."""
    parts = []
    for start, end in sorted(set(ranges)):
        if (start, end) == ALL_PORTS or (start <= 1 and end >= 65535):
            parts.append('all')
        elif start == end:
            parts.append(str(start))
        else:
            parts.append(f'{start}-{end}')
    if len(parts) > limit:
        parts = parts[:limit] + ['…']
    return ', '.join(parts)


def security_groups_by_id(ec2, group_ids, batch: int = 200) -> Dict[str, Dict[str, Any]]:
    """Describe *group_ids* in batched calls; return {GroupId: group}.

    Replaces one DescribeSecurityGroups call per instance / database / group
    (hundreds of calls per region) with one call per 200 groups.
    """
    from kosty.providers.aws.error_utils import error_code
    from kosty.providers.aws.pagination import iter_items

    def describe(chunk):
        for group in iter_items(ec2, 'describe_security_groups', 'SecurityGroups', GroupIds=chunk):
            groups[group['GroupId']] = group

    ids = sorted({g for g in group_ids if g})
    groups: Dict[str, Dict[str, Any]] = {}
    for start in range(0, len(ids), batch):
        chunk = ids[start:start + batch]
        try:
            describe(chunk)
        except Exception as exc:
            if error_code(exc) != 'InvalidGroup.NotFound':
                raise
            # One group deleted since it was referenced fails the whole call:
            # describe the batch one group at a time, skipping the missing ones.
            for group_id in chunk:
                try:
                    describe([group_id])
                except Exception as single:
                    if error_code(single) != 'InvalidGroup.NotFound':
                        raise
    return groups


def security_groups_contained(ec2, group_ids, batch: int = 200) -> Dict[str, Dict[str, Any]]:
    """security_groups_by_id for checks: a failed lookup yields ``{}``.

    The per-resource lookups it replaces were each inside the check's
    per-resource try: a DescribeSecurityGroups failure (InternalError,
    throttling after retries) lost that resource's SG details only. A
    batched lookup failing must not drop every resource of the region, so the
    error is recorded and the caller treats the groups as unknown. Permission
    errors are re-raised by handle_check_error, as before (exit code 4).
    """
    from kosty.providers.aws.error_utils import handle_check_error
    try:
        return security_groups_by_id(ec2, group_ids, batch)
    except Exception as exc:
        handle_check_error(exc)
        return {}
