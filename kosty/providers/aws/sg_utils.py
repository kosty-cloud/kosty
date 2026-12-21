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


# aws-sg-005's "wide CIDR": IPv4 /16 or wider, IPv6 /48 or wider, the internet itself
# (0.0.0.0/0, ::/0: sg-001/002/004) excepted.
_WIDE_PREFIX = {WORLD_IPV4: 16, WORLD_IPV6: 48}
# Address blocks no internet client comes from (RFC 1918 / 6598 / 3927 / 4193 / 4291 ...):
# listed, as policy_utils does, since ipaddress.is_private changed meaning across versions.
_NOT_PUBLIC = ('0.0.0.0/8', '10.0.0.0/8', '100.64.0.0/10', '127.0.0.0/8', '169.254.0.0/16', '172.16.0.0/12',
               '192.168.0.0/16', 'fc00::/7', 'fe80::/10')


def wide_cidrs(rule: Dict[str, Any]) -> List[Tuple[str, str]]:
    """(CIDR, its family's world) of each sg-005 "wide CIDR" source of *rule*."""
    wide = []
    for cidr, world in ([(r.get('CidrIp', ''), WORLD_IPV4) for r in rule.get('IpRanges', []) or []]
                        + [(r.get('CidrIpv6', ''), WORLD_IPV6) for r in rule.get('Ipv6Ranges', []) or []]):
        if '/' not in cidr or cidr == world:
            continue
        try:
            prefix = int(cidr.split('/')[1])
        except ValueError:
            continue
        if prefix <= _WIDE_PREFIX[world]:
            wide.append((cidr, world))
    return wide


def _is_public(cidr: str) -> bool:
    """*cidr* holds internet addresses: it is no subnet of a _NOT_PUBLIC block."""
    import ipaddress
    try:
        network = ipaddress.ip_network(str(cidr), strict=False)
    except ValueError:
        return False
    return not any(network.version == block.version and network.subnet_of(block)
                   for block in (ipaddress.ip_network(b) for b in _NOT_PUBLIC))


def wide_public_rules(rules: Iterable[Dict[str, Any]], families=None) -> List[Tuple[Dict[str, Any], List[str]]]:
    """(rule, CIDRs) of the rules of *rules* admitting a public CIDR as wide as aws-sg-005's
    "wide CIDR" (0.0.0.0/1: half of the IPv4 internet), of *families* (see public_families)
    only: the public-exposure rating counts them as open to the internet, as sg-005 reports
    them (lot 179)."""
    found = []
    for rule in rules or []:
        cidrs = [cidr for cidr, world in wide_cidrs(rule)
                 if (families is None or world in families) and _is_public(cidr)]
        if cidrs:
            found.append((rule, cidrs))
    return found


def wide_public_ranges(rules: Iterable[Dict[str, Any]], families=None, protocol: Optional[str] = None,
                       known: Iterable[Tuple[int, int]] = ()) -> Tuple[List[Tuple[int, int]], List[str]]:
    """(port ranges, CIDRs) of wide_public_rules: the ports they open (of *protocol*,
    'tcp' / 'udp', when given; ICMP-only rules skipped) beyond the *known* ranges (those
    open to the whole internet already), and the wide public CIDRs of the rules opening them."""
    known = list(known)
    ranges: List[Tuple[int, int]] = list(known)
    cidrs: List[str] = []
    for rule, wide in wide_public_rules(rules, families):
        port_range = rule_port_range(rule)
        if port_range is None or (protocol is not None and protocol not in _rule_protocols(rule)):
            continue
        beyond = _subtract(port_range, ranges)
        if beyond:
            ranges.extend(beyond)
            cidrs.extend(cidr for cidr in wide if cidr not in cidrs)
    return ranges[len(known):], cidrs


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


def _address_ipv4(address: Dict[str, Any]) -> str:
    """The public IPv4 associated with an interface or one of its private IPs ('' if none)."""
    return str((address.get('Association') or {}).get('PublicIp') or '')


def _interface_ipv4s(eni: Dict[str, Any]) -> List[str]:
    """Every public IPv4 of interface *eni*: its primary private IP's and its secondary ones'
    (an Elastic IP may be associated with any private IP of any interface)."""
    found = []
    for address in [eni] + list(eni.get('PrivateIpAddresses') or []):
        ip = _address_ipv4(address)
        if ip and ip not in found:
            found.append(ip)
    return found


def _interface_ipv6s(eni: Dict[str, Any]) -> List[str]:
    return [a['Ipv6Address'] for a in eni.get('Ipv6Addresses') or [] if a.get('Ipv6Address')]


def public_ipv4(inst: Dict[str, Any]) -> str:
    """The instance's public IPv4 ('' if none): PublicIpAddress (eth0's primary private IP),
    else one associated with another interface or a secondary private IP."""
    if inst.get('PublicIpAddress'):
        return inst['PublicIpAddress']
    for eni in inst.get('NetworkInterfaces') or []:
        for ip in _interface_ipv4s(eni):
            return ip
    return ''


def public_interfaces(inst: Dict[str, Any]) -> List[Tuple[List[str], set]]:
    """(security group ids, internet sources) of each interface of *inst* the internet reaches.

    An interface with a public IPv4 (on any of its private IPs) is reached from 0.0.0.0/0,
    one with an IPv6 address from ::/0, through ITS security groups (``Groups``): an
    instance's interfaces may have different groups. An interface listed without its
    groups, and an instance-level address no interface entry carries, are read with the
    instance's ``SecurityGroups``.
    """
    instance_groups = [sg['GroupId'] for sg in inst.get('SecurityGroups') or [] if sg.get('GroupId')]
    parts = []
    ipv4s, ipv6s = set(), set()
    for eni in inst.get('NetworkInterfaces') or []:
        families = set()
        if _interface_ipv4s(eni):
            families.add(WORLD_IPV4)
            ipv4s.update(_interface_ipv4s(eni))
        if eni.get('Ipv6Addresses'):
            families.add(WORLD_IPV6)
            ipv6s.update(_interface_ipv6s(eni))
        if families:
            groups = ([g['GroupId'] for g in eni.get('Groups') or [] if g.get('GroupId')]
                      if 'Groups' in eni else instance_groups)
            parts.append((groups, families))
    rest = set()
    if inst.get('PublicIpAddress') and inst['PublicIpAddress'] not in ipv4s:
        rest.add(WORLD_IPV4)
    if inst.get('Ipv6Address') and inst['Ipv6Address'] not in ipv6s:
        rest.add(WORLD_IPV6)
    if rest:
        parts.append((instance_groups, rest))
    return parts


def public_families(inst: Dict[str, Any]) -> set:
    """The internet sources that can reach instance *inst*: '0.0.0.0/0' and/or '::/0'.

    A rule for an address family the instance does not have exposes nothing:
    ::/0 on an IPv4-only instance, 0.0.0.0/0 on an IPv6-only one.
    """
    families = set()
    for _groups, sources in public_interfaces(inst):
        families |= sources
    return families


def _rule_protocols(rule: Dict[str, Any]) -> Tuple[str, ...]:
    """The port protocols *rule* opens ports of: both for an all-traffic rule."""
    protocol = str(rule.get('IpProtocol', '')).lower()
    if protocol in _ALL_PROTOCOLS:
        return ('tcp', 'udp')
    if protocol in _TCP:
        return ('tcp',)
    if protocol in ('udp', '17'):
        return ('udp',)
    return ()


def _port_entries(rules: Iterable[Dict[str, Any]], protocol: str, world: str) -> List[Tuple[Tuple[int, int], List[str]]]:
    """(port range, CIDRs of *world*'s family) of each rule of *rules* opening *protocol* ports."""
    key = 'CidrIp' if world == WORLD_IPV4 else 'CidrIpv6'
    field = 'IpRanges' if world == WORLD_IPV4 else 'Ipv6Ranges'
    entries = []
    for rule in rules or []:
        port_range = rule_port_range(rule)
        cidrs = [r.get(key, '') for r in rule.get(field, []) or []]
        if protocol in _rule_protocols(rule) and port_range is not None and cidrs:
            entries.append((port_range, cidrs))
    return entries


class _Coverage:
    """CIDRs of one address family that come and go, answering "do they cover the whole
    space?" as _covers_everything does, without re-collapsing them.

    A binary trie of networks: a node is covered when a CIDR present is that network, or
    both its halves are covered; adding or removing a CIDR updates the path to the root."""

    def __init__(self, world: str):
        import ipaddress
        self._version = ipaddress.ip_network(world).version
        self._bits = ipaddress.ip_network(world).max_prefixlen
        self._count: Dict[Tuple[int, int], int] = {}     # (prefix length, prefix) -> CIDRs present
        self._covered: set = set()

    def add(self, cidr: str, step: int = 1) -> None:
        """Add (*step* 1) or remove (-1) one CIDR; invalid ones and the other family's are skipped."""
        import ipaddress
        try:
            network = ipaddress.ip_network(str(cidr), strict=False)
        except ValueError:
            return
        if network.version != self._version:
            return
        depth, prefix = network.prefixlen, int(network.network_address) >> (self._bits - network.prefixlen)
        self._count[(depth, prefix)] = self._count.get((depth, prefix), 0) + step
        while True:
            node = (depth, prefix)
            covered = self._count.get(node, 0) > 0 or (
                (depth + 1, prefix * 2) in self._covered and (depth + 1, prefix * 2 + 1) in self._covered)
            if covered == (node in self._covered):
                return                       # unchanged: so are its ancestors
            if covered:
                self._covered.add(node)
            else:
                self._covered.discard(node)
            if depth == 0:
                return
            depth, prefix = depth - 1, prefix >> 1

    def complete(self) -> bool:
        return (0, 0) in self._covered


def world_open_runs(rules: Iterable[Dict[str, Any]], protocol: str, world: str) -> List[Tuple[int, int]]:
    """Port runs of *protocol* ('tcp' / 'udp') that *rules* TOGETHER open to the whole
    address space *world* (WORLD_IPV4 / WORLD_IPV6).

    A security group allows the union of its rules, and an interface the union of its
    groups' rules (EC2 User Guide, "Security group rules"): 0.0.0.0/1 on port 22 in one
    rule and 128.0.0.0/1 on 0-65535 in another (or in another group of the interface)
    open port 22 to the internet. A port counts only when the rules covering THAT port
    cover the whole space: halves on different ports open neither port.
    """
    # Every rule covers each elementary interval between consecutive range bounds
    # entirely or not at all. A sweep over the bounds adds a rule's CIDRs where its range
    # starts and removes them after it ends: one coverage update per CIDR and bound, not a
    # re-collapse of every covering CIDR per interval (1000 overlapping rules took seconds).
    events: Dict[int, List[Tuple[List[str], int]]] = {}
    for (start, end), cidrs in _port_entries(rules, protocol, world):
        if start <= end:                     # an empty range covers no interval
            events.setdefault(start, []).append((cidrs, 1))
            events.setdefault(end + 1, []).append((cidrs, -1))
    bounds = sorted(events)
    coverage = _Coverage(world)
    runs: List[Tuple[int, int]] = []
    for low, next_low in zip(bounds, bounds[1:]):
        for cidrs, step in events[low]:
            for cidr in cidrs:
                coverage.add(cidr, step)
        if coverage.complete():
            if runs and runs[-1][1] == low - 1:
                runs[-1] = (runs[-1][0], next_low - 1)
            else:
                runs.append((low, next_low - 1))
    return runs


def world_open_port_sources(rules: Iterable[Dict[str, Any]], ports: Iterable[int],
                            tcp_only: bool = True) -> Dict[int, List[str]]:
    """{port: internet sources} for the members of *ports* that *rules* open to the whole
    internet, one rule alone or several together (see world_open_runs); TCP (and
    all-traffic rules) by default. Judged port by port: cheap on every rule of a region."""
    rules = list(rules or [])
    open_ports: Dict[int, List[str]] = {}
    for world in (WORLD_IPV4, WORLD_IPV6):
        for protocol in (('tcp',) if tcp_only else ('tcp', 'udp')):
            entries = _port_entries(rules, protocol, world)
            for port in ports:
                if world not in open_ports.get(port, []) and _covers_everything(
                        [c for (start, end), cidrs in entries if start <= port <= end for c in cidrs], world):
                    open_ports.setdefault(port, []).append(world)
    return open_ports


def port_sources_text(open_ports: Dict[int, List[str]]) -> str:
    """'0.0.0.0/0 and ::/0' style text of the sources of world_open_port_sources' ports."""
    found = {source for sources in open_ports.values() for source in sources}
    return ' and '.join(source for source in (WORLD_IPV4, WORLD_IPV6) if source in found)


def _subtract(run: Tuple[int, int], ranges: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """The parts of port run *run* outside every range of *ranges*."""
    parts = [run]
    for start, end in ranges:
        parts = [piece for low, high in parts
                 for piece in ((low, min(high, start - 1)), (max(low, end + 1), high)) if piece[0] <= piece[1]]
    return parts


def world_open_ranges(rules: Iterable[Dict[str, Any]], families=None) -> List[Tuple[int, int]]:
    """Port ranges opened to the internet by *rules* (ICMP-only rules skipped).

    *families*: only count rules open to these sources (see public_families).
    The ranges of the rules open to the internet by themselves, then the ports only
    several rules open together (0.0.0.0/1 + 128.0.0.0/1, see world_open_runs).
    """
    rules = list(rules or [])
    ranges = []
    for rule in rules:
        sources = world_sources(rule)
        if not sources or (families is not None and not set(sources) & set(families)):
            continue
        port_range = rule_port_range(rule)
        if port_range is not None:
            ranges.append(port_range)
    for world in (WORLD_IPV4, WORLD_IPV6):
        if families is not None and world not in families:
            continue
        for protocol in ('tcp', 'udp'):
            for run in world_open_runs(rules, protocol, world):
                ranges.extend(_subtract(run, ranges))   # the ports no range lists yet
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


def merge_ranges(ranges: Iterable[Tuple[int, int]]) -> List[Tuple[int, int]]:
    """*ranges* as their union: overlapping or adjacent ranges merged (22 and 0-21, 23-65535: all)."""
    merged: List[Tuple[int, int]] = []
    for start, end in sorted(set(ranges)):
        if merged and start <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(merged[-1][1], end))
        else:
            merged.append((start, end))
    return merged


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
