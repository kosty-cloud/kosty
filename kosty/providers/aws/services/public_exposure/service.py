import boto3
import fnmatch
from kosty.providers.aws.pagination import iter_items, iter_pages
from kosty.providers.aws.services.s3._regions import bucket_location
from kosty.providers.aws.services.s3._pab import delegates_to_access_points, public_access_points
from typing import List, Dict, Any
import json
import re
from kosty.providers.aws.arn_utils import partition_of
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import (
    handle_check_error, is_absent_resource_error, is_permission_error, record_check_error,
)
from kosty.providers.aws.policy_utils import covers_the_internet, public_statements
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.sg_utils import (WORLD_IPV4, WORLD_IPV6, format_ranges, merge_ranges, public_interfaces,
                                          public_ipv4,
                                          ranges_within, wide_public_ranges, world_open_runs,
                                          security_groups_contained,
                                          world_open_ranges)



def _passes(protection: str) -> bool:
    """A protection entry that holds (✓, wherever the mark is, and no ✗)."""
    return '✓' in protection and '✗' not in protection


# Entries that do not restrict who can reach or use the resource: encryption at
# rest, HTTPS / TLS, throttling, audit logging, CORS (it only tells browsers which
# pages may read the answers: any other client calls the URL) and EKS's private
# endpoint (enabling it leaves the public endpoint as open as its CIDR list: EKS
# User Guide, "Cluster API server endpoint"), CloudFront geo restriction (countries, not
# callers), and a load balancer's security group open on its listener ports, or absent on an
# NLB (an internet-facing load balancer exists to take internet traffic on its listeners:
# that is the exposure itself, not a missing protection; see _lb_sg_protection). Shown,
# never rated (lot 176): an open database counted "Encrypted ✓" as half a protection.
_NOT_RATED = ('Encrypted ', 'Encryption ', 'HTTPS', 'TLS ', 'Throttling ', 'Audit logging ', 'CORS ',
              'Private endpoint ', 'Geo restriction ', 'SG open to internet on listener ports ', 'SG unknown (',
              'Signed URLs / cookies on some paths only')


def _rated(protection: str) -> bool:
    """A protection entry that restricts who can reach or use the resource."""
    return not protection.startswith(_NOT_RATED)


def _serves(actions) -> bool:
    """Listener / rule actions that answer with content over the same connection:
    a forward (after any authenticate action) or a redirect that stays on HTTP."""
    for action in actions:
        if action.get('Type') == 'forward':
            return True
        if action.get('Type') == 'redirect' and (action.get('RedirectConfig') or {}).get('Protocol') != 'HTTPS':
            return True
    return False

class PublicExposureService:
    """Scans all services for public-facing resources and evaluates their protection level"""

    def audit(self, session: boto3.Session, region: str, config_manager=None,
              primary_region: str = None, **kwargs) -> List[Dict[str, Any]]:
        """Run full public exposure audit.

        list_buckets is account-wide, so the S3 section runs only on the
        engine's primary region (each bucket is reported once, under its own
        location). Called without primary_region, every call scans S3.
        """
        # Tag exclusions (kosty.yaml exclude.tags), for the resources whose
        # describe call returns their tags: EC2 instances and RDS databases.
        tags = {'config_manager': config_manager}
        sections = [
            lambda: self._check_load_balancers(session, region),
            lambda: self._check_ec2_public_ips(session, region, tags),
        ]
        if primary_region is None or region == primary_region:
            sections.append(lambda: self._check_s3_public(session, region))
        sections += [
            lambda: self._check_rds_public(session, region, tags),
            lambda: self._check_rds_snapshots_public(session, region),
            lambda: self._check_ebs_snapshots_public(session, region),
            lambda: self._check_apigateway(session, region),
            lambda: self._check_lambda_urls(session, region),
            lambda: self._check_cloudfront(session, region, primary_region),
            lambda: self._check_opensearch(session, region),
            lambda: self._check_redshift(session, region),
            lambda: self._check_eks(session, region),
            lambda: self._check_ecr_public(session, region, primary_region),
            lambda: self._check_sns_public(session, region),
            lambda: self._check_sqs_public(session, region),
        ]
        # Each section is independent: a permission error in one (e.g. no
        # es:ListDomainNames) is recorded as a check error without discarding
        # what the other sections found. A section AWS could not answer (an
        # unreachable region) is a contained error too, as in every other check:
        # the engine fails the scan (exit 5) only when AWS answered none of its
        # checks, so one region down is a partial outage (exit 0 + warnings).
        results = []
        unrecorded = []
        for section in sections:
            try:
                results.extend(section())
            except Exception as exc:
                if not record_check_error(exc):
                    unrecorded.append(exc)
        if unrecorded and is_permission_error(unrecorded[0]):
            raise unrecorded[0]  # called outside the engine: keep surfacing it
        return results

    def _get_account_id(self, session: boto3.Session) -> str:
        return get_account_id(session)

    def _get_waf_acl_resource_arns(self, session: boto3.Session, region: str) -> set:
        """Collect all resource ARNs protected by WAF"""
        protected = set()
        try:
            waf = session.client('wafv2', region_name=region)
            for scope in ['REGIONAL']:
                acls = [a for page in iter_pages(waf, 'list_web_acls', token_out='NextMarker', Scope=scope)
                        for a in page.get('WebACLs', [])]
                for acl in acls:
                    for res_type in ['APPLICATION_LOAD_BALANCER', 'API_GATEWAY']:
                        try:
                            resp = waf.list_resources_for_web_acl(WebACLArn=acl['ARN'], ResourceType=res_type)
                            protected.update(resp.get('ResourceArns', []))
                        except Exception as _exc:
                            handle_check_error(_exc)
                            continue
        except Exception as _exc:
            handle_check_error(_exc)
        return protected

    def _classify(self, protections: List[str]) -> dict:
        """Classify exposure level on the protections that hold (✓). A ✗ entry is a
        protection missing and an 'unknown' one a protection not read: neither protects,
        so a resource with no ✓ is "Exposed & Unprotected" ("no protections"; "Partially
        Protected" means "some protections in place, gaps remain"). Counting them as
        protections made every public S3 bucket, which always carries its account Block
        Public Access entry (✗ or unknown), "Partially Protected" (lot 175). Only the
        entries that restrict who can reach or use the resource are rated (_rated:
        network, authentication, resource policy, WAF, IMDS); encryption, HTTPS,
        throttling, audit logging and CORS are shown, never rated (lot 176)."""
        protections = [p for p in protections if _rated(p)]
        if not any(_passes(p) for p in protections):
            return {'level': 'critical', 'label': 'Exposed & Unprotected', 'emoji': '🔴'}
        all_good = all(_passes(p) for p in protections)
        if all_good:
            return {'level': 'info', 'label': 'Exposed & Protected', 'emoji': '🟢'}
        return {'level': 'high', 'label': 'Exposed & Partially Protected', 'emoji': '🟡'}

    @staticmethod
    def _sg_protection(group_id, group, label=True):
        """One protection entry per security group (not one per rule).

        A group is 'open' when any inbound rule admits 0.0.0.0/0 or ::/0 on a
        port (all-traffic and range rules included, ICMP-only ignored), or a
        public CIDR as wide as aws-sg-005's "wide CIDR" (0.0.0.0/1: lot 179).
        """
        rules = group.get('IpPermissions', [])
        ranges = world_open_ranges(rules)
        wide_ranges, wide = wide_public_ranges(rules, known=ranges)
        prefix = f'SG {group_id}' if label else 'SG'
        if wide_ranges:
            return (f"{prefix} open to {'internet and ' if ranges else ''}wide public CIDR {', '.join(wide)}"
                    f" (ports {format_ranges(merge_ranges(ranges + wide_ranges))}) ✗")
        if ranges:
            return f'{prefix} open to internet (ports {format_ranges(ranges)}) ✗'
        return f'{prefix} restricted ✓'

    def _build_finding(self, account_id, region, resource_id, resource_type, protections, details=None):
        classification = self._classify(protections)
        
        rated = [p for p in protections if _rated(p)]
        prot_fail = [p for p in rated if '✗' in p]
        prot_pass = [p for p in rated if _passes(p)]
        prot_unknown = [p for p in rated if p not in prot_fail and p not in prot_pass]
        not_rated = [p for p in protections if not _rated(p)]

        protection_summary = ''
        if prot_fail:
            protection_summary += f" | Missing: {', '.join(prot_fail)}"
        if prot_unknown:
            protection_summary += f" | Unknown: {', '.join(prot_unknown)}"
        if prot_pass:
            protection_summary += f" | OK: {', '.join(prot_pass)}"
        if not_rated:
            protection_summary += f" | Not rated: {', '.join(not_rated)}"
        
        return {
            'AccountId': account_id,
            'Region': region,
            'Service': 'PublicExposure',
            'ResourceId': resource_id,
            'ResourceName': resource_id,
            'ResourceType': resource_type,
            'Issue': f"{classification['emoji']} {resource_type} [{classification['label']}]{protection_summary}",
            'type': 'security',
            'Risk': f"Internet-facing {resource_type} — {', '.join(protections) if protections else 'NO protections detected'}",
            'severity': classification['level'],
            'check': 'public_exposure',
            'Protections': protections,
            'ExposureLevel': classification['label'],
            'Details': details or {}
        }

    # --- Load Balancers ---
    def _check_load_balancers(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            elb = session.client('elbv2', region_name=region)
            account_id = self._get_account_id(session)
            waf_protected = self._get_waf_acl_resource_arns(session, region)

            balancers = [lb for lb in iter_items(elb, 'describe_load_balancers', 'LoadBalancers')
                         if lb.get('Scheme') == 'internet-facing']
            groups = self._lb_groups(session, region, balancers)
            for lb in balancers:
                protections = []
                if lb.get('Type', 'application') == 'application':  # NLB/GWLB cannot use WAF
                    protections.append('WAF ✓' if lb['LoadBalancerArn'] in waf_protected else 'WAF ✗')

                # Check listeners for HTTPS (TLS on an NLB); one failing load
                # balancer (deleted meanwhile, throttled) does not drop the others.
                ports = None   # listener ports (None: unreadable)
                try:
                    listeners = elb.describe_listeners(LoadBalancerArn=lb['LoadBalancerArn'])
                    protections.append(self._https_protection(elb, lb, listeners['Listeners']))
                    ports = [(l.get('Port'), l.get('Protocol')) for l in listeners['Listeners']]
                except Exception as _exc:
                    handle_check_error(_exc)
                    if is_absent_resource_error(_exc):
                        continue   # deleted meanwhile: nothing exposed any more
                    # still listed: an exposed load balancer whose listeners
                    # could not be read (throttled, denied) is not "not exposed"
                    protections.append('HTTPS unknown (listeners unreadable)')
                # ipv4: reached from 0.0.0.0/0 only; dualstack-without-public-ipv4 from ::/0 only
                families = {'ipv4': {WORLD_IPV4}, 'dualstack-without-public-ipv4': {WORLD_IPV6}}.get(
                    lb.get('IpAddressType'), {WORLD_IPV4, WORLD_IPV6})
                kind = 'NLB' if lb.get('Type') == 'network' else 'load balancer'
                protections.append(self._lb_sg_protection(kind, lb.get('SecurityGroups') or [], groups, ports, families))

                results.append(self._build_finding(
                    account_id, region, lb['LoadBalancerName'], 'ALB/NLB', protections,
                    {'DNSName': lb.get('DNSName'), 'Type': lb.get('Type'), 'ARN': lb['LoadBalancerArn']}
                ))
        except Exception as e:
            handle_check_error(e)
        results.extend(self._check_classic_load_balancers(session, region))
        return results

    @staticmethod
    def _lb_groups(session, region, balancers) -> Dict[str, Any]:
        """The security groups of *balancers*, one batched lookup ({} when none has any; a
        failed lookup is recorded, its groups then unknown)."""
        ids = [g for lb in balancers for g in lb.get('SecurityGroups') or []]
        return security_groups_contained(session.client('ec2', region_name=region), ids) if ids else {}

    @staticmethod
    def _lb_sg_protection(kind, group_ids, groups, ports, families=None) -> str:
        """The security-group entry of an internet-facing load balancer: its groups' rules
        together (as for EC2) against its listener ports. "SG restricted ✓" (rated) when no
        listener port is open to the internet (to some sources only); ports that are no
        listener's reach nothing. Open on a listener port is the load balancer's purpose, not a
        missing protection: shown, not rated (_NOT_RATED), as is an NLB without a security
        group ("all client traffic can reach the Network Load Balancer listeners", the targets'
        groups decide: ELB User Guide for Network Load Balancers, "Update the security
        groups"). Groups or listeners that cannot be read are unknown, not rated either: the
        truth is one of those two, never a missing protection (lot 176)."""
        if not group_ids:
            if kind == 'NLB':
                return "SG unknown (no security group on the NLB: the targets' groups decide)"
            return 'SG unknown (no security group listed)'
        unreadable = [g for g in group_ids if g not in groups]
        if unreadable:
            return f"SG unknown ({', '.join(unreadable)} unreadable)"
        rules = [rule for g in group_ids for rule in groups[g].get('IpPermissions', []) or []]
        worlds = [w for w in (WORLD_IPV4, WORLD_IPV6) if families is None or w in families]
        # port runs open to the internet per protocol, the rules of every group together, and
        # the ports a public CIDR as wide as aws-sg-005's "wide CIDR" (0.0.0.0/1) opens: no
        # "SG restricted ✓" for half the internet (lot 179)
        runs = {protocol: [run for world in worlds for run in world_open_runs(rules, protocol, world)]
                for protocol in ('tcp', 'udp')}
        for protocol, known in runs.items():
            known.extend(wide_public_ranges(rules, families, protocol, known)[0])
        if ports is None:
            # listeners unreadable: restricted only when no port at all is open
            return 'SG unknown (listeners unreadable)' if runs['tcp'] or runs['udp'] else 'SG restricted ✓'
        # a listener is reached over its protocol's transport (UDP, TCP_UDP both, the others TCP)
        exposed = sorted({port for port, protocol in ports if port is not None
                          for transport in _LISTENER_TRANSPORTS.get(str(protocol).upper(), ('tcp', 'udp'))
                          if any(low <= port <= high for low, high in runs[transport])})
        if exposed:
            return f"SG open to internet on listener ports {format_ranges([(p, p) for p in exposed])} (public by design)"
        return 'SG restricted ✓'

    def _check_classic_load_balancers(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        """Internet-facing Classic Load Balancers (the elb API). Like an NLB,
        a CLB cannot use WAF (not listed); HTTPS ✓ only with an HTTPS / SSL
        listener and no HTTP one (a CLB cannot redirect HTTP to HTTPS)."""
        from kosty.providers.aws.services.lb._classic import classic_arn, classic_load_balancers, listeners
        results = []
        try:
            _elb, balancers = classic_load_balancers(session, region)
            account_id = self._get_account_id(session)
            balancers = [lb for lb in balancers if lb.get('Scheme') == 'internet-facing']
            groups = self._lb_groups(session, region, balancers)
            for lb in balancers:
                secure, clear = listeners(lb, 'HTTPS', 'SSL'), listeners(lb, 'HTTP')
                if secure and not clear:
                    https = 'HTTPS ✓'
                elif not secure and not clear and any(
                        (d.get('Listener') or {}).get('LoadBalancerPort') == 443 for d in listeners(lb, 'TCP')):
                    https = 'HTTPS unknown (TCP 443: TLS may end at the targets)'   # as for an NLB
                else:
                    https = 'HTTPS ✗'
                ports = [((d.get('Listener') or {}).get('LoadBalancerPort'), (d.get('Listener') or {}).get('Protocol'))
                         for d in lb.get('ListenerDescriptions') or []]
                # IPv4 only: a Classic Load Balancer in a VPC has no IPv6 address
                sg = self._lb_sg_protection('Classic LB', lb.get('SecurityGroups') or [], groups, ports, {WORLD_IPV4})
                results.append(self._build_finding(
                    account_id, region, lb['LoadBalancerName'], 'Classic LB', [https, sg],
                    {'DNSName': lb.get('DNSName'), 'Type': 'classic',
                     'ARN': classic_arn(region, account_id, lb['LoadBalancerName'])}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    def _https_protection(self, elb, lb, listeners) -> str:
        """'HTTPS ✓' / '✗' / 'unknown' for a load balancer's listeners.

        ALB: an HTTPS listener, and no HTTP listener that serves content in
        clear (a default action or a rule that forwards; a redirect to HTTPS or
        a fixed response does not). NLB: a TLS listener; TCP / UDP listeners
        carry any protocol (SSH, TLS ended at the target), not "clear text".
        """
        protocols = {l.get('Protocol') for l in listeners}
        if lb.get('Type', 'application') != 'application':
            if 'TLS' in protocols:
                return 'HTTPS ✓'
            if any(l.get('Protocol') == 'TCP' and l.get('Port') == 443 for l in listeners):
                return 'HTTPS unknown (TCP 443: TLS may end at the targets)'
            return 'HTTPS ✗'
        served = [self._serves_in_clear(elb, l) for l in listeners if l.get('Protocol') == 'HTTP']
        if 'HTTPS' not in protocols or any(s is True for s in served):
            return 'HTTPS ✗'
        if any(s is None for s in served):
            return 'HTTPS unknown (listener rules unreadable)'
        return 'HTTPS ✓'

    @staticmethod
    def _serves_in_clear(elb, listener):
        """An HTTP listener whose default action or one of its rules serves
        content: True / False, None when its rules could not be read."""
        if _serves(listener.get('DefaultActions') or []):
            return True
        if not listener.get('ListenerArn'):
            return False
        try:
            marker, seen = None, set()
            while True:
                page = elb.describe_rules(ListenerArn=listener['ListenerArn'], **({'Marker': marker} if marker else {}))
                if any(_serves(rule.get('Actions') or []) for rule in page.get('Rules', [])):
                    return True
                marker = page.get('NextMarker')
                if not marker:
                    return False
                if marker in seen:
                    # a marker given twice would loop forever (iter_pages and
                    # botocore's paginators stop the same way): rules unknown
                    raise RuntimeError(f"DescribeRules returned the marker {marker!r} twice")
                seen.add(marker)
        except Exception as _exc:
            handle_check_error(_exc)
            if is_absent_resource_error(_exc):
                return False   # listener deleted meanwhile: serves nothing
            return None   # rules unknown

    # --- EC2 Public IPs ---
    def _check_ec2_public_ips(self, session: boto3.Session, region: str, tags=None) -> List[Dict[str, Any]]:
        results = []
        try:
            ec2 = session.client('ec2', region_name=region)
            account_id = self._get_account_id(session)

            instances = [i for res in iter_items(ec2, 'describe_instances', 'Reservations',
                                                 Filters=[{'Name': 'instance-state-name', 'Values': ['running']}])
                         for i in res['Instances'] if _public_address(i) and not excluded_by_tags(i, tags or {})]
            # One batched DescribeSecurityGroups instead of one per instance and group.
            # The groups of the interfaces carrying a public address: an instance's
            # interfaces may have different groups.
            groups = security_groups_contained(ec2, [g for i in instances for parts in public_interfaces(i)
                                                     for g in parts[0]])
            opened = {}   # (group ids, families) -> (port ranges open to the internet, wide CIDRs)
            for inst in instances:
                public_ip = _public_address(inst)

                protections = []
                open_ranges = []
                wide = []   # wide public CIDRs among the sources (0.0.0.0/1: lot 179)
                unreadable = []
                unread_rules = False   # rules that could not be evaluated
                for group_ids, families in public_interfaces(inst):
                    for group_id in group_ids:
                        if group_id not in groups and group_id not in unreadable:
                            unreadable.append(group_id)   # lookup failed: not "restricted"
                    key = (tuple(group_ids), frozenset(families))
                    if key not in opened:
                        # IPv4 + IPv6 (the families this interface has), port ranges and
                        # all-traffic rules, the rules of all the interface's groups
                        # together (0.0.0.0/1 in one + 128.0.0.0/1 in another is open);
                        # computed once per set of groups (instances share them).
                        # A public CIDR as wide as aws-sg-005's "wide CIDR" counts as the
                        # internet: half of it (0.0.0.0/1) is no restriction (lot 179).
                        opened[key] = None
                        try:
                            rules = [rule for g in group_ids if g in groups
                                     for rule in groups[g].get('IpPermissions', []) or []]
                            internet = world_open_ranges(rules, families)
                            wide_ranges, wide_sources = wide_public_ranges(rules, families, known=internet)
                            opened[key] = (internet + wide_ranges, wide_sources)
                        except Exception as _exc:
                            handle_check_error(_exc)
                    if opened[key] is None:
                        unread_rules = True
                    else:
                        open_ranges.extend(opened[key][0])
                        wide.extend(cidr for cidr in opened[key][1] if cidr not in wide)

                sources = f" (wide public CIDR {', '.join(wide)})" if wide else ''
                if open_ranges and ranges_within(open_ranges, {80, 443, 8080, 8443}):
                    protections.append(f'SG web-only{sources} ✓')
                elif open_ranges:
                    shown = merge_ranges(open_ranges) if wide else open_ranges
                    protections.append(f'SG open ports: {format_ranges(shown)}{sources} ✗')
                elif not unreadable and not unread_rules:
                    # Nothing admitted from the internet: the network restriction RDS and
                    # Redshift report too. Without this entry the IMDS one alone rated
                    # such an instance (IMDSv1: "Exposed & Unprotected") (lot 176).
                    protections.append('SG restricted ✓')
                if unreadable:
                    protections.append(f"SG {', '.join(unreadable)} unknown")
                elif unread_rules:
                    protections.append('SG rules unknown')

                options = inst.get('MetadataOptions', {}) or {}
                if options.get('HttpEndpoint') == 'disabled':
                    protections.append('IMDS disabled ✓')   # no metadata service to steal from
                else:
                    protections.append('IMDSv2 ✓' if options.get('HttpTokens', 'optional') == 'required' else 'IMDSv2 ✗')

                results.append(self._build_finding(
                    account_id, region, inst['InstanceId'], 'EC2', protections,
                    {'PublicIP': public_ip, 'InstanceType': inst['InstanceType']}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- S3 Public ---
    def _check_s3_public(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            s3 = session.client('s3')
            s3control = session.client('s3control', region_name=region)
            account_id = self._get_account_id(session)

            # Check account-level public access block
            account_block = True
            account_pab = {}
            try:
                pab = s3control.get_public_access_block(AccountId=account_id)
                account_pab = pab['PublicAccessBlockConfiguration']
                account_block = all([
                    account_pab.get('BlockPublicAcls', False),
                    account_pab.get('IgnorePublicAcls', False),
                    account_pab.get('BlockPublicPolicy', False),
                    account_pab.get('RestrictPublicBuckets', False)
                ])
            except Exception as pab_exc:
                # Not configured -> not blocked. Not readable (AccessDenied ...)
                # -> unknown: recorded as a check error, not reported as "✗".
                if 'NoSuchPublicAccessBlockConfiguration' in str(pab_exc):
                    account_block = False
                else:
                    account_block = None
                    record_check_error(pab_exc)
            cf_origins = None  # CloudFront origin domains, listed once per scan

            for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
                bucket_name = bucket['Name']
                is_public = False
                protections = []

                try:
                    # Check bucket-level public access block
                    config = {}
                    try:
                        bpab = s3.get_public_access_block(Bucket=bucket_name)
                        config = bpab['PublicAccessBlockConfiguration']
                        bucket_blocked = all([
                            config.get('BlockPublicAcls', False),
                            config.get('IgnorePublicAcls', False),
                            config.get('BlockPublicPolicy', False),
                            config.get('RestrictPublicBuckets', False)
                        ])
                        if bucket_blocked:
                            continue
                    except Exception as _exc:
                        handle_check_error(_exc)

                    # IgnorePublicAcls / RestrictPublicBuckets (account OR bucket
                    # level) neutralise public ACLs / public policies, so such a
                    # grant does not make the bucket reachable.
                    ignore_acls = account_pab.get('IgnorePublicAcls') or config.get('IgnorePublicAcls')
                    restrict_policy = (account_pab.get('RestrictPublicBuckets')
                                       or config.get('RestrictPublicBuckets'))

                    # Check ACL
                    if not ignore_acls:
                        try:
                            acl = s3.get_bucket_acl(Bucket=bucket_name)
                        except Exception as _exc:
                            handle_check_error(_exc)   # recorded; the policy is still read
                            acl = {'Grants': []}
                        for grant in acl['Grants']:
                            uri = grant.get('Grantee', {}).get('URI', '')
                            # READ_ACP exposes the ACL, not the data; WRITE_ACP lets
                            # anyone grant themselves FULL_CONTROL.
                            if (('AllUsers' in uri or 'AuthenticatedUsers' in uri)
                                    and grant.get('Permission') in ('READ', 'WRITE', 'FULL_CONTROL', 'WRITE_ACP')):
                                is_public = True
                                break

                    # Check policy (a Condition pinning the caller is not public)
                    location = None
                    access_points = []    # (protection entry) when exposed through access points
                    if not is_public and not restrict_policy:
                        try:
                            policy = json.loads(s3.get_bucket_policy(Bucket=bucket_name)['Policy'])
                            if public_statements(policy):
                                is_public = True
                            elif delegates_to_access_points(policy, account_id):
                                # Delegated to the account's access points (the S3 guide's
                                # pattern): not public by itself, but an access point's own
                                # policy may open the data to everyone. Same helpers and
                                # rules as s3-009 (Block Public Access of the account and
                                # bucket above, of the access point, NetworkOrigin VPC).
                                location = bucket_location(session, s3, bucket)
                                access_points = self._s3_access_points(
                                    session, account_id, bucket_name, location['LocationConstraint'] or 'us-east-1')
                                is_public = bool(access_points)
                        except Exception as _exc:
                            handle_check_error(_exc)

                    if not is_public:
                        continue

                    # An account Block Public Access with its four settings on ignores
                    # public ACLs and restricts public policies (ignore_acls /
                    # restrict_policy above): no bucket is public then, so the entry is
                    # ✗ (not all on) or unknown (unreadable: not a protection, and the
                    # rating must not depend on the permissions of the scan) (lot 176:
                    # its "✓" was never reached).
                    protections.append('Account PublicAccessBlock ✗' if account_block is False
                                       else 'Account PublicAccessBlock unknown')
                    protections.extend(access_points)
                    details = {}

                    # Check if CloudFront is in front
                    try:
                        if cf_origins is None:
                            cf_origins = []
                            cf = session.client('cloudfront')
                            for page in cf.get_paginator('list_distributions').paginate():
                                for dist in (page.get('DistributionList') or {}).get('Items', []) or []:
                                    for origin in dist.get('Origins', {}).get('Items', []):
                                        cf_origins.append(origin.get('DomainName', ''))
                        # This bucket's own S3 endpoints only (a custom origin
                        # whose name contains the bucket's is not it).
                        own = re.compile(rf'^{re.escape(bucket_name.lower())}\.'
                                         r'(s3|s3-website|s3-accelerate|s3-fips|s3-external-1)(\.dualstack)?'
                                         r'([.-][a-z]{2}(-gov)?-[a-z]+-\d)?\.amazonaws\.com(\.cn)?$')
                        has_cf = any(own.match(str(domain).lower()) for domain in cf_origins)
                        # A public bucket stays reachable directly: CloudFront in
                        # front is a detail, never a protection (it does not
                        # change the rating either way).
                        if has_cf:
                            details['CloudFront'] = "in front (the bucket is still public directly)"
                    except Exception as _exc:
                        handle_check_error(_exc)

                    location = location or bucket_location(session, s3, bucket)
                    bucket_region = location['LocationConstraint'] or 'us-east-1'

                    results.append(self._build_finding(
                        account_id, bucket_region, bucket_name, 'S3', protections, details or None
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as e:
            handle_check_error(e)
        return results

    @staticmethod
    def _s3_access_points(session, account_id, bucket_name, region) -> List[str]:
        """Protection entries of a bucket delegating to its access points: the public
        ones (as s3-009 names them), then those that could not be read; [] when none is
        public. An access point list or status that cannot be read is no evidence of
        exposure (as an unreadable bucket policy, and as in s3-009 / bedrock-010): the
        error is recorded (the scan is incomplete), the bucket is not reported for it."""
        unknown = []
        points = public_access_points(session, account_id, bucket_name, region, unknown)
        if not points:
            return []
        entries = [f"Access point(s) with a public policy: {', '.join(points)} ✗"]
        if unknown:
            entries.append(f"Access point(s) {', '.join(unknown)} unknown")
        return entries

    # --- RDS Public ---
    def _check_rds_public(self, session: boto3.Session, region: str, tags=None) -> List[Dict[str, Any]]:
        results = []
        try:
            rds = session.client('rds', region_name=region)
            ec2 = session.client('ec2', region_name=region)
            account_id = self._get_account_id(session)

            dbs = [db for db in iter_items(rds, 'describe_db_instances', 'DBInstances')
                   if db.get('PubliclyAccessible', False) and not excluded_by_tags(db, tags or {})]
            groups = security_groups_contained(ec2, [sg['VpcSecurityGroupId'] for db in dbs
                                                 for sg in db.get('VpcSecurityGroups', [])])
            for db in dbs:

                protections = []
                for sg in db.get('VpcSecurityGroups', []):
                    try:
                        if sg['VpcSecurityGroupId'] not in groups:
                            protections.append(f"SG {sg['VpcSecurityGroupId']} unknown")   # lookup failed
                            continue
                        protections.append(self._sg_protection(
                            sg['VpcSecurityGroupId'], groups[sg['VpcSecurityGroupId']], label=True))
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue

                protections.append('Encrypted ✓' if db.get('StorageEncrypted') else 'Encrypted ✗')

                results.append(self._build_finding(
                    account_id, region, db['DBInstanceIdentifier'], 'RDS', protections,
                    {'Engine': db['Engine'], 'InstanceClass': db['DBInstanceClass']}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- RDS Snapshots Public ---
    def _check_rds_snapshots_public(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            rds = session.client('rds', region_name=region)
            account_id = self._get_account_id(session)

            # The account's manual snapshots and their 'restore' attribute.
            # Not SnapshotType='public': that lists the public snapshots of
            # every AWS account in the region (thousands of pages).
            for snap in iter_items(rds, 'describe_db_snapshots', 'DBSnapshots', SnapshotType='manual'):
                try:
                    attrs = rds.describe_db_snapshot_attributes(DBSnapshotIdentifier=snap['DBSnapshotIdentifier'])
                    for attr in attrs['DBSnapshotAttributesResult'].get('DBSnapshotAttributes', []):
                        if attr.get('AttributeName') == 'restore' and 'all' in attr.get('AttributeValues', []):
                            results.append(self._build_finding(
                                account_id, region, snap['DBSnapshotIdentifier'], 'RDS Snapshot', [],
                                {'Engine': snap.get('Engine'),
                                 'SnapshotCreateTime': str(snap.get('SnapshotCreateTime', ''))}
                            ))
                            break
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
            # Aurora: cluster snapshots are a separate API (DescribeDBSnapshots
            # does not list them).
            for snap in iter_items(rds, 'describe_db_cluster_snapshots', 'DBClusterSnapshots', SnapshotType='manual'):
                try:
                    attrs = rds.describe_db_cluster_snapshot_attributes(
                        DBClusterSnapshotIdentifier=snap['DBClusterSnapshotIdentifier'])
                    result = attrs.get('DBClusterSnapshotAttributesResult', {})
                    for attr in result.get('DBClusterSnapshotAttributes', []):
                        if attr.get('AttributeName') == 'restore' and 'all' in attr.get('AttributeValues', []):
                            results.append(self._build_finding(
                                account_id, region, snap['DBClusterSnapshotIdentifier'], 'RDS Cluster Snapshot', [],
                                {'Engine': snap.get('Engine'),
                                 'SnapshotCreateTime': str(snap.get('SnapshotCreateTime', ''))}
                            ))
                            break
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as e:
            handle_check_error(e)
        return results

    # --- EBS Snapshots Public ---
    def _check_ebs_snapshots_public(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            ec2 = session.client('ec2', region_name=region)
            account_id = self._get_account_id(session)

            # RestorableByUserIds=['all'] returns only the public ones: one
            # listing instead of DescribeSnapshotAttribute per snapshot.
            from kosty.providers.aws.services.ebs._bpa import public_sharing_blocked
            public = list(iter_items(ec2, 'describe_snapshots', 'Snapshots', OwnerIds=[account_id],
                                     RestorableByUserIds=['all']))
            if public and public_sharing_blocked(ec2):
                return results   # snapshot Block Public Access: no longer public
            for snap in public:
                results.append(self._build_finding(
                    account_id, region, snap['SnapshotId'], 'EBS Snapshot', [],
                    {'VolumeSize': snap.get('VolumeSize'), 'Encrypted': snap.get('Encrypted', False)}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- API Gateway ---
    def _check_apigateway(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            apigw = session.client('apigateway', region_name=region)
            account_id = self._get_account_id(session)
            waf_protected = self._get_waf_acl_resource_arns(session, region)

            for api in iter_items(apigw, 'get_rest_apis', 'items'):
                endpoint_types = api.get('endpointConfiguration', {}).get('types', [])
                if 'PRIVATE' in endpoint_types:
                    continue

                protections = []
                try:
                    stages = apigw.get_stages(restApiId=api['id'])
                    if not stages.get('item'):
                        # Never deployed: a REST API is invoked through a stage
                        # (https://{api-id}.execute-api.{region}.amazonaws.com/{stage}/; "Before
                        # you can invoke an API, you must deploy it", API Gateway Developer
                        # Guide, "Invoke REST APIs"): nothing is reachable (lot 176).
                        continue
                except Exception as _exc:
                    handle_check_error(_exc)  # recorded; the API is still listed (it was dropped)
                    stages = {'item': []}
                    protections.append('WAF / throttling unknown (stages unreadable)')
                policy_text = api.get('policy')
                if policy_text:
                    # A resource policy without a statement open to everyone (callers pinned
                    # by aws:SourceIp / aws:SourceVpce, named principals, or "Deny unless")
                    # restricts who may invoke the API. The API returns it with its quotes
                    # escaped (as apigateway-010 reads it).
                    try:
                        if not public_statements(json.loads(policy_text.replace('\\', ''))):
                            protections.append('Resource policy restricted ✓')
                    except Exception as _exc:
                        handle_check_error(_exc)
                for stage in stages.get('item', []):
                    stage_arn = (f"arn:{partition_of(region)}:apigateway:{region}::/restapis/{api['id']}"
                                 f"/stages/{stage['stageName']}")
                    has_waf = stage.get('webAclArn', '') or stage_arn in waf_protected
                    protections.append(f"WAF ({stage['stageName']}) {'✓' if has_waf else '✗'}")

                    settings = stage.get('methodSettings', {}).get('*/*', {})
                    rate = settings.get('throttlingRateLimit', 0)
                    protections.append(f"Throttling ({stage['stageName']}) {'✓' if rate and rate < 10000 else '✗'}")

                # Check auth on methods
                has_unauth = False
                auth_known = True
                try:
                    # embed=methods returns each method's settings with the
                    # resources: no GetMethod call per method.
                    for res in iter_items(apigw, 'get_resources', 'items', restApiId=api['id'], embed=['methods']):
                        for method_name, method in (res.get('resourceMethods') or {}).items():
                            if method_name.upper() == 'OPTIONS':
                                continue  # CORS preflight must be unauthenticated
                            if (method or {}).get('authorizationType') == 'NONE':
                                has_unauth = True
                                break
                        if has_unauth:
                            break
                except Exception as _exc:
                    handle_check_error(_exc)
                    auth_known = has_unauth   # an unreadable method list proves nothing
                protections.append('Auth ✗ (NONE endpoints)' if has_unauth
                                   else 'Auth ✓' if auth_known else 'Auth unknown (methods unreadable)')

                results.append(self._build_finding(
                    account_id, region, api['name'], 'API Gateway', protections,
                    {'ApiId': api['id'], 'EndpointType': endpoint_types}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- Lambda Function URLs ---
    def _check_lambda_urls(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            lam = session.client('lambda', region_name=region)
            account_id = self._get_account_id(session)

            for func in iter_items(lam, 'list_functions', 'Functions'):
                try:
                    # Every URL of the function, aliases included (GetFunctionUrlConfig
                    # without Qualifier only returns the unqualified one).
                    for url_config in iter_items(lam, 'list_function_url_configs', 'FunctionUrlConfigs',
                                                 FunctionName=func['FunctionName']):
                        protections = []
                        auth_type = url_config.get('AuthType', 'NONE')

                        qualifier = str(url_config.get('FunctionArn', '')).split(':function:', 1)[-1]
                        resource_id = qualifier if ':' in qualifier else func['FunctionName']
                        alias = resource_id.split(':', 1)[1] if ':' in resource_id else None
                        if auth_type == 'AWS_IAM':
                            # AWS_IAM: a principal of another account needs a grant in the
                            # function's policy; one to Principal "*" without a caller pinned
                            # lets any principal of any AWS account invoke the URL (lot 176
                            # review 3), as S3 AuthenticatedUsers is public elsewhere.
                            granted = _public_url_grant(lam, func['FunctionName'], alias, 'AWS_IAM')
                            if granted:
                                protections.append('Auth AWS_IAM (any AWS account allowed by the policy) ✗')
                            else:
                                # authentication is known; an unreadable policy may still open
                                # it to every account: unknown, counts as none (HIGH, not CRITICAL)
                                protections.append('Auth AWS_IAM ✓')
                                if granted is None:
                                    protections.append('Resource policy unknown (unreadable)')
                        else:
                            protections.append(f'Auth {auth_type} ✗')
                            # AuthType NONE skips authentication, but "the function's
                            # resource-based policy is always in effect and must grant public
                            # access": without lambda:InvokeFunctionUrl granted to everyone
                            # every call answers 403 Forbidden (Lambda Developer Guide,
                            # "Control access to Lambda function URLs"). Not exposed then, as
                            # a bucket or a queue whose policy opens nothing (lot 176).
                            granted = _public_url_grant(lam, func['FunctionName'], alias)
                            if granted is False:
                                continue
                            protections.append('Resource policy ✗ (lambda:InvokeFunctionUrl granted to everyone)'
                                               if granted else 'Resource policy unknown (unreadable)')

                        # CORS only tells browsers which pages may read the answers: any
                        # other client calls the URL. Shown, never rated (_NOT_RATED).
                        cors = url_config.get('Cors', {})
                        allow_origins = cors.get('AllowOrigins', [])
                        if '*' in allow_origins:
                            protections.append('CORS wildcard ✗')
                        elif allow_origins:
                            protections.append('CORS restricted ✓')

                        results.append(self._build_finding(
                            account_id, region, resource_id, 'Lambda URL', protections,
                            {'URL': url_config.get('FunctionUrl'), 'Runtime': func.get('Runtime')}
                        ))
                except lam.exceptions.ResourceNotFoundException:
                    continue
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as e:
            handle_check_error(e)
        return results

    # --- CloudFront ---
    def _check_cloudfront(self, session: boto3.Session, region: str,
                          primary_region: str = None) -> List[Dict[str, Any]]:
        # Global service: scanned once, on the primary region (it used to run
        # only when us-east-1 happened to be among the scanned regions).
        if region != (primary_region or 'us-east-1'):
            return []
        results = []
        try:
            cf = session.client('cloudfront')
            account_id = self._get_account_id(session)

            dists = [d for page in iter_pages(cf, 'list_distributions')
                     for d in (page.get('DistributionList') or {}).get('Items', []) or []]
            for dist in dists:
                if not dist.get('Enabled', False):
                    continue

                protections = []
                protections.append('WAF ✓' if dist.get('WebACLId') else 'WAF ✗')

                # Every cache behavior: one path pattern allowing HTTP is enough.
                behaviors = [dist.get('DefaultCacheBehavior', {}) or {}] + list(
                    (dist.get('CacheBehaviors') or {}).get('Items', []) or [])
                https = all(b.get('ViewerProtocolPolicy', '') in ('https-only', 'redirect-to-https') for b in behaviors)
                protections.append('HTTPS ✓' if https else 'HTTPS ✗')

                tls_version = dist.get('ViewerCertificate', {}).get('MinimumProtocolVersion', '')
                protections.append('TLS 1.2 ✓' if tls_version.startswith(('TLSv1.2', 'TLSv1.3')) else 'TLS 1.2 ✗')

                # Signed URLs / cookies: a behavior with a trusted key group (or trusted
                # signer) "requires that viewers use signed URLs or signed cookies" for its
                # files; one without serves its own to anyone, and the first behavior a path
                # matches wins (CloudFront Developer Guide, "Specify signers"): ✓ only on
                # every behavior. Absent on all: no entry (a public site uses none) (lot 176).
                signed = [b for b in behaviors if (b.get('TrustedKeyGroups') or {}).get('Enabled')
                          or (b.get('TrustedSigners') or {}).get('Enabled')]
                if signed:
                    # on some paths only, the others public: the site's purpose, shown, not rated
                    protections.append('Signed URLs / cookies ✓' if len(signed) == len(behaviors)
                                       else 'Signed URLs / cookies on some paths only (the others public)')
                # Geo restriction narrows countries, not who: shown, not rated.
                geo = ((dist.get('Restrictions') or {}).get('GeoRestriction') or {}).get('RestrictionType')
                if geo in ('whitelist', 'blacklist'):
                    protections.append(f"Geo restriction ({'allow' if geo == 'whitelist' else 'block'} list) ✓")

                results.append(self._build_finding(
                    account_id, 'global', dist['Id'], 'CloudFront', protections,
                    {'DomainName': dist.get('DomainName'), 'Aliases': dist.get('Aliases', {}).get('Items', []),
                     'ARN': dist.get('ARN', '')}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- OpenSearch / Elasticsearch ---
    def _check_opensearch(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            os_client = session.client('opensearch', region_name=region)
            account_id = self._get_account_id(session)

            domain_names = os_client.list_domain_names().get('DomainNames', [])
            if not domain_names:
                return results

            # DescribeDomains accepts at most 5 names per call; one call with
            # every name failed the whole region beyond 5 domains.
            names = [d['DomainName'] for d in domain_names]
            domains = []
            for start in range(0, len(names), 5):
                domains.extend(os_client.describe_domains(
                    DomainNames=names[start:start + 5])['DomainStatusList'])

            for domain in domains:
                if domain.get('VPCOptions', {}).get('VPCId'):
                    continue

                protections = []
                protections.append('VPC ✗ (public endpoint)')

                access_policy = domain.get('AccessPolicies', '')
                if not access_policy:
                    # No resource-based policy: a request is allowed only by an identity-based
                    # policy of the account ("neither allowed nor denied in resource-based
                    # policy" + "neither ... in identity-based policy" = Deny: OpenSearch Service
                    # Developer Guide, "When policies collide"), as with a policy naming the
                    # account's principals (lot 176 review 3).
                    protections.append('Access Policy ✓ (none: IAM principals of the account only)')
                else:
                    try:
                        policy = json.loads(access_policy)
                        # A wildcard pinned by aws:SourceIp / aws:SourceVpce ... is not open.
                        has_wildcard = bool(public_statements(policy))
                        protections.append('Access Policy ✗ (wildcard)' if has_wildcard else 'Access Policy ✓')
                    except Exception as _exc:
                        handle_check_error(_exc)

                # Fine-grained access control authenticates every request the access
                # policy lets through (HTTP basic, IAM, SAML / Cognito): with it AWS
                # recommends an access policy that does not require signed requests.
                # Its migration period (AnonymousAuthEnabled) lets requests without
                # credentials through (OpenSearch Service Developer Guide, "Fine-grained
                # access control") (lot 176).
                security = domain.get('AdvancedSecurityOptions') or {}
                if security.get('Enabled') and not security.get('AnonymousAuthEnabled'):
                    protections.append('Fine-grained access control ✓')
                elif security.get('Enabled'):
                    protections.append('Fine-grained access control ✗ (anonymous access on)')
                else:
                    protections.append('Fine-grained access control ✗')

                encryption = domain.get('EncryptionAtRestOptions', {}).get('Enabled', False)
                protections.append('Encryption ✓' if encryption else 'Encryption ✗')

                https_enforced = domain.get('DomainEndpointOptions', {}).get('EnforceHTTPS', False)
                protections.append('HTTPS enforced ✓' if https_enforced else 'HTTPS enforced ✗')

                endpoint = domain.get('Endpoint') or domain.get('Endpoints', {}).get('vpc', '')
                results.append(self._build_finding(
                    account_id, region, domain['DomainName'], 'OpenSearch', protections,
                    {'Endpoint': endpoint, 'EngineVersion': domain.get('EngineVersion', '')}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- Redshift ---
    def _check_redshift(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            redshift = session.client('redshift', region_name=region)
            ec2 = session.client('ec2', region_name=region)
            account_id = self._get_account_id(session)

            clusters = [c for c in iter_items(redshift, 'describe_clusters', 'Clusters')
                        if c.get('PubliclyAccessible', False)]
            groups = security_groups_contained(ec2, [sg['VpcSecurityGroupId'] for c in clusters
                                                 for sg in c.get('VpcSecurityGroups', [])])
            for cluster in clusters:

                protections = []
                for sg in cluster.get('VpcSecurityGroups', []):
                    try:
                        if sg['VpcSecurityGroupId'] not in groups:
                            protections.append(f"SG {sg['VpcSecurityGroupId']} unknown")   # lookup failed
                            continue
                        protections.append(self._sg_protection(
                            sg['VpcSecurityGroupId'], groups[sg['VpcSecurityGroupId']], label=False))
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue

                protections.append('Encrypted ✓' if cluster.get('Encrypted') else 'Encrypted ✗')

                results.append(self._build_finding(
                    account_id, region, cluster['ClusterIdentifier'], 'Redshift', protections,
                    {'NodeType': cluster.get('NodeType'), 'NumberOfNodes': cluster.get('NumberOfNodes')}
                ))
        except Exception as e:
            handle_check_error(e)
        return results

    # --- EKS ---
    def _check_eks(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            eks = session.client('eks', region_name=region)
            account_id = self._get_account_id(session)

            for cluster_name in iter_items(eks, 'list_clusters', 'clusters'):
                try:
                    cluster = eks.describe_cluster(name=cluster_name)['cluster']
                    vpc_config = cluster.get('resourcesVpcConfig', {})

                    if not vpc_config.get('endpointPublicAccess', True):
                        continue

                    protections = []
                    protections.append('Private endpoint ✓' if vpc_config.get('endpointPrivateAccess') else 'Private endpoint ✗')

                    public_cidrs = vpc_config.get('publicAccessCidrs', ['0.0.0.0/0'])
                    # Any world-wide entry opens the endpoint, even next to others, and
                    # so do ranges covering it together (0.0.0.0/1 + 128.0.0.0/1).
                    if covers_the_internet([str(c) for c in public_cidrs or []]):
                        protections.append('Public CIDR 0.0.0.0/0 ✗')
                    else:
                        protections.append('Public CIDR restricted ✓')

                    logging_types = []
                    for log in cluster.get('logging', {}).get('clusterLogging', []):
                        if log.get('enabled'):
                            logging_types.extend(log.get('types', []))
                    protections.append('Audit logging ✓' if 'audit' in logging_types else 'Audit logging ✗')

                    results.append(self._build_finding(
                        account_id, region, cluster_name, 'EKS', protections,
                        {'Version': cluster.get('version'), 'Endpoint': cluster.get('endpoint')}
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as e:
            handle_check_error(e)
        return results

    # --- ECR Public ---
    def _check_ecr_public(self, session: boto3.Session, region: str,
                          primary_region: str = None) -> List[Dict[str, Any]]:
        if region != (primary_region or 'us-east-1'):
            return []
        results = []
        try:
            ecr_public = session.client('ecr-public', region_name='us-east-1')
            account_id = self._get_account_id(session)

            for repo in iter_items(ecr_public, 'describe_repositories', 'repositories'):
                results.append(self._build_finding(
                    account_id, 'global', repo['repositoryName'], 'ECR Public', [],
                    {'RepositoryUri': repo.get('repositoryUri', ''), 'ARN': repo.get('repositoryArn', '')}
                ))
        except Exception as _exc:
            handle_check_error(_exc)
        return results

    # --- SNS Public ---
    def _check_sns_public(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            sns = session.client('sns', region_name=region)
            account_id = self._get_account_id(session)

            for topic in iter_items(sns, 'list_topics', 'Topics'):
                try:
                    attrs = sns.get_topic_attributes(TopicArn=topic['TopicArn'])
                    policy = attrs['Attributes'].get('Policy', '{}')
                    # Every statement counts: AWS's own default statement
                    # (AWS:* limited by AWS:SourceOwner) comes first on every
                    # topic, so stopping at the first wildcard hid open ones.
                    if public_statements(policy):
                        topic_name = topic['TopicArn'].split(':')[-1]
                        results.append(self._build_finding(
                            account_id, region, topic_name, 'SNS Topic', [],
                            {'TopicArn': topic['TopicArn']}
                        ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as e:
            handle_check_error(e)
        return results

    # --- SQS Public ---
    def _check_sqs_public(self, session: boto3.Session, region: str) -> List[Dict[str, Any]]:
        results = []
        try:
            sqs = session.client('sqs', region_name=region)
            account_id = self._get_account_id(session)

            # MaxResults is required for ListQueues to return a NextToken
            # (without it the API stops at 1000 queues).
            queues = list(iter_items(sqs, 'list_queues', 'QueueUrls', MaxResults=1000))
            for queue_url in queues:
                try:
                    attrs = sqs.get_queue_attributes(QueueUrl=queue_url, AttributeNames=['Policy'])
                    policy = attrs.get('Attributes', {}).get('Policy', '{}')
                    if public_statements(policy):
                        queue_name = queue_url.split('/')[-1]
                        results.append(self._build_finding(
                            account_id, region, queue_name, 'SQS Queue', [],
                            {'QueueUrl': queue_url}
                        ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        except Exception as e:
            handle_check_error(e)
        return results


# Listener protocol -> transport (ELBv2 ProtocolEnum and the Classic LB's SSL): QUIC runs over UDP
# (RFC 9000), TCP_QUIC takes both on one port (ELB User Guide for Network Load Balancers,
# "Listeners"), GENEVE (Gateway Load Balancer) is UDP 6081. Unknown protocols: both.
_LISTENER_TRANSPORTS = {'HTTP': ('tcp',), 'HTTPS': ('tcp',), 'TCP': ('tcp',), 'TLS': ('tcp',), 'SSL': ('tcp',),
                        'UDP': ('udp',), 'TCP_UDP': ('tcp', 'udp'), 'QUIC': ('udp',), 'TCP_QUIC': ('tcp', 'udp'),
                        'GENEVE': ('udp',)}


def _public_url_grant(lam, function_name, qualifier=None, auth_type='NONE'):
    """Whether the resource-based policy of the function (of its alias *qualifier*)
    grants lambda:InvokeFunctionUrl to everyone, for a URL of AuthType *auth_type*: True /
    False (no policy, or no such statement), None when the policy could not be read
    (error recorded). An alias URL reads the alias's policy only.

    lambda:InvokeFunction is not required as well: AWS requires it for the function
    URLs created since October 2025 ("new function URLs"), and an older URL may answer
    without it."""
    params = {'FunctionName': function_name}
    if qualifier:
        params['Qualifier'] = qualifier
    try:
        policy = lam.get_policy(**params).get('Policy') or '{}'
    except Exception as _exc:
        if is_absent_resource_error(_exc):
            return False   # no resource-based policy: nothing granted
        handle_check_error(_exc)   # AccessDenied (lambda:GetPolicy) recorded as any other
        return None
    for statement in public_statements(policy):
        if _grants_url_invoke(statement, auth_type):
            return True
    return False


def _grants_url_invoke(statement, auth_type='NONE') -> bool:
    """A statement allowing lambda:InvokeFunctionUrl on a URL whose AuthType is *auth_type*."""
    if 'NotAction' in statement:
        excluded = statement['NotAction'] if isinstance(statement['NotAction'], list) else [statement['NotAction']]
        if any(fnmatch.fnmatchcase(_URL_INVOKE, str(a).lower()) for a in excluded):
            return False
    else:
        actions = statement.get('Action') if isinstance(statement.get('Action'), list) else [statement.get('Action')]
        if not any(fnmatch.fnmatchcase(_URL_INVOKE, str(a).lower()) for a in actions):
            return False
    # lambda:FunctionUrlAuthType pinned to another auth type: the statement does not apply here
    for operator, block in (statement.get('Condition') or {}).items():
        if str(operator).lower() not in ('stringequals', 'stringequalsignorecase', 'stringlike'):
            continue
        for key, values in block.items() if isinstance(block, dict) else ():
            if str(key).lower() == 'lambda:functionurlauthtype':
                values = values if isinstance(values, list) else [values]
                if not any(_matches_auth(operator, str(v), auth_type) for v in values):
                    return False
    return True


def _matches_auth(operator, value, auth_type) -> bool:
    """Whether a String condition *operator* with *value* matches the AuthType *auth_type*."""
    operator = str(operator).lower()
    if operator == 'stringlike':
        return fnmatch.fnmatchcase(auth_type, value)
    if operator == 'stringequalsignorecase':
        return value.lower() == auth_type.lower()
    return value == auth_type


_URL_INVOKE = 'lambda:invokefunctionurl'


def _public_address(inst) -> str:
    """The instance's public IPv4 (on any interface or private IP), else its first IPv6
    address ('' if neither)."""
    if public_ipv4(inst):
        return public_ipv4(inst)
    for eni in inst.get('NetworkInterfaces', []) or []:
        for address in eni.get('Ipv6Addresses', []) or []:
            if address.get('Ipv6Address'):
                return address['Ipv6Address']
    return inst.get('Ipv6Address') or ''
