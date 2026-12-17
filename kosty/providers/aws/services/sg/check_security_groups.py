from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import error_code, handle_check_error, is_absent_resource_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.bedrock._usage import _has_endpoint
from kosty.providers.aws.sg_utils import (WORLD_IPV4, WORLD_IPV6, covered_ports, describe_sources, is_world_open,
                                          port_sources_text, rule_is_all_ports, world_open_port_sources,
                                          world_open_runs, world_sources)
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
            # Every admin port open to the internet, by one rule alone or by several together
            # (0.0.0.0/1 + 128.0.0.0/1 on the port): the first open rule only named its own
            # ports (22 open by one rule, 3389 by another: "Port 22")
            rules = sg.get('IpPermissions', [])
            open_ports = world_open_port_sources(rules, ADMIN_PORTS)
            if open_ports:
                alone = {(port, source) for rule in rules for port in covered_ports(rule, ADMIN_PORTS)
                         for source in world_sources(rule)}
                findings.append(Finding(
                    check_id="aws-sg-001", service="SG",
                    resource_id=sg['GroupId'], region=region, account_id=account_id,
                    issue=_open_ports_text(open_ports, alone),
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk="Brute force attacks from the internet",
                    resource_name=sg.get('GroupName', ''),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _open_ports_text(open_ports, alone) -> str:
    """"Port 22/3389 open to 0.0.0.0/0", the ports with the same sources together, in port
    order ("Port 22 open to 0.0.0.0/0, port 3389 open to ::/0"); "(several rules together)"
    after the sources that open a port only through several rules (*alone*: the (port,
    source) pairs one rule opens by itself): "Port 22 open to 0.0.0.0/0 and to ::/0 (several
    rules together)" when one rule opens it to 0.0.0.0/0 and two halves to ::/0."""
    groups = {}
    for port in sorted(open_ports):
        by_one = [source for source in open_ports[port] if (port, source) in alone]
        by_several = [source for source in open_ports[port] if (port, source) not in alone]
        key = (port_sources_text({port: by_one}), port_sources_text({port: by_several}))
        groups.setdefault(key, []).append(str(port))
    texts = []
    for (by_one, by_several), ports in groups.items():
        sources = " and to ".join(text for text in (by_one, by_several) if text)
        texts.append(f"{'/'.join(ports)} open to {sources}" + (" (several rules together)" if by_several else ""))
    return "Port " + ", port ".join(texts)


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
                # No rule alone, several together (0.0.0.0/1 + 128.0.0.0/1 on every port), named
                # per address family: all traffic when all-traffic rules (-1) together cover it
                # (every protocol, not only tcp ports), else every tcp (or udp) port. Each family
                # fully open is named ("All traffic open to 0.0.0.0/0, all tcp ports open to ::/0")
                rules = sg.get('IpPermissions', [])
                every = [r for r in rules if str(r.get('IpProtocol', '')).lower() in ('-1', 'all')]
                all_traffic = world_sources({'IpRanges': [c for r in every for c in r.get('IpRanges') or []],
                                             'Ipv6Ranges': [c for r in every for c in r.get('Ipv6Ranges') or []]})
                labels = {}
                for world in (WORLD_IPV4, WORLD_IPV6):
                    if world in all_traffic:
                        labels.setdefault("all traffic", []).append(world)
                        continue
                    for protocol in ('tcp', 'udp'):
                        if any(start <= 1 and end >= 65535 for start, end in world_open_runs(rules, protocol, world)):
                            labels.setdefault(f"all {protocol} ports", []).append(world)
                            break
                if labels:
                    parts = [f"{label} open to {' and '.join(labels[label])}"
                             for label in ("all traffic", "all tcp ports", "all udp ports") if label in labels]
                    text = ', '.join(parts)
                    findings.append(Finding(
                        check_id="aws-sg-002", service="SG",
                        resource_id=sg['GroupId'], region=region, account_id=account_id,
                        issue=f"{text[0].upper()}{text[1:]} (several rules together)",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Entire instance exposed to the internet",
                        resource_name=sg.get('GroupName', ''),
                    ))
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
        used_sgs = _in_use(attached, references)
        candidates = [sg_id for sg_id in sorted(set(all_sgs) - used_sgs)
                      if not excluded_by_tags(all_sgs[sg_id], kwargs) and all_sgs[sg_id]['GroupName'] != 'default']
        if candidates:
            # A resource can keep a group in its configuration while no network interface
            # carries it: an Inactive Lambda function (idle for 14 days, Lambda reclaims its
            # Hyperplane ENIs: Lambda Developer Guide, "Giving Lambda functions access to
            # resources in an Amazon VPC" and "Lambda function states"), an ECS service at
            # zero tasks, a stopped database, an EKS node group or a SageMaker notebook / Studio
            # domain with nothing running. Deleting the group breaks it when it starts again.
            # Read only when a group looks unused; a read that fails (AccessDenied ...) fails
            # the check, as the network interfaces' does: unknown, not unused.
            used_sgs = _in_use(attached | _configured_groups(session, region), references)
        for sg_id in candidates:
            if sg_id in used_sgs:
                continue
            referrers = sorted(other for other, refs in references.items() if sg_id in refs)
            findings.append(Finding(
                check_id="aws-sg-003", service="SG",
                resource_id=sg_id, region=region, account_id=account_id,
                issue="Security group not attached to any ENI",
                severity=Severity.LOW, finding_type=FindingType.COST,
                # Launch templates (an Auto Scaling group at zero capacity) and launch
                # configurations are not read: their versions carry user data, which the
                # documented policy does not grant (ec2:DescribeLaunchTemplateVersions);
                # nor the services whose actions it does not grant (batch, elasticmapreduce,
                # glue, codebuild, redshift-serverless, docdb-elastic ...), nor SageMaker user profiles
                # (one DescribeUserProfile each)
                risk=(SG_003_RISK
                      + (f" (referenced by rules of unused groups: {_first_ids(referrers)}; remove those"
                         " rules before deleting it)" if referrers else "")),
                resource_name=all_sgs[sg_id].get('GroupName', ''),
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


SG_003_RISK = ("Not attached to any network interface, nor referenced by a group in use or named in the"
               " configuration of a Lambda function, ECS service, RDS, Aurora, DocumentDB, Neptune or"
               " Redshift database, EKS cluster or node group, SageMaker notebook instance or domain:"
               " likely unused, adds confusion during audits (launch templates, launch configurations,"
               " AWS Batch compute environments, EMR, Glue connections, CodeBuild projects, SageMaker user"
               " profiles, Redshift Serverless workgroups, DocumentDB elastic clusters and other services'"
               " configurations are not read: check them before deleting it)")


class SourceNotRead(RuntimeError):
    """A resource configuration sg-003 reads could not be read: no group of the region is
    reported (recorded with the error itself, which keeps its own type for the exit code)."""


def _in_use(seeds, references) -> set:
    """*seeds* and the groups their rules reference, in turn."""
    used_sgs = set(seeds)
    pending = list(used_sgs)
    while pending:
        for ref in references.get(pending.pop(), ()):
            if ref not in used_sgs:
                used_sgs.add(ref)
                pending.append(ref)
    return used_sgs


def _configured_groups(session, region) -> set:
    """The security groups the configurations of the region's Lambda functions, ECS services,
    RDS / Aurora / DocumentDB / Neptune and Redshift databases, EKS clusters and node groups,
    SageMaker notebook instances and Studio domains name (actions of the documented policy:
    lambda:List*, ecs:List* / Describe*, rds:Describe*, redshift:Describe*, eks:List* /
    Describe*, sagemaker:List* / Describe*)."""
    groups = set()
    for service, label, read in (
            ('lambda', 'Lambda functions', _lambda_groups), ('ecs', 'ECS services', _ecs_groups),
            ('rds', 'RDS / DocumentDB / Neptune databases', _rds_groups),
            ('redshift', 'Redshift clusters', _redshift_groups), ('eks', 'EKS clusters', _eks_groups),
            ('sagemaker', 'SageMaker notebook instances and domains', _sagemaker_groups)):
        try:
            groups.update(group for group in read(session, region) if group)
        except Exception as exc:
            # The service has no endpoint in this region (botocore's endpoint data): nothing
            # there. A region that has one but did not answer is an error.
            if type(exc).__name__ == 'EndpointConnectionError' and not _has_endpoint(session, region, service):
                continue
            # Say why the region has no finding (an error of the "not found" kind escaping
            # here is not recorded by itself: never "no finding, no error"), then fail as
            # the error does (AccessDenied: exit 4; AWS not answering: 5 ...)
            handle_check_error(SourceNotRead(f"sg-003: no group of this region reported: {label} could not be"
                                             f" read ({type(exc).__name__})"))
            raise
    return groups


def _gone(exc) -> bool:
    """The resource was deleted between its listing and its description. SageMaker's
    DescribeNotebookInstance answers a ValidationException "RecordNotFound" (its model lists
    no error; the Terraform AWS provider tests for that message)."""
    return is_absent_resource_error(exc) or (error_code(exc) == 'ValidationException'
                                             and 'RecordNotFound' in str(exc))


def _lambda_groups(session, region):
    lam = session.client('lambda', region_name=region)
    # every version: a published version keeps the VPC configuration it was published with
    for function in iter_items(lam, 'list_functions', 'Functions', FunctionVersion='ALL'):
        yield from (function.get('VpcConfig') or {}).get('SecurityGroupIds') or []


def _ecs_groups(session, region):
    ecs = session.client('ecs', region_name=region)
    # awsvpc services, their deployments and task sets (a service at zero tasks has no ENI)
    for cluster in iter_items(ecs, 'list_clusters', 'clusterArns'):
        try:
            arns = list(iter_items(ecs, 'list_services', 'serviceArns', cluster=cluster))
        except Exception as exc:
            if is_absent_resource_error(exc):
                continue   # deleted meanwhile
            raise
        for start in range(0, len(arns), 10):   # DescribeServices takes 10 services
            try:
                response = ecs.describe_services(cluster=cluster, services=arns[start:start + 10])
            except Exception as exc:
                if is_absent_resource_error(exc):
                    break   # the cluster was deleted meanwhile
                raise
            failures = [f for f in response.get('failures') or [] if f.get('reason') != 'MISSING']
            if failures:   # MISSING: deleted meanwhile
                raise RuntimeError(f"ECS DescribeServices failed: {failures[0].get('reason')}")
            for service in response.get('services') or []:
                for holder in [service] + (service.get('deployments') or []) + (service.get('taskSets') or []):
                    yield from (((holder.get('networkConfiguration') or {}).get('awsvpcConfiguration') or {})
                                .get('securityGroups') or [])


def _rds_groups(session, region):
    rds = session.client('rds', region_name=region)
    # DocumentDB and Neptune use the same API; a stopped instance or cluster, or a cluster
    # without instances, may hold no network interface
    for db in iter_items(rds, 'describe_db_instances', 'DBInstances'):
        yield from (group.get('VpcSecurityGroupId') for group in db.get('VpcSecurityGroups') or [])
    for cluster in iter_items(rds, 'describe_db_clusters', 'DBClusters'):
        yield from (group.get('VpcSecurityGroupId') for group in cluster.get('VpcSecurityGroups') or [])


def _redshift_groups(session, region):
    redshift = session.client('redshift', region_name=region)
    for cluster in iter_items(redshift, 'describe_clusters', 'Clusters'):   # a paused one too
        yield from (group.get('VpcSecurityGroupId') for group in cluster.get('VpcSecurityGroups') or [])


def _eks_groups(session, region):
    eks = session.client('eks', region_name=region)
    for name in iter_items(eks, 'list_clusters', 'clusters'):
        try:
            cluster = eks.describe_cluster(name=name)['cluster']
            nodegroups = list(iter_items(eks, 'list_nodegroups', 'nodegroups', clusterName=name))
        except Exception as exc:
            if is_absent_resource_error(exc):
                continue   # deleted meanwhile
            raise
        vpc = cluster.get('resourcesVpcConfig') or {}
        yield from vpc.get('securityGroupIds') or []
        yield vpc.get('clusterSecurityGroupId')
        for nodegroup in nodegroups:   # at zero nodes, no network interface carries their groups
            try:
                detail = eks.describe_nodegroup(clusterName=name, nodegroupName=nodegroup)['nodegroup']
            except Exception as exc:
                if is_absent_resource_error(exc):
                    continue
                raise
            yield from (detail.get('remoteAccess') or {}).get('sourceSecurityGroups') or []
            yield (detail.get('resources') or {}).get('remoteAccessSecurityGroup')


def _sagemaker_groups(session, region):
    sm = session.client('sagemaker', region_name=region)
    # a stopped notebook instance has no network interface, nor a Studio domain without apps
    # (user profiles, one DescribeUserProfile each, are not read: the risk says so)
    for notebook in iter_items(sm, 'list_notebook_instances', 'NotebookInstances'):
        try:
            detail = sm.describe_notebook_instance(NotebookInstanceName=notebook['NotebookInstanceName'])
        except Exception as exc:
            if _gone(exc):
                continue
            raise
        yield from detail.get('SecurityGroups') or []
    for domain in iter_items(sm, 'list_domains', 'Domains'):
        try:
            detail = sm.describe_domain(DomainId=domain['DomainId'])
        except Exception as exc:
            if _gone(exc):
                continue
            raise
        yield from (detail.get('DefaultUserSettings') or {}).get('SecurityGroups') or []
        yield from (detail.get('DefaultSpaceSettings') or {}).get('SecurityGroups') or []
        yield from (detail.get('DomainSettings') or {}).get('SecurityGroupIds') or []
        yield detail.get('SecurityGroupIdForDomainBoundary')


def _first_ids(ids, shown=3) -> str:
    """The first *shown* of *ids*, and how many more."""
    return ', '.join(ids[:shown]) + (f" and {len(ids) - shown} more" if len(ids) > shown else "")
