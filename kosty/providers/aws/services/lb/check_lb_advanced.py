import re
from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.cloudwatch_utils import metric_values
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Load balancer type -> (namespace, metric, unit label) used to measure traffic.
# Below this many bytes over the window, an NLB with few new flows (an ALB
# with few requests) is idle.
NLB_IDLE_BYTES = 1e9

_TRAFFIC_METRICS = {
    'application': ('AWS/ApplicationELB', 'RequestCount', 'requests'),
    'network': ('AWS/NetworkELB', 'NewFlowCount', 'new flows'),
}

# ELB security policies that still accept TLS 1.0 or 1.1 (AWS ELB docs,
# "Security policies for your Application Load Balancer").
DEPRECATED_TLS_POLICIES = {
    'ELBSecurityPolicy-2016-08',
    'ELBSecurityPolicy-2015-05',
    'ELBSecurityPolicy-TLS-1-0-2015-04',
    'ELBSecurityPolicy-TLS-1-1-2017-01',
    'ELBSecurityPolicy-FS-2018-06',
    'ELBSecurityPolicy-FS-1-1-2019-08',
    'ELBSecurityPolicy-TLS13-1-0-2021-06',
    'ELBSecurityPolicy-TLS13-1-1-2021-06',
    # Classic Load Balancer predefined policies (all accept TLS 1.0)
    'ELBSecurityPolicy-2015-03', 'ELBSecurityPolicy-2015-02', 'ELBSecurityPolicy-2014-10',
    'ELBSecurityPolicy-2014-01', 'ELBSecurityPolicy-2011-08',
}
# Newer variants (FIPS, post-quantum ...) keep the minimum version in the name.
_DEPRECATED_TLS_NAME = re.compile(r'TLS13-1-[01](?![0-9])|TLS-1-[01](?![0-9])|-FS-1-1-')


def accepts_deprecated_tls(policy: str) -> bool:
    """True for an ELB security policy that accepts TLS 1.0 or TLS 1.1."""
    policy = str(policy or '')
    return (policy in DEPRECATED_TLS_POLICIES or bool(_DEPRECATED_TLS_NAME.search(policy))
            or policy.startswith('ELBSample-'))   # CLB sample policies


@register_check(check_id="aws-lb-003", service="LB", provider="aws", finding_type=FindingType.COST, description="Find underutilized load balancers")
def check_underutilized_lbs(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag ALBs/NLBs with very low traffic — possibly unnecessary.

    ALBs are measured with AWS/ApplicationELB RequestCount and NLBs with
    AWS/NetworkELB NewFlowCount. Gateway Load Balancers are skipped: they
    publish neither metric, so they always looked like "0 requests".
    Both also need low ProcessedBytes (a few long-lived connections move
    data); an ALB also needs low ActiveConnectionCount: a WebSocket or gRPC
    stream is one request for hours (the Sum of the per-minute concurrent
    connections reaches the minutes of the window when one stays open).
    An NLB is in use when at least one flow was open (ActiveFlowCount daily
    Maximum >= 1) on at least half of the days: a database pool or MQTT
    clients keep a few flows open all week, or every working day.
    """
    elb = session.client('elbv2', region_name=region)
    cw = session.client('cloudwatch', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        end = datetime.now(timezone.utc)
        start = end - timedelta(days=days)
        measured = []
        for lb in iter_items(elb, 'describe_load_balancers', 'LoadBalancers'):
            metric = _TRAFFIC_METRICS.get(lb.get('Type', 'application'))
            # Dimension value is the ARN suffix: app/<name>/<id> or net/<name>/<id>
            arn_suffix = '/'.join(lb['LoadBalancerArn'].split(':loadbalancer/')[1:])
            if metric is None or not arn_suffix:
                continue  # GWLB, or not a load balancer ARN: nothing to query
            if created_after(lb.get('CreatedTime'), start):
                continue  # created inside the window: too new to judge
            measured.append((lb, metric, arn_suffix))
        queries = []
        for lb, metric, suffix in measured:
            dims = [{'Name': 'LoadBalancer', 'Value': suffix}]
            queries.append((lb['LoadBalancerArn'], metric[0], metric[1], dims))
            # A few long-lived connections (database, MQTT; WebSocket, gRPC
            # streams behind an ALB, whose ProcessedBytes counts "traffic over
            # Websocket connections") open few new flows / requests but move
            # data: bytes must be low too.
            queries.append(((lb['LoadBalancerArn'], 'bytes'), metric[0], 'ProcessedBytes', dims))
            if metric[0] == 'AWS/ApplicationELB':
                queries.append(((lb['LoadBalancerArn'], 'connections'), metric[0], 'ActiveConnectionCount', dims))
        traffic = metric_values(cw, queries, start, end, 86400, 'Sum') if measured else {}
        # NLB concurrent flows, read only for the NLBs the counters call quiet.
        # ActiveFlowCount is a gauge ("Average, Maximum, Minimum"; no Sum)
        # reported by the load balancer nodes: the daily Maximum does not
        # depend on how many nodes report.
        quiet_nlbs = [(lb, suffix) for lb, metric, suffix in measured
                      if metric[0] == 'AWS/NetworkELB' and _quiet(traffic, lb['LoadBalancerArn'], metric[0], days)]
        flows = metric_values(cw, [(lb['LoadBalancerArn'], 'AWS/NetworkELB', 'ActiveFlowCount',
                                    [{'Name': 'LoadBalancer', 'Value': suffix}]) for lb, suffix in quiet_nlbs],
                              start, end, 86400, 'Maximum') if quiet_nlbs else {}
        for lb, metric, _suffix in measured:
            namespace, metric_name, unit = metric
            try:
                arn = lb['LoadBalancerArn']
                if not _quiet(traffic, arn, namespace, days):
                    continue
                if namespace == 'AWS/NetworkELB':
                    if arn not in flows:
                        continue  # ActiveFlowCount unknown (error recorded): not shown idle
                    if sum(1 for v in flows[arn] if v >= 1) * 2 >= days:
                        continue  # a flow open on at least half of the days: in use
                findings.append(Finding(
                    check_id="aws-lb-003", service="LB",
                    resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                    issue=f"Underutilized ({int(sum(traffic[arn]))} {unit} in {days} days)",
                    severity=Severity.MEDIUM, finding_type=FindingType.COST,
                    risk="$16.43/mo for near-zero traffic",
                    arn=lb['LoadBalancerArn'], monthly_savings=16.43,
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _quiet(traffic, arn, namespace, days) -> bool:
    """Few requests / new flows, little data and (ALB) no connection held open."""
    needed = [arn, (arn, 'bytes')] + ([(arn, 'connections')] if namespace == 'AWS/ApplicationELB' else [])
    if any(key not in traffic for key in needed):
        return False  # metric unknown (error recorded), not zero traffic
    if sum(traffic[(arn, 'bytes')]) >= NLB_IDLE_BYTES:
        return False
    if namespace == 'AWS/ApplicationELB' and sum(traffic[(arn, 'connections')]) >= days * 1440:
        return False  # on average a connection open the whole window: in use
    return sum(traffic[arn]) < 100


@register_check(check_id="aws-lb-004", service="LB", provider="aws", finding_type=FindingType.SECURITY, description="Find load balancers using deprecated TLS versions (ALB, NLB, Classic)")
def check_deprecated_tls(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag listeners accepting TLS 1.0 or 1.1 connections."""
    elb = session.client('elbv2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for lb in iter_items(elb, 'describe_load_balancers', 'LoadBalancers'):
            try:
                listeners = elb.describe_listeners(LoadBalancerArn=lb['LoadBalancerArn'])
                for listener in listeners['Listeners']:
                    policy = listener.get('SslPolicy', '')
                    if accepts_deprecated_tls(policy):
                        findings.append(Finding(
                            check_id="aws-lb-004", service="LB",
                            resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                            issue=f"Deprecated TLS policy: {policy}",
                            severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                            risk="TLS 1.0/1.1 vulnerable to POODLE and BEAST attacks",
                            arn=lb['LoadBalancerArn'],
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    try:
        from kosty.providers.aws.services.lb._classic import classic_arn, classic_load_balancers, deprecated_policy
        elb_classic, classic = classic_load_balancers(session, region)
        for clb in classic:
            try:
                policy = deprecated_policy(elb_classic, clb, accepts_deprecated_tls)
            except Exception as _exc:
                handle_check_error(_exc)
                continue
            if policy:
                findings.append(Finding(
                    check_id="aws-lb-004", service="LB",
                    resource_id=clb['LoadBalancerName'], region=region, account_id=account_id,
                    issue=f"Deprecated TLS policy on a Classic Load Balancer: {policy}",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="TLS 1.0/1.1 vulnerable to POODLE and BEAST attacks",
                    arn=classic_arn(region, account_id, clb['LoadBalancerName']),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-lb-005", service="LB", provider="aws", finding_type=FindingType.SECURITY, description="Find load balancers without access logs enabled (ALB, NLB, Classic)")
def check_no_access_logs(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag load balancers with no access logging — blind to abuse patterns."""
    elb = session.client('elbv2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for lb in iter_items(elb, 'describe_load_balancers', 'LoadBalancers'):
            lb_type = lb.get('Type', 'application')
            if lb_type == 'gateway':
                continue  # Gateway Load Balancers have no access logs
            try:
                if lb_type == 'network':
                    # NLB access logs only exist for TLS listeners.
                    listeners = elb.describe_listeners(LoadBalancerArn=lb['LoadBalancerArn']).get('Listeners', [])
                    if not any(l.get('Protocol') == 'TLS' for l in listeners):
                        continue
                attrs = elb.describe_load_balancer_attributes(LoadBalancerArn=lb['LoadBalancerArn'])
                access_logs = next((a for a in attrs['Attributes'] if a['Key'] == 'access_logs.s3.enabled'), None)
                if not access_logs or access_logs['Value'] != 'true':
                    findings.append(Finding(
                        check_id="aws-lb-005", service="LB",
                        resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                        issue="Access logs not enabled",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="No visibility into request patterns for forensics",
                        arn=lb['LoadBalancerArn'],
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    try:
        from kosty.providers.aws.services.lb._classic import classic_arn, classic_load_balancers
        elb_classic, classic = classic_load_balancers(session, region)
        for clb in classic:
            try:
                attrs = elb_classic.describe_load_balancer_attributes(LoadBalancerName=clb['LoadBalancerName'])
            except Exception as _exc:
                handle_check_error(_exc)
                continue
            if not ((attrs.get('LoadBalancerAttributes') or {}).get('AccessLog') or {}).get('Enabled'):
                findings.append(Finding(
                    check_id="aws-lb-005", service="LB",
                    resource_id=clb['LoadBalancerName'], region=region, account_id=account_id,
                    issue="Access logs not enabled (Classic Load Balancer)",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="No visibility into request patterns for forensics",
                    arn=classic_arn(region, account_id, clb['LoadBalancerName']),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-lb-006", service="LB", provider="aws", finding_type=FindingType.COST, description="Find Classic Load Balancers (should migrate to ALB/NLB)")
def check_classic_lbs(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag CLBs — deprecated, more expensive, fewer features than ALB/NLB."""
    elb_classic = session.client('elb', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for lb in iter_items(elb_classic, 'describe_load_balancers', 'LoadBalancerDescriptions'):
            findings.append(Finding(
                check_id="aws-lb-006", service="LB",
                resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                issue="Classic Load Balancer — migrate to ALB or NLB",
                severity=Severity.MEDIUM, finding_type=FindingType.COST,
                risk="CLBs lack modern features and cost more per connection",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
