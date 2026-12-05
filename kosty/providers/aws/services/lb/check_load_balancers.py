from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from datetime import datetime, timedelta, timezone
from kosty.providers.aws.services._age import created_after
from typing import List, TYPE_CHECKING
from kosty.providers.aws.services._pricing import LB_LABEL, LB_MONTHLY

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-lb-001", service="LB", provider="aws", finding_type=FindingType.COST, description="Find load balancers with no healthy targets")
def check_no_healthy_targets(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag ALBs/NLBs routing to nothing — pure waste."""
    elb = session.client('elbv2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        recent = datetime.now(timezone.utc) - timedelta(hours=1)
        for lb in iter_items(elb, 'describe_load_balancers', 'LoadBalancers'):
            if created_after(lb.get('CreatedTime'), recent):
                continue  # created within the hour: its targets may still be registering
            try:
                tgs = elb.describe_target_groups(LoadBalancerArn=lb['LoadBalancerArn'])['TargetGroups']
                has_healthy = registered = unknown = False
                for tg in tgs:
                    health = elb.describe_target_health(TargetGroupArn=tg['TargetGroupArn'])
                    # only unhealthy targets are routed to (fail-open); unused
                    # (stopped / terminated / AZ not enabled) or draining ones are not
                    registered = registered or any(
                        (t.get('TargetHealth') or {}).get('State') in ('unhealthy', 'unhealthy.draining')
                        for t in health['TargetHealthDescriptions'])
                    # unavailable (Elb.InternalError): health unknown, the target may serve
                    unknown = unknown or any(
                        (t.get('TargetHealth') or {}).get('State') == 'unavailable'
                        and not _in_service(t.get('TargetHealth') or {})
                        for t in health['TargetHealthDescriptions'])
                    if any(_in_service(t['TargetHealth']) for t in health['TargetHealthDescriptions']):
                        has_healthy = True
                        break
                if not has_healthy and unknown:
                    continue  # target health unknown: not shown as idle on a guess
                if not has_healthy and _static_listeners(elb, lb):
                    continue  # fixed responses / redirects are served without targets
                lb_kind = str(lb.get('Type') or 'application').lower()
                if not has_healthy and registered and lb_kind == 'gateway':
                    findings.append(Finding(
                        check_id="aws-lb-001", service="LB",
                        resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                        issue="All targets unhealthy (a Gateway Load Balancer drops the traffic)",
                        severity=Severity.HIGH, finding_type=FindingType.COST,
                        risk="Traffic through it is dropped: fix the appliances' health checks",
                        arn=lb['LoadBalancerArn'],
                    ))
                elif not has_healthy and registered:
                    # Targets registered but all unhealthy: ALB / NLB fail open and
                    # still route to them (ELB guide, health checks): not idle.
                    findings.append(Finding(
                        check_id="aws-lb-001", service="LB",
                        resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                        issue="All targets unhealthy (the load balancer fails open and still routes to them)",
                        severity=Severity.LOW, finding_type=FindingType.COST,
                        risk="Not idle: fix the health check (or the targets) rather than deleting it",
                        arn=lb['LoadBalancerArn'],
                    ))
                elif not has_healthy:
                    lb_type = str(lb.get('Type') or 'application').lower()
                    monthly = LB_MONTHLY.get(lb_type, LB_MONTHLY['application'])
                    findings.append(Finding(
                        check_id="aws-lb-001", service="LB",
                        resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                        issue="No registered targets",
                        severity=Severity.HIGH, finding_type=FindingType.COST,
                        risk=f"${monthly:.2f}/mo per {LB_LABEL.get(lb_type, 'load balancer')} with no traffic served",
                        arn=lb['LoadBalancerArn'], monthly_savings=monthly,
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-lb-002", service="LB", provider="aws", finding_type=FindingType.SECURITY, description="Find HTTP listeners that serve content without HTTPS: no redirect, or a rule forwarding in clear (ALB, Classic)")
def check_http_without_redirect(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag listeners accepting plaintext HTTP without forcing TLS."""
    from kosty.providers.aws.services.public_exposure.service import PublicExposureService
    elb = session.client('elbv2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for lb in iter_items(elb, 'describe_load_balancers', 'LoadBalancers'):
            try:
                listeners = elb.describe_listeners(LoadBalancerArn=lb['LoadBalancerArn'])
                for listener in listeners['Listeners']:
                    if listener.get('Protocol') == 'HTTP':
                        actions = listener.get('DefaultActions', [])
                        has_redirect = any(a.get('Type') == 'redirect' and a.get('RedirectConfig', {}).get('Protocol') == 'HTTPS' for a in actions)
                        # a rule forwarding in clear (path /api/* -> forward) serves
                        # plaintext even behind a default redirect (ELB.1)
                        in_clear = has_redirect and PublicExposureService._serves_in_clear(elb, listener) is True
                        if not has_redirect or in_clear:
                            findings.append(Finding(
                                check_id="aws-lb-002", service="LB",
                                resource_id=lb['LoadBalancerName'], region=region, account_id=account_id,
                                issue=("HTTP listener redirects to HTTPS but a rule serves content in clear" if in_clear
                                       else "HTTP listener without HTTPS redirect"),
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk="Traffic in plaintext — credentials and data exposed",
                                arn=lb['LoadBalancerArn'],
                            ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    # Classic Load Balancers cannot redirect: an HTTP listener serves plaintext (ELB.3)
    try:
        from kosty.providers.aws.services.lb._classic import classic_arn, classic_load_balancers, listeners
        _elb, classic = classic_load_balancers(session, region)
        for clb in classic:
            if listeners(clb, 'HTTP'):
                findings.append(Finding(
                    check_id="aws-lb-002", service="LB",
                    resource_id=clb['LoadBalancerName'], region=region, account_id=account_id,
                    issue="HTTP listener on a Classic Load Balancer (it cannot redirect to HTTPS)",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Traffic in plaintext — credentials and data exposed",
                    arn=classic_arn(region, account_id, clb['LoadBalancerName']),
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _in_service(target_health):
    """Healthy, still registering (initial), or serving with health checks
    disabled (Lambda targets default)."""
    state = target_health.get('State')
    return state in ('healthy', 'initial') or (state == 'unavailable'
                                               and target_health.get('Reason') == 'Target.HealthCheckDisabled')


def _static_listeners(elb, lb) -> bool:
    """_only_static_actions, an unreadable listener list counting as "no"
    (the error is recorded; the finding is kept)."""
    try:
        return _only_static_actions(elb, lb)
    except Exception as exc:   # noqa: BLE001 - recorded, then the finding stands
        handle_check_error(exc)
        return False


def _only_static_actions(elb, lb):
    """True when every listener only redirects or returns a fixed response."""
    listeners = elb.describe_listeners(LoadBalancerArn=lb['LoadBalancerArn']).get('Listeners', [])
    # authenticate-oidc / -cognito precede the action that answers: ignored
    return bool(listeners) and all(
        action.get('Type') in ('redirect', 'fixed-response')
        for listener in listeners for action in listener.get('DefaultActions', [])
        if not str(action.get('Type', '')).startswith('authenticate-')
    )
