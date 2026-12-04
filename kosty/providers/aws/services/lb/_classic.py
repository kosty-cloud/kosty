"""Classic Load Balancers (the `elb` API) for the listener, TLS and logging checks."""

from kosty.providers.aws.arn_utils import partition_of
from kosty.providers.aws.pagination import iter_items

# SSL negotiation attributes that accept a deprecated protocol (CLB security
# policies list each protocol as an attribute set to "true").
DEPRECATED_PROTOCOLS = ('Protocol-SSLv3', 'Protocol-TLSv1', 'Protocol-TLSv1.1')


def classic_load_balancers(session, region):
    """The Classic Load Balancers of *region* (and their client)."""
    elb = session.client('elb', region_name=region)
    return elb, iter_items(elb, 'describe_load_balancers', 'LoadBalancerDescriptions')


def classic_arn(region: str, account_id: str, name: str) -> str:
    return f"arn:{partition_of(region)}:elasticloadbalancing:{region}:{account_id}:loadbalancer/{name}"


def listeners(lb, *protocols):
    """The listener descriptions of *lb* whose protocol is one of *protocols*."""
    wanted = {p.upper() for p in protocols}
    return [d for d in lb.get('ListenerDescriptions') or []
            if str((d.get('Listener') or {}).get('Protocol', '')).upper() in wanted]


def deprecated_policy(elb, lb, accepts_deprecated_tls):
    """The name of an SSL policy of *lb*'s HTTPS / SSL listeners that accepts
    SSLv3, TLS 1.0 or TLS 1.1, or None."""
    names = sorted({n for d in listeners(lb, 'HTTPS', 'SSL') for n in d.get('PolicyNames') or []})
    if not names:
        return None
    response = elb.describe_load_balancer_policies(LoadBalancerName=lb['LoadBalancerName'], PolicyNames=names)
    for policy in response.get('PolicyDescriptions') or []:
        attributes = {a.get('AttributeName'): str(a.get('AttributeValue', '')).lower()
                      for a in policy.get('PolicyAttributeDescriptions') or []}
        reference = None
        for a in policy.get('PolicyAttributeDescriptions') or []:
            if a.get('AttributeName') == 'Reference-Security-Policy':
                reference = a.get('AttributeValue')
        # a listener may name a predefined policy (ELBSecurityPolicy-2015-03)
        # whose attributes are not expanded: its name decides then only (a
        # policy's own attributes or reference win over its name)
        unexpanded = not reference and not any(str(k).startswith('Protocol-') for k in attributes)
        if any(attributes.get(p) == 'true' for p in DEPRECATED_PROTOCOLS) or (
                reference and accepts_deprecated_tls(reference)) or (
                unexpanded and accepts_deprecated_tls(policy.get('PolicyName'))):
            return reference or policy.get('PolicyName')
    return None
