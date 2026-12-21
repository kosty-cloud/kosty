import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_pages, iter_items
from kosty.providers.aws.policy_utils import (CALLER_RESTRICTING_KEYS, _denied_by, is_wildcard_principal,
                                             public_statements, statements)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-apigateway-010", service="APIGateway", provider="aws", finding_type=FindingType.SECURITY, description="Find APIs behind CloudFront without resource policy restricting direct access")
def check_cloudfront_bypass(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag APIs reachable directly, bypassing CloudFront WAF protections."""
    apigw = session.client('apigateway', region_name=region)
    account_id = get_account_id(session)
    findings = []

    cf_api_origins = set()
    try:
        cf = session.client('cloudfront')
        for page in iter_pages(cf, 'list_distributions'):
            for dist in (page.get('DistributionList') or {}).get('Items', []) or []:
                for origin in dist.get('Origins', {}).get('Items', []):
                    domain = origin.get('DomainName', '')
                    if '.execute-api.' in domain:
                        cf_api_origins.add(domain.split('.')[0])
    except Exception as _exc:
        handle_check_error(_exc)
        return findings

    if not cf_api_origins:
        return findings

    try:
        for api in iter_items(apigw, 'get_rest_apis', 'items'):
            if api['id'] not in cf_api_origins:
                continue
            policy_str = api.get('policy', '')
            if not policy_str:
                findings.append(Finding(
                    check_id="aws-apigateway-010", service="APIGateway",
                    resource_id=api['name'], region=region, account_id=account_id,
                    issue="CloudFront bypass — no resource policy restricting direct access",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Attackers can hit the API directly, bypassing WAF",
                ))
                continue
            try:
                policy = json.loads(policy_str.replace('\\', ''))
                # Every statement open to everyone must be restricted: one
                # pinned route (or a deny-unless on one route) left the others
                # open. A Referer condition (CloudFront custom header) counts.
                referer_denies = [s for s in statements(policy) if _deny_unless_referer(s)]
                open_statements = [s for s in public_statements(policy)
                                   if not _referer_pinned(s.get('Condition'))
                                   and not any(_denied_by(s, d) for d in referer_denies)]
                if open_statements:
                    findings.append(Finding(
                        check_id="aws-apigateway-010", service="APIGateway",
                        resource_id=api['name'], region=region, account_id=account_id,
                        issue="CloudFront bypass — resource policy does not restrict to CloudFront",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="Direct bypass possible despite CloudFront in front",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


# CloudFront adds a secret custom header (Referer): a positive, literal match on
# it pins the caller to the distribution. StringNotEquals, Null or a wildcard
# value do not.
_REFERER_POSITIVE = ('stringequals', 'stringequalsignorecase', 'stringlike')
# ...IfExists too: on a Deny it also denies callers without the header.
_REFERER_NEGATED = ('stringnotequals', 'stringnotequalsignorecase', 'stringnotlike',
                    'stringnotequalsifexists', 'stringnotequalsignorecaseifexists', 'stringnotlikeifexists')


def _referer_values(condition, operators):
    """Values of aws:Referer under one of *operators* (None when absent)."""
    if not isinstance(condition, dict):
        return None
    for operator, pairs in condition.items():
        if str(operator).lower() not in operators or not isinstance(pairs, dict):
            continue
        for key, values in pairs.items():
            if str(key).lower() == 'aws:referer':
                values = values if isinstance(values, list) else [values]
                return [str(v) for v in values]
    return None


def _literal(values) -> bool:
    return bool(values) and all(v and '*' not in v and '?' not in v for v in values)


def _referer_pinned(condition) -> bool:
    """Allow ... only when aws:Referer equals a literal secret."""
    return _literal(_referer_values(condition, _REFERER_POSITIVE))


def _deny_unless_referer(statement) -> bool:
    """Deny everyone unless aws:Referer equals a literal secret (the deny-unless form)."""
    if not isinstance(statement, dict) or statement.get('Effect') != 'Deny':
        return False
    if not is_wildcard_principal(statement.get('Principal')):
        return False
    condition = statement.get('Condition')
    # Every condition must be a negated one: another key (IpAddress on one /24)
    # narrows the Deny to some callers, the others get through.
    for operator, pairs in (condition or {}).items():
        if str(operator).lower() not in _REFERER_NEGATED or not isinstance(pairs, dict):
            return False
        if any(str(key).lower() not in ('aws:referer',) + CALLER_RESTRICTING_KEYS for key in pairs):
            return False
    return _literal(_referer_values(condition, _REFERER_NEGATED))
