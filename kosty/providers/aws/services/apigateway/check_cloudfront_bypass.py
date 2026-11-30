import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_pages, iter_items
from kosty.providers.aws.policy_utils import public_statements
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
                open_statements = [s for s in public_statements(policy)
                                   if 'aws:referer' not in json.dumps(s.get('Condition', {})).lower()]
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
