from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-apigateway-007", service="APIGateway", provider="aws", finding_type=FindingType.SECURITY, description="Find HTTP APIs without JWT authorizer")
def check_http_api_no_jwt(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag HTTP APIs (v2) with no token-based auth configured."""
    apigwv2 = session.client('apigatewayv2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for api in iter_items(apigwv2, 'get_apis', 'Items'):
            if api.get('ProtocolType') != 'HTTP':
                continue
            try:
                # An authorizer protects only the routes it is attached to
                # (AuthorizationType JWT / CUSTOM / AWS_IAM): an API is open
                # where a route has AuthorizationType NONE, whatever
                # authorizers exist. CORS preflight (OPTIONS) routes are public
                # by design.
                routes = list(iter_items(apigwv2, 'get_routes', 'Items', ApiId=api['ApiId']))
                open_routes = [r.get('RouteKey', '') for r in routes
                               if r.get('AuthorizationType', 'NONE') == 'NONE'
                               and not str(r.get('RouteKey', '')).upper().startswith('OPTIONS ')]
                if open_routes:
                    shown = ', '.join(open_routes[:3]) + (' ...' if len(open_routes) > 3 else '')
                    findings.append(Finding(
                        check_id="aws-apigateway-007", service="APIGateway",
                        resource_id=api.get('Name', api['ApiId']),
                        region=region, account_id=account_id,
                        issue=f"HTTP API route(s) without authorization: {shown}",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="No token-based authentication on routes",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
