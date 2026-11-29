from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List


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
                # JWT and Lambda (REQUEST) authorizers and IAM-authorized
                # routes are all real authentication; only an API with none of
                # them is open.
                authorizers = apigwv2.get_authorizers(ApiId=api['ApiId']).get('Items', [])
                has_auth = any(a.get('AuthorizerType') in ('JWT', 'REQUEST') for a in authorizers)
                if not has_auth:
                    routes = apigwv2.get_routes(ApiId=api['ApiId']).get('Items', [])
                    has_auth = any(r.get('AuthorizationType', 'NONE') != 'NONE' for r in routes)
                if not has_auth:
                    findings.append(Finding(
                        check_id="aws-apigateway-007", service="APIGateway",
                        resource_id=api.get('Name', api['ApiId']),
                        region=region, account_id=account_id,
                        issue="HTTP API has no authorizer (JWT, Lambda or IAM)",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="No token-based authentication on routes",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
