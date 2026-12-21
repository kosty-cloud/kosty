from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.arn_utils import partition_of
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-apigateway-003", service="APIGateway", provider="aws", finding_type=FindingType.SECURITY, description="Find endpoints with no authorization")
def check_no_authorization(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag methods where AUTH_TYPE is NONE — open to anyone."""
    apigw = session.client('apigateway', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for api in iter_items(apigw, 'get_rest_apis', 'items'):
            if 'PRIVATE' in ((api.get('endpointConfiguration') or {}).get('types') or []):
                # Reachable only through the VPC endpoints its resource policy
                # allows (audited by apigateway-006), not from the internet.
                continue
            try:
                # embed=methods returns each method's settings with its resource,
                # so no GetMethod call is made per method.
                for res in iter_items(apigw, 'get_resources', 'items', restApiId=api['id'], embed=['methods']):
                    for method_name, method in (res.get('resourceMethods') or {}).items():
                        if method_name.upper() == 'OPTIONS':
                            continue  # CORS preflight must be unauthenticated
                        try:
                            method = method or {}
                            if method.get('authorizationType') == 'NONE':
                                path = res.get('path', '/')
                                key_only = bool(method.get('apiKeyRequired'))
                                findings.append(Finding(
                                    check_id="aws-apigateway-003", service="APIGateway",
                                    resource_id=f"{api['name']}:{method_name} {path}",
                                    region=region, account_id=account_id,
                                    arn=f"arn:{partition_of(region)}:apigateway:{region}::/restapis/{api['id']}",
                                    issue=(f"Only an API key protects {method_name} {path}" if key_only
                                           else f"No authorization on {method_name} {path}"),
                                    severity=Severity.MEDIUM if key_only else Severity.HIGH,
                                    finding_type=FindingType.SECURITY,
                                    risk=("API keys identify clients but are not authentication" if key_only
                                          else "Unauthenticated access to backend"),
                                ))
                        except Exception as _exc:
                            handle_check_error(_exc)
                            continue
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
