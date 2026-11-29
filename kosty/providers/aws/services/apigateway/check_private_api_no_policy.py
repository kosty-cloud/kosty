import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.policy_utils import is_public_statement, statements
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-apigateway-006", service="APIGateway", provider="aws", finding_type=FindingType.SECURITY, description="Find private APIs whose resource policy does not restrict VPC endpoints")
def check_private_api_no_policy(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag private APIs reachable through any account's VPC endpoint.

    A private API answers only what its resource policy allows. Without a
    policy it rejects every call (LOW: unusable, not exposed). A policy
    allowing every principal with no aws:SourceVpce / aws:SourceVpc (or other
    caller) condition lets any VPC endpoint, in any account, invoke it (HIGH).
    """
    apigw = session.client('apigateway', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for api in iter_items(apigw, 'get_rest_apis', 'items'):
            types = api.get('endpointConfiguration', {}).get('types', [])
            if 'PRIVATE' not in types:
                continue
            try:
                policy_str = api.get('policy', '')
                if not policy_str:
                    findings.append(Finding(
                        check_id="aws-apigateway-006", service="APIGateway",
                        resource_id=api['name'], region=region, account_id=account_id,
                        issue="Private API has no resource policy (every call is rejected)",
                        severity=Severity.LOW, finding_type=FindingType.SECURITY,
                        risk="Unusable as configured; add a policy limited to your VPC endpoints",
                    ))
                    continue
                # REST API policies come back as JSON with escaped quotes.
                policy = json.loads(policy_str.replace('\\', ''))
                if any(is_public_statement(stmt) for stmt in statements(policy)):
                    findings.append(Finding(
                        check_id="aws-apigateway-006", service="APIGateway",
                        resource_id=api['name'], region=region, account_id=account_id,
                        issue="Private API policy allows any principal without a VPC endpoint condition",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="Any VPC endpoint, in any AWS account, can invoke this API",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
