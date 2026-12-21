from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.arn_utils import partition_of
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-apigateway-008", service="APIGateway", provider="aws", finding_type=FindingType.SECURITY, description="Find custom domains not enforcing TLS 1.2")
def check_custom_domain_no_tls12(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag domains accepting connections with weak TLS versions."""
    apigw = session.client('apigateway', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for domain in iter_items(apigw, 'get_domain_names', 'items'):
            policy = domain.get('securityPolicy', '')
            # Only TLS_1_0 accepts TLS 1.0/1.1; TLS_1_2 and every
            # SecurityPolicy_TLS12_* / SecurityPolicy_TLS13_* policy are fine.
            if policy == 'TLS_1_0':
                findings.append(Finding(
                    check_id="aws-apigateway-008", service="APIGateway",
                    resource_id=domain['domainName'], region=region, account_id=account_id,
                    arn=f"arn:{partition_of(region)}:apigateway:{region}::/domainnames/{domain['domainName']}",
                    issue=f"Custom domain allows TLS 1.0 ({policy})",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Vulnerable to downgrade attacks",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
