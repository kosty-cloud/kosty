from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.cloudfront._distributions import iter_distributions
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-cloudfront-001", service="CloudFront", provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find CloudFront distributions without a WAF web ACL",
    region_scope="global",
)
def check_no_waf(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag distributions not associated with a WAF web ACL. Maps FSBP CloudFront.6."""
    cf = session.client('cloudfront')
    account_id = get_account_id(session)
    findings = []

    try:
        for dist in iter_distributions(cf):
            if not dist.get('WebACLId'):
                findings.append(Finding(
                    check_id="aws-cloudfront-001", service="CloudFront",
                    resource_id=dist['Id'], region='global', account_id=account_id,
                    issue="CloudFront distribution is not associated with a WAF web ACL",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="No layer-7 protection (managed rules, rate limiting, bot control) "
                         "in front of the distribution",
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
