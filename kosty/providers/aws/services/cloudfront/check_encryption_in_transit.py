from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.cloudfront._distributions import iter_distributions
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-cloudfront-002", service="CloudFront", provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find CloudFront distributions that allow plaintext HTTP",
    region_scope="global",
)
def check_http_allowed(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag distributions whose viewer protocol policy allows HTTP (allow-all) on the
    default or any additional cache behavior. Maps FSBP CloudFront.3."""
    cf = session.client('cloudfront')
    account_id = get_account_id(session)
    findings = []

    try:
        for dist in iter_distributions(cf):
            policies = [(dist.get('DefaultCacheBehavior') or {}).get('ViewerProtocolPolicy')]
            policies += [cb.get('ViewerProtocolPolicy')
                         for cb in ((dist.get('CacheBehaviors') or {}).get('Items') or [])]
            if any(p == 'allow-all' for p in policies):
                findings.append(Finding(
                    check_id="aws-cloudfront-002", service="CloudFront",
                    resource_id=dist['Id'], region='global', account_id=account_id,
                    issue="CloudFront distribution allows plaintext HTTP (viewer protocol policy allow-all)",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Viewer requests can be served over unencrypted HTTP; data in transit "
                         "is exposed and open to interception or tampering",
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
