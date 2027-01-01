from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.cloudfront._distributions import iter_distributions, is_weak_min_tls
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-cloudfront-003", service="CloudFront", provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find CloudFront distributions with a minimum TLS version below 1.2",
    region_scope="global",
)
def check_weak_min_tls(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag distributions whose viewer minimum protocol version is below TLS 1.2.

    Distributions on the default *.cloudfront.net certificate are skipped: their
    minimum protocol is fixed by AWS and cannot be raised without a custom domain
    and certificate, so a finding there would not be actionable. Not mapped to a
    compliance control.
    """
    cf = session.client('cloudfront')
    account_id = get_account_id(session)
    findings = []

    try:
        for dist in iter_distributions(cf):
            vc = dist.get('ViewerCertificate') or {}
            if vc.get('CloudFrontDefaultCertificate'):
                continue
            mpv = vc.get('MinimumProtocolVersion') or ''
            if mpv and is_weak_min_tls(mpv):
                findings.append(Finding(
                    check_id="aws-cloudfront-003", service="CloudFront",
                    resource_id=dist['Id'], region='global', account_id=account_id,
                    issue=f"CloudFront distribution minimum viewer TLS is below 1.2 ({mpv})",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Viewers can negotiate deprecated TLS/SSL versions with known weaknesses",
                ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
