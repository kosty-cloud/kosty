from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.cloudfront._distributions import iter_distributions
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-cloudfront-005", service="CloudFront", provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find CloudFront S3 origins without origin access control (OAC/OAI)",
    region_scope="global",
)
def check_s3_origin_without_oac(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag S3 REST origins (S3OriginConfig) with neither an origin access control
    (OAC) nor a legacy origin access identity (OAI). S3 website endpoints use a
    CustomOriginConfig and are not flagged here. Maps FSBP CloudFront.13."""
    cf = session.client('cloudfront')
    account_id = get_account_id(session)
    findings = []

    try:
        for dist in iter_distributions(cf):
            for origin in ((dist.get('Origins') or {}).get('Items') or []):
                s3_config = origin.get('S3OriginConfig')
                if s3_config is None:
                    continue
                oai = (s3_config.get('OriginAccessIdentity') or '').strip()
                oac = (origin.get('OriginAccessControlId') or '').strip()
                if not oai and not oac:
                    findings.append(Finding(
                        check_id="aws-cloudfront-005", service="CloudFront",
                        resource_id=f"{dist['Id']}/{origin.get('Id', 'origin')}",
                        region='global', account_id=account_id,
                        issue="CloudFront S3 origin has no origin access control (OAC) or "
                              "origin access identity (OAI)",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="The S3 bucket must be publicly readable for CloudFront to serve it, "
                             "allowing direct origin access that bypasses CloudFront (WAF, logging, TLS)",
                    ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
