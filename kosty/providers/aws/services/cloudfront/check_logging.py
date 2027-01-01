from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.cloudfront._distributions import iter_distributions
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-cloudfront-004", service="CloudFront", provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find CloudFront distributions with access logging disabled",
    region_scope="global",
)
def check_no_logging(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag distributions with standard access logging disabled. The summary from
    list_distributions omits logging, so the config is read per distribution with
    get_distribution_config. Maps FSBP CloudFront.5."""
    cf = session.client('cloudfront')
    account_id = get_account_id(session)
    findings = []

    try:
        for dist in iter_distributions(cf):
            dist_id = dist['Id']
            try:
                config = cf.get_distribution_config(Id=dist_id).get('DistributionConfig') or {}
                logging = config.get('Logging') or {}
                if not logging.get('Enabled'):
                    findings.append(Finding(
                        check_id="aws-cloudfront-004", service="CloudFront",
                        resource_id=dist_id, region='global', account_id=account_id,
                        issue="CloudFront access logging is disabled",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="No request-level access logs for auditing, forensics or abuse detection",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
