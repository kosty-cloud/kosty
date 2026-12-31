from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-securityhub-001",
    service="SecurityHub",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Verify AWS Security Hub is enabled",
)
def check_not_enabled(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag regions where Security Hub is not enabled.

    Security Hub centralises findings and runs compliance standards (CIS, FSBP).
    Without it, there is no aggregated security posture for the region.
    ``describe_hub`` answers for an enabled hub and raises
    ``InvalidAccessException`` (the account is not subscribed) otherwise —
    that is the "not enabled" signal, not an error. FSBP SecurityHub.1.
    """
    from botocore.exceptions import ClientError

    sh = session.client('securityhub', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        sh.describe_hub()
        # enabled — nothing to report
    except ClientError as exc:
        code = exc.response.get('Error', {}).get('Code', '')
        if code in ('InvalidAccessException', 'ResourceNotFoundException'):
            findings.append(Finding(
                check_id="aws-securityhub-001", service="SecurityHub",
                resource_id="securityhub", region=region, account_id=account_id,
                issue="Security Hub not enabled in this region",
                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                risk="No aggregated security posture or compliance-standard "
                     "evaluation (CIS / FSBP) for this region",
            ))
        else:
            handle_check_error(exc)
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
