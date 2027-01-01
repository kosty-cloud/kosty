from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.accessanalyzer._analyzers import active_external_analyzers
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-accessanalyzer-001",
    service="AccessAnalyzer",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Verify an IAM Access Analyzer for external access is enabled",
)
def check_not_enabled(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag regions with no ACTIVE external-access IAM Access Analyzer.

    IAM Access Analyzer is regional; external-access coverage needs an ACCOUNT or
    ORGANIZATION analyzer in ACTIVE status. With none, resource policies that grant
    access to principals outside the account's zone of trust are never analysed.
    Maps CIS 1.20 / FSBP IAM.28.
    """
    aa = session.client('accessanalyzer', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        analyzers = list(iter_items(aa, 'list_analyzers', 'analyzers'))
        if not active_external_analyzers(analyzers):
            findings.append(Finding(
                check_id="aws-accessanalyzer-001", service="AccessAnalyzer",
                resource_id="access-analyzer", region=region, account_id=account_id,
                issue="No active IAM Access Analyzer for external access in this region",
                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                risk="Resource policies granting access to external principals (other accounts "
                     "or the public) are not detected — unintended exposure of S3 buckets, KMS "
                     "keys, roles, secrets and queues goes unnoticed",
            ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
