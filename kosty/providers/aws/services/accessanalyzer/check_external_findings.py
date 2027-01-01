from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.accessanalyzer._analyzers import first_active_external_analyzer_arn
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-accessanalyzer-002",
    service="AccessAnalyzer",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Report active IAM Access Analyzer external-access findings",
)
def check_external_findings(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Report each ACTIVE external-access finding from the Access Analyzer.

    A finding means a resource policy grants access to a principal outside the
    account's zone of trust. `isPublic` findings (anyone on the internet) are
    HIGH; cross-account-only findings are MEDIUM. With no active external-access
    analyzer, this check is silent — aws-accessanalyzer-001 reports that gap.
    """
    aa = session.client('accessanalyzer', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        analyzers = list(iter_items(aa, 'list_analyzers', 'analyzers'))
        arn = first_active_external_analyzer_arn(analyzers)
        if arn is None:
            return findings

        for item in iter_items(aa, 'list_findings', 'findings',
                               analyzerArn=arn, filter={'status': {'eq': ['ACTIVE']}}):
            resource_type = item.get('resourceType', 'Resource')
            resource = item.get('resource') or item.get('id', 'unknown')
            is_public = bool(item.get('isPublic'))
            findings.append(Finding(
                check_id="aws-accessanalyzer-002", service="AccessAnalyzer",
                resource_id=resource, region=region, account_id=account_id,
                issue=(f"{resource_type} is publicly accessible" if is_public
                       else f"{resource_type} grants access to an external principal"),
                severity=Severity.HIGH if is_public else Severity.MEDIUM,
                finding_type=FindingType.SECURITY,
                risk=("Resource policy exposes this resource to anyone on the internet"
                      if is_public else
                      "Resource policy grants access to a principal outside the account's "
                      "zone of trust (another account or organization)"),
            ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
