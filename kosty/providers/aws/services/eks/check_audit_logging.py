from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-eks-001",
    service="EKS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find EKS clusters without control-plane audit logging",
)
def check_audit_logging(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag EKS clusters whose control-plane 'audit' log type is not enabled.

    Without audit logging the Kubernetes API server's authenticated requests
    (who did what) are not recorded in CloudWatch Logs, so cluster activity
    cannot be investigated after an incident. FSBP EKS.8.
    """
    eks = session.client('eks', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for name in iter_items(eks, 'list_clusters', 'clusters'):
            try:
                cluster = eks.describe_cluster(name=name)['cluster']
                enabled = any('audit' in (log.get('types') or []) and log.get('enabled')
                              for log in (cluster.get('logging', {}) or {}).get('clusterLogging', []))
                if enabled:
                    continue
                findings.append(Finding(
                    check_id="aws-eks-001", service="EKS",
                    resource_id=name, region=region, account_id=account_id,
                    issue="EKS control-plane audit logging not enabled",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="Kubernetes API activity is not recorded; incidents cannot be investigated",
                    arn=cluster.get('arn', ''),
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
