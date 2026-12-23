from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-redshift-001",
    service="Redshift",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find Redshift clusters without encryption at rest",
)
def check_no_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag Redshift clusters not encrypted at rest.

    A cluster with ``Encrypted`` false stores its data unencrypted — readable if
    the storage layer is compromised. FSBP Redshift.10.
    """
    redshift = session.client('redshift', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for cluster in iter_items(redshift, 'describe_clusters', 'Clusters'):
            try:
                if cluster.get('Encrypted'):
                    continue
                cid = cluster['ClusterIdentifier']
                findings.append(Finding(
                    check_id="aws-redshift-001", service="Redshift",
                    resource_id=cid, region=region, account_id=account_id,
                    issue="Redshift cluster not encrypted at rest",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Cluster data is readable if the storage layer is compromised",
                    arn=f"arn:aws:redshift:{region}:{account_id}:cluster:{cid}",
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
