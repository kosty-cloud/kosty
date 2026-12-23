from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-ebs-008",
    service="EBS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find regions where EBS encryption by default is disabled",
    region_scope="regional",
)
def check_default_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag a region whose account-level EBS encryption by default is off.

    When it is off, a volume created without an explicit ``Encrypted`` flag is
    unencrypted — a silent gap no per-volume check prevents. It is a per-region
    account setting, so this is reported once per affected region. CIS 2.2.1,
    FSBP EC2.7.
    """
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        if not ec2.get_ebs_encryption_by_default().get('EbsEncryptionByDefault'):
            findings.append(Finding(
                check_id="aws-ebs-008", service="EBS",
                resource_id=account_id, region=region, account_id=account_id,
                issue="EBS encryption by default is disabled in this region",
                severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                risk="A new volume created without an explicit encryption flag is unencrypted",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
