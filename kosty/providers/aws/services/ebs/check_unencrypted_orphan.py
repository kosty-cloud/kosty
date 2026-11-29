from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-003", service="EBS", provider="aws", finding_type=FindingType.SECURITY, description="Find unencrypted detached volumes")
def check_unencrypted_orphan(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag unencrypted volumes sitting detached — data remnants at risk."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for vol in iter_items(ec2, 'describe_volumes', 'Volumes', Filters=[
            {'Name': 'status', 'Values': ['available']},
            {'Name': 'encrypted', 'Values': ['false']}
        ]):
            if excluded_by_tags(vol, kwargs):
                continue
            findings.append(Finding(
                check_id="aws-ebs-003", service="EBS",
                resource_id=vol['VolumeId'], region=region, account_id=account_id,
                issue="Unencrypted orphaned volume",
                severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                risk="Data remnants accessible without encryption",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
