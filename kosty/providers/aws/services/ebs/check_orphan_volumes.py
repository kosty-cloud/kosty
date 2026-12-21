from datetime import datetime, timedelta, timezone
from kosty.providers.aws.services._age import created_after
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services._pricing import adaptive_storage_note, ebs_volume_monthly
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-001", service="EBS", provider="aws", finding_type=FindingType.COST, description="Find detached EBS volumes")
def check_orphan_volumes(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag volumes in 'available' state — not attached to any instance."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for vol in iter_items(ec2, 'describe_volumes', 'Volumes', Filters=[{'Name': 'status', 'Values': ['available']}]):
            if excluded_by_tags(vol, kwargs):
                continue
            if created_after(vol.get('CreateTime'), datetime.now(timezone.utc) - timedelta(hours=1)):
                continue  # created minutes ago, probably about to be attached
            name = next((t['Value'] for t in vol.get('Tags', []) if t['Key'] == 'Name'), vol['VolumeId'])
            monthly = ebs_volume_monthly(vol)
            # an Adaptive volume's stored data is billed too, its amount unknown here
            note = adaptive_storage_note(vol)
            findings.append(Finding(
                check_id="aws-ebs-001", service="EBS",
                resource_id=vol['VolumeId'], resource_name=name,
                region=region, account_id=account_id,
                issue=f"Orphaned volume ({vol['Size']}GB {vol['VolumeType']})",
                severity=Severity.HIGH, finding_type=FindingType.COST,
                risk=f"~${monthly:.2f}/mo wasted" + (f" ({note})" if note else ""),
                monthly_savings=monthly,
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
