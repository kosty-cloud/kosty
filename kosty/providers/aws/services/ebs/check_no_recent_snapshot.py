from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-006", service="EBS", provider="aws", finding_type=FindingType.SECURITY, description="Find in-use volumes with no recent snapshot")
def check_no_recent_snapshot(session: 'boto3.Session', region: str, days=7, **kwargs) -> List[Finding]:
    """Flag volumes without a backup in the last 7 days."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        for vol in iter_items(ec2, 'describe_volumes', 'Volumes', Filters=[{'Name': 'status', 'Values': ['in-use']}]):
            if excluded_by_tags(vol, kwargs):
                continue
            snaps = {'Snapshots': list(iter_items(
                ec2, 'describe_snapshots', 'Snapshots',
                OwnerIds=[account_id],
                Filters=[{'Name': 'volume-id', 'Values': [vol['VolumeId']]}]
            ))}
            # only a completed snapshot restores the volume: one in State error (or still pending)
            # is no backup (lot 188)
            has_recent = any(
                s.get('State') == 'completed' and _utc(s['StartTime']) > cutoff
                for s in snaps['Snapshots']
            )
            if not has_recent:
                findings.append(Finding(
                    check_id="aws-ebs-006", service="EBS",
                    resource_id=vol['VolumeId'], region=region, account_id=account_id,
                    issue=f"No snapshot in {days}+ days",
                    severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                    risk="No backup — data loss risk",
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings

def _utc(value):
    """Return *value* as an aware UTC datetime (botocore dates are aware)."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
