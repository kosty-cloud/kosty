from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.ebs._bpa import public_sharing_blocked
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-005", service="EBS", provider="aws", finding_type=FindingType.SECURITY, description="Find public EBS snapshots")
def check_public_snapshots(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag snapshots shared with all AWS accounts."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        # RestorableByUserIds=['all'] lists only the public snapshots: one call
        # instead of DescribeSnapshotAttribute per snapshot.
        public = list(iter_items(ec2, 'describe_snapshots', 'Snapshots', OwnerIds=[account_id],
                                 RestorableByUserIds=['all']))
        if public and public_sharing_blocked(ec2):
            return findings   # Block Public Access: they are no longer public
        for snap in public:
            if excluded_by_tags(snap, kwargs):
                continue
            findings.append(Finding(
                check_id="aws-ebs-005", service="EBS",
                resource_id=snap['SnapshotId'], region=region, account_id=account_id,
                issue="Public snapshot — anyone can copy this data",
                severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                risk="Complete volume data exposed to any AWS account",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
