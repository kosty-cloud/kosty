from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ebs-004", service="EBS", provider="aws", finding_type=FindingType.SECURITY, description="Find unencrypted volumes in use")
def check_unencrypted_in_use(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag active volumes storing data without encryption at rest."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for vol in iter_items(ec2, 'describe_volumes', 'Volumes', Filters=[
            {'Name': 'status', 'Values': ['in-use']},
            {'Name': 'encrypted', 'Values': ['false']}
        ]):
            if excluded_by_tags(vol, kwargs):
                continue
            findings.append(Finding(
                check_id="aws-ebs-004", service="EBS",
                resource_id=vol['VolumeId'], region=region, account_id=account_id,
                issue=f"Unencrypted volume attached to {_attached_to(vol.get('Attachments') or [])}",
                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                risk="Data at rest not protected",
            ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _attached_to(attachments) -> str:
    """What the volume is attached to: its instances (several with Multi-Attach), or the AWS-managed
    resource of an attachment without instance (an ECS Fargate task's volume has no InstanceId but
    an AssociatedResource and InstanceOwningService, EC2 API Reference, VolumeAttachment), which
    raised KeyError and ended the region's loop (lot 188)."""
    if not attachments:
        return 'N/A'
    instances = [a['InstanceId'] for a in attachments if a.get('InstanceId')]
    if instances:
        return ', '.join(instances)
    managed = next((a.get('AssociatedResource') or a.get('InstanceOwningService') for a in attachments
                    if a.get('AssociatedResource') or a.get('InstanceOwningService')), None)
    return 'an AWS-managed resource' + (f' ({managed})' if managed else '')
