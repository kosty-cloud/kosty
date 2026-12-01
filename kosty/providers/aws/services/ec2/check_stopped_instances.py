import re
from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import managed_by_note, ebs_volume_monthly
from kosty.core.tag_utils import excluded_by_tags
from kosty.core.config import resolve_threshold
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-ec2-001", service="EC2", provider="aws", finding_type=FindingType.COST, description="Find instances stopped for 7+ days")
def check_stopped_instances(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag stopped instances whose attached EBS volumes are still billed."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    days = resolve_threshold(kwargs, 'days', 'stopped_days', 7)
    findings = []
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        for res in iter_items(ec2, 'describe_instances', 'Reservations', Filters=[{'Name': 'instance-state-name', 'Values': ['stopped']}]):
            for inst in res['Instances']:
                if excluded_by_tags(inst, kwargs):
                    continue
                reason = inst.get('StateTransitionReason', '')
                match = re.search(r'\((.*?)\)', reason)
                if match:
                    try:
                        # StateTransitionReason times are GMT
                        transition = datetime.strptime(match.group(1), '%Y-%m-%d %H:%M:%S %Z').replace(tzinfo=timezone.utc)
                        if transition < cutoff:
                            instance_type = inst['InstanceType']
                            ebs_gb, ebs_cost, priced_volumes = _attached_ebs(ec2, inst)
                            findings.append(Finding(
                                check_id="aws-ec2-001", service="EC2",
                                resource_id=inst['InstanceId'], region=region, account_id=account_id,
                                issue=f"Stopped for {(datetime.now(timezone.utc) - transition).days} days ({instance_type})",
                                severity=Severity.HIGH, finding_type=FindingType.COST,
                                risk="EBS volumes still billed while instance is stopped" + managed_by_note(
                                    inst, "a stopped instance may be in its warm pool, by design"),
                                monthly_savings=ebs_cost,
                                details={'instance_type': instance_type, 'ebs_gb': ebs_gb,
                                         'priced_volumes': priced_volumes},
                            ))
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _attached_ebs(ec2, instance):
    """Return (total GB, monthly cost, {volume id: cost}) of an instance's EBS volumes.

    The cost uses the per-type price incl. provisioned IOPS (ebs_volume_monthly).

    A stopped instance is not billed for compute, only for its volumes, so this
    is the basis of the savings estimate. Returns 0 when there is no volume or
    the lookup fails (non-permission errors), so no figure is invented.
    """
    volume_ids = [
        bdm['Ebs']['VolumeId']
        for bdm in instance.get('BlockDeviceMappings', [])
        if bdm.get('Ebs', {}).get('VolumeId')
    ]
    if not volume_ids:
        return 0, 0.0, {}
    try:
        volumes = list(iter_items(ec2, 'describe_volumes', 'Volumes', VolumeIds=volume_ids))
    except Exception as _exc:
        handle_check_error(_exc)
        return 0, 0.0, {}
    # Per volume, so the totals count a volume once even when ebs-002 also
    # prices it (models.savings_entries).
    priced = {vol['VolumeId']: ebs_volume_monthly(vol) for vol in volumes if vol.get('VolumeId')}
    return (sum(vol.get('Size', 0) for vol in volumes), round(sum(priced.values()), 2), priced)
