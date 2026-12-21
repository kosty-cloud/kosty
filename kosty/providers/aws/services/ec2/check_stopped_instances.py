import re
from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.services._pricing import ADAPTIVE_EBS_TYPES, managed_by_note, ebs_volume_monthly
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
        # first the instances this check flags: a Multi-Attach volume shared
        # only with other flagged instances is freed with them (priced, the
        # totals count it once by its volume id)
        stopped = []
        try:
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
                        except Exception as _exc:
                            handle_check_error(_exc)
                            continue
                        if transition < cutoff:
                            stopped.append((inst, transition))
        except Exception as _exc:
            # a later page failed: the instances already read are still reported
            handle_check_error(_exc)
        flagged = {inst.get('InstanceId') for inst, _ in stopped}
        for inst, transition in stopped:
            try:
                instance_type = inst['InstanceType']
                shared, adaptive = {}, {}
                ebs_gb, ebs_cost, priced_volumes = _attached_ebs(ec2, inst, shared, flagged, adaptive)
                details = {'instance_type': instance_type, 'ebs_gb': ebs_gb,
                           'priced_volumes': priced_volumes}
                if shared:
                    details['shared_volumes'] = shared
                findings.append(Finding(
                    check_id="aws-ec2-001", service="EC2",
                    resource_id=inst['InstanceId'], region=region, account_id=account_id,
                    issue=f"Stopped for {(datetime.now(timezone.utc) - transition).days} days ({instance_type})",
                    severity=Severity.HIGH, finding_type=FindingType.COST,
                    risk=("EBS volumes still billed while instance is stopped" + _shared_note(shared)
                          + _adaptive_note(adaptive) + managed_by_note(inst, 'stopped')),
                    monthly_savings=ebs_cost,
                    details=details,
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _shared_note(shared) -> str:
    """' (vol-1 also attached to i-2: not counted ...)' for Multi-Attach volumes another instance uses."""
    if not shared:
        return ''
    used = '; '.join(f"{volume} also attached to {', '.join(others)}" for volume, others in shared.items())
    return f" ({used}: not counted, billed as long as the other instance uses it)"


def _other_instances(volume, instance_id, flagged=()):
    """The other instances a (Multi-Attach) volume is attached to, sorted
    (instances in *flagged*, stopped and reported too, left out)."""
    return sorted({
        att['InstanceId'] for att in volume.get('Attachments') or []
        if att.get('InstanceId') and att['InstanceId'] != instance_id and att['InstanceId'] not in flagged
        and att.get('State') not in ('detaching', 'detached')
    })


def _attached_ebs(ec2, instance, shared=None, flagged=(), adaptive=None):
    """Return (total GB, monthly cost, {volume id: cost}) of an instance's EBS volumes.

    The cost uses the per-type price incl. provisioned IOPS (ebs_volume_monthly).

    A stopped instance is not billed for compute, only for its volumes, so this
    is the basis of the savings estimate. Returns 0 when there is no volume or
    the lookup fails (non-permission errors), so no figure is invented.

    A Multi-Attach volume also attached to another instance is not priced: it
    stays billed whatever happens to this one. It is added to *shared*
    {volume id: [other instance ids]} when a dict is given.

    An Adaptive volume (gp3a, io2a) priced is added to *adaptive* {volume id:
    type} when a dict is given: the data it holds is billed too, not included.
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
    priced = {}
    for vol in volumes:
        if not vol.get('VolumeId'):
            continue
        others = _other_instances(vol, instance.get('InstanceId'), flagged)
        if others:
            if shared is not None:
                shared[vol['VolumeId']] = others
            continue
        priced[vol['VolumeId']] = ebs_volume_monthly(vol)
        if adaptive is not None and vol.get('VolumeType') in ADAPTIVE_EBS_TYPES:
            adaptive[vol['VolumeId']] = vol['VolumeType']
    return (sum(vol.get('Size', 0) for vol in volumes), round(sum(priced.values()), 2), priced)


def _adaptive_note(adaptive) -> str:
    """' (vol-1: gp3a Adaptive volume: the data it holds ...)' for the Adaptive volumes priced
    (_pricing.ebs_volume_monthly: their IOPS and throughput only)."""
    if not adaptive:
        return ''
    named = ', '.join(f"{volume}: {vtype} Adaptive volume" for volume, vtype in adaptive.items())
    held = 'it holds' if len(adaptive) == 1 else 'they hold'
    return f" ({named}: the data {held} is billed too, not included)"
