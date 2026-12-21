from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.core.tag_utils import excluded_by_tags
from kosty.core.config import resolve_threshold
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services._pricing import SNAPSHOT_ARCHIVE_GB_MONTHLY, SNAPSHOT_GB_MONTHLY
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _aware(value):
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# Snapshots created by CopySnapshot (and some imports) carry this placeholder
# VolumeId, so it says nothing about which chain they belong to.
_PLACEHOLDER_VOLUME = 'vol-ffffffff'


def _chain_key(snap):
    """Group snapshots by source volume; copies / placeholders stand alone.

    An archived snapshot stands alone too: archiving "converts the incremental
    snapshot to a full snapshot" (EBS user guide), billed at the archive rate.
    """
    volume = snap.get('VolumeId')
    if not volume or volume == _PLACEHOLDER_VOLUME or snap.get('StorageTier') == 'archive':
        return snap['SnapshotId']
    return volume


def _ami_snapshot_ids(ec2) -> set:
    """Snapshot ids referenced by AMIs this account owns."""
    ids = set()
    # IncludeDisabled: a disabled AMI still owns its snapshots.
    for image in iter_items(ec2, 'describe_images', 'Images', Owners=['self'], IncludeDisabled=True):
        for mapping in image.get('BlockDeviceMappings', []):
            snap_id = (mapping.get('Ebs') or {}).get('SnapshotId')
            if snap_id:
                ids.add(snap_id)
    return ids


def _backup_managed(snap) -> bool:
    """True for a snapshot created and owned by AWS Backup."""
    if any(str(t.get('Key', '')).startswith('aws:backup:') for t in snap.get('Tags', []) or []):
        return True
    return str(snap.get('Description', '')).startswith('This snapshot is created by the AWS Backup service')


@register_check(
    check_id="aws-snapshots-001",
    service="Snapshots",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find EBS snapshots older than old_snapshot_days (default 30)",
)
def check_old_snapshots(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag snapshots accumulating storage costs with no recent use."""
    ec2 = session.client('ec2', region_name=region)
    account_id = get_account_id(session)
    days = resolve_threshold(kwargs, 'days', 'old_snapshot_days', 30)
    findings = []

    try:
        now = datetime.now(timezone.utc)
        cutoff = now - timedelta(days=days)
        snapshots = list(iter_items(ec2, 'describe_snapshots', 'Snapshots', OwnerIds=[account_id]))
        ami_snapshots = _ami_snapshot_ids(ec2)

        # Snapshots are incremental: deleting an old snapshot while a newer one
        # of the same volume exists only frees the blocks unique to it, which
        # the API does not report. Savings are therefore attributed once per
        # source volume (an upper bound of VolumeSize x price), and only when
        # every snapshot of that volume is old.
        newest_by_volume = {}
        for snap in snapshots:
            vol = _chain_key(snap)
            start_time = _aware(snap['StartTime'])
            if vol not in newest_by_volume or start_time > newest_by_volume[vol][0]:
                newest_by_volume[vol] = (start_time, snap['SnapshotId'])

        for snap in snapshots:
            if excluded_by_tags(snap, kwargs):
                continue
            if snap['SnapshotId'] in ami_snapshots:
                continue  # backs a registered AMI; cannot be deleted on its own
            if _backup_managed(snap):
                continue  # AWS Backup owns it (retention = the backup plan); EC2 refuses to delete it
            start_time = _aware(snap['StartTime'])
            if start_time >= cutoff:
                continue
            vol = _chain_key(snap)
            newest_time, newest_id = newest_by_volume[vol]
            whole_chain_old = newest_time < cutoff
            price = SNAPSHOT_ARCHIVE_GB_MONTHLY if snap.get('StorageTier') == 'archive' else SNAPSHOT_GB_MONTHLY
            savings = (round(snap.get('VolumeSize', 0) * price, 2)
                       if whole_chain_old and newest_id == snap['SnapshotId'] else 0.0)
            risk = ("Snapshot storage accumulating (upper-bound estimate: full volume size)"
                    if savings else
                    "Incremental snapshot — frees only its unique blocks when deleted")
            findings.append(Finding(
                check_id="aws-snapshots-001", service="Snapshots",
                resource_id=snap['SnapshotId'], region=region, account_id=account_id,
                issue=f"Snapshot older than {days} days ({(now - start_time).days}d)",
                severity=Severity.LOW, finding_type=FindingType.COST,
                risk=risk,
                monthly_savings=savings,
            ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
