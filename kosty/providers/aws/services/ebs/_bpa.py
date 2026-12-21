"""EBS snapshot Block Public Access (BPA) of a region."""

from kosty.providers.aws.error_utils import record_check_error


def public_sharing_blocked(ec2) -> bool:
    """True when the region's snapshot BPA is "block-all-sharing".

    In that mode, snapshots still listed as public "are treated as private and are
    no longer publicly available" (EBS user guide), although their attributes
    still say "all". "block-new-sharing" keeps the existing ones public. When
    the state cannot be read, the error is recorded and the snapshots are
    reported as public (conservative).
    """
    try:
        return ec2.get_snapshot_block_public_access_state().get('State') == 'block-all-sharing'
    except Exception as exc:  # noqa: BLE001 - recorded, the listing still counts
        record_check_error(exc)
        return False
