"""S3 Block Public Access lookups shared by the public-access checks.

IgnorePublicAcls neutralises public ACL grants and RestrictPublicBuckets
neutralises public bucket policies, at account level OR bucket level. A
bucket whose public grant is neutralised is not publicly reachable, so the
checks must not report it (only public exposure honoured this before).
"""

from typing import Any, Dict

from kosty.providers.aws.error_utils import error_code, handle_check_error


def account_pab(session: Any, account_id: str, region: str) -> Dict[str, bool]:
    """Account-level Block Public Access settings ({} when not configured)."""
    try:
        s3control = session.client('s3control', region_name=region)
        return s3control.get_public_access_block(AccountId=account_id)['PublicAccessBlockConfiguration']
    except Exception as exc:
        if error_code(exc) != 'NoSuchPublicAccessBlockConfiguration':
            handle_check_error(exc)
        return {}


def bucket_pab(s3: Any, bucket: str) -> Dict[str, bool]:
    """Bucket-level Block Public Access settings ({} when not configured)."""
    try:
        return s3.get_public_access_block(Bucket=bucket)['PublicAccessBlockConfiguration']
    except Exception as exc:
        if error_code(exc) != 'NoSuchPublicAccessBlockConfiguration':
            handle_check_error(exc)
        return {}


def acls_ignored(account: Dict[str, bool], bucket: Dict[str, bool]) -> bool:
    return bool(account.get('IgnorePublicAcls') or bucket.get('IgnorePublicAcls'))


def policies_restricted(account: Dict[str, bool], bucket: Dict[str, bool]) -> bool:
    return bool(account.get('RestrictPublicBuckets') or bucket.get('RestrictPublicBuckets'))
