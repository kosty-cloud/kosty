from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.s3._regions import bucket_location
from kosty.providers.aws.services._age import created_after
from datetime import datetime, timedelta, timezone
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-s3-001", service="S3", provider="aws", finding_type=FindingType.COST, description="Find empty S3 buckets", region_scope="global")
def check_empty_buckets(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets with zero objects, versions and multipart uploads."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                if _holds_data(s3, bucket['Name']) or _has_uploads(s3, bucket['Name']):
                    continue
                loc = bucket_location(session, s3, bucket)
                bucket_region = loc['LocationConstraint'] or 'us-east-1'
                findings.append(Finding(
                    check_id="aws-s3-001", service="S3",
                    resource_id=bucket['Name'], region=bucket_region, account_id=account_id,
                    issue="Empty bucket",
                    severity=Severity.LOW, finding_type=FindingType.COST,
                    risk="Minimal cost but adds clutter",
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-s3-002", service="S3", provider="aws", finding_type=FindingType.COST, description="Find incomplete multipart uploads", region_scope="global")
def check_incomplete_uploads(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets with abandoned multipart uploads consuming storage."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                # Every page (1000 uploads each), and only uploads started more
                # than a week ago: a recent one may still be in progress.
                stale = [u for u in iter_items(s3, 'list_multipart_uploads', 'Uploads', Bucket=bucket['Name'])
                         if not created_after(u.get('Initiated'), cutoff)]
                if stale:
                    loc = bucket_location(session, s3, bucket)
                    bucket_region = loc['LocationConstraint'] or 'us-east-1'
                    findings.append(Finding(
                        check_id="aws-s3-002", service="S3",
                        resource_id=bucket['Name'], region=bucket_region, account_id=account_id,
                        issue=f"{len(stale)} incomplete multipart upload(s) older than 7 days",
                        severity=Severity.MEDIUM, finding_type=FindingType.COST,
                        risk="Hidden storage cost from abandoned uploads",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-s3-003", service="S3", provider="aws", finding_type=FindingType.COST, description="Find buckets without lifecycle policy", region_scope="global")
def check_no_lifecycle(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets with data but no expiration or transition rules."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                loc = bucket_location(session, s3, bucket)
                bucket_region = loc['LocationConstraint'] or 'us-east-1'
                try:
                    s3.get_bucket_lifecycle_configuration(Bucket=bucket['Name'])
                except Exception as lc_exc:
                    # Only "no configuration" is a finding; AccessDenied and
                    # other errors are reported as check errors, not as a
                    # HIGH finding on every bucket.
                    if error_code(lc_exc) != 'NoSuchLifecycleConfiguration':
                        raise
                    if _holds_data(s3, bucket['Name']):
                        findings.append(Finding(
                            check_id="aws-s3-003", service="S3",
                            resource_id=bucket['Name'], region=bucket_region, account_id=account_id,
                            issue="No lifecycle policy on bucket with data",
                            severity=Severity.HIGH, finding_type=FindingType.COST,
                            risk="50-70% savings possible with tiering/expiration",
                        ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _holds_data(s3, bucket: str) -> bool:
    """True when the bucket stores anything billed: objects, old versions or delete markers.

    list_objects_v2 only sees current versions; a versioned bucket can hold
    only noncurrent versions (billed, and exactly what a lifecycle rule
    expires).
    """
    if 'Contents' in s3.list_objects_v2(Bucket=bucket, MaxKeys=1):
        return True
    versions = s3.list_object_versions(Bucket=bucket, MaxKeys=1)
    return bool(versions.get('Versions') or versions.get('DeleteMarkers'))


def _has_uploads(s3, bucket: str) -> bool:
    """True when the bucket holds an incomplete multipart upload: its parts are
    billed until it is completed or aborted (s3-002 reports the stale ones), so
    the bucket is not empty. s3-003 does not use it: "tiering/expiration" is not
    what uploads need (an AbortIncompleteMultipartUpload rule)."""
    return bool(s3.list_multipart_uploads(Bucket=bucket, MaxUploads=1).get('Uploads'))
