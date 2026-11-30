from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.s3._regions import bucket_location
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-s3-006", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets without encryption at rest", region_scope="global")
def check_no_encryption(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets storing data without server-side encryption."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                try:
                    s3.get_bucket_encryption(Bucket=bucket['Name'])
                    continue
                except Exception as e:
                    # Only "no configuration" is a finding; AccessDenied and
                    # the rest go through the shared error convention.
                    if error_code(e) != 'ServerSideEncryptionConfigurationNotFoundError':
                        raise
                loc = bucket_location(session, s3, bucket)
                findings.append(Finding(
                    check_id="aws-s3-006", service="S3",
                    resource_id=bucket['Name'], region=loc['LocationConstraint'] or 'us-east-1',
                    account_id=account_id,
                    issue="No encryption at rest",
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk="Data readable if storage layer compromised",
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
