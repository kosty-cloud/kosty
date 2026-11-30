from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-005", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find access keys older than 90 days", region_scope="global")
def check_old_access_keys(session: 'boto3.Session', region: str, days=90, **kwargs) -> List[Finding]:
    """Flag keys that haven't been rotated — stale credentials."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    try:
        paginator = iam.get_paginator('list_users')
        for page in paginator.paginate():
            for user in page['Users']:
                try:
                    for key in iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']:
                        if key.get('Status') != 'Active':
                            continue  # an inactive key cannot be used
                        age = (datetime.now(timezone.utc) - _aware(key['CreateDate'])).days
                        if age > days:
                            findings.append(Finding(
                                check_id="aws-iam-005", service="IAM",
                                resource_id=user['UserName'], region=region, account_id=account_id,
                                issue=f"Access key {age} days old (>{days}d threshold)",
                                severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                                risk="Stale credentials increase exposure window", arn=user['Arn'],
                            ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-iam-006", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find active access keys unused for 90+ days", region_scope="global")
def check_unused_access_keys(session: 'boto3.Session', region: str, days=90, **kwargs) -> List[Finding]:
    """Flag dormant keys — attack surface with no business value."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        paginator = iam.get_paginator('list_users')
        for page in paginator.paginate():
            for user in page['Users']:
                try:
                    for key in iam.list_access_keys(UserName=user['UserName'])['AccessKeyMetadata']:
                        if key['Status'] != 'Active':
                            continue
                        last = iam.get_access_key_last_used(AccessKeyId=key['AccessKeyId']).get('AccessKeyLastUsed', {}).get('LastUsedDate')
                        # Never used: only dormant once the key itself is old.
                        reference = last or key.get('CreateDate')
                        if reference is None or _aware(reference) < cutoff:
                            findings.append(Finding(
                                check_id="aws-iam-006", service="IAM",
                                resource_id=user['UserName'], region=region, account_id=account_id,
                                issue=f"Active key unused for {days}+ days",
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk="Dormant credentials increase attack surface", arn=user['Arn'],
                            ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _aware(value):
    """Treat naive datetimes as UTC (botocore returns aware ones)."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
