from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import error_code, handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.s3._regions import bucket_location
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-s3-010", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets without MFA delete", region_scope="global")
def check_no_mfa_delete(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets without MFA delete (unversioned buckets included: MFA delete
    needs versioning)."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                v = s3.get_bucket_versioning(Bucket=bucket['Name'])
                if v.get('MFADelete') != 'Enabled':   # boto3's key (MfaDelete is the XML name)
                    loc = bucket_location(session, s3, bucket)
                    findings.append(Finding(
                        check_id="aws-s3-010", service="S3",
                        resource_id=bucket['Name'], region=loc['LocationConstraint'] or 'us-east-1',
                        account_id=account_id,
                        issue="MFA delete not enabled",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="Accidental or malicious deletion without second factor",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-s3-011", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets without Object Lock", region_scope="global")
def check_no_object_lock(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets without immutability protection."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                loc = bucket_location(session, s3, bucket)
                bucket_region = loc['LocationConstraint'] or 'us-east-1'
                enabled = False
                try:
                    lock = s3.get_object_lock_configuration(Bucket=bucket['Name'])
                    enabled = lock.get('ObjectLockConfiguration', {}).get('ObjectLockEnabled') == 'Enabled'
                except Exception as lock_exc:
                    if error_code(lock_exc) != 'ObjectLockConfigurationNotFoundError':
                        raise
                if not enabled:
                    findings.append(Finding(
                        check_id="aws-s3-011", service="S3",
                        resource_id=bucket['Name'], region=bucket_region, account_id=account_id,
                        issue="Object Lock not enabled",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="No immutability — ransomware can encrypt/delete all versions",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-s3-012", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets without cross-region replication", region_scope="global")
def check_no_cross_region_replication(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets with no DR replication configured."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                loc = bucket_location(session, s3, bucket)
                bucket_region = loc['LocationConstraint'] or 'us-east-1'
                try:
                    replication = s3.get_bucket_replication(Bucket=bucket['Name'])
                    rules = (replication.get('ReplicationConfiguration') or {}).get('Rules', []) or []
                    # A configuration whose rules are all Disabled replicates nothing.
                    # (The destination's region is not checked: it may be another account's bucket.)
                    issue = (None if any(r.get('Status') == 'Enabled' for r in rules)
                             else "Replication configured but no rule is enabled")
                except Exception as repl_exc:
                    if error_code(repl_exc) != 'ReplicationConfigurationNotFoundError':
                        raise
                    issue = "No cross-region replication"
                if issue:
                    findings.append(Finding(
                        check_id="aws-s3-012", service="S3",
                        resource_id=bucket['Name'], region=bucket_region, account_id=account_id,
                        issue=issue,
                        severity=Severity.LOW, finding_type=FindingType.SECURITY,
                        risk="No disaster recovery for regional outage",
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-s3-013", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Check account-level S3 Block Public Access", region_scope="global")
def check_no_account_public_access_block(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag accounts without the global guardrail against public buckets."""
    account_id = get_account_id(session)
    s3control = session.client('s3control', region_name=region)
    findings = []
    try:
        pab = s3control.get_public_access_block(AccountId=account_id)
        config = pab['PublicAccessBlockConfiguration']
        missing = [k for k in ['BlockPublicAcls', 'IgnorePublicAcls', 'BlockPublicPolicy', 'RestrictPublicBuckets'] if not config.get(k, False)]
        if missing:
            findings.append(Finding(
                check_id="aws-s3-013", service="S3",
                resource_id="account-public-access-block", region=region, account_id=account_id,
                issue=f"Account Block Public Access incomplete: {', '.join(missing)}",
                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                risk="New buckets can be made public accidentally",
            ))
    except Exception as e:
        if 'NoSuchPublicAccessBlockConfiguration' in str(e):
            findings.append(Finding(
                check_id="aws-s3-013", service="S3",
                resource_id="account-public-access-block", region=region, account_id=account_id,
                issue="Account Block Public Access not configured",
                severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                risk="No guardrail against public bucket creation",
            ))
        else:
            handle_check_error(e)
    return findings
