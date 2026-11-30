from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.s3._pab import account_pab, acls_ignored, bucket_pab
from kosty.providers.aws.services.s3._regions import bucket_location
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

PUBLIC_GRANTEES = (
    'http://acs.amazonaws.com/groups/global/AllUsers',
    'http://acs.amazonaws.com/groups/global/AuthenticatedUsers',
)


@register_check(check_id="aws-s3-005", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets with public write access", region_scope="global")
def check_public_write(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag buckets allowing anyone to upload objects."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        account_block = account_pab(session, account_id, region)
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                if account_block.get('IgnorePublicAcls'):
                    break  # account-wide: no ACL grant is honoured
                if acls_ignored(account_block, bucket_pab(s3, bucket['Name'])):
                    continue  # Block Public Access neutralises the ACL
                acl = s3.get_bucket_acl(Bucket=bucket['Name'])
                for grant in acl['Grants']:
                    uri = grant.get('Grantee', {}).get('URI', '')
                    # FULL_CONTROL implies WRITE; AuthenticatedUsers means any AWS account.
                    # WRITE_ACP lets anyone grant themselves FULL_CONTROL.
                    permission = grant.get('Permission')
                    if uri in PUBLIC_GRANTEES and permission in ('WRITE', 'FULL_CONTROL', 'WRITE_ACP'):
                        loc = bucket_location(session, s3, bucket)
                        findings.append(Finding(
                            check_id="aws-s3-005", service="S3",
                            resource_id=bucket['Name'], region=loc['LocationConstraint'] or 'us-east-1',
                            account_id=account_id,
                            issue=("Public ACL write access (WRITE_ACP)" if permission == 'WRITE_ACP'
                                   else "Public write access via ACL"),
                            severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                            risk="Malware injection and crypto mining",
                        ))
                        break
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
