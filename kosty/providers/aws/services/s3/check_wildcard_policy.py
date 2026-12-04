import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import public_statements
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.s3._pab import (account_pab, bucket_pab, delegates_to_access_points,
                                                  policies_restricted, public_access_points)
from kosty.providers.aws.services.s3._regions import bucket_location
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-s3-009", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets with wildcard principal in policy", region_scope="global")
def check_wildcard_policy(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag bucket policies granting access to everyone."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        account_block = account_pab(session, account_id, region)
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                if account_block.get('RestrictPublicBuckets'):
                    break  # account-wide: public policies are not honoured
                policy = json.loads(s3.get_bucket_policy(Bucket=bucket['Name'])['Policy'])
                # A wildcard principal pinned by a Condition (aws:SourceVpce,
                # aws:PrincipalOrgID, ...) or by a "Deny unless" is not open.
                if not public_statements(policy):
                    # Delegated to access points (not public by itself): their
                    # own policies may open the data to everyone.
                    # (Block Public Access of the account / bucket applies to
                    # the access points too)
                    if delegates_to_access_points(policy, account_id) and not policies_restricted(
                            account_block, bucket_pab(s3, bucket['Name'])):
                        loc = bucket_location(session, s3, bucket)
                        points = public_access_points(session, account_id, bucket['Name'],
                                                      loc['LocationConstraint'] or 'us-east-1')
                        if points:
                            findings.append(Finding(
                                check_id="aws-s3-009", service="S3",
                                resource_id=bucket['Name'], region=loc['LocationConstraint'] or 'us-east-1',
                                account_id=account_id,
                                issue=f"Access point(s) with a public policy: {', '.join(points)}",
                                severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                risk="Overly permissive access (the bucket policy delegates to its access points)",
                            ))
                    continue
                if policies_restricted(account_block, bucket_pab(s3, bucket['Name'])):
                    continue  # RestrictPublicBuckets neutralises the public policy
                loc = bucket_location(session, s3, bucket)
                findings.append(Finding(
                    check_id="aws-s3-009", service="S3",
                    resource_id=bucket['Name'], region=loc['LocationConstraint'] or 'us-east-1',
                    account_id=account_id,
                    issue="Bucket policy allows wildcard principal (*)",
                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                    risk="Overly permissive access",
                ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
