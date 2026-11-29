import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import is_public_statement, statements
from kosty.providers.aws.pagination import iter_items
from typing import List


@register_check(check_id="aws-s3-009", service="S3", provider="aws", finding_type=FindingType.SECURITY, description="Find buckets with wildcard principal in policy", region_scope="global")
def check_wildcard_policy(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag bucket policies granting access to everyone."""
    s3 = session.client('s3')
    account_id = get_account_id(session)
    findings = []
    try:
        for bucket in iter_items(s3, 'list_buckets', 'Buckets'):
            try:
                policy = json.loads(s3.get_bucket_policy(Bucket=bucket['Name'])['Policy'])
                for stmt in statements(policy):
                    # A wildcard principal pinned by a Condition (aws:SourceVpce,
                    # aws:PrincipalOrgID, ...) is not open to everyone.
                    if is_public_statement(stmt):
                        loc = s3.get_bucket_location(Bucket=bucket['Name'])
                        findings.append(Finding(
                            check_id="aws-s3-009", service="S3",
                            resource_id=bucket['Name'], region=loc['LocationConstraint'] or 'us-east-1',
                            account_id=account_id,
                            issue="Bucket policy allows wildcard principal (*)",
                            severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                            risk="Overly permissive access",
                        ))
                        break
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
