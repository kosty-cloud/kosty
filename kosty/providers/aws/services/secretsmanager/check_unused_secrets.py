from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.core.tag_utils import excluded_by_tags
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-secretsmanager-001",
    service="SecretsManager",
    provider="aws",
    finding_type=FindingType.COST,
    description="Find secrets never accessed but billed $0.40/mo",
)
def check_unused_secrets(session: 'boto3.Session', region: str, days=90, **kwargs) -> List[Finding]:
    """Flag secrets that haven't been retrieved in 90+ days."""
    sm = session.client('secretsmanager', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        paginator = sm.get_paginator('list_secrets')
        for page in paginator.paginate():
            for secret in page['SecretList']:
                if secret.get('OwningService'):
                    continue  # managed by a service (e.g. RDS master password): cannot be deleted
                if excluded_by_tags(secret, kwargs):
                    continue  # ListSecrets returns the tags inline
                # Never accessed: judge by age, so a secret created yesterday is
                # not reported as "unused for 90+ days".
                last = secret.get('LastAccessedDate') or secret.get('CreatedDate')
                if last is not None and last.tzinfo is None:
                    last = last.replace(tzinfo=timezone.utc)
                if last is None or last < cutoff:
                    findings.append(Finding(
                        check_id="aws-secretsmanager-001", service="SecretsManager",
                        resource_id=secret['Name'], region=region, account_id=account_id,
                        issue=f"Secret unused for {days}+ days ($0.40/mo)",
                        severity=Severity.LOW, finding_type=FindingType.COST,
                        risk="Waste $0.40/mo per unused secret",
                        arn=secret['ARN'], monthly_savings=0.40,
                    ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
