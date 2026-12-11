from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Secrets managed by another service ("Secrets managed by other AWS services", Secrets Manager
# User Guide) are rotated by that service or not at all: "To update the secret, you must use
# EventBridge rather than Secrets Manager" (events; appflow, datasync ... likewise). The services
# offering managed rotation ("Managed rotation for AWS Secrets Manager secrets": RDS, Aurora and
# DocumentDB master user secrets under `rds`, Redshift, Cognito, ECS Service Connect) rotate it
# themselves, and the user sets its schedule with RotateSecret: still judged.
_MANAGED_ROTATION = ('rds', 'redshift', 'cognito-idp', 'ecs-sc')


@register_check(
    check_id="aws-secretsmanager-002",
    service="SecretsManager",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find secrets without automatic rotation enabled",
)
def check_no_rotation(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag secrets relying on manual rotation."""
    sm = session.client('secretsmanager', region_name=region)
    account_id = get_account_id(session)
    findings = []

    try:
        paginator = sm.get_paginator('list_secrets')
        for page in paginator.paginate():
            for secret in page['SecretList']:
                owner = secret.get('OwningService')
                if owner and owner not in _MANAGED_ROTATION:
                    continue  # the managing service rotates it, or nobody can
                if not secret.get('RotationEnabled', False):
                    findings.append(Finding(
                        check_id="aws-secretsmanager-002", service="SecretsManager",
                        resource_id=secret['Name'], region=region, account_id=account_id,
                        issue="Secret rotation not enabled",
                        severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                        risk="Static secrets increase exposure window if leaked",
                        arn=secret['ARN'],
                    ))
    except Exception as _exc:
        handle_check_error(_exc)

    return findings
