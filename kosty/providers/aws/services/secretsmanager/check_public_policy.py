import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import public_statements
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(
    check_id="aws-secretsmanager-003",
    service="SecretsManager",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find secrets with a resource policy allowing public access",
)
def check_public_policy(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag secrets whose resource policy grants access to every principal.

    A resource policy that allows ``Principal: "*"`` with no condition pinning
    the caller (aws:PrincipalOrgID / aws:SourceAccount / …) lets any AWS
    principal call GetSecretValue, so the secret's plaintext is exposed.
    Flagged CRITICAL — unlike a KMS key, the secret itself is the sensitive
    material. A secret with no resource policy, or one pinned by a condition, is
    not flagged.
    """
    sm = session.client('secretsmanager', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        paginator = sm.get_paginator('list_secrets')
        for page in paginator.paginate():
            for secret in page['SecretList']:
                arn = secret['ARN']
                try:
                    policy_text = sm.get_resource_policy(SecretId=arn).get('ResourcePolicy')
                    if not policy_text or not public_statements(json.loads(policy_text)):
                        continue
                    findings.append(Finding(
                        check_id="aws-secretsmanager-003", service="SecretsManager",
                        resource_id=secret.get('Name') or arn.split(':')[-1],
                        region=region, account_id=account_id,
                        issue="Secret resource policy allows public access (wildcard principal)",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Any AWS principal could read the secret's value",
                        arn=arn,
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
