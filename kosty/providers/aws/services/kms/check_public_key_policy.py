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
    check_id="aws-kms-002",
    service="KMS",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find KMS keys whose key policy allows public access",
)
def check_public_key_policy(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag customer-managed keys whose key policy grants use to everyone.

    A key policy that allows ``Principal: "*"`` with no condition pinning the
    caller (kms:CallerAccount / aws:SourceAccount / aws:PrincipalOrgID ...) lets
    any AWS principal use the key, so anything it protects is effectively
    readable by them. The default key policy (root of the account) and a
    wildcard pinned by such a condition are NOT public. FSBP KMS.5.
    """
    kms = session.client('kms', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        paginator = kms.get_paginator('list_keys')
        for page in paginator.paginate():
            for key in page['Keys']:
                try:
                    meta = kms.describe_key(KeyId=key['KeyId'])['KeyMetadata']
                    # AWS-managed and AWS-owned keys are not customer-controlled;
                    # a key not Enabled (disabled, pending deletion, unavailable)
                    # cannot be used, so its policy is moot.
                    if meta.get('KeyManager') != 'CUSTOMER' or meta.get('KeyState') != 'Enabled':
                        continue
                    policy_text = kms.get_key_policy(KeyId=key['KeyId'], PolicyName='default')['Policy']
                    if not public_statements(json.loads(policy_text)):
                        continue
                    alias = ''
                    try:
                        aliases = kms.list_aliases(KeyId=key['KeyId'])
                        if aliases['Aliases']:
                            alias = aliases['Aliases'][0]['AliasName']
                    except Exception as _exc:
                        handle_check_error(_exc)
                    findings.append(Finding(
                        check_id="aws-kms-002", service="KMS",
                        resource_id=alias or key['KeyId'],
                        region=region, account_id=account_id,
                        issue="KMS key policy allows public access (wildcard principal)",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="Any AWS principal could use the key; data it protects is exposed",
                        arn=meta['Arn'],
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
