import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3

# Only unambiguous secret *material* in a value, to keep false positives near
# zero: an AWS access key id (long-lived AKIA or temporary ASIA) or a PEM
# private-key header. Variable names are never used to guess (PASSWORD_MIN=8 is
# not a secret).
_SECRET_VALUE = re.compile(r'(AKIA|ASIA)[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----')


@register_check(
    check_id="aws-lambda-006",
    service="Lambda",
    provider="aws",
    finding_type=FindingType.SECURITY,
    description="Find hardcoded secrets in Lambda environment variables",
)
def check_env_secrets(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag Lambda functions with an AWS key or private key in a plaintext env var.

    Plaintext environment variables are visible to anyone who can read the
    function's configuration and in the console; a long-lived AWS key or a
    private key there is a direct credential leak. Only the offending variable
    names are reported, never their values. Flagged CRITICAL.
    """
    lam = session.client('lambda', region_name=region)
    account_id = get_account_id(session)
    findings = []
    try:
        for page in lam.get_paginator('list_functions').paginate():
            for func in page.get('Functions', []):
                try:
                    variables = (func.get('Environment') or {}).get('Variables') or {}
                    hit = sorted(name for name, value in variables.items()
                                 if isinstance(value, str) and _SECRET_VALUE.search(value))
                    if not hit:
                        continue
                    findings.append(Finding(
                        check_id="aws-lambda-006", service="Lambda",
                        resource_id=func['FunctionName'], region=region, account_id=account_id,
                        issue=f"Hardcoded secret in environment variable(s): {', '.join(hit)}",
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk="Credentials in plaintext env vars are readable from the function config",
                        arn=func.get('FunctionArn', ''),
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
