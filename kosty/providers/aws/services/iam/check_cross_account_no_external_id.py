import json
import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import is_wildcard_principal
from typing import List


@register_check(check_id="aws-iam-012", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find cross-account roles without ExternalId", region_scope="global")
def check_cross_account_no_external_id(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag roles assumable by external accounts without confused deputy protection."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    try:
        paginator = iam.get_paginator('list_roles')
        for page in paginator.paginate():
            for role in page['Roles']:
                try:
                    doc = role['AssumeRolePolicyDocument']
                    if isinstance(doc, str):
                        doc = json.loads(doc)
                    statements = doc.get('Statement', [])
                    if isinstance(statements, dict):
                        statements = [statements]
                    for stmt in statements:
                        if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
                            continue
                        principal = stmt.get('Principal', {})
                        condition = stmt.get('Condition', {}) or {}
                        if is_wildcard_principal(principal):
                            # Anyone in any AWS account can assume this role
                            # unless a condition pins the caller down.
                            if not _restricts_caller(condition):
                                findings.append(Finding(
                                    check_id="aws-iam-012", service="IAM",
                                    resource_id=role['RoleName'], region=region, account_id=account_id,
                                    issue="Role trust policy allows any AWS principal (Principal: *)",
                                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                                    risk="Any AWS account can assume this role", arn=role['Arn'],
                                ))
                                break
                            continue
                        if not isinstance(principal, dict) or 'AWS' not in principal:
                            continue
                        aws_p = principal['AWS']
                        if not isinstance(aws_p, list):
                            aws_p = [aws_p]
                        flagged = False
                        for p in aws_p:
                            trusted_account = _principal_account_id(p)
                            if trusted_account and trusted_account != account_id:
                                if not any('ExternalId' in str(c) for c in condition.values()):
                                    findings.append(Finding(
                                        check_id="aws-iam-012", service="IAM",
                                        resource_id=role['RoleName'], region=region, account_id=account_id,
                                        issue="Cross-account role without ExternalId",
                                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                        risk="Confused deputy attack vector", arn=role['Arn'],
                                    ))
                                    flagged = True
                                break
                        if flagged:
                            break
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


# A bare 12-digit account ID, or the account field of an IAM/STS ARN
# (arn:<partition>:iam::<account>:... / arn:<partition>:sts::<account>:...).
_BARE_ACCOUNT_RE = re.compile(r'^\d{12}$')
_ARN_ACCOUNT_RE = re.compile(r'^arn:[^:]+:(?:iam|sts)::(\d{12}):')


def _principal_account_id(principal) -> str:
    """Return the account ID an AWS principal belongs to, or '' if it has none.

    Handles both forms the IAM Principal element accepts: the bare account ID
    ("111122223333") and an ARN. Wildcards and unique principal IDs (AROA...)
    carry no account and return ''.
    """
    value = str(principal).strip()
    if _BARE_ACCOUNT_RE.match(value):
        return value
    match = _ARN_ACCOUNT_RE.match(value)
    return match.group(1) if match else ''


# Condition keys that limit *who* may assume a role with Principal "*".
_CALLER_KEYS = ('aws:principalorgid', 'aws:principalorgpaths', 'aws:principalaccount',
                'aws:principalarn', 'aws:sourceaccount', 'aws:sourcearn',
                'aws:sourceorgid', 'aws:sourceorgpaths', 'aws:sourceidentity')


def _restricts_caller(condition) -> bool:
    """True when the Condition block restricts the calling principal/account."""
    if not isinstance(condition, dict):
        return False
    for operator_block in condition.values():
        if isinstance(operator_block, dict):
            if any(str(k).lower() in _CALLER_KEYS for k in operator_block):
                return True
    return False
