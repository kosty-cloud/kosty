import json
import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import is_wildcard_principal, restricts_caller
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _condition_accounts(condition) -> list:
    """Account ids a trust condition pins the caller to (aws:PrincipalAccount,
    the account field of aws:PrincipalArn), positive operators only."""
    accounts = []
    for operator, pairs in (condition or {}).items():
        op = str(operator).lower()
        if 'not' in op or not isinstance(pairs, dict):
            continue
        for key, values in pairs.items():
            for value in values if isinstance(values, list) else [values]:
                value = str(value)
                if str(key).lower() == 'aws:principalaccount' and value.isdigit() and len(value) == 12:
                    accounts.append(value)
                elif str(key).lower() == 'aws:principalarn':
                    parts = value.split(':')
                    if len(parts) > 4 and parts[4].isdigit() and len(parts[4]) == 12:
                        accounts.append(parts[4])
    return accounts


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
                            others = [a for a in _condition_accounts(condition) if a != account_id]
                            if restricts_caller(condition) and others and not _has_external_id(condition) \
                                    and not _org_pinned(condition):
                                # Principal "*" pinned to ANOTHER account: the same
                                # confused deputy as Principal arn:aws:iam::<other>:root.
                                findings.append(Finding(
                                    check_id="aws-iam-012", service="IAM",
                                    resource_id=role['RoleName'], region=region, account_id=account_id,
                                    issue="Cross-account role without ExternalId",
                                    severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                                    risk="Confused deputy attack vector", arn=role['Arn'],
                                ))
                                break
                            if not restricts_caller(condition):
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
                                # ExternalId, or a pinned organization. Other caller
                                # conditions do not stop a confused deputy:
                                # aws:PrincipalAccount = the trusted account is a no-op.
                                if not _has_external_id(condition) and not _org_pinned(condition):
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


def _has_external_id(condition) -> bool:
    """True for a condition requiring a literal sts:ExternalId.

    Only a positive operator with a value that is not a wildcard protects the
    role: ``StringLike sts:ExternalId "*"``, ``Null`` or ``StringNotEquals``
    accept any caller of the trusted account.
    """
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        op = str(operator).lower()
        if op not in ('stringequals', 'stringequalsignorecase', 'stringlike') or not isinstance(block, dict):
            continue
        for key, values in block.items():
            if str(key).lower() != 'sts:externalid':
                continue
            items = [str(v) for v in (values if isinstance(values, list) else [values])]
            if items and all(v and '*' not in v and '?' not in v for v in items):
                return True
    return False


_ORG_KEYS = ('aws:principalorgid', 'aws:principalorgpaths')


def _org_pinned(condition) -> bool:
    """True when *condition* pins the caller to one organization (or an OU of it)."""
    if not isinstance(condition, dict):
        return False
    org_only = {}
    for operator, pairs in condition.items():
        if isinstance(pairs, dict):
            kept = {k: v for k, v in pairs.items() if str(k).lower() in _ORG_KEYS}
            if kept:
                org_only[operator] = kept
    return bool(org_only) and restricts_caller(org_only)
