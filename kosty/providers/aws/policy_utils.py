"""Helpers for reading resource-based policy documents in check plugins."""

from typing import Any


def is_wildcard_principal(principal: Any) -> bool:
    """Return True when a policy Principal grants access to all principals.

    The IAM policy reference treats ``"Principal": "*"`` and
    ``"Principal": {"AWS": "*"}`` as equivalent "all principals" forms, and the
    AWS value may also be written as a list, e.g. ``{"AWS": ["*"]}``.

    ``{"CanonicalUser": "*"}`` is not counted: CanonicalUser takes a 64-hex S3
    canonical user ID, and the IAM reference does not define "*" for it.

    Args:
        principal: The statement's Principal value (string, dict or None).

    Returns:
        True for "*", {"AWS": "*"} and {"AWS": [..., "*", ...]}.
    """
    if principal == '*':
        return True
    if not isinstance(principal, dict):
        return False
    aws = principal.get('AWS')
    if aws == '*':
        return True
    return isinstance(aws, list) and '*' in aws


def is_public_allow_statement(statement: Any) -> bool:
    """Return True for an Allow statement whose Principal is a wildcard."""
    return (
        isinstance(statement, dict)
        and statement.get('Effect') == 'Allow'
        and is_wildcard_principal(statement.get('Principal'))
    )


# Condition keys that limit *who* may use a statement whose Principal is "*".
CALLER_RESTRICTING_KEYS = (
    'aws:principalorgid', 'aws:principalorgpaths', 'aws:principalaccount',
    'aws:principalarn', 'aws:sourceaccount', 'aws:sourcearn', 'aws:sourceorgid',
    'aws:sourceorgpaths', 'aws:sourceidentity', 'aws:sourcevpce', 'aws:sourcevpc',
    'aws:sourceip',
)


def restricts_caller(condition: Any) -> bool:
    """True when a Condition block pins down the caller (org, account, ARN, VPC, IP).

    A wildcard-principal statement guarded by e.g. ``aws:PrincipalOrgID`` or
    ``AWS:SourceAccount`` is not public. Condition operators are matched
    case-insensitively, as IAM does for condition keys.
    """
    if not isinstance(condition, dict):
        return False
    for operator_block in condition.values():
        if isinstance(operator_block, dict):
            if any(str(key).lower() in CALLER_RESTRICTING_KEYS for key in operator_block):
                return True
    return False


def is_public_statement(statement: Any) -> bool:
    """Allow + wildcard principal with no caller-restricting condition."""
    return is_public_allow_statement(statement) and not restricts_caller(statement.get('Condition'))
