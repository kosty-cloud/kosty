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
