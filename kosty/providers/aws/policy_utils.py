"""Helpers for reading resource-based policy documents in check plugins."""

import json
from typing import Any, Dict, List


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
    """Return True for an Allow statement open to every principal.

    ``Principal: "*"`` (or ``{"AWS": "*"}``), and ``NotPrincipal``: an Allow
    with NotPrincipal grants access to everyone except the listed principals.
    """
    if not isinstance(statement, dict) or statement.get('Effect') != 'Allow':
        return False
    return 'NotPrincipal' in statement or is_wildcard_principal(statement.get('Principal'))


# Condition keys that limit *who* may use a statement whose Principal is "*".
CALLER_RESTRICTING_KEYS = (
    'aws:principalorgid', 'aws:principalorgpaths', 'aws:principalaccount',
    'aws:principalarn', 'aws:sourceaccount', 'aws:sourcearn', 'aws:sourceorgid',
    'aws:sourceorgpaths', 'aws:sourceidentity', 'aws:sourcevpce', 'aws:sourcevpc',
    'aws:sourceip', 'aws:sourceowner',  # SNS's legacy owner key (default topic policy)
)

# Operators that only match the listed values. Negated operators
# (StringNotEquals: "everyone outside the org"), Null and Bool restrict nothing.
_POSITIVE_OPERATORS = ('stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike',
                       'ipaddress')
# Operators whose values may hold wildcards ("*" matches anything). ArnEquals
# behaves like ArnLike. StringEquals compares literally: "*" matches only "*".
_WILDCARD_OPERATORS = ('stringlike', 'arnequals', 'arnlike')
_OPEN_NETWORKS = ('0.0.0.0/0', '::/0')


def _restricting_values(operator: str, values: Any) -> bool:
    """True when the condition values actually narrow the callers down."""
    items = values if isinstance(values, list) else [values]
    items = [str(v).strip() for v in items]
    if not items:
        return False
    if operator == 'ipaddress':
        return not any(v in _OPEN_NETWORKS for v in items)
    if operator in _WILDCARD_OPERATORS:
        return not any(v.replace('*', '').replace('?', '').strip(':/') == '' for v in items)
    return True


def restricts_caller(condition: Any) -> bool:
    """True when a Condition block really pins down the caller (org, account, ARN, VPC, IP).

    A wildcard-principal statement guarded by e.g. ``StringEquals
    aws:PrincipalOrgID`` or ``AWS:SourceAccount`` is not public. Only positive
    operators count (``StringNotEquals``, ``NotIpAddress``, ``Null``, ``Bool``
    do not), with values that are not wildcards (``StringLike "*"``,
    ``IpAddress 0.0.0.0/0``). ``...IfExists`` passes when the key is absent and
    ``ForAllValues:`` when the key has no value, so neither restricts. Keys are
    case-insensitive, as in IAM.
    """
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        if not isinstance(block, dict):
            continue
        op = str(operator).lower()
        if op.endswith('ifexists') or op.startswith('forallvalues:'):
            continue
        op = op.split(':', 1)[1] if op.startswith('foranyvalue:') else op
        if op not in _POSITIVE_OPERATORS:
            continue
        for key, values in block.items():
            if str(key).lower() in CALLER_RESTRICTING_KEYS and _restricting_values(op, values):
                return True
    return False


def is_public_statement(statement: Any) -> bool:
    """Allow open to every principal, with no caller-restricting condition."""
    return is_public_allow_statement(statement) and not restricts_caller(statement.get('Condition'))


def statements(doc: Any) -> List[Dict[str, Any]]:
    """Return the statements of a policy document as a list of dicts.

    Accepts the document as a dict or a JSON string, and a ``Statement`` given
    as a single object instead of a list (valid IAM syntax). Iterating
    ``doc.get('Statement', [])`` directly walked the keys of such an object
    and silently skipped the policy.
    """
    if isinstance(doc, (str, bytes)):
        try:
            doc = json.loads(doc)
        except ValueError:
            return []
    if not isinstance(doc, dict):
        return []
    stmts = doc.get('Statement', [])
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return []
    return [s for s in stmts if isinstance(s, dict)]
