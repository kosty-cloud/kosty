"""Helpers for reading resource-based policy documents in check plugins."""

import fnmatch
import itertools
import json
import re
from typing import Any, Dict, List, Optional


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
    'aws:sourceorgpaths', 'aws:sourcevpce', 'aws:sourcevpc',
    'aws:sourceip', 'aws:sourceowner',  # SNS's legacy owner key (default topic policy)
    'kms:calleraccount',  # KMS: pins a wildcard key policy to one account's callers
    # S3 access-point delegation ("the meaning of public" in the S3 guide)
    's3:dataaccesspointaccount', 's3:dataaccesspointarn',
    # the caller's unique id (AIDA... / AROA...:session): one principal
    'aws:userid',
)

# Operators that only match the listed values. Negated operators
# (StringNotEquals: "everyone outside the org"), Null and Bool restrict nothing.
_POSITIVE_OPERATORS = ('stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike',
                       'ipaddress')
# Operators whose values may hold wildcards ("*" matches anything). ArnEquals
# behaves like ArnLike. StringEquals compares literally: "*" matches only "*".
_WILDCARD_OPERATORS = ('stringlike', 'arnequals', 'arnlike')
# Negated operator -> the positive operator whose values it negates. Used for
# "Deny unless <caller condition>" statements.
_NEGATED_OPERATORS = {
    'stringnotequals': 'stringequals', 'stringnotequalsignorecase': 'stringequalsignorecase',
    'stringnotlike': 'stringlike', 'arnnotequals': 'arnequals', 'arnnotlike': 'arnlike',
    'notipaddress': 'ipaddress',
}
# (aws:VpceAccount / VpceOrgID / VpceOrgPaths / SourceVpcArn are not in S3's
# "meaning of public" list: S3 still calls such a policy public, so do we.)
_ARN_KEYS = ('aws:principalarn', 'aws:sourcearn', 's3:dataaccesspointarn')
# Services whose ARNs hold no ':' after the account field (access point names: lowercase
# letters, numbers, hyphens; SNS topic and SQS queue names: letters, numbers, '-', '_',
# '.fifo'): StringLike cannot move the account field of such an ARN (lot 175).
_COLON_FREE_SERVICES = ('s3', 'sns', 'sqs')
_ORG_PATH_KEYS = ('aws:principalorgpaths', 'aws:sourceorgpaths')
_WORLDS = {4: '0.0.0.0/0', 6: '::/0'}


# S3 "meaning of public": aws:SourceIp ranges broader than /8 (IPv4) or /32
# (IPv6), excluding the RFC1918 private ranges, are public. The ranges are
# listed explicitly: ipaddress.is_private changed meaning across Python versions.
_BROADEST_PREFIX = {4: 8, 6: 32}
_RFC1918 = ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')


def _too_broad(values: List[str]) -> bool:
    """True when one CIDR is broader than /8 (IPv4) or /32 (IPv6), outside RFC1918."""
    import ipaddress
    private = [ipaddress.ip_network(cidr) for cidr in _RFC1918]
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        in_rfc1918 = network.version == 4 and any(network.subnet_of(p) for p in private)
        if network.prefixlen < _BROADEST_PREFIX[network.version] and not in_rfc1918:
            return True
    return False


def covers_the_internet(values: List[str]) -> bool:
    """True when the CIDRs, together, cover every IPv4 or every IPv6 address."""
    import ipaddress
    by_version = {4: [], 6: []}
    for value in values:
        try:
            network = ipaddress.ip_network(value, strict=False)
        except ValueError:
            continue
        by_version[network.version].append(network)
    return any(str(n) == _WORLDS[version]
               for version, networks in by_version.items()
               for n in ipaddress.collapse_addresses(networks))


# Policy variables naming the resource's own account / organization.
# (not ${aws:ResourceOrgPaths}: a multivalued key cannot be a policy variable,
# AWS may treat such a statement as invalid.)
_RESOURCE_VARIABLES = ('${aws:resourceaccount}', '${aws:resourceorgid}')


def _pinned(key: str, value: str, wildcard: bool, per_field: bool = True) -> bool:
    """True when *value* only matches callers of one account / org / endpoint.

    With a wildcard operator, ``arn:aws:iam::*:role/*``, ``o-*`` or
    ``vpce-*`` match callers in every AWS account: they pin nothing. An ARN is
    pinned by a literal 12-digit account field; an ARN without account field
    (S3) by a literal bucket name (``arn:aws:s3:::my-bucket/*``; bucket names
    are globally unique), not ``arn:aws:s3:::logs-*``. Only ArnLike / ArnEquals
    compare the six fields separately (*per_field*): with StringLike a '*'
    before the account field crosses ':' (an IAM path may hold ':', so
    ``arn:*:iam::111122223333:role/*`` matches a role of any account whose path
    is ``/:iam::111122223333:role/``).
    """
    if not value:
        return False
    if '${' in value:
        # ${aws:ResourceOrgID} / ${aws:ResourceAccount}: the resource's own org or
        # account. A caller-side variable (${aws:PrincipalAccount}) matches every
        # caller, and an unknown one is not counted.
        return value.strip().lower() in _RESOURCE_VARIABLES
    if key == 'aws:userid':
        # AROAEXAMPLE:* (one role's sessions), AIDA... (one user), the account id
        # (its root) or <account>:<name> (a federated user) pin; "*" or "AROA*" do not.
        head = value.split(':', 1)[0]
        return '*' not in head and '?' not in head and bool(
            re.fullmatch(r'[A-Z0-9]{16,128}(:.*)?', value) or re.fullmatch(r'\d{12}(:[^*?]+)?', value))
    if not wildcard:
        return True
    has_wildcard = '*' in value or '?' in value
    if key in _ARN_KEYS:
        parts = value.split(':', 5)
        if len(parts) != 6:
            return not has_wildcard
        if (parts[2].lower() == 's3' and parts[4] in ('', '*')
                and not parts[5].lower().startswith(('accesspoint/', 'job/', 'storage-lens/'))
                and (per_field or (parts[0] == 'arn' and not _has_wildcard(parts[1]) and parts[2] == 's3'))):
            # arn:aws:s3:*:*:my-bucket (the S3 notification docs' form) names one
            # bucket, whatever its region and account fields: names are global.
            # With StringLike only behind a literal "arn:<partition>:s3:": a wildcard
            # there crosses ':' (arn:*:s3:::my-bucket matches a foreign alarm named
            # x:s3:::my-bucket; lot 175 review)
            name = parts[5].split('/', 1)[0]
            return bool(name) and '*' not in name and '?' not in name
        if not per_field and any('*' in p or '?' in p for p in parts[:4]) and not (
                parts[0] == 'arn' and not _has_wildcard(parts[1]) and parts[2] in _COLON_FREE_SERVICES):
            # StringLike: a wildcard before the account field crosses ':', so the
            # account written there may sit in the resource part of the matching
            # ARN: an IAM path, a CloudWatch alarm name ("only UTF-8 characters",
            # PutMetricAlarm) may hold ':' (arn:aws:cloudwatch:*:<own>:* matches an
            # alarm of any account named x:<own>:y). Only a literal partition and a
            # service whose names hold no ':' (S3 access point, SNS topic, SQS queue)
            # keep it in place (lot 175: every other ARN key was read as pinned).
            return False
        if parts[4]:
            return bool(re.fullmatch(r'\d{12}', parts[4]))
        name = parts[5].split('/', 1)[0]
        return bool(name) and '*' not in name and '?' not in name
    if key in _ORG_PATH_KEYS:
        return bool(re.fullmatch(r'o-[a-z0-9]+', value.split('/', 1)[0]))
    return not has_wildcard


def _has_wildcard(text: str) -> bool:
    return '*' in text or '?' in text


def _restricting_values(operator: str, values: Any, key: str = '') -> bool:
    """True when the condition values actually narrow the callers down."""
    items = values if isinstance(values, list) else [values]
    items = [str(v).strip() for v in items]
    if not items:
        return False
    if operator == 'ipaddress':
        return not covers_the_internet(items) and not _too_broad(items)
    wildcard = operator in _WILDCARD_OPERATORS
    # Matching any one value is enough: every value must be pinned.
    return all(_pinned(key, v, wildcard, per_field=operator != 'stringlike') for v in items)


def restricts_caller(condition: Any) -> bool:
    """True when a Condition block really pins down the caller (org, account, ARN, VPC, IP).

    A wildcard-principal statement guarded by e.g. ``StringEquals
    aws:PrincipalOrgID`` or ``AWS:SourceAccount`` is not public. Only positive
    operators count (``StringNotEquals``, ``NotIpAddress``, ``Null``, ``Bool``
    do not), with values pinned to an account, org or endpoint (not
    ``arn:aws:iam::*:role/*``, ``o-*``, ``IpAddress 0.0.0.0/0``).
    ``...IfExists`` passes when the key is absent and ``ForAllValues:`` when
    the key has no value, so neither restricts. Keys are case-insensitive, as
    in IAM.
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
            key = str(key).lower()
            if key in CALLER_RESTRICTING_KEYS and _restricting_values(op, values, key):
                return True
    return False


def is_public_statement(statement: Any) -> bool:
    """Allow open to every principal, with no caller-restricting condition."""
    return is_public_allow_statement(statement) and not restricts_caller(statement.get('Condition'))


def _is_deny_unless(statement: Any) -> bool:
    """True for ``Deny`` to everyone unless the caller matches pinned values.

    E.g. ``Deny Principal * ... StringNotEquals aws:SourceVpce vpce-1a2b``:
    only calls through that endpoint get past it. Every condition must be such
    a negated caller condition (an extra ``Bool aws:SecureTransport`` would
    only deny plain HTTP). ``StringNotEqualsIfExists`` counts: on a Deny it
    also denies callers without the key. ``ForAnyValue:`` forms do not.
    """
    if not isinstance(statement, dict) or statement.get('Effect') != 'Deny':
        return False
    if not is_wildcard_principal(statement.get('Principal')):
        return False
    condition = statement.get('Condition')
    if not isinstance(condition, dict) or not condition:
        return False
    for operator, block in condition.items():
        # A negated ...IfExists operator also matches a caller WITHOUT the key:
        # the Deny applies to it too, so it still pins the caller (unlike a
        # positive IfExists on an Allow, which lets such callers through).
        operator = str(operator).lower()
        if operator.endswith('ifexists'):
            operator = operator[:-len('ifexists')]
        positive = _NEGATED_OPERATORS.get(operator)
        if positive is None or not isinstance(block, dict) or not block:
            return False
        for key, values in block.items():
            key = str(key).lower()
            if key not in CALLER_RESTRICTING_KEYS or not _restricting_values(positive, values, key):
                return False
    return True


def deny_unless_alternatives(statement: Any) -> Optional[List[Dict[str, Any]]]:
    """The ways past a "Deny unless" statement: one positive single-key condition per key
    of its negated conditions (``StringNotEquals k1 v1, k2 v2`` -> ``StringEquals k1 v1``,
    ``StringEquals k2 v2``), operator names lower-cased.

    A Deny applies only when ALL its conditions match: a caller meeting ANY of the positive
    forms gets past it. ``...IfExists`` counts as in _is_deny_unless (on a Deny it also
    refuses callers without the key). None when *statement* is no Deny, has no condition, or
    a part of its condition is not a negated operator (``Bool``, ``Null``, a positive operator,
    ``ForAnyValue:`` / ``ForAllValues:``): such a Deny is not read (conservative). Whether an
    alternative pins anything is the caller's rule to apply (restricts_caller ...)."""
    if not isinstance(statement, dict) or statement.get('Effect') != 'Deny':
        return None
    condition = statement.get('Condition')
    if not isinstance(condition, dict) or not condition:
        return None
    alternatives = []
    for operator, block in condition.items():
        operator = str(operator).lower()
        if operator.endswith('ifexists'):
            operator = operator[:-len('ifexists')]
        positive = _NEGATED_OPERATORS.get(operator)
        if positive is None or not isinstance(block, dict) or not block:
            return None
        alternatives.extend({positive: {key: values}} for key, values in block.items())
    return alternatives


def _as_list(value: Any) -> List[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _covered(granted: List[Any], denied: List[Any], fold_case: bool = True) -> bool:
    """True when every granted pattern falls under one of the denied patterns.

    Actions compare case-insensitively; resource ARNs do not (S3 object keys,
    SNS / SQS names are case-sensitive: a Deny on b/public/* leaves b/Public/*)."""
    fold = (lambda v: str(v).lower()) if fold_case else str
    return bool(granted) and all(
        any(_within(fold(g), fold(d)) for d in denied) for g in granted)


def _within(granted: str, denied: str) -> bool:
    """Every string the *granted* pattern matches also matches *denied*.

    Matching the pattern text itself is not enough: a '?' of the Deny consumes
    a '*' of the grant, which may be empty (b/data* grants b/data, b/data?*
    does not deny it). The grant's wildcards are also expanded to none / one /
    twelve characters the Deny does not write literally, so only a wildcard of
    the Deny can absorb them."""
    def match(name):   # '*' and '?' only: '[' is literal in IAM
        return fnmatch.fnmatchcase(name, denied.replace('[', '[[]'))
    if not match(granted):
        return False
    if '*' not in granted and '?' not in granted:
        return True
    return wildcards_covered(granted, match, denied)


def wildcards_covered(granted: str, match, denied: str) -> bool:
    """True when *match* accepts every expansion of the *granted* pattern:
    each '*' independently none / one / twelve characters absent from
    *denied*, each '?' one such character (a uniform expansion missed b/a*aa*
    against a Deny on b/*aa?*: b/Xaa is granted, not denied). More than six
    '*' is not decided (False: the conservative answer)."""
    filler = next((c for c in '\x01\x02\x03\x04\x05\x06\x07' if c not in denied), None)
    parts = granted.replace('?', filler or '').split('*')
    if filler is None or len(parts) > 7:
        return False
    return all(match(''.join(p + s for p, s in zip(parts, stars + ('',))))
               for stars in itertools.product(('', filler, filler * 12), repeat=len(parts) - 1))


def _denied_by(allow: Dict[str, Any], deny: Dict[str, Any]) -> bool:
    """True when *deny* applies to every action and resource *allow* grants."""
    if 'NotAction' in deny or 'NotResource' in deny:
        return False
    deny_actions, deny_resources = _as_list(deny.get('Action')), _as_list(deny.get('Resource'))
    if 'NotAction' in allow:
        actions_ok = '*' in deny_actions
    else:
        actions_ok = _covered(_as_list(allow.get('Action')), deny_actions)
    if 'NotResource' in allow:
        resources_ok = '*' in deny_resources
    else:
        resources_ok = _covered(_as_list(allow.get('Resource')), deny_resources, fold_case=False)
    return actions_ok and resources_ok


def public_statements(doc: Any) -> List[Dict[str, Any]]:
    """The statements of *doc* that open it to every principal.

    A wildcard Allow is public unless a condition pins the caller, or a
    "Deny unless <caller condition>" statement covers its actions and
    resources (the policy AWS documents for private APIs: Allow * plus Deny
    unless aws:SourceVpce is mine).
    """
    stmts = statements(doc)
    deny_unless = [s for s in stmts if _is_deny_unless(s)]
    return [s for s in stmts
            if is_public_statement(s) and not any(_denied_by(s, d) for d in deny_unless)]


def has_deny_unless(doc: Any) -> bool:
    """True when *doc* holds a "Deny unless <pinned caller>" statement."""
    return any(_is_deny_unless(s) for s in statements(doc))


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
