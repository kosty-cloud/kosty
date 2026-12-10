import fnmatch
import itertools
import json
import re
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import deny_unless_alternatives, is_wildcard_principal, restricts_caller
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _condition_accounts(condition, own=None, signed: bool = True) -> list:
    """Account ids a trust condition pins the caller to (aws:PrincipalAccount,
    the account field of aws:PrincipalArn, aws:userid of an account's root user -- its
    account id -- or of a federated user, <account>:<name>), positive operators only.

    Not *signed* (an AssumeRoleWithWebIdentity / SAML request, which "does not require the
    use of AWS security credentials", STS API Reference): aws:PrincipalArn names no account.
    It "is included in the request context for all signed requests" (IAM User Guide, "AWS
    global condition context keys"), so absent there, and a condition on an absent key is
    false, its negated form true ("Condition operators"): an Allow requiring it lets no such
    caller in, a "Deny unless" it lets none past (audit 41: such a Deny, unless another
    account's role, made a HIGH). The condition still pins (restricts_caller).

    A unique id (AROA...:session of a role, AIDA... of a user) does not tell its account:
    one that is no role / user of this account (*own*, _OwnPrincipals) is another
    account's (or a deleted principal's), listed as _ANOTHER_ACCOUNT; an own one, or one
    *own* cannot tell, adds no account (it still pins: restricts_caller)."""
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
                elif str(key).lower() == 'aws:principalarn' and signed:
                    parts = value.split(':')
                    if len(parts) > 4 and parts[4].isdigit() and len(parts[4]) == 12:
                        accounts.append(parts[4])
                elif str(key).lower() == 'aws:userid' and re.fullmatch(r'\d{12}(:.*)?', value):
                    accounts.append(value[:12])
                elif str(key).lower() == 'aws:userid' and own is not None and own.foreign(value.split(':', 1)[0]):
                    accounts.append(_ANOTHER_ACCOUNT)
    return accounts


# An account id no real account has: "a principal of another account, which one unknown".
_ANOTHER_ACCOUNT = 'another account'


class _OwnPrincipals:
    """The unique ids of this account's roles (from the ListRoles pages iam-012 reads
    anyway) and users (ListUsers, called once, only when a trust policy names a user id:
    no extra call for the usual account). A list that could not be read whole tells
    nothing: its ids stay unknown (no false "another account")."""

    def __init__(self, iam, role_ids, roles_complete: bool):
        self._iam = iam
        self._ids = {'AROA': set(role_ids) if roles_complete else None}

    def _user_ids(self):
        if 'AIDA' not in self._ids:
            self._ids['AIDA'] = None
            try:
                self._ids['AIDA'] = {user['UserId'] for page in self._iam.get_paginator('list_users').paginate()
                                     for user in page['Users']}
            except Exception as _exc:
                handle_check_error(_exc)
        return self._ids['AIDA']

    def foreign(self, unique_id: str) -> bool:
        """True when *unique_id* (a role's AROA... / a user's AIDA..., literal) is known to
        be no principal of this account."""
        if not re.fullmatch(r'(?:AROA|AIDA)[A-Z0-9]+', unique_id):
            return False
        known = self._ids['AROA'] if unique_id.startswith('AROA') else self._user_ids()
        return known is not None and unique_id not in known


@register_check(check_id="aws-iam-012", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find cross-account roles without ExternalId and web identity roles any token can assume", region_scope="global")
def check_cross_account_no_external_id(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag roles assumable by external accounts without confused deputy protection."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    try:
        # Every role first: a trust policy naming a role by its unique id (aws:userid
        # AROA...) is judged knowing all the account's roles, those of later pages too.
        roles, complete = [], True
        try:
            for page in iam.get_paginator('list_roles').paginate():
                roles.extend(page['Roles'])
        except Exception as _exc:
            handle_check_error(_exc)       # the roles read so far are still judged
            complete = False
        own = _OwnPrincipals(iam, [r.get('RoleId') for r in roles], complete)
        for role in roles:
            ways_in = []    # (severity, issue, risk) of each Allow statement with a finding
            try:
                doc = role['AssumeRolePolicyDocument']
                if isinstance(doc, str):
                    doc = json.loads(doc)
                statements = doc.get('Statement', [])
                if isinstance(statements, dict):
                    statements = [statements]
                denies = [s for s in statements if isinstance(s, dict) and s.get('Effect') == 'Deny']
                # Every Allow statement is its own way in: the worst one is reported, one
                # finding per role (audit 40: a HIGH cross-account statement first hid a
                # CRITICAL Principal "*" / open GitHub statement after it). Nothing is worse
                # than CRITICAL: the later statements are then not read.
                for stmt in statements:
                    if any(way[0] == Severity.CRITICAL for way in ways_in):
                        break
                    if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
                        continue
                    # an error in one statement is recorded; the other statements are still
                    # judged (a later CRITICAL one is not lost: review of lot 159)
                    try:
                        way_in = _statement_way_in(stmt, denies, account_id, own)
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue
                    if way_in:
                        ways_in.append(way_in)
            except Exception as _exc:
                handle_check_error(_exc)    # the ways in judged before the error are still reported
            if ways_in:
                # the first CRITICAL, else the first HIGH (min keeps the first of equals)
                severity, issue, risk = min(ways_in, key=lambda way: way[0] != Severity.CRITICAL)
                findings.append(Finding(
                    check_id="aws-iam-012", service="IAM",
                    resource_id=role['RoleName'], region=region, account_id=account_id,
                    issue=issue, severity=severity, finding_type=FindingType.SECURITY,
                    risk=risk, arn=role['Arn'],
                ))
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _statement_way_in(stmt, denies, account_id: str, own):
    """(severity, issue, risk) of the way in an Allow statement *stmt* of a trust policy opens
    (with the policy's Deny statements *denies*), or None when it lets no unpinned caller in."""
    principal = stmt.get('Principal', {})
    condition = stmt.get('Condition', {}) or {}
    if is_wildcard_principal(principal):
        if not any(_covers_action(stmt, action) for action in _ASSUME_ACTIONS):
            return None   # sts:TagSession / SetSourceIdentity only: lets nobody in
        # Anyone in any AWS account can assume this role
        # unless a condition, or a "Deny unless", pins the caller down.
        # Each assume action the Allow covers is its own way in, judged with the
        # Denies covering that action only: a Deny of sts:AssumeRole does not
        # refuse an AssumeRoleWithWebIdentity / SAML request (audit 39: such a
        # Deny, "unless the organization", hid an Allow of web identity to "*").
        # The root / federated-user rule is about sts:AssumeRole callers: what
        # aws:userid holds while a SAML / web identity request is judged is not
        # documented (review of lot 152).
        # A Deny counts when it names every caller the Allow lets in (_covers_callers:
        # whether {"AWS": "*"} matches every caller "*" does is not documented), and for
        # a web identity / SAML request (unsigned, no AWS credentials) aws:userid /
        # PrincipalAccount pin nothing (what they hold then is not documented): review of
        # lot 156. A Deny on {"AWS": "*"} for an Allow to "*" is judged both ways, the
        # worst kept: not read (it could leave the caller in), and read (its pin to another
        # account can make a HIGH of an Allow that aws:SourceIp alone pins): review 2 of
        # lot 159. Only for an Allow to the string "*": a Deny on {"AWS": "*"} covers the AWS
        # part of an Allow to {"AWS": "*", ...} whatever its other keys (_covers_callers).
        severity = _worst([
            _wildcard_trust_severity(
                _variants(*_federated_view(action, condition, _deny_alternatives(
                    denies, covers, action))),
                account_id, own, root_rule=action == 'sts:assumerole', signed=action == 'sts:assumerole')
            for action in _ASSUME_ACTIONS if _covers_action(stmt, action)
            for covers in (lambda named: _covers_callers(named, principal), is_wildcard_principal)])
        if severity == Severity.CRITICAL:
            return (Severity.CRITICAL, "Role trust policy allows any AWS principal (Principal: *)",
                    "Any AWS account can assume this role")
        # The Federated part of {"AWS": "*", "Federated": ...} is judged by the web identity
        # rules (it was hidden by the AWS part's reading; audit 41); a Service part, as a
        # Service-only trust, is not rated. The AWS part's HIGH first, as the first of equals.
        web_way = _web_identity_way(stmt, principal, condition, denies)
        if severity == Severity.HIGH and (web_way is None or web_way[0] != Severity.CRITICAL):
            # Principal "*" pinned to ANOTHER account: the same
            # confused deputy as Principal arn:aws:iam::<other>:root.
            return (Severity.HIGH, "Cross-account role without ExternalId", "Confused deputy attack vector")
        return web_way
    web_way = _web_identity_way(stmt, principal, condition, denies)
    if web_way:
        return web_way
    if not isinstance(principal, dict) or 'AWS' not in principal:
        return None
    if not _covers_action(stmt, 'sts:assumerole'):
        return None   # an AWS principal assumes with sts:AssumeRole only
    aws_p = principal['AWS']
    if not isinstance(aws_p, list):
        aws_p = [aws_p]
    for p in aws_p:
        trusted_account = _principal_account_id(p)
        if not trusted_account or trusted_account == account_id:
            continue
        # ExternalId, or a pinned organization, on the Allow or in a
        # "Deny unless" covering this principal. Other caller
        # conditions do not stop a confused deputy:
        # aws:PrincipalAccount = the trusted account is a no-op.
        variants = _variants(condition, _deny_alternatives(
            denies, lambda named, trusted=p: _principal_covers(named, trusted)))
        if any(not _guarded(conditions) and not _no_role_caller(conditions)
               for conditions in variants):
            return (Severity.HIGH, "Cross-account role without ExternalId", "Confused deputy attack vector")
    return None


def _web_identity_way(stmt, principal, condition, denies):
    """(severity, issue, risk) of the web identity providers of *principal* (its Federated
    key) whose tokens the Allow *stmt* lets in unpinned, or None."""
    web_identity = _open_web_identity(principal, condition, denies) \
        if _allows_web_identity(stmt) else None
    if not web_identity:
        return None
    # An OIDC / web identity provider: a token of ANY of its users,
    # repositories or identity pools is accepted unless a condition
    # names whose token it must be.
    provider, claims, shared = web_identity
    return (
        Severity.CRITICAL if shared else Severity.HIGH,
        f"Web identity role open to every identity of {provider} "
        f"(no condition pins {' / '.join(claims)})",
        ("Anyone with an account on this shared provider (any repository, "
         "project or app) can assume this role" if shared else
         "Every identity of this provider's tenant (any service account of "
         "the cluster, any project of the CircleCI organization, any "
         "identity pool of the account) can assume this role"))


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
    accept any caller of the trusted account. Nor does a policy variable
    (``${aws:PrincipalAccount}``): it is replaced by the caller's own value.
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
            if items and all(v and '*' not in v and '?' not in v and '${' not in v for v in items):
                return True
    return False


# --- "Deny unless" statements for AWS principals --------------------------------------------
# An explicit Deny overrides the Allow (IAM User Guide, "Policy evaluation logic"): Allow
# {"AWS": "*"} plus Deny unless aws:PrincipalOrgID = o-... lets only that organization in, as
# the same condition on the Allow would. A Deny of several negated keys applies only when they
# ALL match, so a caller meeting ANY of their positive forms gets past it: the Allow is then
# judged once per way past every Deny (its condition ANDed with one alternative of each), the
# worst one reported. Past _MAX_VARIANTS combinations the Denies are not read (conservative).
_MAX_VARIANTS = 64


def _denies_assume_role(stmt, action: str = 'sts:assumerole') -> bool:
    """True when a Deny covers *action* (sts:AssumeRole by default). A Deny without Action /
    NotAction is not read."""
    return ('Action' in stmt or 'NotAction' in stmt) and _covers_action(stmt, action)


def _unconditional(stmt) -> bool:
    """True for a statement without a Condition element: a Deny then refuses the actions it
    covers to every principal it names, whatever the request. An empty or null Condition (no
    condition map, which the policy grammar does not provide for) is not read (lots 144 / 146),
    nor a statement with a "condition" key in another case, or with Resource / NotResource
    (IAM refuses them in a trust policy): such a Deny is not read (review of lot 159)."""
    return not any(str(key).lower() in ('condition', 'resource', 'notresource') for key in stmt)


def _deny_alternatives(denies, covers, action: str = 'sts:assumerole') -> list:
    """For each "Deny unless" of *denies* refusing *action* (an assume action, lower case) to
    every principal the Allow trusts (*covers* its Principal): the conditions that get a caller
    past it (policy_utils.deny_unless_alternatives). A Deny without condition is no way past
    at all (an empty list: _variants then gives no way in; audit 40: it was not read)."""
    found = []
    for stmt in denies:
        if not covers(stmt.get('Principal')) or not _denies_assume_role(stmt, action):
            continue
        if _unconditional(stmt):
            found.append([])
            continue
        alternatives = deny_unless_alternatives(stmt)
        if alternatives is not None:
            found.append(alternatives)
    return found


# Caller keys whose value in a web identity / SAML request AWS does not document.
_UNDOCUMENTED_FOR_FEDERATED = ('aws:userid', 'aws:principalaccount')


def _without_keys(condition, keys):
    """*condition* without the condition keys *keys* (lower case); a non-dict as it is."""
    if not isinstance(condition, dict):
        return condition
    kept = {}
    for operator, pairs in condition.items():
        if isinstance(pairs, dict):
            pairs = {k: v for k, v in pairs.items() if str(k).lower() not in keys}
            if not pairs:
                continue
        kept[operator] = pairs
    return kept


def _federated_view(action, condition, deny_alternatives):
    """(condition, deny_alternatives) as they pin an *action* request: for a web identity /
    SAML request, without the keys whose value is not documented there."""
    if action == 'sts:assumerole':
        return condition, deny_alternatives
    keys = _UNDOCUMENTED_FOR_FEDERATED
    return (_without_keys(condition, keys),
            [[_without_keys(c, keys) for c in alternatives] for alternatives in deny_alternatives])


def _variants(condition, deny_alternatives) -> list:
    """The ways in: the Allow's *condition* with one alternative of each Deny, ANDed (a list
    of conditions that must all hold). Too many: the Allow's condition alone."""
    count = 1
    for alternatives in deny_alternatives:
        count *= len(alternatives)
    if count > _MAX_VARIANTS:
        return [[condition]]
    return [[condition, *chosen] for chosen in itertools.product(*deny_alternatives)]


def _guarded(conditions) -> bool:
    """True when ANDed *conditions* require a literal ExternalId or pin an organization."""
    return any(_has_external_id(c) or _org_pinned(c) for c in conditions)


def _no_role_caller(conditions) -> bool:
    """True when ANDed *conditions* let in only callers that cannot call AssumeRole: aws:userid
    tested (StringEquals / StringLike, IgnoreCase, IfExists, ForAnyValue:) against values that
    all begin with a digit: an account id (the root user), <account>:<name> (federated users),
    or a pattern of them (`<account>*`). The callers that can assume a role are IAM users and
    roles, whose aws:userid begins with their unique id (AIDA..., AROA...:session; IAM User
    Guide, "Request information that you can use for policy variables"); AssumeRole is called
    with "IAM user or IAM role" credentials ("Compare AWS STS credentials"), and
    GetFederationToken credentials "cannot call any AWS STS operations except GetCallerIdentity
    ..." (STS API Reference). Such a way in lets nobody in (audit 37: it was HIGH, CRITICAL with
    "222222222222:*"; audit 38: StringEqualsIgnoreCase, ForAnyValue: and `<account>*` too).
    aws:userid is in every request context, so IfExists and ForAnyValue: (true when one value
    matches) test the caller's value as the plain operator does."""
    for condition in conditions:
        if not isinstance(condition, dict):
            continue    # malformed (IAM refuses it): judged by the other rules as before
        for operator, pairs in condition.items():
            if not isinstance(pairs, dict) or not re.fullmatch(
                    r'(foranyvalue:)?string(equals|equalsignorecase|like)(ifexists)?', str(operator).lower()):
                continue
            for key, values in pairs.items():
                values = values if isinstance(values, list) else [values]
                if str(key).lower() == 'aws:userid' and values and all(
                        re.match(r'[0-9]', str(v)) for v in values):
                    return True
    return False


def _worst(severities):
    """CRITICAL, else HIGH, else None, of *severities* (None among them: no finding)."""
    for severity in (Severity.CRITICAL, Severity.HIGH):
        if severity in severities:
            return severity
    return None


def _wildcard_trust_severity(variants, account_id: str, own=None, root_rule: bool = True, signed: bool = True):
    """CRITICAL when one way in pins no caller, HIGH when one pins the caller to another
    account without ExternalId nor organization (lot 138), else None. With *root_rule* (a
    statement allowing sts:AssumeRole only), a way in only the root user or federated users
    pass lets nobody assume the role. Not *signed* (web identity / SAML): see
    _condition_accounts."""
    severities = set()
    for conditions in variants:
        if root_rule and _no_role_caller(conditions):
            continue
        if not any(restricts_caller(c) for c in conditions):
            severities.add(Severity.CRITICAL)
        elif any(a != account_id for c in conditions for a in _condition_accounts(c, own, signed)) \
                and not _guarded(conditions):
            severities.add(Severity.HIGH)
    for severity in (Severity.CRITICAL, Severity.HIGH):
        if severity in severities:
            return severity
    return None


def _covers_callers(named, allowed) -> bool:
    """True when a Deny's principal *named* covers every caller the AWS part of the Allow's
    wildcard principal *allowed* lets in: "*" always; {"AWS": "*"} (or a list holding "*")
    when *allowed* is itself an {"AWS": ...} form, whatever its other keys (Service,
    Federated: they let in callers of their own, which the caller judges apart; audit 41: an
    Allow to {"AWS": "*", "Service": ...} was CRITICAL behind the same-form Deny).

    Whether {"AWS": "*"} matches every caller "*" does is not documented: the IAM User Guide
    (Principal element, "All principals") makes "*" and {"AWS": "*"} equivalent "for anonymous
    users"; it does not say so for service principals, nor for the unsigned web identity /
    SAML requests ("not signed with, and do not require AWS credentials"), made by OIDC / SAML
    federated principals the guide does not call anonymous. Read either way, an Allow and a
    Deny both on {"AWS": "*"} agree: if it matches the caller the Deny refuses it, if not the
    Allow lets it in neither (audit 40). For an Allow to "*" a Deny on {"AWS": "*"} is not
    counted here; the caller also judges the reading where it is (is_wildcard_principal) and
    keeps the worst (reviews of lot 159)."""
    if named == '*':
        return True
    return isinstance(allowed, dict) and is_wildcard_principal(named)


def _account_principal(value) -> str:
    """The account id of an account principal (``111122223333`` or its root ARN), else ''."""
    value = str(value).strip()
    if _BARE_ACCOUNT_RE.match(value):
        return value
    match = re.match(r'^arn:[^:]+:iam::(\d{12}):root$', value)
    return match.group(1) if match else ''


def _principal_covers(principal, trusted) -> bool:
    """True when a Deny's *principal* names every caller the Allow's AWS principal *trusted*
    does: every principal, the account *trusted* belongs to (its id or root ARN: an account
    principal stands for every principal of the account, IAM User Guide, "AWS account
    principals"), or the same principal. A Deny on one role does not cover its account.
    *trusted* always has an account (the caller skips those without)."""
    if is_wildcard_principal(principal):
        return True
    named = principal.get('AWS') if isinstance(principal, dict) else None
    account = _principal_account_id(trusted)
    for value in named if isinstance(named, list) else [named]:
        if _account_principal(value) == account or str(value).strip() == str(trusted).strip():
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


# --- Web identity federation (sts:AssumeRoleWithWebIdentity) -------------------------------
# The claims naming WHOSE token it is, per provider: the IAM User Guide's "Available keys
# for AWS OIDC federation" and "Identity-provider controls for shared OIDC providers"
# (the tenancy claim IAM requires on a new trust policy; roles created before the control
# are not re-checked), plus the immutable ids AWS recommends for GitHub / GitLab.com.
# _ID: an id compared whole (identity pool, app, repository / organization id): a
# wildcard in it pins nothing. Otherwise a regex the literal head of a StringLike value
# (before its first * or ?) must match: one naming the owner.
_ID = None
_SUBJECT = r'[^/:]+:[^/:]+[/:]'      # <kind>:<owner>/ or <kind>:<owner>: (repo:org/..., organization:org:...)
# GitHub: the default subject (repo:<owner>/<repo>:...) or a customized one whose first
# claim names the owner or the repository; one starting with environment:, ref:, context:
# ... names no owner (any repository's job can have that environment).
# The owner ends at / or : (or @ in the immutable form repo:<owner>@<id>/<repo>@<id>).
_GITHUB_KINDS = r'(?:repo|repository|repository_owner|repository_owner_id|repository_id|job_workflow_ref)'
_GITHUB_SUBJECT = _GITHUB_KINDS + r':[^/:@]+[/:@]'
_GITHUB_OWNER_KEYS = ('repo', 'repository', 'repository_owner', 'repository_owner_id', 'repository_id',
                      'job_workflow_ref')


def _github_subject_names_owner(value: str, ignore_case: bool = False) -> bool:
    """True when a whole GitHub subject has an owner / repository claim in a KEY position.

    Any organization can make its subject environment:production with a customized
    template: a whole value must name the owner too. The subject is <key>:<value> pairs in
    include_claim_keys' order (environment:prod:repository_owner:octo-org), the context
    pull_request standing alone; a ':' inside a value is sent as %3A, so the pairs are read
    reliably, and an environment NAMED repo (environment:repo:ref:...) is no owner claim."""
    tokens = value.split(':')
    i = 0
    while i < len(tokens):
        key = tokens[i].lower() if ignore_case else tokens[i]
        if key == 'pull_request':
            i += 1
            continue
        if key in _GITHUB_OWNER_KEYS and i + 1 < len(tokens) and re.split(r'[/@]', tokens[i + 1])[0]:
            return True
        i += 2
    return False


# A whole value (no wildcard) of a GitHub subject must name the owner or repository too.
_WHOLE_VALUE_RULES = {_GITHUB_SUBJECT: _github_subject_names_owner}
_OWNER_PATH = r'[^/:]+/'             # <owner>/... (GitHub repository, job_workflow_ref)
_GITHUB_CLAIMS = {'sub': _GITHUB_SUBJECT, 'job_workflow_ref': _OWNER_PATH, 'repository': _OWNER_PATH,
                  'repository_id': _ID, 'repository_owner_id': _ID, 'enterprise_id': _ID}
# An enterprise's own issuer serves only its repositories: enterprise_id is the same in
# every token it issues, it pins nothing there.
_GITHUB_ENTERPRISE_CLAIMS = {k: v for k, v in _GITHUB_CLAIMS.items() if k != 'enterprise_id'}
# Microsoft Sentinel: one Microsoft tenant issues every customer's token; the workspace is
# the role session name (MicrosoftSentinel_<workspace id>), a global key (no issuer prefix).
_SENTINEL_SESSION = r'MicrosoftSentinel_[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}'

# Shared issuers: one issuer for every customer, so an unpinned trust is open to anyone.
_SHARED_WEB_IDENTITY = {
    'accounts.google.com': {'aud': _ID, 'oaud': _ID, 'sub': _ID, 'google/organization_number': _ID},
    'graph.facebook.com': {'app_id': _ID, 'id': _ID},
    'www.amazon.com': {'app_id': _ID, 'user_id': _ID, 'sub': _ID},
    'token.actions.githubusercontent.com': _GITHUB_CLAIMS,
    'vstoken.actions.githubusercontent.com': {'sub': _SUBJECT},
    'oidc-configuration.audit-log.githubusercontent.com': {'sub': _ID},
    'gitlab.com': {'sub': _SUBJECT, 'namespace_id': _ID, 'project_id': _ID},
    'app.terraform.io': {'sub': _SUBJECT},
    'agent.buildkite.com': {'sub': _SUBJECT},
    'oidc.codefresh.io': {'sub': _SUBJECT},
    'studio.datachain.ai/api': {'sub': _SUBJECT},
    'scalr.io': {'sub': _SUBJECT},
    'tokens.cloud.shisho.dev': {'sub': _SUBJECT},
    'proidc.upbound.io': {'sub': _SUBJECT},
    # aud (the organization / team) is IAM's control; a subject naming the organization
    # (pulumi:deploy:org:<org>:..., owner:<team>:...) pins it too (roles made before the control)
    'api.pulumi.com/oidc': {'aud': _ID, 'sub': r'pulumi:[^:]+:org:[^:]+:'},
    'sandboxes.cloud': {'aud': _ID},
    'oidc.vercel.com': {'aud': _ID, 'sub': r'owner:[^:]+:'},  # aud: https://vercel.com/<team>
    'sts.windows.net/33e01921-4d64-4f8c-a055-5bdaffd5e33d': {'sts:RoleSessionName': _SENTINEL_SESSION},
    # IBM Turbonomic SaaS (the IAM guide's issuers, one per platform version)
    **{issuer: {'sub': _ID} for issuer in (
        'rh-oidc.s3.us-east-1.amazonaws.com/22ejnvnnturfmt6km08idd0nt4hekbn7',
        'rh-oidc.s3.us-east-1.amazonaws.com/23e3sd27sju1hoou6ohfs68vbno607tr',
        'rh-oidc.s3.us-east-1.amazonaws.com/23ne21h005qjl3n33d8dui5dlrmv2tmg',
        'rh-oidc.s3.us-east-1.amazonaws.com/24jrf12m5dj7ljlfb4ta2frhrcoadm26',
        'oidc.op1.openshiftapps.com/2f785sojlpb85i7402pk3qogugim5nfb',
        'oidc.op1.openshiftapps.com/2c51blsaqa9gkjt0o9rt11mle8mmropu')},
}
# Per-tenant issuers (an EKS cluster, a CircleCI organization): an unpinned trust is open
# to every workload of that tenant. The audience of their tokens (sts.amazonaws.com, the
# organization id) is the same for all of them: only the subject tells them apart.
# Cognito identity pools share one issuer, but STS refuses a token of another account's
# pool to a role without an aud condition (Cognito Developer Guide, "Trust policies for IAM
# roles in Basic (Classic) authentication"): every pool of the account, guests included.
_TENANT_WEB_IDENTITY = (
    (re.compile(r'cognito-identity\.amazonaws\.com'), {'aud': _ID}),   # the identity pool id
    (re.compile(r'oidc\.eks\.[a-z0-9-]+\.amazonaws\.com(?:\.cn)?/id/[^/]+'),
     {'sub': r'system:serviceaccount:[^/:]+:'}),       # a namespace, at least
    (re.compile(r'oidc\.circleci\.com/org/[^/]+'),
     {'sub': r'org/[^/]+/project/[^/]+/', 'oidc.circleci.com/project-id': _ID}),
    # a GitHub Enterprise Cloud issuer of its own: every repository of the enterprise
    (re.compile(r'token\.actions\.githubusercontent\.com/[^/]+'), _GITHUB_ENTERPRISE_CLAIMS),
)


def _web_identity_claims(provider: str):
    """(claims that pin a token, shared issuer?) of *provider*, or None when unknown.

    An unknown (private) issuer is not rated: for one's own IdP, IAM's guide pins the
    application with ``aud``, which the provider's client id list already enforces."""
    host = provider.lower().rstrip('/')
    if host in _SHARED_WEB_IDENTITY:
        return _SHARED_WEB_IDENTITY[host], True
    for pattern, claims in _TENANT_WEB_IDENTITY:
        if pattern.fullmatch(host):
            return claims, False
    return None


def _open_web_identity(principal, condition, denies=()):
    """(provider, its pinning claims, shared?) of the worst provider of *principal* (a shared
    one first) that is a web identity provider and whose tokens are open: *condition* pins
    none of the claims naming whose token it is, nor a Deny statement
    of *denies* refusing every other token (see _denied_unless_pinned) or every token
    (_denied_outright); None otherwise.

    SAML providers (``arn:...:saml-provider/...``, no known issuer) are not rated: a SAML
    provider is the account's own IdP (its metadata document is the account's), there is no
    shared SAML issuer to open a role to."""
    federated = principal.get('Federated') if isinstance(principal, dict) else None
    if _requires_absent_key(condition):
        return None   # no token gets in (review of lot 162)
    found = []
    for value in federated if isinstance(federated, list) else [federated]:
        value = str(value or '')
        provider = value.split(':oidc-provider/', 1)[1] if ':oidc-provider/' in value else value
        known = _web_identity_claims(provider)
        if known is None:
            continue
        claims, shared = known
        if _denied_outright(denies, value) or _denied_without_key(denies, value):
            continue
        prefix = provider.lower().rstrip('/') + ':'
        # a claim with a colon is a global key (sts:RoleSessionName), not one of the issuer
        if not any(_claim_pinned(condition, (claim if ':' in claim else prefix + claim).lower(), head)
                   for claim, head in claims.items()) \
                and not _denied_unless_pinned(denies, value, claims, prefix):
            found.append((provider, list(claims), shared))
    # every provider is judged, the worst reported: the first shared one, else the first
    # (review of lot 159: an open EKS provider listed first hid an open GitHub one)
    return min(found, key=lambda way: not way[2]) if found else None


# A negated operator in a Deny pins as its positive form in an Allow ("Deny unless"); with
# ...IfExists the Deny also refuses a token without the claim (stronger, still a pin).
_NEGATED_PINS = {'stringnotequals': 'stringequals', 'stringnotequalsignorecase': 'stringequalsignorecase',
                 'stringnotlike': 'stringlike'}


def _names_provider(stmt, federated: str) -> bool:
    """True when a Deny's Principal is "*" or names the provider *federated* (Federated)."""
    principal = stmt.get('Principal')
    named = principal.get('Federated') if isinstance(principal, dict) else None
    named = named if isinstance(named, list) else [named]
    return principal == '*' or federated in [str(n or '') for n in named]


# Caller keys an AssumeRoleWithWebIdentity / SAML request (unsigned: "does not require the use
# of AWS security credentials", STS API Reference) does not carry. IAM User Guide, "AWS global
# condition context keys": aws:PrincipalArn "is included in the request context for all signed
# requests"; aws:PrincipalOrgID / aws:PrincipalOrgPaths "only if the principal is a member of an
# organization. Anonymous requests do not include this key". (aws:PrincipalAccount and
# aws:userid are "included ... for all requests": present, with a value not documented there,
# _UNDOCUMENTED_FOR_FEDERATED.) A condition on a key absent from the request context is false,
# its negated form true; ...IfExists and the Null check test the presence ("Condition
# operators"), ForAllValues: is true without values.
_ABSENT_FOR_FEDERATED = ('aws:principalarn', 'aws:principalorgid', 'aws:principalorgpaths')
_POSITIVE_TESTS = ('stringequals', 'stringequalsignorecase', 'stringlike', 'arnequals', 'arnlike')
_NEGATED_TESTS = ('stringnotequals', 'stringnotequalsignorecase', 'stringnotlike', 'arnnotequals', 'arnnotlike')


def _requires_absent_key(condition) -> bool:
    """True when an Allow's *condition* tests one of _ABSENT_FOR_FEDERATED with a positive
    operator (ForAnyValue: too, false without values; not ...IfExists nor ForAllValues:): false
    for every web identity token, the Allow lets none in (review of lot 162: StringEquals
    aws:PrincipalOrgID next to {"AWS": "*"} kept the provider "open")."""
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        op = str(operator).lower()
        op = op[len('foranyvalue:'):] if op.startswith('foranyvalue:') else op
        if op in _POSITIVE_TESTS and isinstance(block, dict) and any(
                str(key).lower() in _ABSENT_FOR_FEDERATED for key in block):
            return True
    return False


def _denied_without_key(denies, federated: str) -> bool:
    """True when a Deny naming the provider *federated* (or "*") covers
    sts:AssumeRoleWithWebIdentity and its whole condition is negated tests (...IfExists too) of
    keys of _ABSENT_FOR_FEDERATED: all true for a token, the Deny refuses every one (Deny "*"
    unless aws:PrincipalOrgID). A Deny with another test, or Resource / NotResource / a
    "condition" key in another case (IAM refuses them in a trust policy), is not read."""
    for stmt in denies:
        if not _names_provider(stmt, federated) or not _denies_assume_role(stmt, 'sts:assumerolewithwebidentity'):
            continue
        if any(str(key).lower() in ('resource', 'notresource') or (str(key).lower() == 'condition' and key != 'Condition')
               for key in stmt):
            continue
        condition = stmt.get('Condition')
        if not isinstance(condition, dict) or not condition:
            continue
        tests = []
        for operator, block in condition.items():
            op = str(operator).lower()
            op = op[:-len('ifexists')] if op.endswith('ifexists') else op
            tests.append(op in _NEGATED_TESTS and isinstance(block, dict) and bool(block)
                         and all(str(key).lower() in _ABSENT_FOR_FEDERATED for key in block))
        if all(tests):
            return True
    return False


def _denied_outright(denies, federated: str) -> bool:
    """True when a Deny without condition, naming the provider *federated* (or "*"), covers
    sts:AssumeRoleWithWebIdentity: no token of it gets in (audit 40: it was not read)."""
    return any(_unconditional(stmt) and _names_provider(stmt, federated)
               and _denies_assume_role(stmt, 'sts:assumerolewithwebidentity') for stmt in denies)


def _denied_unless_pinned(denies, federated: str, claims, prefix: str) -> bool:
    """True when a Deny statement refuses sts:AssumeRoleWithWebIdentity to this provider's
    tokens unless a pinning claim matches: Allow on ``aud`` only + Deny ``StringNotLike
    sub repo:octo-org/*`` lets only octo-org's repositories in (an explicit Deny overrides
    the Allow: IAM User Guide, "Policy evaluation logic").

    Only a Deny naming the provider (``Federated``, or ``Principal "*"``) whose whole
    condition is ONE negated string operator on ONE claim, with values that would pin it
    in an Allow: keys of a condition are ANDed, so a Deny with a second key (``aud``, a
    second claim) does not refuse a token matching that other key, whatever its subject.
    ForAllValues: / ForAnyValue: forms are not read (conservative: the role stays reported)."""
    for stmt in denies:
        if not _names_provider(stmt, federated):
            continue
        condition = stmt.get('Condition')
        if not _allows_web_identity(stmt) or not isinstance(condition, dict) or len(condition) != 1:
            continue
        (operator, block), = condition.items()
        op = str(operator).lower()
        op = op[:-len('ifexists')] if op.endswith('ifexists') else op
        if op not in _NEGATED_PINS or not isinstance(block, dict) or len(block) != 1:
            continue
        positive = {_NEGATED_PINS[op]: block}
        if any(_claim_pinned(positive, (claim if ':' in claim else prefix + claim).lower(), head)
               for claim, head in claims.items()):
            return True
    return False


_PINNING_OPERATORS = ('stringequals', 'stringequalsignorecase', 'stringlike')


def _claim_pinned(condition, key: str, head) -> bool:
    """True when *condition* requires claim *key* to have values naming one owner.

    A positive string operator (ForAnyValue: too; not ...IfExists, not ForAllValues:,
    both true without the claim), every value of it pinning: a literal value, or with
    StringLike a value whose head before the first wildcard matches *head* (``repo:org/*``
    does, ``repo:*`` and ``*`` do not; an id claim takes no wildcard)."""
    if not isinstance(condition, dict):
        return False
    for operator, block in condition.items():
        op = str(operator).lower()
        if op.startswith('foranyvalue:'):
            op = op[len('foranyvalue:'):]
        if op not in _PINNING_OPERATORS or not isinstance(block, dict):
            continue
        for name, values in block.items():
            if str(name).lower().replace('/:', ':') != key:   # issuer/:sub = issuer:sub
                continue
            items = [str(v) for v in (values if isinstance(values, list) else [values])]
            if items and all(_value_pins(v, op == 'stringlike', head, op == 'stringequalsignorecase')
                             for v in items):
                return True
    return False


def _value_pins(value: str, wildcards: bool, head, ignore_case: bool = False) -> bool:
    literal = re.split(r'[*?]', value)[0] if wildcards else value
    if not literal:
        return False
    if literal == value:
        whole = _WHOLE_VALUE_RULES.get(head)
        # no wildcard: one value (StringEqualsIgnoreCase: Repo:octo-org/... too)
        return whole is None or whole(value, ignore_case)
    return head is not None and re.match(head, literal) is not None


def _allows_web_identity(stmt) -> bool:
    """True when the statement's actions include sts:AssumeRoleWithWebIdentity (a
    statement allowing only sts:TagSession lets no token in; NotAction excluding it neither)."""
    return _covers_action(stmt, 'sts:assumerolewithwebidentity')


# The actions that assume a role. sts:TagSession, sts:SetSourceIdentity ... are
# "permissions-only" actions allowed next to them (IAM User Guide, "Passing session tags in
# AWS STS": a statement allowing only sts:TagSession lets nobody assume the role; audit 38:
# the guide's own example trust policy was reported HIGH, CRITICAL for Principal "*").
_ASSUME_ACTIONS = ('sts:assumerole', 'sts:assumerolewithsaml', 'sts:assumerolewithwebidentity')


def _covers_action(stmt, action: str) -> bool:
    """True when the statement's actions include *action* (lower case): Action patterns
    ('*' and '?' wildcards, case-insensitive, '[' literal), or not excluded by NotAction."""
    def matches(field):
        actions = stmt[field] if isinstance(stmt[field], list) else [stmt[field]]
        return any(fnmatch.fnmatchcase(action, str(a).lower().replace('[', '[[]')) for a in actions)
    if 'Action' in stmt:
        return matches('Action')
    if 'NotAction' in stmt:
        return not matches('NotAction')
    return True            # no action element: not narrowed to other actions
