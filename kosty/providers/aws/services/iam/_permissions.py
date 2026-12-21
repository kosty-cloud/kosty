"""Effective-permission helpers shared by the IAM checks (no check registered here).

Moved out of check_privilege_escalation.py so iam-014/015 (PassRole /
AssumeRole), iam-008 (admin without MFA) and bedrock-004 (shadow AI) read
policies the same way: string or list Action, partial wildcards
(iam:Put*), Allow + NotAction, broad resource patterns, single-object
Statement, and policies inherited from groups.
"""

import copy
import fnmatch
import functools
import json
import re


def _glob(name, pattern) -> bool:
    """IAM wildcard matching: * and ? only. '[' is a literal character in IAM
    (fnmatch reads [a-z] as a character class). The special characters ${*},
    ${?} and ${$} (read by _normalized_resources) match the literal character."""
    return fnmatch.fnmatchcase(str(name), str(pattern).replace('[', '[[]').replace(_LITERAL_STAR, '[*]')
                               .replace(_LITERAL_QUESTION, '[?]').replace(_LITERAL_DOLLAR, '$'))


# IAM's predefined special characters (IAM User Guide, "IAM policy elements: Variables and
# tags", "Special characters"): ${*}, ${?} and ${$} stand for a literal *, ? and $, never a
# wildcard nor a variable. Read as private-use characters no ARN holds (no IAM name or path
# holds * or ?: a role/${*} pattern names no role), which _glob matches as the character.
_LITERAL_STAR, _LITERAL_QUESTION, _LITERAL_DOLLAR = '\ue02a', '\ue03f', '\ue024'
_SPECIAL_CHARACTER = re.compile(r'\$\{([*?$])\}')
_LITERALS = {'*': _LITERAL_STAR, '?': _LITERAL_QUESTION, '$': _LITERAL_DOLLAR}

from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import statements
from kosty.providers.aws.pagination import iter_items


class _Permissions:
    """What a principal may do on broad resources.

    Each grant is ``(action pattern, resource services)``: the lower-cased
    Action pattern (may contain * and ?) and the services whose resources the
    statement covers broadly ('*' for Resource "*" / NotResource). Action "*"
    on ``arn:aws:s3:::bucket/*`` only covers S3 actions, not IAM ones.

    ``not_action_grants`` holds one ``(excluded patterns, services)`` per
    Allow + NotAction statement. ``denies`` / ``not_action_denies`` are the
    unconditional Deny statements on broad resources, subtracted from the
    grants. ``boundary`` is the permissions boundary (another _Permissions):
    an action must be allowed by both.
    """

    def __init__(self):
        # iam:PassRole limited by iam:PassedToService: the service principals it
        # may pass roles to (None: some PassRole grant is not limited).
        self.passed_to = set()
        self.passrole_unlimited = False
        # Account of the principal: a Deny on another account's resources
        # (arn:aws:iam::<prod>:role/*) leaves this account's resources allowed.
        self.account = None
        # IAM path of the principal when it is a user ('/', '/dev/'): the
        # resource user<path>${aws:username} is its own user. None for roles
        # (aws:username does not exist for them).
        self.user_path = None
        # Partition of the principal ('aws', 'aws-cn', 'aws-us-gov'): None on the
        # fallback path, where 'aws' is assumed.
        self.partition = None
        # The user's own ARN (users only): naming it literally is the same as
        # user<path>${aws:username}.
        self.user_arn = None
        # The role's own ARN (roles only): its permission policies apply to its
        # sessions, so iam:PutRolePolicy / AttachRolePolicy on it escalate.
        self.role_arn = None
        # Customer-managed policies attached to the principal (its groups' too):
        # {arn: has a non-default version}. A new default version of one of them
        # applies to the principal (_resolve_own_policies).
        self.own_policies = {}
        # The customer-managed permissions boundary policy: {arn: has a non-default version}
        self.own_boundary = {}
        # The boundary policy's ARN (customer- or AWS-managed), None without one
        self.boundary_arn = None
        # Statements naming IAM policies, resolved once the attachments are known
        self.policy_statements = []
        # Allow statements, read again once the attachments are known: those
        # covering an own policy (policy/*, *) reach it too (lot 168)
        self.allow_statements = []
        # Policies named by an iam:PermissionsBoundary condition guarding
        # Put*PermissionsBoundary (they may be set, no other), and their
        # documents as boundaries ({arn: _Permissions or None}: unreadable)
        self.boundary_guards = set()
        self.boundary_candidates = {}
        # ... and how it may change those of its account (lot 171): {arn: (absent,
        # has another version, an administrator document as a boundary, its other
        # versions as boundaries)}; see check_privilege_escalation._named_boundaries
        self.boundary_rewrites = {}
        # Own policies (attached or boundary) that also apply to another
        # principal, or whose holders are unknown: writing one is no write
        # onto oneself only (lot 168 review)
        self.shared_policies = set()
        # {own policy arn: Action patterns / NotAction sets} denied on that policy
        self.policy_self_denies = {}
        self.policy_self_not_action_denies = {}
        # Deny ... NotResource statements and the deny entries they added
        # (list, start, end): an own policy among the exceptions is marked
        # once the attachments are known (_resolve_own_policies)
        self.not_resource_denies = []
        self.named = set()   # Action patterns of every Allow, whatever its Resource
        self.grants = []
        self.not_action_grants = []
        # Allow statements on every IAM resource (arn:aws:iam::*:*): their Action
        # patterns, and the excluded sets of their NotAction form (_full_grant)
        self.iam_all_actions = set()
        self.iam_all_not_actions = []
        # ... and on every resource of some IAM types (role/*, user/*): {type: patterns}
        self.iam_type_actions = {}
        self.denies = []
        # Action patterns denied on one's own user only (Deny ... Resource
        # user/${aws:username}): they remove the own-user grants, not others.
        self.self_denies = []
        # Deny NotAction <patterns> on one's own user: every other action is
        # denied there (one excluded set per statement).
        self.self_not_action_denies = []
        # (action patterns, account): a Deny on every role of another account
        # removes the AssumeRole grants into that account ('sts@<account>')
        self.account_denies = []
        self.not_action_denies = []
        self.boundary = None

    def __bool__(self):
        return bool(self.grants or self.not_action_grants)

    @property
    def patterns(self):
        """Allowed Action patterns (any resource service)."""
        return {pattern for pattern, _ in self.grants}

    @property
    def not_action_sets(self):
        return [excluded for excluded, _ in self.not_action_grants]

    @staticmethod
    def _matches(action, entries, not_action_entries):
        return (any(_glob(action, p) and _applies(action, services) for p, services in entries)
                or any(not any(_glob(action, p) for p in excluded) and _applies(action, services)
                       for excluded, services in not_action_entries))

    def names(self, action: str) -> bool:
        """True when an Allow statement names *action*, on any resource (even one).

        For "may this principal use the service at all" questions (bedrock-004),
        not for escalation. A Deny on every resource and the boundary still apply.
        """
        action = action.lower()
        if self.boundary is not None and (not self.boundary._permits(action) or self.boundary._matches(
                action, self.boundary.denies, self.boundary.not_action_denies)):
            return False
        if self._matches(action, self.denies, self.not_action_denies):
            return False
        return any(_glob(action, p) for p in self.named)

    def _permits(self, action: str) -> bool:
        """An Allow (Action or NotAction form) covers *action*, on any resource.

        A boundary shaped like PowerUserAccess (Allow NotAction iam:*) names no
        action but permits everything outside IAM.
        """
        return (any(_glob(action, p) for p in self.named)
                or any(not any(_glob(action, p) for p in excluded)
                       for excluded, _services in self.not_action_grants))

    def passes_role_to(self, principal: str) -> bool:
        """True when PassRole may pass a role to *principal* (ec2.amazonaws.com ...),
        within the permissions boundary's iam:PassedToService limit too."""
        if self.boundary is not None and not self.boundary.passes_role_to(principal):
            return False
        if self.passrole_unlimited or not self.passed_to:
            return True
        # China partition: ec2.amazonaws.com.cn is the same service
        return any(_glob(name, pattern) for pattern in self.passed_to for name in (principal, principal + '.cn'))

    def allows(self, action: str) -> bool:
        """*action* is allowed on some resource, within the permissions boundary.

        Effective permissions are the intersection of the identity policies and
        the boundary (IAM User Guide, "Permissions boundaries for IAM entities"),
        resource by resource: both allow it on other principals' resources (the
        broad scopes), or both on the same own resource (the principal's own ARN,
        a policy attached to it, its boundary policy). A grant on oneself only
        does not meet a boundary allowing the action on role/team-* only (lot 168).
        """
        action = action.lower()
        mine = self._entries(action)
        if mine is None:
            return False
        if self.boundary is None:
            return self._matches(action, *mine)
        theirs = self.boundary._entries(action)
        if theirs is None:
            return False
        # A Deny of either side denies the request ("an explicit deny in any of
        # these policies overrides the allow", IAM User Guide, "Policy evaluation
        # logic"): the boundary's Deny on another account's roles removes the
        # identity's AssumeRole into them, and the reverse (lot 171)
        if self.boundary.account_denies:
            mine = _without_denied_accounts(mine, self.boundary._denied_accounts(action))
        if self.account_denies:
            theirs = _without_denied_accounts(theirs, self._denied_accounts(action))
        if (self._matches(action, *_beyond_self(mine)) and self._matches(action, *_beyond_self(theirs))
                and _resources_meet(self, self.boundary, action)):
            return True
        return bool(_own_scopes(action, *mine) & _own_scopes(action, *theirs))

    def _entries(self, action: str):
        """The grant entries (Action and NotAction forms) left for *action* by
        this policy set's Deny statements; None when denied everywhere."""
        exempt = self._denied_except(action)
        if exempt is not None and not exempt:
            return None
        grants, not_action_grants = self.grants, self.not_action_grants
        if exempt:
            # Denied everywhere but on oneself (Deny ... NotResource <own role /
            # own policy>): only the grants on those resources remain
            grants, not_action_grants = _only_markers(grants, exempt), _only_markers(not_action_grants, exempt)
        if self.account_denies:
            grants, not_action_grants = _without_denied_accounts((grants, not_action_grants),
                                                                 self._denied_accounts(action))
        denied_policies = self._policies_denied(action)
        if denied_policies:
            # Denied on some of one's own policies: the grants on those policies
            # no longer count (the boundary's own Deny removes its grants there,
            # which the intersection then lacks)
            grants = _without_policies(grants, denied_policies)
            not_action_grants = _without_policies(not_action_grants, denied_policies)
        if self._self_denied(action):
            # Denied on one's own user or role: the own part of every grant no
            # longer counts; the rest does.
            grants, not_action_grants = _without_own_user(grants), _without_own_user(not_action_grants)
        return grants, not_action_grants

    def _denied_accounts(self, action: str) -> set:
        """Other accounts (ids or patterns) every role of which a Deny covers for *action*."""
        return {acct for patterns, acct, negated in self.account_denies
                if any(_glob(action, p) for p in patterns) != negated}

    def _self_denied(self, action: str) -> bool:
        """A Deny on one's own user or role (Action or NotAction form) covers *action*."""
        return (any(_glob(action, p) for p in self.self_denies)
                or any(not any(_glob(action, p) for p in excluded)
                       for excluded in self.self_not_action_denies))

    def _denied_except(self, action: str):
        """None when no Deny covers *action*; else the self scopes every covering
        Deny leaves out (empty: denied everywhere). A Deny ... NotResource naming
        one's own role or an own policy carries them as '+<marker>' entries."""
        exempt = None
        for covers, services in ([(_glob(action, p), s) for p, s in self.denies]
                                 + [(not any(_glob(action, p) for p in excluded), s)
                                    for excluded, s in self.not_action_denies]):
            if covers and _applies(action, services):
                left = {m[1:] for m in services if m.startswith('+')}
                exempt = left if exempt is None else exempt & left
        return exempt

    def _policies_denied(self, action: str) -> set:
        """The own policies a Deny (Action or NotAction form) covers *action* on."""
        return ({arn for arn, patterns in self.policy_self_denies.items() if any(_glob(action, p) for p in patterns)}
                | {arn for arn, sets in self.policy_self_not_action_denies.items()
                   if any(not any(_glob(action, p) for p in excluded) for excluded in sets)})


def _without_denied_accounts(entries, accounts):
    """(grants, not_action_grants) without their AssumeRole scope into *accounts*."""
    if not accounts:
        return entries
    grants, not_action_grants = entries
    return _without_accounts(grants, accounts), _without_accounts(not_action_grants, accounts)


def _resources_meet(identity, boundary, action) -> bool:
    """The identity policies and the boundary may allow *action* on the same
    resource: some Resource pattern of an identity Allow covering it and one of
    a boundary Allow covering it can match the same ARN. The broad scopes are
    read per resource type (user/dev/* and user/team/* are both 'iam/user'):
    without this, grants with no resource in common met (lot 171). Any doubt
    (NotResource, no Resource, a policy variable read as '*') keeps them."""
    mine, theirs = _resource_patterns(identity, action), _resource_patterns(boundary, action)
    if mine is None or theirs is None:
        return True
    return _sets_meet(mine, theirs)


@functools.lru_cache(maxsize=4096)
def _sets_meet(mine, theirs) -> bool:
    """Some pattern of the frozenset *mine* and one of *theirs* can match one
    same string. Cached: allows() asks it for every action of every pattern,
    on the same statements (a principal with hundreds of Resource patterns on
    both sides took 40 s uncached)."""
    return any(_patterns_meet(a, b) for a in mine for b in theirs)


def _resource_patterns(perms, action):
    """The Resource patterns of the Allow statements covering *action* (ARN
    fields before the resource lower-cased, policy variables resolved or '*'),
    a frozenset; None when one of them has no Resource list (NotResource: every
    resource but some). Cached per statement list (shared by the copies of
    *perms*; the cache holds the list, so its id cannot be reused) and action."""
    statements = getattr(perms, 'allow_statements', None) or []
    name = str(perms.user_arn).rsplit('/', 1)[-1] if getattr(perms, 'user_arn', None) else None
    cache = _RESOURCE_PATTERNS.get(id(statements))
    if cache is None or cache[0] is not statements or cache[1] != len(statements) or cache[2] != name:
        if len(_RESOURCE_PATTERNS) > 4096:
            _RESOURCE_PATTERNS.clear()
        cache = _RESOURCE_PATTERNS[id(statements)] = (statements, len(statements), name, {})
    if action not in cache[3]:
        cache[3][action] = _read_resource_patterns(statements, action, name)
    return cache[3][action]


# id(statement list) -> (the list, its length, user name, {action: patterns}); bounded
_RESOURCE_PATTERNS = {}


def _read_resource_patterns(statements, action, name):
    out = set()
    for stmt in statements:
        if 'NotAction' in stmt:
            if any(_glob(action, str(a).lower()) for a in _as_list(stmt['NotAction'])):
                continue
        elif not any(_glob(action, str(a).lower()) for a in _as_list(stmt.get('Action'))):
            continue
        if 'Resource' not in stmt:
            return None
        for resource in _as_list(stmt['Resource']):
            text = str(_complete_arn(resource))
            if name is not None:
                text = _USERNAME_VARIABLE.sub(name, text)   # the user's own name (aws:username)
            text = re.sub(r'\$\{[^}]*\}', '*', text)          # any other value: unknown
            text = text.replace(_LITERAL_DOLLAR, '$')          # ${$}: a plain '$' once substituted
            if text.startswith('arn:'):
                parts = text.split(':', 5)
                text = ':'.join([part.lower() for part in parts[:5]] + parts[5:])
            out.add(text)
    return frozenset(out)


def _literal_ends_clash(a, b) -> bool:
    """The literal heads (before the first wildcard) or tails (after the last)
    of the two patterns differ where both are written: no string matches both."""
    def head(p):
        cut = min((i for i in (p.find('*'), p.find('?')) if i >= 0), default=len(p))
        return p[:cut], cut == len(p)
    (ha, fa), (hb, fb) = head(a), head(b)
    n = min(len(ha), len(hb))
    # (a pattern without wildcard ends where its head does: shorter than the
    # other's head, it clashes; two such of one length are compared above)
    if ha[:n] != hb[:n] or (fa and len(ha) < len(hb)) or (fb and len(hb) < len(ha)):
        return True
    ta, tb = a[max(a.rfind('*'), a.rfind('?')) + 1:], b[max(b.rfind('*'), b.rfind('?')) + 1:]
    n = min(len(ta), len(tb))
    return ta[len(ta) - n:] != tb[len(tb) - n:]


@functools.lru_cache(maxsize=65536)
def _patterns_meet(a, b) -> bool:
    """Some string matches both IAM wildcard patterns (* any run, ? one
    character, everything else literal): their product automaton reaches the
    end of both (after a cheap test of their literal ends)."""
    a, b = str(a), str(b)
    if _literal_ends_clash(a, b):
        return False

    def closure(states):
        out, todo = set(), list(states)
        while todo:
            i, j = todo.pop()
            if (i, j) in out:
                continue
            out.add((i, j))
            if i < len(a) and a[i] == '*':
                todo.append((i + 1, j))
            if j < len(b) and b[j] == '*':
                todo.append((i, j + 1))
        return out

    def steps(pattern, i, ch):
        # positions after reading one character *ch* (None: one no literal names)
        if i >= len(pattern):
            return []
        if pattern[i] == '*':
            return [i]
        return [i + 1] if pattern[i] == '?' or pattern[i] == ch else []

    seen, frontier = set(), closure({(0, 0)})
    while frontier:
        if (len(a), len(b)) in frontier:
            return True
        seen |= frontier
        nxt = set()
        for i, j in frontier:
            # a character both may read: a literal of either side, else any other
            chars = {c for c in (a[i:i + 1], b[j:j + 1]) if c and c not in '*?'} or {None}
            for ch in chars:
                nxt.update((x, y) for x in steps(a, i, ch) for y in steps(b, j, ch))
        frontier = closure(nxt) - seen
    return False


def _without_own_user(entries):
    """Grant entries with their own-user / own-role scope removed (entries left with nothing dropped)."""
    return _without_markers(entries, lambda s: s in ('iam/user-self', 'iam/role-self'))


def _without_policies(entries, arns):
    """Grant entries without their scope on the own policies *arns*."""
    return _without_markers(entries, lambda s: s.split(':', 1)[0] in _POLICY_MARKERS and s.split(':', 1)[1] in arns)


def without_self_scope(perms):
    """A copy of *perms* without the grants on the principal's own role,
    attached policies and boundary policy, in its policies and its boundary
    (iam-018 says when a path exists only through them)."""
    return _stripped(perms, lambda s: s == 'iam/role-self' or s.split(':', 1)[0] in _POLICY_MARKERS)


def without_boundary_policy(perms, keep_shared=False):
    """A copy of *perms* without the grants on its own boundary policy (*keep_shared*:
    but those on a boundary policy another principal holds too, which a write
    still reaches once the boundary is lifted or replaced: lot 171)."""
    shared = shared_scope(perms) if keep_shared else set()
    return _stripped(perms, lambda s: s.split(':', 1)[0] in _BOUNDARY_MARKERS and s not in shared)


def _stripped(perms, drop):
    other = copy.copy(perms)
    for name in ('grants', 'not_action_grants'):
        setattr(other, name, _without_markers(getattr(perms, name), drop))
    if getattr(perms, 'boundary', None) is not None:
        other.boundary = _stripped(perms.boundary, drop)
    return other


def without_own_scope(perms):
    """A copy of *perms* without any grant on the principal itself (its own user
    or role, its attached policies, its boundary policy): the paths it has on
    other principals' resources (lot 168). A policy another principal holds
    too (shared_scope) stays: writing it reaches that principal."""
    shared = shared_scope(perms)
    return _stripped(perms, lambda s: _is_own_scope(s) and s not in shared)


def shared_scope(perms) -> set:
    """The scopes of its own policies that another principal holds too (or
    whose holders are unknown): attached to another user, role or group,
    attached through a group, or another principal's boundary."""
    return {f'iam/{kind}-{suffix}:{arn}' for arn in getattr(perms, 'shared_policies', ()) or ()
            for kind in ('policy', 'boundary') for suffix in ('self', 'versions')}


def only_self_scope(perms, marker):
    """A copy of *perms* whose grants (and its boundary's) are reduced to the
    principal's own user or role (*marker*, or a set of own scopes): what it
    may do on itself."""
    keep = {marker} if isinstance(marker, str) else set(marker)
    other = copy.copy(perms)
    for name in ('grants', 'not_action_grants'):
        setattr(other, name, _only_markers(getattr(perms, name), keep))
    if getattr(perms, 'boundary', None) is not None:
        other.boundary = only_self_scope(perms.boundary, keep)
    return other


def boundary_policy_scope(perms) -> set:
    """The scopes of the principal's own customer-managed boundary policy."""
    return {f'iam/{kind}:{arn}' for arn in getattr(perms, 'own_boundary', {}) or {}
            for kind in ('boundary-self', 'boundary-versions')}


def with_admin_identity(perms, keep_denies=True):
    """A copy of *perms* whose identity policies allow everything, on itself
    too (its own ARN, its boundary policy), its permissions boundary
    unchanged: what writing an administrator policy onto itself leaves, the
    boundary still capping it (lot 168). *keep_denies* False also drops the
    identity Deny statements: a rewritten inline or managed policy may be the
    one holding them (kosty does not track which)."""
    other = copy.copy(perms)
    markers = {'*'} | _self_markers(perms) | boundary_policy_scope(perms)
    for arn, versions in (getattr(perms, 'own_policies', {}) or {}).items():
        markers |= {f'iam/policy-self:{arn}'} | ({f'iam/policy-versions:{arn}'} if versions else set())
    other.grants = [('*', frozenset(markers))]
    other.not_action_grants = []
    other.named = {'*'}
    other.passrole_unlimited = True
    # the statement it writes, for what reads the statements again (a policy
    # named later, the resources the boundary meets: lot 171)
    other.allow_statements = list(getattr(perms, 'allow_statements', ())) + [dict(_ADMIN_STATEMENT)]
    if not keep_denies:
        other.denies, other.not_action_denies, other.account_denies = [], [], []
        other.self_denies, other.self_not_action_denies = [], []
        other.policy_self_denies, other.policy_self_not_action_denies = {}, {}
        other.policy_statements, other.not_resource_denies = [], []
    return other


_ADMIN_STATEMENT = {'Effect': 'Allow', 'Action': '*', 'Resource': '*'}


def may_write_policy(perms, action, arn, versions=False) -> bool:
    """*action* (iam:CreatePolicyVersion, iam:SetDefaultPolicyVersion,
    iam:CreatePolicy) allowed on the customer-managed policy *arn* by the
    identity policies and the boundary, on that ARN: read as if the policy were
    one of its own (statements naming it or a pattern covering it, Deny
    statements on it). *versions*: it has another version (lot 171)."""
    probe = _as_own_policy(perms, arn, versions)
    return only_self_scope(probe, {f'iam/policy-self:{arn}', f'iam/policy-versions:{arn}'}).allows(action)


def _as_own_policy(perms, arn, versions):
    """A copy of *perms* (and its boundary) with the policy *arn* marked as an
    own policy (_mark_policies); *perms* is left unchanged."""
    other = copy.copy(perms)
    memo = {}   # the Deny ... NotResource entries point into the deny lists copied first
    for name in ('grants', 'not_action_grants', 'denies', 'not_action_denies', 'not_resource_denies',
                 'policy_self_denies', 'policy_self_not_action_denies'):
        setattr(other, name, copy.deepcopy(getattr(perms, name), memo))
    _mark_policies(other, [(arn, versions, 'policy')])
    if getattr(perms, 'boundary', None) is not None:
        other.boundary = _as_own_policy(perms.boundary, arn, versions)
    return other


def requesting_boundary(perms, arn):
    """A copy of *perms* (and its boundary) for a request setting *arn* as a
    permissions boundary: the Allow statements guarded by an
    iam:PermissionsBoundary condition naming it apply as unconditional ones,
    those naming other policies not at all."""
    def entries(items):
        out = []
        for pattern, services in items:
            guards = _guards(services)
            if guards:
                if not all(arn in g[len(_GUARD):].split('\n') for g in guards):
                    continue
                services = frozenset(services - guards)
            out.append((pattern, services))
        return out
    other = copy.copy(perms)
    other.grants, other.not_action_grants = entries(perms.grants), entries(perms.not_action_grants)
    if getattr(perms, 'boundary', None) is not None:
        other.boundary = requesting_boundary(perms.boundary, arn)
    return other


def _is_own_scope(scope) -> bool:
    """A scope on the principal itself: its own user or role, a policy attached
    to it, its boundary policy."""
    return scope in ('iam/role-self', 'iam/user-self') or str(scope).split(':', 1)[0] in _POLICY_MARKERS


def _beyond_self(entries):
    """(grants, not_action_grants) without their scopes on the principal itself."""
    grants, not_action_grants = entries
    return _without_markers(grants, _is_own_scope), _without_markers(not_action_grants, _is_own_scope)


def _own_scopes(action, grants, not_action_grants) -> set:
    """The own scopes (_is_own_scope) on which these entries allow *action*."""
    out = set()
    for matched, services in ([(_glob(action, p), s) for p, s in grants]
                              + [(not any(_glob(action, x) for x in excluded), s) for excluded, s in not_action_grants]):
        if matched and not (action in _BOUNDARY_PUTS and _guards(services)):
            out.update(s for s in services if _is_own_scope(s) and _applies(action, {s}))
    return out


# An Allow guarded by a positive iam:PermissionsBoundary condition carries
# '@pb:<arn>\n<arn>...' among its scopes: for Put*PermissionsBoundary it only
# sets those policies as a boundary (requesting_boundary), never any other.
_GUARD = '@pb:'
_BOUNDARY_PUTS = frozenset({'iam:putuserpermissionsboundary', 'iam:putrolepermissionsboundary'})


def _guards(services) -> frozenset:
    return frozenset(s for s in services if str(s).startswith(_GUARD))


def _unguarded(services) -> frozenset:
    return frozenset(s for s in services if not str(s).startswith(_GUARD))


def _self_markers(perms) -> set:
    """The scope of the principal's own ARN: {'iam/role-self'} for a role,
    {'iam/user-self'} for a user, empty when its ARN is unknown."""
    if getattr(perms, 'role_arn', None):
        return {'iam/role-self'}
    return {'iam/user-self'} if getattr(perms, 'user_arn', None) else set()


def _covers_arn(pattern, arn, perms) -> bool:
    """An Allow resource pattern (or a Deny's NotResource exception) that may match
    *arn*: ${aws:username} read as the user's name, another variable as any value
    (_resolved: the reading that keeps a grant, lot 175)."""
    text = _resolved(pattern, perms, '*')
    return text is not None and _glob(arn, text)


_VARIABLE = re.compile(r'\$\{[^}]*\}')
_USERID_VARIABLE = re.compile(r'\$\{aws:userid\}', re.IGNORECASE)
_UNIQUE_ID = '\ue000:'   # matches no IAM name (none holds ':')


def _resolved(pattern, perms, unknown):
    """*pattern* (a Resource / NotResource value) with its policy variables replaced, or
    None when it matches no resource. ${aws:username} is the user's name: the key is in
    every request of an IAM user and in no request of a role ("Request information that
    you can use for policy variables", IAM User Guide), and a Resource / NotResource
    holding a variable with no value "will not match any resource" ("Policy variables with
    no value", same page). Any other variable (a principal tag ...) is *unknown*: '*'
    where a match keeps a path (an Allow, a Deny's exception), None where it would remove
    one (a Deny): never a reading that loses a path (lot 175; they were all skipped, an
    Allow on policy/${aws:username}-boundary covered no policy). ${aws:userid} is read as
    matching no resource: AIDA... for a user, role-id:session-name for a role (same page);
    no IAM name or path holds ':', and a user or policy named after the caller's own
    unique ID (a valid name) is not modelled."""
    text = str(pattern)
    if '${' not in text:
        return text
    text = _USERID_VARIABLE.sub(lambda _m: _UNIQUE_ID, text)
    if _USERNAME_VARIABLE.search(text):
        if getattr(perms, 'user_arn', None):
            name = str(perms.user_arn).rsplit('/', 1)[-1]
            text = _USERNAME_VARIABLE.sub(lambda _m: name, text)
        elif getattr(perms, 'role_arn', None):
            return None
    if '${' in text:
        return None if unknown is None else _VARIABLE.sub(unknown, text)
    return text


def _only_markers(entries, keep):
    """Grant entries reduced to their scopes among *keep* (the others dropped;
    an iam:PermissionsBoundary guard kept with them)."""
    out = []
    for pattern, services in entries:
        kept = frozenset(services) & keep
        if kept:
            out.append((pattern, kept | _guards(services)))
    return out


def _without_markers(entries, drop):
    out = []
    for pattern, services in entries:
        kept = frozenset(s for s in services if not drop(s))
        if kept != services:
            if not kept:
                continue
            services = kept
        out.append((pattern, services))
    return out


def _account_pattern_covers(denied, granted) -> bool:
    """True when every account the *granted* pattern names matches *denied*:
    each wildcard of *granted* is expanded independently to none / one / twelve
    filler characters the Deny does not write ('?' to one; policy_utils.
    wildcards_covered), so only a wildcard of the Deny absorbs it: a Deny on 99?
    does not cover a grant on 99*, nor 90* one on 9?*, nor *99?* one on 9*9*."""
    granted = str(granted)
    if not any(c in granted for c in '*?'):
        return _glob(granted, denied)
    # each wildcard expanded independently (9*9* against a Deny on *99?*)
    from kosty.providers.aws.policy_utils import wildcards_covered
    return _glob(granted, denied) and wildcards_covered(granted, lambda name: _glob(name, denied), str(denied))


def _without_accounts(entries, accounts):
    """Grant entries without their AssumeRole scope into *accounts* (ids or
    patterns: a Deny on 99* covers the grants on 99* or 999*; emptied entries dropped)."""
    out = []
    for pattern, services in entries:
        markers = {s for s in services if s.startswith('sts@')
                   and any(_account_pattern_covers(denied, s[4:]) for denied in accounts)}
        if markers:
            services = frozenset(services - markers)
            if not services:
                continue
        out.append((pattern, services))
    return out


# Actions on one's own user (user/${aws:username}) that escalate: write or
# attach an admin policy to oneself, drop one's own boundary.
_SELF_ESCALATION = frozenset({'iam:putuserpolicy', 'iam:attachuserpolicy', 'iam:deleteuserpermissionsboundary',
                              'iam:putuserpermissionsboundary'})
# The same on one's own role (its literal ARN, 'iam/role-self'): a role's
# permission policies apply to its sessions, so writing or attaching an admin
# policy to itself makes it administrator.
_ROLE_SELF_ESCALATION = frozenset({'iam:putrolepolicy', 'iam:attachrolepolicy', 'iam:deleterolepermissionsboundary',
                                   'iam:putrolepermissionsboundary'})
# On a customer-managed policy attached to oneself ('iam/policy-self:<arn>'):
# CreatePolicyVersion writes a new default version of it ("SetAsDefault"), an
# administrator one; SetDefaultPolicyVersion activates another version of it,
# counted only when it has one ('iam/policy-versions:<arn>').
# The principal's own permissions boundary policy ('iam/boundary-self:<arn>',
# 'iam/boundary-versions:<arn>'): rewriting it lifts the boundary, a path only
# when the identity policies grant more (check_privilege_escalation).
_BOUNDARY_MARKERS = ('iam/boundary-self', 'iam/boundary-versions')
_POLICY_MARKERS = ('iam/policy-self', 'iam/policy-versions') + _BOUNDARY_MARKERS


def _applies(action: str, services) -> bool:
    """True when a statement covering *services* applies to *action* broadly.

    Entries are a service ('iam', 's3', '*') or a typed IAM entry ('iam/role':
    every role, from arn:aws:iam::*:role/*), which covers the actions acting
    on that resource type.
    """
    if action in _BOUNDARY_PUTS and _guards(services):
        return False   # it sets only the boundaries its condition names (requesting_boundary)
    if '*' in services:
        return True
    if 'arn*' in services and action not in _NO_RESOURCE_LEVEL:
        return True   # arn:aws:*:*:*:* covers every action naming a resource
    if 'arn*!' in services and action not in _NO_RESOURCE_LEVEL and not action.startswith('sts:'):
        return True   # arn:aws:*:*:<own>:*: every ARN of this account, not other accounts' roles
    prefix = action.split(':', 1)[0]
    minus = {s[1:] for s in services if s.startswith('-')}
    if 'iam/user-self' in minus:
        # Deny ... NotResource <own user>: everything except self-escalation
        # (and AssumeRole when the exceptions name roles too).
        return action not in _SELF_ESCALATION and not ('assume-role' in minus and action.startswith('sts:'))
    if minus == {'assume-role'}:
        # Deny ... NotResource <roles>: everything except AssumeRole into them.
        return not action.startswith('sts:')
    if minus:
        # Allow ... NotResource <every resource of these services>. 'iam!': the
        # own account's IAM only: AssumeRole into other accounts' roles remains.
        if '*' in minus:
            return False
        if 'arn*' in minus:
            return action in _NO_RESOURCE_LEVEL   # NotResource arn:aws:*:*:*:*: only actions without resources
        if 'arn*!' in minus:   # NotResource arn:aws:*:*:<own>:*: other accounts' roles remain
            return action in _NO_RESOURCE_LEVEL or (prefix == 'sts' and not minus & {'iam', 'iam/role', 'assume-role'})
        kind = iam_resource_type(action)
        if prefix == 'sts':
            return 'iam' not in minus and 'iam/role' not in minus and 'assume-role' not in minus
        if prefix == 'iam' and kind is not None and f'iam/{kind}' in minus:
            return False   # Allow ... NotResource arn:aws:iam::*:user/*: no user
        return prefix not in minus and not (prefix == 'iam' and 'iam!' in minus)
    if prefix in services:
        return True
    if prefix == 'iam' and ('iam!' in services or (iam_resource_type(action) is not None
                                                     and f'iam!/{iam_resource_type(action)}' in services)):
        return True   # a Deny on the own account's IAM (not on other accounts' roles)
    if prefix == 'sts' and any(str(s).startswith('sts@') for s in services):
        return True   # AssumeRole into the roles of another account
    # sts:AssumeRole acts on IAM role ARNs (arn:aws:iam::*:role/*).
    if prefix == 'sts' and ('iam' in services or 'iam/role' in services):
        return True
    kind = iam_resource_type(action)
    if kind is not None and prefix in ('iam', 'sts') and f'iam/{kind}' in services:
        return True
    if action in _SELF_ESCALATION and 'iam/user-self' in services:
        return True
    if action in _ROLE_SELF_ESCALATION and 'iam/role-self' in services:
        return True
    if action == 'iam:createpolicyversion' and any(s.startswith(('iam/policy-self:', 'iam/boundary-self:'))
                                                   for s in services):
        return True
    if action == 'iam:setdefaultpolicyversion' and any(s.startswith(('iam/policy-versions:', 'iam/boundary-versions:'))
                                                       for s in services):
        return True
    if action == 'iam:createpolicy' and any(s.startswith('iam/policy-self:') for s in services):
        return True   # creating a policy of that ARN (may_write_policy: one that does not exist)
    # Every resource of one type of another service (a Deny on function:*):
    # covers the actions that need that resource type.
    needed = _ACTION_RESOURCE_TYPES.get(action, ())
    return any(f'{prefix}/{t}' in services for t in needed)


# Escalation actions without resource-level permissions (Service Authorization
# Reference: no resource type): only Resource "*" matches them, never an ARN
# pattern such as arn:aws:*:*:*:* ('arn*').
_NO_RESOURCE_LEVEL = frozenset({'datapipeline:createpipeline', 'ecs:registertaskdefinition'})


# Resource types an action needs (any one denied blocks it); only the actions
# of the escalation patterns. A Deny on another type (ec2:* on vpc/*) does not
# remove them.
_ACTION_RESOURCE_TYPES = {
    'lambda:createfunction': ('function',), 'lambda:invokefunction': ('function',),
    'lambda:updatefunctioncode': ('function',),
    # Required resource types only: a key pair or a launch template is checked
    # only when the call names one.
    'ec2:runinstances': ('instance', 'subnet', 'security-group', 'network-interface', 'volume', 'image'),
    'cloudformation:createstack': ('stack',),
    'glue:createdevendpoint': ('devEndpoint',),   # ARN types are case-sensitive
    'ecs:runtask': ('task-definition',),
}


def iam_resource_type(action: str):
    """The IAM resource type an action acts on ('role', 'user', 'group', 'policy',
    'instance-profile'), or None when unknown or not IAM."""
    action = action.lower()
    if action == 'sts:assumerole' or action.startswith('sts:assumerolewith'):
        return 'role'
    if not action.startswith('iam:'):
        return None
    name = action.split(':', 1)[1]
    for marker, kind in (('instanceprofile', 'instance-profile'), ('group', 'group'), ('role', 'role'),
                         ('user', 'user'), ('loginprofile', 'user'), ('accesskey', 'user'),
                         ('mfadevice', 'user'), ('sshpublickey', 'user'), ('password', 'user'),
                         ('policy', 'policy')):
        if marker in name:
            return kind
    return None


def _get_actions(iam, ptype, name, arn=None):
    """Collect what a principal may do on broad resources.

    Reads inline policies, customer-managed attached policies and, for users,
    the inline and attached policies of every group they belong to (users
    inherit them). AWS-managed policies are read too (IAMFullAccess is the
    textbook escalation path), once per scan through _authz's cache.
    """
    perms = _Permissions()
    # The principal's ARN (list_users / list_roles) gives its partition, account
    # and user path; without it: 'aws', unknown account, '/'.
    parts = str(arn or '').split(':', 5)
    if len(parts) == 6 and parts[0] == 'arn':
        perms.partition = parts[1] or None
        perms.account = parts[4] or None
    if ptype == 'User':
        resource = parts[5] if len(parts) == 6 else ''
        perms.user_path = (resource[len('user'):resource.rfind('/') + 1]
                           if resource.startswith('user/') else '') or '/'
        perms.user_arn = str(arn) if resource.startswith('user/') else None
    elif len(parts) == 6 and parts[5].startswith('role/'):
        perms.role_arn = str(arn)
    own = {}   # customer-managed policies attached to the principal (versions unknown here)

    def guarded(read):
        # One failed read (AccessDenied on an inline policy, a policy deleted
        # meanwhile) must not lose the others (AdministratorAccess attached).
        try:
            read()
        except Exception as _exc:
            handle_check_error(_exc)

    def read_inline(names, get_policy):
        for pn in names:
            guarded(lambda pn=pn: _extract(get_policy(pn)['PolicyDocument'], perms))

    def read_attached(policies):
        for p in policies:
            if not _is_aws_managed(p['PolicyArn']):
                own[p['PolicyArn']] = False
            guarded(lambda arn=p['PolicyArn']: _extract_attached(iam, arn, perms))

    if ptype == 'User':
        guarded(lambda: read_inline(iter_items(iam, 'list_user_policies', 'PolicyNames', UserName=name),
                                    lambda pn: iam.get_user_policy(UserName=name, PolicyName=pn)))
        guarded(lambda: read_attached(iter_items(iam, 'list_attached_user_policies', 'AttachedPolicies',
                                                 UserName=name)))

        def groups():
            for group in iter_items(iam, 'list_groups_for_user', 'Groups', UserName=name):
                g = group['GroupName']
                guarded(lambda g=g: read_inline(
                    iter_items(iam, 'list_group_policies', 'PolicyNames', GroupName=g),
                    lambda pn: iam.get_group_policy(GroupName=g, PolicyName=pn)))
                guarded(lambda g=g: read_attached(
                    iter_items(iam, 'list_attached_group_policies', 'AttachedPolicies', GroupName=g)))
        guarded(groups)
    else:
        guarded(lambda: read_inline(iter_items(iam, 'list_role_policies', 'PolicyNames', RoleName=name),
                                    lambda pn: iam.get_role_policy(RoleName=name, PolicyName=pn)))
        guarded(lambda: read_attached(iter_items(iam, 'list_attached_role_policies', 'AttachedPolicies',
                                                 RoleName=name)))
    _resolve_own_policies(perms, own)
    return perms


def boundary_arn_of(iam, ptype, name):
    """The permissions boundary ARN of the user or role *name* (GetUser /
    GetRole), None without one or when unreadable (the error recorded: its
    grants are then judged without a boundary, as an unreadable boundary
    policy is). ListUsers and ListRoles "do not return the following
    attributes ...: PermissionsBoundary" (IAM API Reference, ListUsers,
    ListRoles): the fallback path asks for it (lot 179)."""
    try:
        entity = (iam.get_user(UserName=name)['User'] if ptype == 'User'
                  else iam.get_role(RoleName=name)['Role'])
    except Exception as _exc:
        handle_check_error(_exc)
        return None
    return (entity.get('PermissionsBoundary') or {}).get('PermissionsBoundaryArn') or None


def apply_boundary(iam, perms, arn) -> None:
    """Bound the fallback path's *perms* (_get_actions) by the permissions
    boundary *arn* as permissions_from_snapshot bounds the snapshot's (lot 179):
    the boundary document read for the principal (unreadable: ignored, the
    error recorded), its own policies marked in it, a customer-managed boundary
    policy marked as its own, the boundaries an iam:PermissionsBoundary
    condition lets it set read as candidates. This path reads no policy
    versions (its attached policies neither) nor who else holds its policies:
    they all count as shared (_shared_policies without holders), and the
    rewrite of a named boundary before setting it (lot 171) is not modelled."""
    if not arn:
        return
    own_boundary = {} if _is_aws_managed(arn) else {arn: False}
    context = (perms.account, perms.user_path, perms.partition, perms.user_arn, perms.role_arn, perms.own_policies,
               own_boundary)
    perms.boundary_arn = arn
    perms.boundary = _boundary(None, arn, iam, *context)
    perms.own_boundary = dict(own_boundary)
    _mark_policies(perms, [(policy, versions, 'boundary') for policy, versions in own_boundary.items()])
    perms.shared_policies = set(perms.own_policies) | set(own_boundary)
    if perms.boundary is not None:
        names = perms.boundary_guards | perms.boundary.boundary_guards
        perms.boundary_candidates = {name: _boundary(None, name, iam, *context) for name in sorted(names)}


def permissions_from_snapshot(snap, ptype: str, detail, iam=None) -> "_Permissions":
    """Same result as _get_actions, read from an AuthzSnapshot.

    *detail* is a UserDetailList / RoleDetailList entry of
    GetAccountAuthorizationDetails. The snapshot holds the customer-managed
    documents; AWS-managed ones are read through *iam* (cached per scan), and
    skipped when no client is given.
    """
    perms = _Permissions()
    arn_parts = str(detail.get('Arn', '')).split(':')
    perms.account = arn_parts[4] if len(arn_parts) > 4 and arn_parts[4] else None
    perms.partition = arn_parts[1] if len(arn_parts) > 1 and arn_parts[1] else None
    if ptype == 'User':
        perms.user_path = detail.get('Path') or '/'
        perms.user_arn = detail.get('Arn') or None
    elif len(arn_parts) > 5 and arn_parts[5].startswith('role/'):
        perms.role_arn = detail.get('Arn')
    inline_key = 'UserPolicyList' if ptype == 'User' else 'RolePolicyList'
    sources = [detail]
    if ptype == 'User':
        sources += snap.user_groups(detail)
    # customer-managed policies attached to the principal or its groups, and
    # whether each has a non-default version (the snapshot lists them all)
    listed = getattr(snap, 'policies', None) or {}
    own = {attached.get('PolicyArn'): len((listed.get(attached.get('PolicyArn')) or {}).get('PolicyVersionList') or []) > 1
           for source in sources for attached in source.get('AttachedManagedPolicies', []) or []
           if attached.get('PolicyArn') and not _is_aws_managed(attached.get('PolicyArn'))}
    for source in sources:
        inline = source.get(inline_key if source is detail else 'GroupPolicyList', []) or []
        for policy in inline:
            _extract(policy.get('PolicyDocument'), perms)
        for attached in source.get('AttachedManagedPolicies', []) or []:
            arn = attached.get('PolicyArn', '')
            if _is_aws_managed(arn):
                if iam is not None:
                    _extract_attached(iam, arn, perms)
                continue
            document = snap.policy_document(arn)
            if document is not None:
                _extract(document, perms)
    boundary_arn = (detail.get('PermissionsBoundary') or {}).get('PermissionsBoundaryArn')
    # a customer-managed boundary policy (and whether it has another version)
    own_boundary = ({boundary_arn: len((listed.get(boundary_arn) or {}).get('PolicyVersionList') or []) > 1}
                    if boundary_arn and not _is_aws_managed(boundary_arn) else {})
    if boundary_arn:
        perms.boundary_arn = boundary_arn
        perms.boundary = _boundary(snap, boundary_arn, iam, perms.account, perms.user_path, perms.partition,
                                   perms.user_arn, perms.role_arn, own, own_boundary)
    _resolve_own_policies(perms, own, own_boundary)
    perms.shared_policies = _shared_policies(snap, detail, own, own_boundary)
    if perms.boundary is not None:
        # the boundaries an iam:PermissionsBoundary condition lets it set on
        # itself, read like its own (None: not in the snapshot, unreadable); a
        # shared former boundary policy stays an own scope (lot 171)
        names = perms.boundary_guards | perms.boundary.boundary_guards
        context = (perms.account, perms.user_path, perms.partition, perms.user_arn, perms.role_arn, own,
                   {arn: versions for arn, versions in own_boundary.items() if arn in perms.shared_policies})
        perms.boundary_candidates = {name: _boundary(snap, name, iam, *context) for name in sorted(names)}
        perms.boundary_rewrites = {name: state for name in sorted(names)
                                   if (state := _rewrite_state(snap, name, perms, context)) is not None}
    return perms


def _rewrite_state(snap, arn, perms, context):
    """How the principal may change the customer-managed policy *arn* of its
    account before setting it as its boundary (lot 171): (absent, has another
    version, an administrator document (a callable reading it), its other
    versions), each document read as a boundary; None for a policy it cannot change (AWS-managed: its
    ARN has account 'aws'; another account or partition).
    GetAccountAuthorizationDetails lists every customer-managed policy
    (LocalManagedPolicy): one it does not list does not exist, and
    iam:CreatePolicy may create it."""
    parts = str(arn).split(':', 5)
    if (len(parts) != 6 or parts[0] != 'arn' or parts[2] != 'iam'
            or parts[1] != (perms.partition or 'aws') or parts[4] != perms.account
            or not parts[5].startswith('policy/')):
        return None
    # read only when the principal may write it (_named_boundaries)
    anything = functools.partial(_bounded_by, {'Version': '2012-10-17', 'Statement': [dict(_ADMIN_STATEMENT)]},
                                 *context)
    policies = getattr(snap, 'policies', None) or {}
    policy = policies.get(arn)
    if not policy:
        # "IAM user, group, role, and policy names must be unique within the account. Names
        # are not distinguished by case" (IAM API Reference, CreatePolicy): a policy of that
        # friendly name under another path makes CreatePolicy fail (lot 175)
        name = parts[5].rsplit('/', 1)[-1].lower()
        if any(str(other).split(':', 5)[-1].rsplit('/', 1)[-1].lower() == name for other in policies
               if str(other).split(':', 5)[4:5] == [perms.account]):
            return None
        return True, False, anything, []
    listed = policy.get('PolicyVersionList') or []
    others = [_bounded_by(version.get('Document'), *context) for version in listed
              if not (version.get('IsDefaultVersion') or version.get('VersionId') == policy.get('DefaultVersionId'))]
    return False, len(listed) > 1, anything, others


def _policy_holders(snap):
    """{policy arn: [(how, holder arn or group name)]} over every user, role and
    group of the snapshot ('attach' or 'boundary'), None when the snapshot does
    not list its principals. GetAccountAuthorizationDetails lists them all:
    computed once per snapshot."""
    holders = getattr(snap, '_kosty_policy_holders', None)
    if holders is not None:
        return holders
    if not all(hasattr(snap, name) for name in ('users', 'roles', 'groups')):
        return None
    holders = {}
    groups = snap.groups.values() if isinstance(snap.groups, dict) else snap.groups
    for kind, items in (('User', snap.users), ('Role', snap.roles), ('Group', groups)):
        for item in items or []:
            who = item.get('Arn') or f"{kind}:{item.get('GroupName') or item.get('RoleName') or item.get('UserName')}"
            for attached in item.get('AttachedManagedPolicies', []) or []:
                holders.setdefault(attached.get('PolicyArn'), []).append(('attach', who))
            bound = (item.get('PermissionsBoundary') or {}).get('PermissionsBoundaryArn')
            if bound:
                holders.setdefault(bound, []).append(('boundary', who))
    try:
        snap._kosty_policy_holders = holders
    except AttributeError:
        pass
    return holders


def _shared_policies(snap, detail, own, own_boundary) -> set:
    """Its own customer-managed policies that apply to another principal too:
    attached to another user, role or group (one attached through a group
    applies to every member), or another principal's boundary; all of them
    when the snapshot does not tell (conservative: a write there is not
    judged as a write onto oneself only)."""
    holders = _policy_holders(snap)
    if holders is None:
        return set(own) | set(own_boundary or {})
    me = detail.get('Arn')
    listed = getattr(snap, 'policies', None) or {}
    shared = set()
    for arn in own:
        count = (listed.get(arn) or {}).get('AttachmentCount')
        if (holders.get(arn, []) != [('attach', me)]   # also elsewhere, or only through a group
                or (isinstance(count, int) and count > 1)):
            shared.add(arn)
    for arn in own_boundary or {}:
        usage = (listed.get(arn) or {}).get('PermissionsBoundaryUsageCount')
        if holders.get(arn, []) != [('boundary', me)] or (isinstance(usage, int) and usage > 1):
            shared.add(arn)
    return shared


def _boundary(snap, arn, iam, account=None, user_path=None, partition=None, user_arn=None, role_arn=None,
              own_policies=None, own_boundary=None):
    """The permissions boundary *arn* as a _Permissions, or None when unreadable.

    An unreadable boundary is ignored (the grants are reported as if there
    were none) rather than assumed to block everything: a customer-managed
    policy missing from the snapshot, an AWS-managed one without a client or
    whose read failed (the error recorded: lot 171, it was read as a boundary
    allowing nothing). Without a snapshot (*snap* None: the fallback path,
    apply_boundary) a customer-managed one is read through *iam* too (lot 179).
    """
    bounded = _context(account, user_path, partition, user_arn, role_arn)
    if _is_aws_managed(arn) or snap is None:
        if iam is None or not _extract_attached(iam, arn, bounded):
            return None
        _resolve_own_policies(bounded, own_policies or {}, own_boundary)
        return bounded
    document = snap.policy_document(arn)
    if document is None:
        return None
    return _bounded_by(document, account, user_path, partition, user_arn, role_arn, own_policies, own_boundary)


def _context(account=None, user_path=None, partition=None, user_arn=None, role_arn=None):
    """An empty _Permissions read for the principal (its account, user path,
    partition, own ARN)."""
    bounded = _Permissions()
    bounded.account = account   # a Deny on this account's ARNs applies (lot 43, identity policies)
    bounded.user_path = user_path   # and user<path>${aws:username} is the user's own (lot 59)
    bounded.partition = partition   # a Deny in another partition matches nothing (lot 65)
    bounded.user_arn = user_arn
    bounded.role_arn = role_arn   # role/<own name> is the role's own (lot 166)
    return bounded


def _bounded_by(document, account=None, user_path=None, partition=None, user_arn=None, role_arn=None,
                own_policies=None, own_boundary=None):
    """The policy *document* read as a permissions boundary of the principal."""
    bounded = _context(account, user_path, partition, user_arn, role_arn)
    _extract(document, bounded)
    _resolve_own_policies(bounded, own_policies or {}, own_boundary)
    return bounded


def is_service_linked_role(role) -> bool:
    """True for a service-linked role (created and owned by an AWS service).

    They live under the /aws-service-role/ path (names AWSServiceRoleFor...).
    A customer role named "aws-deploy" or "aws-elasticbeanstalk-ec2-role" is
    not one, and is audited like any other role.
    """
    if role.get('Path'):
        # the path decides: a customer role named AWSServiceRoleBackdoor at
        # path / is audited like any other role
        return str(role['Path']).startswith('/aws-service-role/')
    return str(role.get('RoleName', '')).startswith('AWSServiceRole')   # no Path in the answer


def _is_aws_managed(arn: str) -> bool:
    """True for AWS-managed policies in any partition (arn:<partition>:iam::aws:policy/...)."""
    parts = str(arn).split(':')
    return len(parts) > 4 and parts[2] == 'iam' and parts[4] == 'aws'


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_broad_resource(resource) -> bool:
    """True when *resource* covers more than one resource (see _resource_services)."""
    return bool(_resource_services([resource]))


def _wild(text: str) -> bool:
    return '*' in text or '?' in text


def _service_field(service: str, iam: str = 'iam'):
    """The marker of an ARN service field naming every resource of it:
    'arn*' for an empty or wildcard-only field (*, ?*) matching every service;
    *iam* for a pattern with letters that matches iam (i*, ?am); None for one
    matching only other services (s3*, lam*: not every service, the IAM
    probes stay open). A literal service is itself."""
    service = str(service).lower()
    if not service or (set(service) <= {'*', '?'} and all(_glob(s, service) for s in ('ab', 'abcdefghijklmnopqrst'))):
        return 'arn*'
    if not _wild(service):
        return iam if service == 'iam' else service
    return iam if _glob('iam', service) else None


# Policy variables naming the caller itself (case-insensitive): user/${aws:username}
# is the user's own ARN, not every user.
_SELF_VARIABLE = re.compile(r'\$\{aws:(username|userid)\}', re.IGNORECASE)
_USERNAME_VARIABLE = re.compile(r'\$\{aws:username\}', re.IGNORECASE)


_IAM_TYPES = ('instance-profile', 'role', 'user', 'group', 'policy', 'oidc-provider', 'saml-provider',
              'mfa', 'sms-mfa', 'server-certificate')


def _iam_kind(name: str):
    """The IAM resource type a wildcard resource name stays within, or None.

    ``role/app-*``, ``role*``, ``role/?*`` -> 'role'; ``oidc-provider/*`` ->
    'oidc-provider' (any literal type before '/'); ``*``, ``r*`` (several
    types) -> None.
    """
    match = re.match(r'([A-Za-z][A-Za-z-]*)/', name)
    if match:
        return match.group(1)   # a literal type, as written (Role/* is no role: ARNs are case-sensitive)
    for kind in _IAM_TYPES:
        if name.startswith(kind) and len(name) > len(kind) and name[len(kind)] in '*?':
            return kind
    return None


def _may_name_roles(name: str) -> bool:
    """A resource name pattern that can match roles (*, */*, r*, role/app-*)."""
    kind = _iam_kind(name)
    return kind == 'role' or (kind is None and (_glob('role/x', name) or _may_start_with(name, 'role/')))


def _covered_iam_kinds(name: str):
    """IAM types EVERY resource of which *name* matches (two unrelated samples
    per type: role/* and r* cover roles, role/a* or role/*/* do not); None
    when it covers every type (*, */*, ?*). Case-sensitive, as ARN matching
    (ROLE/* covers no role)."""
    if (name and set(name) <= {'*', '?'} and '*' in name and name.count('?') <= 5) \
            or name in ('*/*', '?*/*', '*/?*', '?*/?*'):
        # every resource of every type (the shortest, mfa/x, has 5 characters:
        # ????????* leaves role/abc)
        return None
    # role*, role?*, role/*, role/?*: decided by structure (two sample names
    # let role/*-* or role/*e* pass for "every role")
    kinds = [k for k in _IAM_TYPES if name in (f'{k}*', f'{k}?*', f'{k}/*', f'{k}/?*')]
    prefix = name[:-1]
    if not kinds and name.endswith('*') and prefix and not _wild(prefix):
        kinds = [k for k in _IAM_TYPES if k.startswith(prefix)]   # r* -> role, s* -> saml-provider ...
    if not kinds and name.endswith('*') and prefix and '[' not in prefix:
        # ('[' is literal in IAM, a character class for fnmatch: not read)
        # A* matches every "k/<name>" when A matches a prefix of "k/" (*role*,
        # *ole/*, ?ole*): sound for any A; role/*-* or role/a* match no such prefix
        kinds = [k for k in _IAM_TYPES
                 if any(_glob(f'{k}/'[:n], prefix) for n in range(len(k) + 2))]
    return kinds


# EC2 resource types whose ARNs carry no account (arn:aws:ec2:<region>::image/ami-...).
_NO_ACCOUNT_TYPES = frozenset({'image', 'snapshot'})


# Separator between an ARN's resource type and name, where it is not '/'
# (Lambda: function:<name>; IAM, EC2, ECS, Glue, CloudFormation use '/').
_TYPE_SEPARATOR = {'lambda': ':'}


# Names that together contain every character an IAM name or path may hold.
_NAME_SAMPLES = ('x', 'abcdefghijklmnopqrstuvwxyz0123456789+=,.@_-',
                 'p/ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+=,.@_-/x',
                 'p/!"#$%&\'()*+,-.:;<=>?[\\]^`{|}~/x')   # paths may hold any printable ASCII


def _matched_iam_kinds(name: str):
    """IAM types a wildcard name can match (u* -> ['user']); None when it can
    match every type (*, */*, ?*)."""
    # Allow side: a type counts when the pattern can match one of its names
    # (*-*, *e* match app-x roles): over-reporting, never a missed grant. A
    # leading wildcard absorbs the type itself (*alice, */alice, *-exec): every type.
    if name.lstrip('?')[:1] == '*':
        return None
    if name[:1] == '?':
        # ?ole/* or ?ser/alice: the type is written with single-character
        # wildcards, so it is still one of a few types (role; user)
        head = name.split('/', 1)[0]
        if '/' not in name or '*' in head:
            return None
        kinds = [k for k in _IAM_TYPES if _glob(k, head)]
        return None if len(kinds) == len(_IAM_TYPES) else kinds
    # the pattern's own literals as a name too (role/[a]*: a path holding "[a]")
    samples = _NAME_SAMPLES + (name.replace('*', '').replace('?', 'x'),)
    kinds = [k for k in _IAM_TYPES if any(_glob(f'{k}/{sample}', name) for sample in samples)
             or _may_start_with(name, f'{k}/')]
    return None if len(kinds) == len(_IAM_TYPES) else kinds


def _may_start_with(pattern: str, prefix: str) -> bool:
    """True when the IAM pattern (* and ?) matches some string starting with *prefix*."""
    def closure(states):
        out = set()
        for i in states:
            out.add(i)
            while i < len(pattern) and pattern[i] == '*':
                i += 1
                out.add(i)
        return out
    states = closure({0})
    for ch in prefix:
        states = closure({i if pattern[i] == '*' else i + 1 for i in states
                          if i < len(pattern) and pattern[i] in ('*', '?', ch)})
        if not states:
            return False
    return True


def _resource_services(resources, account=None, user_path=None, partition=None) -> set:
    """Services whose resources *resources* cover broadly ('*' = every service).

    ``*`` and ``arn:aws:*:...`` cover every service; ``arn:aws:s3:::bucket/*``
    only S3; a fully specified ARN nothing. Broadness is read on the resource
    part of the ARN: ``arn:aws:iam::*:user/${aws:username}`` (the IAM guide's
    self-service policy) and ``arn:aws:iam::*:role/orders-exec`` name one
    resource. A role name in every account is still broad for sts:AssumeRole,
    which crosses accounts ('sts').
    """
    services = set()
    for resource in resources:
        if not isinstance(resource, str):
            continue
        parts = resource.split(':', 5)
        if resource == '*' or len(parts) < 6 or parts[0] != 'arn':
            if _wild(resource):
                services.add('*')
            continue
        service = parts[2].lower()
        if partition is not None and not _glob(partition, parts[1]):
            continue   # another partition's resources: nothing the principal can act on
        if service == 'sts':
            continue   # sessions / federated users: not the roles AssumeRole acts on
        if service == 'iam' and not parts[4]:
            continue   # IAM ARNs always carry an account: arn:aws:iam:::* matches none
        if service == 'iam' and parts[3].strip('*'):
            continue   # IAM ARNs have no region: arn:aws:iam:us-east-1:*:* matches none
        if _matches_no_arn(service, parts):
            continue
        name = _SELF_VARIABLE.sub('self', parts[5])
        if service == 'iam' and _SELF_VARIABLE.search(parts[5]):
            # user<path>${aws:username} names the caller's own user when the
            # principal is a user with that path, in this account: enough to
            # write an admin policy for oneself. ${aws:userid} is the unique id
            # (AIDA...), never a user name; roles have no aws:username.
            prefix = 'user' + (user_path or '/')
            if (user_path is not None and parts[5].startswith(prefix)
                    and _USERNAME_VARIABLE.fullmatch(parts[5][len(prefix):])
                    and (account is None or _this_account(parts[4], account) or _glob(account, parts[4]))):
                services.add('iam/user-self')
                continue
            # otherwise: one resource (another path / account, a role), or broad
            # when a wildcard follows (user/${aws:username}*): the rules below
        if (service == 'iam' and account is not None and parts[4] and parts[4] != account
                and not _glob(account, parts[4])):
            # Other accounts' IAM resources (999..., or 99* not matching ours):
            # IAM actions do not cross accounts (no resource policies), only
            # sts:AssumeRole into their roles does.
            if _wild(name) and _may_name_roles(name):
                # *, */*, r*, role/* of that account: roles included
                services.add(f'sts@{parts[4]}')   # 999..., or a pattern such as 99*
            continue
        if not service:
            continue   # no ARN has an empty service (arn:aws: completed to arn:aws::*:*:*)
        if _wild(service) and account is not None and parts[4] == account:
            services.update({'arn*!', f'sts@{account}'})   # this account's ARNs: its roles for AssumeRole
        elif _wild(service):
            services.add('arn*')   # every resource ARN (not actions without resources)
        elif _wild(name):
            # IAM: broad for one resource type only (role/app-* and role* cover
            # roles, not users, groups or policies); a wildcard type covers all.
            if service == 'iam':
                kinds = [_iam_kind(name)] if _iam_kind(name) else _matched_iam_kinds(name)
                if kinds and kinds[0] not in _IAM_TYPES and kinds[0].lower() in _IAM_TYPES:
                    continue   # Role/*: ARNs are case-sensitive, it names no role
                # The own account named explicitly: 'iam!' entries, and AssumeRole
                # into its roles as sts@<account> (a Deny on those roles removes it).
                own_only = account is not None and parts[4] == account
                iam = 'iam!' if own_only else 'iam'
                if kinds is None:
                    services.add(iam)          # every IAM type (*, */*)
                else:
                    services.update(f'{iam}/{k}' for k in kinds)   # u* -> users only
                if own_only and (kinds is None or 'role' in kinds):
                    services.add(f'sts@{account}')
            else:
                services.add(service)
        elif (service == 'iam' and _wild(parts[4]) and _iam_kind(name) == 'role'
              and not _SELF_VARIABLE.search(parts[5])):
            # one role name in every account: AssumeRole crosses accounts (not
            # role/${aws:username}: no such value for a role, it names nothing)
            services.add('sts')
    return services


# Services of the escalation paths whose every ARN carries a region and an
# account (EC2 image / snapshot ARNs excepted: no account). Other services keep
# the lenient reading (Bedrock foundation models, S3 ... have empty fields).
_REGIONAL_ACCOUNT_SERVICES = frozenset({'ec2', 'lambda', 'glue', 'cloudformation', 'ecs', 'datapipeline'})


def _matches_no_arn(service: str, parts) -> bool:
    """An ARN pattern with an empty region or account field that no ARN of
    that service has (arn:aws:lambda:*::function:*, arn:aws:ec2:::*): matches
    nothing."""
    if service not in _REGIONAL_ACCOUNT_SERVICES:
        return False
    if parts[3] == '':
        return True
    if parts[4] == '':
        return not (service == 'ec2' and any(parts[5].startswith(t) for t in _NO_ACCOUNT_TYPES))
    return False


# Strings a NotResource pattern must match to cover every resource / every
# resource ARN (one character, a service-less "*", and ARNs of several shapes).
_ARN_SAMPLES = ('arn:aws:s3:::b', 'arn:aws:iam::123456789012:role/x', 'arn:aws-cn:ec2:cn-north-1:1:instance/i-1',
                'arn:aws:lambda:us-east-1:1:function:f')
_EVERY_RESOURCE_SAMPLES = ('*', 'x') + _ARN_SAMPLES


def _whole_services(resources, account=None, partition=None) -> set:
    """Services every resource of which *resources* names (arn:aws:iam::*:*, '*' -> '*').

    Only in the principal's partition and every account ('iam!': the own
    account's IAM only, other accounts' roles remain for AssumeRole); another
    account, another partition or an empty IAM account excludes nothing.
    """
    whole = set()
    for resource in resources:
        resource = str(resource)
        if resource == '*' or (resource and all(_glob(sample, resource) for sample in _EVERY_RESOURCE_SAMPLES)):
            # "**", "?*", "*?": every resource
            whole.add('*')
            continue
        if all(_glob(sample, resource) for sample in _ARN_SAMPLES):
            whole.add('arn*')   # "arn*", "arn:*": every resource ARN
            continue
        parts = resource.split(':', 5)
        if not (len(parts) == 6 and parts[0] == 'arn' and parts[5] and parts[2]):
            continue   # an empty service excludes nothing
        if not set(parts[5]) <= {'*'}:
            # every resource of some IAM types (user/*, role*) in every account
            if (parts[2].lower() == 'iam' and parts[4] == '*' and parts[3] in ('', '*')
                    and _glob(partition or 'aws', parts[1])):
                kinds = _covered_iam_kinds(parts[5])
                whole.update(['iam'] if kinds is None else [f'iam/{k}' for k in kinds])
            continue
        if not _glob(partition or 'aws', parts[1]) or parts[3] not in ('', '*'):
            continue
        if parts[2] and not _wild(parts[2]) and _matches_no_arn(parts[2].lower(), parts):
            continue
        if parts[2].lower() == 'assume-role':
            continue   # no such service (and the name of an internal marker)
        # every service's ARNs: actions without resources ("*" only) remain
        service = _service_field(parts[2])
        if service is None:
            continue   # s3*: some services only, not IAM
        if service == 'arn*' and parts[3] == '':
            service = 'iam'   # arn:aws:*::*:*: region-less ARNs only, every regional resource remains
        if _wild(parts[4]) and parts[4] in ('*',):
            whole.add(service)
        elif parts[4] == '' and service == 's3':
            whole.add(service)   # s3 ARNs have no account field
        elif account is not None and parts[4] == account:
            whole.add('iam!' if service == 'iam' else 'arn*!' if service == 'arn*' else service)
    return whole


def _this_account(field: str, account) -> bool:
    """An ARN account field naming the principal's account ('*', empty or its id)."""
    return field in ('', '*') or (account is not None and field == account)


def _names_own_user_exactly(resources, perms) -> bool:
    """Every ARN of a Deny's Resource surely names the principal's own user.

    A Deny only removes the own-user grants when it matches at AWS: the
    principal's partition, no region, and this account (``*`` / empty, or its
    id when known: on the fallback path an explicit account may be another).
    """
    partition = perms.partition or 'aws'
    for resource in resources:
        parts = str(resource).split(':', 5)
        if (len(parts) != 6 or parts[0] != 'arn' or not _glob(partition, parts[1])
                or parts[3] not in ('', '*')):
            return False
        if parts[4] not in ('', '*') and (perms.account is None or parts[4] != perms.account):
            return False
    return True


def _denies_everywhere(stmt, account=None, user_path=None, partition=None) -> set:
    """Services (or 'service/type' entries) on which a Deny removes its actions everywhere.

    A Deny protecting some resources only (arn:aws:iam::*:role/admin-*), or the
    resources of ANOTHER account (arn:aws:iam::<prod>:role/*), leaves the action
    allowed on this account's other resources, so it is not subtracted.
    Counted: Resource ``*``; an ARN of this account whose resource part is
    ``*`` (the whole service) or a type followed only by wildcards (``role/*``,
    ``function:*`` -> that type); NotResource listing exact ARNs only.
    """
    if 'NotResource' in stmt:
        # "Everything but these": counted when the exceptions name single
        # resources. A role name in any account is broad for sts only: it does
        # not make "every user but me" broad for iam: actions.
        excepted = _resource_services(_as_list(stmt['NotResource']), account, user_path, partition)
        markers = {s for s in excepted if s == 'sts' or s.startswith('sts@')}
        roles = bool(markers) or 'iam/role' in excepted   # role patterns excepted
        broad = excepted - markers
        if broad == {'iam/user-self'}:
            # "Everything but my own user" (and these roles): still allowed on
            # oneself (and AssumeRole into them).
            return {'-iam/user-self', '-assume-role'} if roles else {'-iam/user-self'}
        if broad:
            # (with role exceptions too when they are all typed IAM ones: Deny ...
            # NotResource role/* denies the user / group / policy actions everywhere)
            typed = all(s.startswith('iam/') and s[4:] in _IAM_TYPES for s in broad)
            if (not roles or typed) and all(s not in ('*', 'arn*', 'iam', 'iam/user-self') and '!' not in s
                                            and ('/' not in s or (s.startswith('iam/') and s[4:] in _IAM_TYPES))
                                            for s in broad):
                # "Everything but some S3 objects / Lambda functions": every
                # other service's actions are denied; roles among the exceptions
                # (in any account) keep AssumeRole into them
                return {f'-{s}' for s in broad} | ({'-assume-role'} if roles else set())
            return set()
        # "Everything but these roles (in any / another account)": every
        # action is denied except sts:AssumeRole into them.
        return {'-assume-role'} if roles else {'*'}
    services = set()
    for resource in _as_list(stmt.get('Resource', [])):
        if resource == '*':
            services.add('*')
            continue
        parts = str(resource).split(':', 5)
        if len(parts) != 6 or parts[0] != 'arn' or not _this_account(parts[4], account):
            continue
        if not _glob(partition or 'aws', parts[1]):
            continue   # another partition (arn:aws*:... matches every partition)
        if parts[3] not in ('', '*'):
            continue   # one region only: the action stays open in the others
        service = parts[2].lower()
        if not service:
            continue   # no ARN has an empty service
        if not parts[4] and _service_field(service) in ('iam', 'arn*'):
            # IAM ARNs always carry an account: arn:aws:iam:::* (or ?am) matches
            # none; arn:aws:*:*::* only account-less ARNs: EC2 images (which
            # RunInstances needs) and S3 (Bedrock foundation models too: left
            # open, the over-reporting side)
            # only a Deny on EVERY image (they carry a region) blocks
            # RunInstances; image/ami-1 or *1 leave the others open
            every = set(parts[5]) <= {'*', '?'} and '*' in parts[5] and parts[5].count('?') <= 1
            if _wild(service) and _glob('ec2', service) and parts[3] and (
                    every or re.fullmatch(r'image(?:/\??)?\*', parts[5])):
                services.add('ec2/image')
            if _wild(service) and _glob('s3', service) and every:
                services.add('s3')
            continue
        if service == 'sts':
            continue   # sts ARNs (sessions, federated users) are not the roles AssumeRole acts on
        if _matches_no_arn(service, parts):
            continue
        # The own account named explicitly: its IAM only, not other accounts'
        # roles (AssumeRole into those stays allowed); ?am / *am are IAM too.
        own_only = _service_field(service) in ('iam', 'arn*') and account is not None and parts[4] == account
        iam = 'iam!' if own_only else 'iam'
        if parts[5] == '*':
            marker = _service_field(service, iam)
            if marker == 'arn*' and parts[3] == '':
                marker = iam   # arn:aws:*::*:*: region-less ARNs (IAM ...), not Lambda / EC2 / ...
            elif marker == 'arn*' and own_only:
                marker = 'arn*!'   # this account's ARNs: other accounts' roles stay assumable
            if marker is not None:   # s3*: a Deny on some services, not IAM
                services.add(marker)
            continue
        if not service or _wild(service):
            continue
        if service == 'iam':
            kinds = _covered_iam_kinds(parts[5])
            if kinds is None:
                services.add(iam)
            else:
                services.update(f'{iam}/{k}' for k in kinds)
            continue
        # function:*, instance/*, instance/?* or instance* (this account): every
        # resource of that type, with the service's own separator (instance:*
        # or function/* match nothing). Not function:*:* (only qualified ARNs);
        # the type is compared as written (devEndpoint).
        separator = re.escape(_TYPE_SEPARATOR.get(service, '/'))
        match = re.fullmatch(r'([A-Za-z][\w-]*?)(?:%s\??)?\*' % separator, parts[5])
        if match and service == 'ec2' and match.group(1) in _NO_ACCOUNT_TYPES and parts[4] not in ('', '*'):
            continue   # image / snapshot ARNs have no account: ...:123456789012:image/* matches none
        if match:
            services.add(f'{service}/{match.group(1)}')
    return services


def _other_accounts_all_roles(resources, perms):
    """Other accounts (ids, or patterns such as 99* not matching ours) every
    role of which *resources* names."""
    accounts = set()
    for resource in resources:
        parts = str(resource).split(':', 5)
        if not (len(parts) == 6 and parts[0] == 'arn' and parts[2] and _service_field(parts[2]) in ('iam', 'arn*') and parts[4]
                and perms.account is not None and _glob(perms.partition or 'aws', parts[1]) and _glob('', parts[3])):
            continue
        # another account (id or pattern not matching ours), or ours named explicitly
        if parts[4] == perms.account or not _glob(perms.account, parts[4]):
            kinds = _covered_iam_kinds(parts[5])
            if kinds is None or 'role' in kinds:
                accounts.add(parts[4])
    return accounts


def _complete_arn(resource):
    """An incomplete ARN (arn:aws:iam) is completed with '*' fields in identity
    policies (IAM user guide, ARN reference)."""
    text = str(resource)
    if text.startswith('arn:'):
        parts = text.split(':', 5)
        if len(parts) < 6:
            parts += ['*'] * (6 - len(parts))
            return ':'.join(parts)
    return resource


def _pattern_matches_own_user(resource, perms, unknown=None) -> bool:
    """A Deny resource pattern (user/alice*, user/?) that matches the user's
    own ARN: it removes the own-user grants too. The same for a role and its
    own ARN (role/app, role/a*). Only ${aws:username} is the user's name
    (${aws:userid} is AIDA..., never a name); another variable is *unknown*
    (_resolved: '*' for an Allow or a Deny's exception, None for a Deny)."""
    own = perms.role_arn or perms.user_arn
    if not own:
        return False
    pattern = _resolved(resource, perms, unknown)
    return pattern is not None and _glob(own, pattern)


def _excepts_arn(resource, arn, perms) -> bool:
    """An Allow's NotResource exception covering *arn*, as written or with the service
    field lower-cased (arn:aws:IAM::*:* excepts every IAM resource there). A variable
    other than ${aws:username} excepts nothing (the grant stays: _resolved)."""
    text = _resolved(resource, perms, None)
    if text is None:
        return False
    parts = text.split(':', 5)
    lowered = ':'.join(parts[:2] + [parts[2].lower()] + parts[3:]) if len(parts) > 2 else text
    return _glob(arn, text) or _glob(arn, lowered)


def _excepts_self(resource, perms, unknown=None) -> bool:
    """A NotResource exception covering the principal's own ARN, as written or
    with the service field lower-cased (the case the rest of the model reads it
    in: `arn:aws:IAM::*:role/*` excepts every role there)."""
    parts = str(resource).split(':', 5)
    lowered = ':'.join(parts[:2] + [parts[2].lower()] + parts[3:]) if len(parts) > 2 else str(resource)
    return _pattern_matches_own_user(resource, perms, unknown) or _pattern_matches_own_user(lowered, perms, unknown)


def _names_own_user(value, user_arn) -> bool:
    """An ARN pattern naming exactly the principal's user (its account or *,
    its partition), not a wildcard over several users. Also used for a role's
    own ARN and an attached policy's: the resource part (path and name) as
    written, since a name "is case-sensitive when you use it in a policy or as
    part of an ARN" (IAM User Guide, "IAM identifiers")."""
    mine, other = str(user_arn).split(':', 5), str(value).split(':', 5)
    if len(mine) != 6 or len(other) != 6 or other[0] != 'arn' or other[2].lower() != 'iam':
        return False
    return (other[5] == mine[5] and _glob(mine[1], other[1])
            and _glob('', other[3]) and _glob(mine[4], other[4]))


def _normalized_resources(stmt, perms):
    """*stmt* with complete ARNs, and the principal's own user ARN written as
    user<path>${aws:username} (the form the own-user rules read)."""
    if not isinstance(stmt, dict):
        return stmt
    out = None
    for key in ('Resource', 'NotResource'):
        if key not in stmt:
            continue
        values = []
        for value in _as_list(stmt[key]):
            value = _complete_arn(value)
            if isinstance(value, str) and '${' in value:
                # ${*} / ${?} / ${$}: the literal characters (one pass, as IAM substitutes)
                value = _SPECIAL_CHARACTER.sub(lambda m: _LITERALS[m.group(1)], value)
            if perms.user_arn and _names_own_user(value, perms.user_arn):
                parts = value.split(':', 5)
                value = ':'.join(parts[:5]) + ':user' + (perms.user_path or '/') + '${aws:username}'
            values.append(value)
        if values != _as_list(stmt[key]):
            out = dict(stmt) if out is None else out
            out[key] = values
    return out if out is not None else stmt


def _policy_version(doc):
    """The Version element of a policy document (a dict or its JSON text), None without one."""
    if isinstance(doc, (str, bytes)):
        try:
            doc = json.loads(doc)
        except ValueError:
            return None
    return doc.get('Version') if isinstance(doc, dict) else None


def _literal_dollars(stmt):
    """*stmt* with every '$' of its Resource / NotResource read as the plain character: a
    document without Version "2012-10-17" (none, or "2008-10-17") has no policy variables,
    "variables like ${aws:username} are treated as literal strings in the policy" (IAM User
    Guide, "Using variables in policies"). The special characters ${*} ... are variables too
    (lot 175 review: such a Deny on policy/${aws:username}-* was applied to the user's own
    policy)."""
    if not isinstance(stmt, dict):
        return stmt
    out = stmt
    for key in ('Resource', 'NotResource'):
        if key in stmt and any(isinstance(v, str) and '$' in v for v in _as_list(stmt[key])):
            out = dict(out) if out is stmt else out
            out[key] = [v.replace('$', _LITERAL_DOLLAR) if isinstance(v, str) else v for v in _as_list(stmt[key])]
    return out


def _extract(doc, perms):
    """Add the grants and denials of a policy document on broad resources to *perms*.

    Handles Action given as a string or list, partial wildcards (iam:Put*),
    NotAction and NotResource, and Deny statements (an unconditional Deny
    covering every resource removes the actions it names; a conditional one,
    or one limited to some resources, is not counted). Statements limited to
    specific resources are ignored because escalation patterns require broad
    permissions.
    """
    literal = _policy_version(doc) != '2012-10-17'
    for stmt in statements(doc):
        if literal:
            stmt = _literal_dollars(stmt)
        stmt = _normalized_resources(stmt, perms)
        effect = stmt.get('Effect')
        if effect not in ('Allow', 'Deny'):
            continue
        if effect == 'Allow' and 'Action' in stmt:
            perms.named.update(str(a).lower() for a in _as_list(stmt['Action']))
        guard = _boundary_guard(stmt) if effect == 'Allow' else None
        if guard is not None:
            perms.boundary_guards.update(guard)
            guard = frozenset({_GUARD + '\n'.join(sorted(guard))})
        else:
            guard = frozenset()
        if effect == 'Allow':
            perms.allow_statements.append(stmt)
        if effect == 'Deny':
            if stmt.get('Condition'):
                continue
            if 'Resource' in stmt and ('Action' in stmt or 'NotAction' in stmt):
                negated = 'NotAction' in stmt   # Deny NotAction: every action but these
                actions = [str(a).lower() for a in _as_list(stmt.get('NotAction' if negated else 'Action'))]
                for acct in _other_accounts_all_roles(_as_list(stmt['Resource']), perms):
                    perms.account_denies.append((actions, acct, negated))
            services = _denies_everywhere(stmt, perms.account, perms.user_path, perms.partition)
            if any((_names_own_user_exactly([r], perms)
                    and _resource_services([r], perms.account, perms.user_path) == {'iam/user-self'})
                   or _pattern_matches_own_user(r, perms)
                   for r in _as_list(stmt.get('Resource', []))) or (
                    'NotResource' in stmt and (perms.user_arn or perms.role_arn)
                    and not any(_excepts_self(r, perms, '*') for r in _as_list(stmt['NotResource']))):
                # A Deny listing one's own user (alone or with other ARNs), or
                # a Deny ... NotResource whose exceptions leave out one's own
                # user or role (lot 166 review): removes the own part of the grants.
                if 'Action' in stmt:
                    perms.self_denies.extend(str(a).lower() for a in _as_list(stmt['Action']))
                elif 'NotAction' in stmt:
                    perms.self_not_action_denies.append({str(a).lower() for a in _as_list(stmt['NotAction'])})
        elif 'NotResource' in stmt:
            # Everything except the listed resources; NotResource arn:aws:iam::*:*
            # leaves no IAM resource (and no role for sts:AssumeRole).
            excluded = _whole_services(_as_list(stmt['NotResource']), perms.account, perms.partition)
            services = {f'-{s}' for s in excluded} if excluded else {'*'}
            if effect == 'Allow' and not any(_excepts_self(r, perms) for r in _as_list(stmt['NotResource'])):
                # its exceptions leave oneself in: a separate entry on oneself (the
                # NotResource entry itself keeps its '-' form, read by _full_grant)
                for marker in _self_markers(perms):
                    if 'NotAction' in stmt:
                        perms.not_action_grants.append(({str(a).lower() for a in _as_list(stmt['NotAction'])},
                                                        frozenset({marker}) | guard))
                    else:
                        perms.grants.extend((str(a).lower(), frozenset({marker}) | guard)
                                            for a in _as_list(stmt.get('Action', [])))
        else:
            services = _resource_services(_as_list(stmt.get('Resource', [])), perms.account, perms.user_path,
                                          perms.partition)
            resources = _as_list(stmt.get('Resource', []))
            if perms.role_arn and any(_names_own_user(r, perms.role_arn) or _covers_arn(r, perms.role_arn, perms)
                                      for r in resources):
                # the role's own ARN as written (role<path><name>): one resource,
                # but the one whose policies apply to the caller (lot 166); a
                # pattern covering it (role/*, *) reaches it too
                services.add('iam/role-self')
            elif perms.user_arn and any(_pattern_matches_own_user(r, perms, '*') for r in resources):
                # user/*, *, user/${aws:username}*: one's own user among them (its name
                # put for the variable: lot 168, the boundary must meet a grant there)
                services.add('iam/user-self')
        if effect == 'Deny' and 'Resource' in stmt and any(':policy/' in str(r) for r in _as_list(stmt['Resource'])):
            # (a conditional Deny never gets here) read once the attached policies are known
            perms.policy_statements.append(stmt)
        if not services:
            continue
        if effect == 'Allow' and _applies('iam:passrole', services):
            # Only a PassRole on every role counts (a named role is not broad).
            _note_passed_to_service(stmt, perms)
        frozen = frozenset(services) | guard
        scope = _iam_resource_scope(_as_list(stmt.get('Resource', [])), perms.account, perms.partition) \
            if effect == 'Allow' and 'NotResource' not in stmt else None
        if scope == 'all':
            if 'NotAction' in stmt:
                perms.iam_all_not_actions.append(frozenset(str(a).lower() for a in _as_list(stmt['NotAction'])))
            else:
                perms.iam_all_actions.update(str(a).lower() for a in _as_list(stmt.get('Action', [])))
        elif scope and 'NotAction' not in stmt:
            for kind in scope:
                perms.iam_type_actions.setdefault(kind, set()).update(
                    str(a).lower() for a in _as_list(stmt.get('Action', [])))
        if effect == 'Deny' and 'NotResource' in stmt and perms.role_arn and any(
                _covers_arn(r, perms.role_arn, perms) for r in _as_list(stmt['NotResource'])):
            # Deny ... NotResource <the role's own ARN>: not denied on oneself (lot 166 review)
            frozen = frozen | {'+iam/role-self'}
        elif effect == 'Deny' and 'NotResource' in stmt and perms.user_arn and any(
                _excepts_self(r, perms, '*') and not _excepts_self(r, perms) for r in _as_list(stmt['NotResource'])):
            # an exception that may be the user only through an unknown variable
            # (user/${aws:PrincipalTag/name}): not denied on oneself either (lot 175)
            frozen = frozen | {'+iam/user-self'}
        if 'NotAction' in stmt:
            target = perms.not_action_grants if effect == 'Allow' else perms.not_action_denies
            start = len(target)
            target.append(({str(a).lower() for a in _as_list(stmt['NotAction'])}, frozen))
        else:
            target = perms.grants if effect == 'Allow' else perms.denies
            start = len(target)
            target.extend((str(a).lower(), frozen) for a in _as_list(stmt.get('Action', [])))
        if effect == 'Deny' and 'NotResource' in stmt:
            perms.not_resource_denies.append((stmt, target, start, len(target)))


def _resolve_own_policies(perms, own, own_boundary=None) -> None:
    """Add the grants and denials of the statements naming *own* policies
    (customer-managed, attached to the principal: {arn: has another version}).

    A policy named by its ARN is one resource, ignored as such; attached to the
    principal, CreatePolicyVersion on it writes a new default version that
    applies to the principal (lot 166). An Allow counts the policy named as
    written (a pattern such as policy/app-* already counts as some policies); a
    Deny whose pattern matches it removes those grants, a Deny ... NotResource
    naming it leaves them. *own_boundary*: the principal's customer-managed
    boundary policy, {arn: has another version}, marked 'iam/boundary-...'."""
    perms.own_policies = dict(own)
    perms.own_boundary = dict(own_boundary or {})
    _mark_policies(perms, [(arn, versions, 'policy') for arn, versions in own.items()]
                   + [(arn, versions, 'boundary') for arn, versions in (own_boundary or {}).items()])


def _mark_policies(perms, kinds) -> None:
    """The grants and denials of the statements naming the policies *kinds*
    ([(arn, has another version, 'policy' or 'boundary')]), as own scopes."""
    for stmt, target, start, end in perms.not_resource_denies:
        excepted = [str(r) for r in _as_list(stmt['NotResource'])]
        markers = {f'+iam/{kind}-{suffix}:{arn}' for arn, _versions, kind in kinds for suffix in ('self', 'versions')
                   if any(_covers_arn(r, arn, perms) for r in excepted)}
        for i in range(start, end):
            target[i] = (target[i][0], frozenset(target[i][1]) | markers)
    for stmt in perms.allow_statements:
        for arn, versions, kind in kinds:
            if 'NotResource' in stmt:
                # every resource but the exceptions: the policy unless one covers it
                # (its service read lower-cased too, as _excepts_self does)
                if any(_excepts_arn(r, arn, perms) for r in _as_list(stmt['NotResource'])):
                    continue
            elif not any(_names_own_user(r, arn) or _covers_arn(r, arn, perms)
                         for r in _as_list(stmt.get('Resource', []))):
                continue   # named as written (lot 166), or a pattern covering it (policy/*, *: lot 168)
            markers = frozenset({f'iam/{kind}-self:{arn}'} | ({f'iam/{kind}-versions:{arn}'} if versions else set()))
            if 'NotAction' in stmt:
                perms.not_action_grants.append(({str(a).lower() for a in _as_list(stmt['NotAction'])}, markers))
            else:
                perms.grants.extend((str(a).lower(), markers) for a in _as_list(stmt.get('Action', [])))
    for stmt in perms.policy_statements:   # Deny statements naming policies
        resources = [str(r) for r in _as_list(stmt['Resource'])]
        for arn in {arn for arn, _versions, _kind in kinds}:
            if not any((text := _resolved(r, perms, None)) is not None and _glob(arn, text) for r in resources):
                continue
            if 'NotAction' in stmt:
                perms.policy_self_not_action_denies.setdefault(arn, []).append(
                    {str(a).lower() for a in _as_list(stmt['NotAction'])})
            else:
                perms.policy_self_denies.setdefault(arn, []).extend(
                    str(a).lower() for a in _as_list(stmt.get('Action', [])))


# Condition operators whose iam:PermissionsBoundary values are the only
# boundaries a Put*PermissionsBoundary request may set (the key is always in
# such a request, so ...IfExists reads the same). ArnEquals / ArnLike take
# wildcards like StringLike; a value with a wildcard or a policy variable is
# not read as a guard (the Allow then counts as an unconditional one).
_BOUNDARY_GUARD_OPERATORS = ('stringequals', 'stringlike', 'arnequals', 'arnlike')


def _boundary_guard(stmt):
    """The policy ARNs a positive iam:PermissionsBoundary condition of *stmt*
    names (the only boundaries it lets the principal set: the delegated-admin
    guardrail of the IAM User Guide, "Permissions boundaries for IAM
    entities"), or None without one. Several operators on the key all apply:
    the names they share."""
    names = None
    condition = stmt.get('Condition') if isinstance(stmt, dict) else None
    for operator, pairs in (condition or {}).items() if isinstance(condition, dict) else ():
        op = str(operator).lower()
        op = op[:-len('ifexists')] if op.endswith('ifexists') else op
        if op not in _BOUNDARY_GUARD_OPERATORS or not isinstance(pairs, dict):
            continue
        for key, values in pairs.items():
            if str(key).lower() != 'iam:permissionsboundary':
                continue
            values = {str(v) for v in _as_list(values)}
            if not values or any(_wild(v) or '${' in v for v in values):
                continue
            names = values if names is None else names & values
    return None if names is None else frozenset(names)


_PASSED_TO_OPERATORS = ('stringequals', 'stringlike', 'stringequalsignorecase')


def _note_passed_to_service(stmt, perms) -> None:
    """Record whether an Allow covering iam:PassRole is limited by iam:PassedToService."""
    if 'NotAction' in stmt:
        covers = not any(_glob('iam:passrole', str(a).lower()) for a in _as_list(stmt['NotAction']))
    else:
        covers = any(_glob('iam:passrole', str(a).lower()) for a in _as_list(stmt.get('Action')))
    if not covers:
        return
    services = None
    for operator, pairs in (stmt.get('Condition') or {}).items():
        if str(operator).lower() in _PASSED_TO_OPERATORS and isinstance(pairs, dict):
            for key, values in pairs.items():
                if str(key).lower() == 'iam:passedtoservice':
                    services = {str(v).lower() for v in _as_list(values)}
    if services is None:
        perms.passrole_unlimited = True
    else:
        perms.passed_to.update(services)


def _extract_managed(iam, arn, perms) -> bool:
    """Fetch the active version of a managed policy and extract its grants
    (False when the read failed: the error is recorded)."""
    try:
        pv = iam.get_policy(PolicyArn=arn)
        doc = iam.get_policy_version(PolicyArn=arn, VersionId=pv['Policy']['DefaultVersionId'])['PolicyVersion']['Document']
        _extract(doc, perms)
        return True
    except Exception as _exc:
        handle_check_error(_exc)
        return False


def _extract_attached(iam, arn, perms) -> bool:
    """Grants of an attached managed policy (customer- or AWS-managed); False
    when its read failed (the error is recorded)."""
    if not _is_aws_managed(arn):
        return _extract_managed(iam, arn, perms)
    if str(arn).endswith(':policy/AdministratorAccess'):
        # well-known document: Allow * on *, no call needed (oneself included, as
        # an inline Allow * on * is: lot 166 review 2)
        perms.grants.append(('*', frozenset({'*'} | _self_markers(perms))))
        perms.allow_statements.append(dict(_ADMIN_STATEMENT))
        perms.named.add('*')
        perms.passrole_unlimited = True   # Allow * passes any role to any service
        return True
    try:
        from kosty.providers.aws.services.iam._authz import aws_managed_document
        _extract(aws_managed_document(iam, arn), perms)
        return True
    except Exception as _exc:
        handle_check_error(_exc)
        return False


def admin_policy_attached(attached) -> bool:
    """True when the AWS-managed AdministratorAccess policy is in *attached*.

    A customer-managed policy of the same name is read by its content instead.
    """
    return any(_is_aws_managed(p.get('PolicyArn', '')) and str(p.get('PolicyArn', '')).endswith(':policy/AdministratorAccess')
               for p in attached or [])


# IAM writes: whoever keeps them can grant themselves anything else (and
# remove a guardrail Deny), which a "PowerUser built with a Deny" cannot.
_ADMIN_PROBES = ('iam:attachuserpolicy', 'iam:putrolepolicy', 'iam:createaccesskey', 'iam:passrole',
                 'iam:updateassumerolepolicy')


def _covers_iam(services) -> bool:
    """Every resource, or every resource but other services' (NotResource
    arn:aws:ec2:*:*:*): every IAM resource stays allowed, hence administrator."""
    services = _unguarded(services)
    if '*' in services or 'arn*' in services or 'arn*!' in services:
        return True
    minus = {s[1:] for s in services if s.startswith('-')}
    return bool(minus) and len(minus) == len(services) and not (minus & {'iam', 'iam!', '*', 'arn*', 'arn*!'})


def _iam_resource_scope(resources, account, partition=None):
    """'all' when one of *resources* is every IAM resource of every / the own
    account (arn:aws:iam::*:*), the IAM types every resource of which they
    cover (role/*, user/*: {'role', 'user'}), or None. *-admin or ?ole/*
    match some IAM resources only: none."""
    kinds = set()
    for resource in resources:
        parts = resource.split(':', 5) if isinstance(resource, str) else []
        if not (len(parts) == 6 and parts[0] == 'arn' and parts[2] == 'iam' and not parts[3].strip('*')
                and _glob(partition or 'aws', parts[1])   # arn:aws-cn:... is not ours
                and ((parts[4] and not parts[4].strip('*')) or (account is not None and parts[4] == account))):
            continue
        covered = _covered_iam_kinds(parts[5])
        if covered is None:
            return 'all'
        kinds.update(covered)
    return kinds or None


# A wildcard-only NotAction pattern matching both excludes every real AWS
# action (service prefixes are 2+ characters: s3, ec2 ...): "??*:*" too.
_ACTION_SAMPLES = ('ab:c', 'abcdefgh:ijklmnop')


def _full_grant(perms) -> bool:
    """Allow on every action and resource, read on the IAM writes that make an
    administrator (_ADMIN_PROBES): Action '*' on every resource; or a base
    statement allowing every action but some (NotAction on every resource) or
    every resource but some (Allow * NotResource arn:aws:iam::*:*), the IAM
    writes it leaves out being allowed by other statements on every resource,
    every IAM resource or every resource of the type they act on
    (PowerUserAccess + IAMFullAccess, NotAction iam:* plus iam:* on role/*,
    user/*, ...). Exclusions that leave the IAM writes (organizations:*,
    account:*) are a guardrail."""
    broad = [pattern for pattern, services in perms.grants if _covers_iam(services)]
    if '*' in broad:
        return True
    def everything_but(services):   # NotResource form: every resource but some
        # (not NotResource "*" / arn:*:*:*:*:*: they leave no resource)
        services = _unguarded(services)
        return (bool(services) and all(str(s).startswith('-') for s in services)
                and not {'-*', '-arn*', '-arn*!'} & set(services))
    def leaves_actions(excluded):   # NotAction "*" / "*:*" / "??*:*" excludes every action: no base
        # only a pattern of wildcards (and ':') can match every action; a short
        # and a long action decide its length constraints ("*s*" is a base)
        return not any(set(x) <= set('*?:') and all(_glob(sample, x) for sample in _ACTION_SAMPLES)
                       for x in excluded)
    based = (any((_covers_iam(services) or everything_but(services)) and leaves_actions(excluded)
                 for excluded, services in perms.not_action_grants)
             or any(pattern == '*' and everything_but(services) for pattern, services in perms.grants))
    if not based:
        return False
    iam_all = getattr(perms, 'iam_all_actions', set())
    iam_all_not = getattr(perms, 'iam_all_not_actions', [])
    by_type = getattr(perms, 'iam_type_actions', {})
    not_action_sets = ([excluded for excluded, services in perms.not_action_grants if _covers_iam(services)]
                       + [excluded for excluded, services in perms.not_action_grants
                          if not _covers_iam(services) and services & {'iam', 'iam!'}
                          and frozenset(excluded) in iam_all_not])

    def allowed(probe):
        kind = iam_resource_type(probe)
        for pattern, services in perms.grants:
            if not _glob(probe, pattern):
                continue
            if (_covers_iam(services) or (services & {'iam', 'iam!'} and pattern in iam_all)
                    or (kind and services & {f'iam/{kind}', f'iam!/{kind}'} and pattern in by_type.get(kind, ()))):
                return True
        return any(not any(_glob(probe, x) for x in excluded) for excluded in not_action_sets)

    return all(allowed(probe) for probe in _ADMIN_PROBES)


def grants_everything(perms) -> bool:
    """Administrator: everything allowed, the IAM writes not denied, no narrower boundary.

    A guardrail Deny (organizations:LeaveOrganization, ec2:RunInstances) leaves
    an administrator, who keeps iam:* and can remove it; a Deny on iam:*, a
    NotAction iam:* grant (PowerUserAccess) or a boundary limited to some
    services does not.
    """
    if not _full_grant(perms) or not all(perms.allows(probe) for probe in _ADMIN_PROBES):
        return False
    return perms.boundary is None or _full_grant(perms.boundary)
