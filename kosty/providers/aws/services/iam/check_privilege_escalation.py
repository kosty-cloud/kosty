import copy

from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam._permissions import (  # noqa: F401  (re-exported)
    _Permissions, _as_list, _extract, _extract_managed, _get_actions, _glob, _is_aws_managed, _is_broad_resource,
    apply_boundary, boundary_arn_of, boundary_policy_scope, grants_everything, is_service_linked_role,
    may_write_policy, only_self_scope, permissions_from_snapshot, requesting_boundary, shared_scope, with_admin_identity, without_boundary_policy,
    without_own_scope, without_self_scope,
)
from kosty.providers.aws.services.iam import _authz as authz
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


# 25 known privilege escalation patterns
ESCALATION_PATTERNS = {
    'CreatePolicyVersion': {'actions': [['iam:CreatePolicyVersion']], 'risk': 'Can rewrite any policy to grant admin'},
    'SetDefaultPolicyVersion': {'actions': [['iam:SetDefaultPolicyVersion']], 'risk': 'Can activate a more permissive version'},
    'AttachUserPolicy': {'actions': [['iam:AttachUserPolicy']], 'risk': 'Can attach AdministratorAccess to self'},
    'AttachRolePolicy': {'actions': [['iam:AttachRolePolicy']], 'risk': 'Can attach admin to an assumable role'},
    'AttachGroupPolicy': {'actions': [['iam:AttachGroupPolicy']], 'risk': 'Can attach admin to own group'},
    'PutUserPolicy': {'actions': [['iam:PutUserPolicy']], 'risk': 'Can create inline admin policy on self'},
    'PutRolePolicy': {'actions': [['iam:PutRolePolicy']], 'risk': 'Can create inline admin on assumable role'},
    'PutGroupPolicy': {'actions': [['iam:PutGroupPolicy']], 'risk': 'Can create inline admin on own group'},
    'AddUserToGroup': {'actions': [['iam:AddUserToGroup']], 'risk': 'Can add self to admin group'},
    'UpdateAssumeRolePolicy': {'actions': [['iam:UpdateAssumeRolePolicy']], 'risk': 'Can modify trust policy to assume admin role'},
    'CreateLoginProfile': {'actions': [['iam:CreateLoginProfile']], 'risk': 'Can create password for another user'},
    'UpdateLoginProfile': {'actions': [['iam:UpdateLoginProfile']], 'risk': 'Can reset password of another user'},
    'CreateAccessKey': {'actions': [['iam:CreateAccessKey']], 'risk': 'Can create keys for another user'},
    'PassRole+Lambda': {'actions': [['iam:PassRole'], ['lambda:CreateFunction', 'lambda:InvokeFunction']], 'risk': 'Can run Lambda with admin role', 'passed_to': 'lambda.amazonaws.com'},
    'PassRole+LambdaUpdate': {'actions': [['iam:PassRole'], ['lambda:UpdateFunctionCode']], 'risk': 'Can inject code into privileged Lambda'},
    'PassRole+EC2': {'actions': [['iam:PassRole'], ['ec2:RunInstances']], 'risk': 'Can launch EC2 with admin profile', 'passed_to': 'ec2.amazonaws.com'},
    'PassRole+ECS': {'actions': [['iam:PassRole'], ['ecs:RegisterTaskDefinition', 'ecs:RunTask']], 'risk': 'Can run ECS task with admin role', 'passed_to': 'ecs-tasks.amazonaws.com'},
    'PassRole+CloudFormation': {'actions': [['iam:PassRole'], ['cloudformation:CreateStack']], 'risk': 'Can deploy stack with admin role', 'passed_to': 'cloudformation.amazonaws.com'},
    'PassRole+DataPipeline': {'actions': [['iam:PassRole'], ['datapipeline:CreatePipeline']], 'risk': 'Can create pipeline with admin role', 'passed_to': 'datapipeline.amazonaws.com'},
    'PassRole+Glue': {'actions': [['iam:PassRole'], ['glue:CreateDevEndpoint']], 'risk': 'Can create Glue endpoint with admin role', 'passed_to': 'glue.amazonaws.com'},
    'AssumeRoleWildcard': {'actions': [['sts:AssumeRole']], 'risk': 'Can assume any role in the account'},
    # Removing or replacing one's own permissions boundary: a path only when the
    # identity policies grant more than the boundary allows (_boundary_gain).
    'DeleteUserPermissionsBoundary': {'actions': [['iam:DeleteUserPermissionsBoundary']], 'own_boundary': 'User',
                                      'risk': 'Can delete its own permissions boundary'},
    'PutUserPermissionsBoundary': {'actions': [['iam:PutUserPermissionsBoundary']], 'own_boundary': 'User',
                                   'risk': 'Can replace its own permissions boundary'},
    'DeleteRolePermissionsBoundary': {'actions': [['iam:DeleteRolePermissionsBoundary']], 'own_boundary': 'Role',
                                      'risk': 'Can delete its own permissions boundary'},
    'PutRolePermissionsBoundary': {'actions': [['iam:PutRolePermissionsBoundary']], 'own_boundary': 'Role',
                                   'risk': 'Can replace its own permissions boundary'},
}

# Risk of a path open only on the principal itself: its own role ARN, a policy
# attached to it (lot 166). The texts above name other principals' resources.
SELF_RISKS = {
    'PutRolePolicy': 'Can write an admin inline policy on itself',
    'AttachRolePolicy': 'Can attach an admin policy to itself',
    'CreatePolicyVersion': 'Can write an admin version of a policy attached to itself',
    'SetDefaultPolicyVersion': 'Can make another version of a policy attached to itself the default',
}
# ... open only on its own permissions boundary policy (lot 166 review)
BOUNDARY_RISKS = {
    'CreatePolicyVersion': 'Can rewrite its own permissions boundary',
    'SetDefaultPolicyVersion': 'Can make another version of its own permissions boundary the default',
}


@register_check(check_id="aws-iam-018", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Detect privilege escalation paths (25 patterns)", region_scope="global")
def check_privilege_escalation(session: 'boto3.Session', region: str, deep=False, **kwargs) -> List[Finding]:
    """Scan all principals for known escalation vectors. Use --deep for SimulatePrincipalPolicy confirmation."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    # One GetAccountAuthorizationDetails snapshot instead of ~10 calls per
    # principal; the per-resource path below is the fallback.
    snap = authz.snapshot(session, iam)
    principals = []
    if snap is not None:
        principals += [('User', u['UserName'], u['Arn'], u) for u in snap.users]
        principals += [('Role', r['RoleName'], r['Arn'], r) for r in snap.roles if not is_service_linked_role(r)]
    else:
        try:
            for page in iam.get_paginator('list_users').paginate():
                for user in page['Users']:
                    principals.append(('User', user['UserName'], user['Arn'], None))
        except Exception as _exc:
            handle_check_error(_exc)
        try:
            for page in iam.get_paginator('list_roles').paginate():
                for role in page['Roles']:
                    if not is_service_linked_role(role):
                        principals.append(('Role', role['RoleName'], role['Arn'], None))
        except Exception as _exc:
            handle_check_error(_exc)

    for ptype, name, arn, detail in principals:
        try:
            if detail is not None:
                actions = permissions_from_snapshot(snap, ptype, detail, iam)
            else:
                actions = _get_actions(iam, ptype, name, arn)
                if _boundary_may_matter(actions):
                    # ListUsers / ListRoles omit the boundary: GetUser / GetRole (lot 179)
                    apply_boundary(iam, actions, boundary_arn_of(iam, ptype, name))
            if not actions:
                continue
            if grants_everything(actions):
                # Full administrator: every pattern matches; one finding, not 21.
                findings.append(Finding(
                    check_id="aws-iam-018", service="IAM",
                    resource_id=name, region=region, account_id=account_id,
                    issue=f"{ptype} has full administrator access (every escalation path)",
                    severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                    risk="Already administrator: can grant itself or anyone any permission", arn=arn,
                ))
                continue
            for pattern_name, pattern in ESCALATION_PATTERNS.items():
                if _matches(actions, pattern):
                    confirmed = None
                    if deep:
                        confirmed = _simulate(iam, arn, pattern)
                        if confirmed is False:
                            continue
                    risk = pattern['risk']
                    if pattern_name in SELF_RISKS and not _matches(without_self_scope(actions), pattern):
                        risk = SELF_RISKS[pattern_name]
                        if pattern_name in BOUNDARY_RISKS and not _matches(without_boundary_policy(actions), pattern):
                            risk = BOUNDARY_RISKS[pattern_name]
                    findings.append(Finding(
                        check_id="aws-iam-018", service="IAM",
                        resource_id=name, region=region, account_id=account_id,
                        issue=f"{ptype} can escalate via {pattern_name}" + (" [CONFIRMED]" if confirmed else ""),
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk=risk, arn=arn,
                    ))
        except Exception as _exc:
            handle_check_error(_exc)
            continue

    return findings


def _boundary_may_matter(perms) -> bool:
    """On the fallback path, before its boundary is read: a boundary can change
    the verdict only when the principal, unbounded, has a finding (a boundary
    only removes grants) or an Allow whose actions may include one that only
    a boundary turns into a path (_BOUNDARY_ACTIONS; NotAction: any). GetUser /
    GetRole are asked only then (lot 179)."""
    if any(_granted(perms, p) for p in _NOT_OWN_BOUNDARY):   # (an administrator has them all)
        return True
    return any('NotAction' in stmt or any(_glob(action, str(a).lower()) for a in _as_list(stmt.get('Action', []))
                                          for action in _BOUNDARY_ACTIONS)
               for stmt in perms.allow_statements)


def _matches(perms, pattern):
    """Return True if the principal's grants satisfy all groups in the pattern.

    Each pattern is a list of action groups. All groups must match (AND logic).
    Within a group, all actions must be present (also AND). This models
    multi-step escalation paths like PassRole + CreateFunction + InvokeFunction.
    """
    own_boundary = pattern.get('own_boundary')
    if own_boundary:
        return _lifts_boundary(perms, pattern, own_boundary)
    if not _granted(perms, pattern):
        return False
    if any(a.endswith('PolicyVersion') for group in pattern['actions'] for a in group) \
            and not _allowed(without_boundary_policy(perms), pattern):
        # only on its own boundary policy: rewriting it lifts the boundary, and
        # changes the principals that hold that policy too (lot 168 review)
        shared = boundary_policy_scope(perms) & shared_scope(perms)
        return bool(shared and _allowed(only_self_scope(perms, shared), pattern)) or _boundary_gain(perms)
    write = _self_write(pattern)
    if write and getattr(perms, 'boundary', None) is not None and not _allowed(without_own_scope(perms), pattern):
        # Only on itself (its own ARN, a policy attached to it), under a
        # permissions boundary: the admin policy it writes is still capped by
        # the boundary, which "does not provide permissions on its own" (IAM
        # User Guide, "Permissions boundaries for IAM entities"). A path only
        # when the boundary admits more than it has now (lot 168). An attached
        # policy cannot remove a Deny; a rewritten one may have held it. (When
        # its boundary policy is writable too, the capped side may lift it.)
        return _capped_gain(perms, keep_denies=write.startswith('iam:Attach'))
    return True


def _granted(perms, pattern) -> bool:
    """Every action of *pattern* allowed, PassRole to the pattern's service."""
    if not _allowed(perms, pattern):
        return False
    # A PassRole limited by iam:PassedToService only escalates through the
    # services it may pass roles to.
    passed_to = pattern.get('passed_to')
    return passed_to is None or not hasattr(perms, 'passes_role_to') or perms.passes_role_to(passed_to)


def _allowed(perms, pattern) -> bool:
    """Every action of every group of *pattern* is allowed."""
    return all(perms.allows(a) for group in pattern['actions'] for a in group)


# Writing or activating a policy that applies to oneself (lot 166): on its own
# ARN, or on a customer-managed policy attached to it.
_SELF_WRITES = frozenset({'iam:PutRolePolicy', 'iam:AttachRolePolicy', 'iam:PutUserPolicy', 'iam:AttachUserPolicy',
                          'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion'})


def _self_write(pattern):
    """The action of a one-action pattern that can write one's own policies, else None."""
    actions = [a for group in pattern['actions'] for a in group]
    return actions[0] if len(actions) == 1 and actions[0] in _SELF_WRITES else None


def _lifts_boundary(perms, pattern, ptype) -> bool:
    """Removing or replacing one's own boundary (allowed on its own ARN, not on
    some other role or user only: the marker is the principal's own, of its
    type) gains a path it lacks with it."""
    if getattr(perms, 'boundary', None) is None:
        return False
    marker = 'iam/role-self' if ptype == 'Role' else 'iam/user-self'
    if _allowed(only_self_scope(perms, marker), pattern) and _boundary_gain(perms):
        return True
    if not pattern['actions'][0][0].startswith('iam:Put'):
        return False
    # Put...PermissionsBoundary allowed only with an iam:PermissionsBoundary
    # condition naming some policies (the delegated-admin guardrail): it sets
    # only those, a path when one of them admits what the current boundary
    # blocks, as it is or as the principal may make it (lot 171). A named
    # policy kosty cannot read and the principal cannot change is not
    # reported (lot 168).
    return any(_replacement_gain(perms, arn, candidate)
               for arn in _settable(perms, pattern, marker) for candidate in _named_boundaries(perms, arn))


def _settable(perms, pattern, marker):
    """The policies an iam:PermissionsBoundary condition lets *pattern* (a
    Put*PermissionsBoundary) set on the principal itself (*marker*), its
    current boundary excepted."""
    return [arn for arn in (getattr(perms, 'boundary_candidates', None) or {})
            if arn != getattr(perms, 'boundary_arn', None)
            and _allowed(only_self_scope(requesting_boundary(perms, arn), marker), pattern)]


def _named_boundaries(perms, arn):
    """The documents the named policy *arn* may hold as the principal's
    boundary: its current one (when read); any (an administrator one) when the
    principal may rewrite it (iam:CreatePolicyVersion) or, when it does not
    exist, create it (iam:CreatePolicy on its ARN); its other versions when it
    may make one the default (lot 171). The AWS delegated-admin example denies
    CreatePolicyVersion and SetDefaultPolicyVersion on the named boundary for
    this reason (NoBoundaryPolicyEdit, IAM User Guide, "Permissions boundaries
    for IAM entities")."""
    candidate = (getattr(perms, 'boundary_candidates', None) or {}).get(arn)
    if candidate is not None:
        yield candidate
    state = (getattr(perms, 'boundary_rewrites', None) or {}).get(arn)
    if state is None:
        return
    absent, versions, anything, others = state
    if may_write_policy(perms, 'iam:createpolicy' if absent else 'iam:createpolicyversion', arn, versions):
        yield anything()
    elif others and may_write_policy(perms, 'iam:setdefaultpolicyversion', arn, versions):
        yield from others


def _boundary_gain(perms) -> bool:
    """Without its permissions boundary the principal would have an escalation
    path it lacks with it: what removing, replacing or rewriting its own
    boundary gains. Effective permissions are the intersection of the identity
    policies and the boundary (IAM User Guide, "Permissions boundaries for IAM
    entities"); a boundary withholding only what no path uses (sts resources,
    say) gains nothing to lift (lot 166 review 2: not "administrator or not").
    Compared in each reading of _shared_readings."""
    for keep_shared in _shared_readings(perms):
        bounded = without_boundary_policy(perms, keep_shared=keep_shared)
        free = copy.copy(bounded)   # (no boundary left to rewrite)
        free.boundary = None
        if _gains(free, bounded, _WRITE_PATTERNS if keep_shared else _NOT_OWN_BOUNDARY):
            return True
    return False


def _shared_readings(perms):
    """How the writes on its own boundary policy are read when lifting or
    replacing the boundary: left out (the path being judged: lot 168) and,
    when another principal holds that policy too, kept: a write there reaches
    that principal once the boundary is lifted or replaced (lot 171)."""
    return (False, True) if boundary_policy_scope(perms) & shared_scope(perms) else (False,)


def _gains(after, before, patterns) -> bool:
    """*after* has one of the escalation *patterns* *before* lacks."""
    return any(_matches(after, p) and not _matches(before, p) for p in patterns)


_NOT_OWN_BOUNDARY = [p for p in ESCALATION_PATTERNS.values() if not p.get('own_boundary')]
# Removing or replacing one's boundary, and rewriting one's boundary policy (a
# grant on it by its ARN counts only once it is known as the boundary): paths
# only under a boundary (_boundary_may_matter).
_BOUNDARY_ACTIONS = tuple(sorted({a.lower() for p in ESCALATION_PATTERNS.values() if p.get('own_boundary')
                                  for group in p['actions'] for a in group}
                                 | {'iam:createpolicyversion', 'iam:setdefaultpolicyversion'}))
# The patterns the grants on one's boundary policy can change (the rest are
# judged the same in both readings, so the second reading asks only these):
# its rewrite (Create / SetDefaultPolicyVersion apply to it) and the writes
# onto oneself, whose gain reads the boundary policy (_capped_gain).
_WRITE_PATTERNS = [p for p in _NOT_OWN_BOUNDARY if _self_write(p)]


def _replacement_gain(perms, arn, candidate) -> bool:
    """With the policy *arn* (*candidate*) as its boundary instead of the
    current one, the principal would have an escalation path it lacks now
    (in each reading of _shared_readings)."""
    return any(_gains(_replaced(perms, arn, candidate, keep_shared), without_boundary_policy(perms, keep_shared),
                      _WRITE_PATTERNS if keep_shared else _NOT_OWN_BOUNDARY)
               for keep_shared in _shared_readings(perms))


def _replaced(perms, arn, candidate, keep_shared=True):
    """*perms* with the policy *arn* (*candidate*) as its boundary (and no
    rewrite of the former boundary policy left, unless *keep_shared* and
    another principal holds it too: lot 171)."""
    replaced = copy.copy(without_boundary_policy(perms, keep_shared=keep_shared))
    shared = (getattr(perms, 'shared_policies', ()) or ()) if keep_shared else ()
    replaced.boundary, replaced.boundary_arn = candidate, arn
    replaced.own_boundary = {name: versions for name, versions in (getattr(perms, 'own_boundary', {}) or {}).items()
                             if name in shared}
    return replaced


def _capped_gain(perms, keep_denies=True) -> bool:
    """With administrator identity policies, its boundary still capping them,
    the principal would reach a path (or administrator access) it lacks now,
    or could then lift its boundary: what writing an admin policy onto itself
    gains under a boundary (lot 168)."""
    capped = with_admin_identity(perms, keep_denies)
    return _can_lift(capped) or not _reach(capped) <= _reach(perms)


def _reach(perms) -> set:
    """The paths *perms* has on other principals' resources (administrator
    access opens them all). Read on the grants alone (no gain judged: no recursion)."""
    beyond = without_own_scope(perms)
    return {name for name, p in ESCALATION_PATTERNS.items() if not p.get('own_boundary') and _granted(beyond, p)}


def _can_lift(perms) -> bool:
    """Its own boundary may be removed, replaced by any policy, rewritten, or
    replaced by a named policy (iam:PermissionsBoundary) admitting more."""
    if getattr(perms, 'boundary', None) is None:
        return False
    for pattern in ESCALATION_PATTERNS.values():
        own_boundary = pattern.get('own_boundary')
        if own_boundary:
            marker = 'iam/role-self' if own_boundary == 'Role' else 'iam/user-self'
            if _allowed(only_self_scope(perms, marker), pattern):
                return True
            if pattern['actions'][0][0].startswith('iam:Put') and any(
                    not _reach(_replaced(perms, arn, candidate)) <= _reach(perms)
                    for arn in _settable(perms, pattern, marker) for candidate in _named_boundaries(perms, arn)):
                return True
        elif any(a.endswith('PolicyVersion') for group in pattern['actions'] for a in group):
            scope = boundary_policy_scope(perms)
            if scope and _allowed(only_self_scope(perms, scope), pattern):
                return True
    return False


def _simulate(iam, arn, pattern):
    """Confirm an escalation path via SimulatePrincipalPolicy.

    Only called with --deep. Returns True if all pattern actions are allowed,
    False if one is explicitly denied whatever the request (a Deny of the
    identity policies, boundary or SCPs), None when inconclusive: the
    simulation fails (the principal no longer exists, no
    iam:SimulatePrincipalPolicy), evaluates nothing, denies only for want of
    request values (MissingContextValues: MFA, source IP ...), or denies only
    implicitly: the simulation runs on resource "*", which an Allow scoped to
    some resources (role/*, user/${aws:username}) does not match as written,
    so an implicit deny there does not show the path is closed.
    """
    all_actions = [a for group in pattern['actions'] for a in group]
    params = {'PolicySourceArn': arn, 'ActionNames': all_actions, 'ResourceArns': ['*']}
    if pattern.get('passed_to'):
        # iam:PassedToService of the path: without it a PassRole limited to
        # that service is an implicit deny
        params['ContextEntries'] = [{'ContextKeyName': 'iam:PassedToService',
                                     'ContextKeyValues': [pattern['passed_to']], 'ContextKeyType': 'string'}]
    try:
        results = iam.simulate_principal_policy(**params)['EvaluationResults']
    except Exception:
        return None
    if not results:
        return None   # nothing evaluated: not a confirmation
    if all(r.get('EvalDecision') == 'allowed' for r in results):
        return True
    denied = [r for r in results if r.get('EvalDecision') != 'allowed']
    if any(r.get('EvalDecision') == 'explicitDeny' and not r.get('MissingContextValues') for r in denied):
        return False   # an action of the path is explicitly denied whatever the request
    # denied only implicitly (resource "*" vs a scoped Allow) or for want of
    # request values (MFA, source IP ...): not confirmed, kept
    return None
