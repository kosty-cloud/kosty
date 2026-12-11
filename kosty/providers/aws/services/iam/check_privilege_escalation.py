import copy

from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam._permissions import (  # noqa: F401  (re-exported)
    _Permissions, _as_list, _extract, _extract_managed, _get_actions, _is_aws_managed, _is_broad_resource,
    boundary_policy_scope, grants_everything, is_service_linked_role, only_self_scope, permissions_from_snapshot,
    requesting_boundary, shared_scope, with_admin_identity, without_boundary_policy, without_own_scope,
    without_self_scope,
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
            actions = (permissions_from_snapshot(snap, ptype, detail, iam) if detail is not None
                       else _get_actions(iam, ptype, name, arn))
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
    # blocks. A named policy kosty cannot read is not reported (lot 168).
    return any(candidate is not None and arn != getattr(perms, 'boundary_arn', None)
               and _allowed(only_self_scope(requesting_boundary(perms, arn), marker), pattern)
               and _replacement_gain(perms, arn, candidate)
               for arn, candidate in (getattr(perms, 'boundary_candidates', None) or {}).items())


def _boundary_gain(perms) -> bool:
    """Without its permissions boundary the principal would have an escalation
    path it lacks with it: what removing, replacing or rewriting its own
    boundary gains. Effective permissions are the intersection of the identity
    policies and the boundary (IAM User Guide, "Permissions boundaries for IAM
    entities"); a boundary withholding only what no path uses (sts resources,
    say) gains nothing to lift (lot 166 review 2: not "administrator or not").
    The bounded side is read without the rewrite of the boundary policy itself
    (the path being judged)."""
    bounded = without_boundary_policy(perms)
    free = copy.copy(bounded)   # (no boundary left to rewrite)
    free.boundary = None
    return any(_matches(free, p) and not _matches(bounded, p)
               for p in ESCALATION_PATTERNS.values() if not p.get('own_boundary'))


def _replacement_gain(perms, arn, candidate) -> bool:
    """With the policy *arn* (*candidate*) as its boundary instead of the
    current one, the principal would have an escalation path it lacks now."""
    bounded = without_boundary_policy(perms)
    replaced = _replaced(perms, arn, candidate)
    return any(_matches(replaced, p) and not _matches(bounded, p)
               for p in ESCALATION_PATTERNS.values() if not p.get('own_boundary'))


def _replaced(perms, arn, candidate):
    """*perms* with the policy *arn* (*candidate*) as its boundary (and no
    rewrite of the former boundary policy left)."""
    replaced = copy.copy(without_boundary_policy(perms))
    replaced.boundary, replaced.boundary_arn, replaced.own_boundary = candidate, arn, {}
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
                    candidate is not None and arn != getattr(perms, 'boundary_arn', None)
                    and _allowed(only_self_scope(requesting_boundary(perms, arn), marker), pattern)
                    and not _reach(_replaced(perms, arn, candidate)) <= _reach(perms)
                    for arn, candidate in (getattr(perms, 'boundary_candidates', None) or {}).items()):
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
