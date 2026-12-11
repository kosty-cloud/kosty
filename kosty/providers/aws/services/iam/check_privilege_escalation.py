import copy

from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam._permissions import (  # noqa: F401  (re-exported)
    _Permissions, _as_list, _extract, _extract_managed, _get_actions, _is_aws_managed, _is_broad_resource,
    grants_everything, is_service_linked_role, only_self_scope, permissions_from_snapshot, without_boundary_policy,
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
    if not _allowed(perms, pattern):
        return False
    # A PassRole limited by iam:PassedToService only escalates through the
    # services it may pass roles to.
    passed_to = pattern.get('passed_to')
    if not (passed_to is None or not hasattr(perms, 'passes_role_to') or perms.passes_role_to(passed_to)):
        return False
    own_boundary = pattern.get('own_boundary')
    if own_boundary:
        # one's own boundary (a boundary read), allowed on its own ARN (not on
        # some other role or user only: the marker is the principal's own, of its type)
        marker = 'iam/role-self' if own_boundary == 'Role' else 'iam/user-self'
        return (getattr(perms, 'boundary', None) is not None
                and _allowed(only_self_scope(perms, marker), pattern) and _boundary_gain(perms))
    if any(a.endswith('PolicyVersion') for group in pattern['actions'] for a in group) \
            and not _allowed(without_boundary_policy(perms), pattern):
        # only on its own boundary policy: rewriting it lifts the boundary
        return _boundary_gain(perms)
    return True


def _allowed(perms, pattern) -> bool:
    """Every action of every group of *pattern* is allowed."""
    return all(perms.allows(a) for group in pattern['actions'] for a in group)


def _boundary_gain(perms) -> bool:
    """Without its permissions boundary the principal would be administrator, or
    have an escalation path it lacks with it: what removing, replacing or
    rewriting its own boundary gains. Effective permissions are the
    intersection of the identity policies and the boundary (IAM User Guide,
    "Permissions boundaries for IAM entities"); when the identity policies grant
    nothing more (on these paths), lifting the boundary gains nothing. The
    bounded side is read without the rewrite of the boundary policy itself
    (the path being judged)."""
    bounded = without_boundary_policy(perms)
    free = copy.copy(bounded)   # (no boundary left to rewrite)
    free.boundary = None
    if grants_everything(free) and not grants_everything(bounded):
        return True
    return any(_matches(free, p) and not _matches(bounded, p)
               for p in ESCALATION_PATTERNS.values() if not p.get('own_boundary'))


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
