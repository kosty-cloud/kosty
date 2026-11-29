import fnmatch
import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List


# 21 known privilege escalation patterns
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
    'PassRole+Lambda': {'actions': [['iam:PassRole'], ['lambda:CreateFunction', 'lambda:InvokeFunction']], 'risk': 'Can run Lambda with admin role'},
    'PassRole+LambdaUpdate': {'actions': [['iam:PassRole'], ['lambda:UpdateFunctionCode']], 'risk': 'Can inject code into privileged Lambda'},
    'PassRole+EC2': {'actions': [['iam:PassRole'], ['ec2:RunInstances']], 'risk': 'Can launch EC2 with admin profile'},
    'PassRole+ECS': {'actions': [['iam:PassRole'], ['ecs:RegisterTaskDefinition', 'ecs:RunTask']], 'risk': 'Can run ECS task with admin role'},
    'PassRole+CloudFormation': {'actions': [['iam:PassRole'], ['cloudformation:CreateStack']], 'risk': 'Can deploy stack with admin role'},
    'PassRole+DataPipeline': {'actions': [['iam:PassRole'], ['datapipeline:CreatePipeline']], 'risk': 'Can create pipeline with admin role'},
    'PassRole+Glue': {'actions': [['iam:PassRole'], ['glue:CreateDevEndpoint']], 'risk': 'Can create Glue endpoint with admin role'},
    'AssumeRoleWildcard': {'actions': [['sts:AssumeRole']], 'risk': 'Can assume any role in the account'},
}


@register_check(check_id="aws-iam-018", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Detect privilege escalation paths (21 patterns)", region_scope="global")
def check_privilege_escalation(session: 'boto3.Session', region: str, deep=False, **kwargs) -> List[Finding]:
    """Scan all principals for known escalation vectors. Use --deep for SimulatePrincipalPolicy confirmation."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    principals = []
    try:
        for page in iam.get_paginator('list_users').paginate():
            for user in page['Users']:
                principals.append(('User', user['UserName'], user['Arn']))
    except Exception as _exc:
        handle_check_error(_exc)
    try:
        for page in iam.get_paginator('list_roles').paginate():
            for role in page['Roles']:
                if not role['RoleName'].startswith('aws-') and not role['RoleName'].startswith('AWSServiceRole'):
                    principals.append(('Role', role['RoleName'], role['Arn']))
    except Exception as _exc:
        handle_check_error(_exc)

    for ptype, name, arn in principals:
        try:
            actions = _get_actions(iam, ptype, name)
            if not actions:
                continue
            for pattern_name, pattern in ESCALATION_PATTERNS.items():
                if _matches(actions, pattern):
                    confirmed = None
                    if deep:
                        confirmed = _simulate(iam, arn, pattern)
                        if confirmed is False:
                            continue
                    findings.append(Finding(
                        check_id="aws-iam-018", service="IAM",
                        resource_id=name, region=region, account_id=account_id,
                        issue=f"{ptype} can escalate via {pattern_name}" + (" [CONFIRMED]" if confirmed else ""),
                        severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                        risk=pattern['risk'], arn=arn,
                    ))
        except Exception as _exc:
            handle_check_error(_exc)
            continue

    return findings


class _Permissions:
    """Allow-grants a principal holds on broad resources.

    ``patterns`` holds lower-cased Action patterns (may contain * and ?), and
    ``not_action_sets`` one entry per ``Allow`` + ``NotAction`` statement: such a
    statement grants every action *except* the listed patterns.
    """

    def __init__(self):
        self.patterns = set()
        self.not_action_sets = []

    def __bool__(self):
        return bool(self.patterns or self.not_action_sets)

    def allows(self, action: str) -> bool:
        action = action.lower()
        if any(fnmatch.fnmatchcase(action, p) for p in self.patterns):
            return True
        return any(not any(fnmatch.fnmatchcase(action, p) for p in excluded)
                   for excluded in self.not_action_sets)


def _get_actions(iam, ptype, name):
    """Collect what a principal may do on broad resources.

    Reads inline policies, customer-managed attached policies and, for users,
    the inline and attached policies of every group they belong to (users
    inherit them). AWS-managed policies (arn:aws:iam::aws:policy/*) are
    skipped — they're well-known and rarely the escalation vector in practice.
    """
    perms = _Permissions()
    try:
        if ptype == 'User':
            for pn in iam.list_user_policies(UserName=name).get('PolicyNames', []):
                _extract(iam.get_user_policy(UserName=name, PolicyName=pn)['PolicyDocument'], perms)
            for p in iam.list_attached_user_policies(UserName=name).get('AttachedPolicies', []):
                if not _is_aws_managed(p['PolicyArn']):
                    _extract_managed(iam, p['PolicyArn'], perms)
            for group in iam.list_groups_for_user(UserName=name).get('Groups', []):
                gname = group['GroupName']
                for pn in iam.list_group_policies(GroupName=gname).get('PolicyNames', []):
                    _extract(iam.get_group_policy(GroupName=gname, PolicyName=pn)['PolicyDocument'], perms)
                for p in iam.list_attached_group_policies(GroupName=gname).get('AttachedPolicies', []):
                    if not _is_aws_managed(p['PolicyArn']):
                        _extract_managed(iam, p['PolicyArn'], perms)
        else:
            for pn in iam.list_role_policies(RoleName=name).get('PolicyNames', []):
                _extract(iam.get_role_policy(RoleName=name, PolicyName=pn)['PolicyDocument'], perms)
            for p in iam.list_attached_role_policies(RoleName=name).get('AttachedPolicies', []):
                if not _is_aws_managed(p['PolicyArn']):
                    _extract_managed(iam, p['PolicyArn'], perms)
    except Exception as _exc:
        handle_check_error(_exc)
    return perms


def _is_aws_managed(arn: str) -> bool:
    """True for AWS-managed policies in any partition (arn:<partition>:iam::aws:policy/...)."""
    parts = str(arn).split(':')
    return len(parts) > 4 and parts[2] == 'iam' and parts[4] == 'aws'


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _is_broad_resource(resource) -> bool:
    """True for '*' and for resource patterns containing a wildcard.

    Escalation needs broad permissions; 'arn:aws:iam::*:role/*' or
    'arn:aws:iam::123456789012:user/*' are as dangerous as '*' for these
    patterns. A fully specified ARN is not counted.
    """
    return isinstance(resource, str) and '*' in resource


def _extract(doc, perms):
    """Add the Allow grants on broad resources of a policy document to *perms*.

    Handles Action given as a string or list, partial wildcards (iam:Put*),
    and Allow + NotAction statements. Statements limited to specific resources
    are ignored because escalation patterns require broad permissions.
    """
    if isinstance(doc, str):
        doc = json.loads(doc)
    for stmt in _as_list(doc.get('Statement', [])):
        if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
            continue
        resources = _as_list(stmt.get('Resource', stmt.get('NotResource', [])))
        if 'NotResource' in stmt:
            broad = True  # Allow on everything except the listed resources
        else:
            broad = any(_is_broad_resource(r) for r in resources)
        if not broad:
            continue
        if 'NotAction' in stmt:
            perms.not_action_sets.append({str(a).lower() for a in _as_list(stmt['NotAction'])})
        else:
            perms.patterns.update(str(a).lower() for a in _as_list(stmt.get('Action', [])))


def _extract_managed(iam, arn, perms):
    """Fetch the active version of a managed policy and extract its grants."""
    try:
        pv = iam.get_policy(PolicyArn=arn)
        doc = iam.get_policy_version(PolicyArn=arn, VersionId=pv['Policy']['DefaultVersionId'])['PolicyVersion']['Document']
        _extract(doc, perms)
    except Exception as _exc:
        handle_check_error(_exc)


def _matches(perms, pattern):
    """Return True if the principal's grants satisfy all groups in the pattern.

    Each pattern is a list of action groups. All groups must match (AND logic).
    Within a group, all actions must be present (also AND). This models
    multi-step escalation paths like PassRole + CreateFunction + InvokeFunction.
    """
    for group in pattern['actions']:
        if not all(perms.allows(a) for a in group):
            return False
    return True


def _simulate(iam, arn, pattern):
    """Confirm an escalation path via SimulatePrincipalPolicy.

    Only called with --deep. Returns True if all pattern actions are allowed,
    False if any are denied, None if the simulation itself fails (e.g. the
    principal no longer exists or we lack iam:SimulatePrincipalPolicy).
    """
    all_actions = [a for group in pattern['actions'] for a in group]
    try:
        result = iam.simulate_principal_policy(PolicySourceArn=arn, ActionNames=all_actions, ResourceArns=['*'])
        return all(r['EvalDecision'] == 'allowed' for r in result['EvaluationResults'])
    except Exception:
        return None
