from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.pagination import iter_items
from kosty.providers.aws.services.iam import _authz as authz
from kosty.providers.aws.services.iam._permissions import _Permissions, _extract, is_service_linked_role
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


def _policies_granting(session, region, action, check_id, issue, risk):
    """Customer-managed policies whose default version allows *action* on a broad resource.

    Uses the same reading as aws-iam-018 (_permissions.py): partial wildcards
    (iam:Pass*), Action '*', NotAction, Resource patterns such as
    arn:aws:iam::*:role/*, and a single-object Statement.
    """
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    def evaluate(name, arn, doc, where=''):
        perms = _Permissions()
        perms.account = account_id
        parts = str(arn or '').split(':')
        perms.partition = parts[1] if len(parts) > 1 and parts[1] else None   # Deny in another partition
        _extract(doc, perms)
        if perms.allows(action):
            text = risk
            if action == 'iam:PassRole' and perms.passed_to and not perms.passrole_unlimited \
                    and not any(set(pattern) == {'*'} for pattern in perms.passed_to):
                # limited by iam:PassedToService: say to which services (the pattern "*" matches every
                # one: the default text, "to any service", not "to *": lot 191)
                text = f"Can pass any role to {', '.join(sorted(perms.passed_to))} — privilege escalation"
            findings.append(Finding(
                check_id=check_id, service="IAM",
                resource_id=name, region=region, account_id=account_id,
                issue=issue + where, severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                risk=text, arn=arn,
            ))

    snap = authz.snapshot(session, iam)
    if snap is not None:
        for arn, policy in snap.policies.items():
            if not policy.get('AttachmentCount'):
                continue  # attached to nobody: grants nothing
            try:  # one unexpected policy must not abort the whole account
                evaluate(policy['PolicyName'], arn, snap.policy_document(arn))
            except Exception as _exc:
                handle_check_error(_exc)
        # Inline policies grant the same escalation (reported on the principal).
        for kind, items, name_key, inline_key in (
                ('user', snap.users, 'UserName', 'UserPolicyList'),
                ('group', list(snap.groups.values()), 'GroupName', 'GroupPolicyList'),
                ('role', snap.roles, 'RoleName', 'RolePolicyList')):
            for principal in items:
                if kind == 'role' and is_service_linked_role(principal):
                    continue
                for inline in principal.get(inline_key, []) or []:
                    try:
                        evaluate(principal[name_key], principal.get('Arn', ''), inline.get('PolicyDocument'),
                                 f" (inline policy '{inline.get('PolicyName')}' on {kind})")
                    except Exception as _exc:
                        handle_check_error(_exc)
        return findings
    # Without the snapshot: inline policies too (they grant the same escalation).
    inline_sources = (
        ('user', lambda: iter_items(iam, 'list_users', 'Users'), 'UserName',
         lambda n: iter_items(iam, 'list_user_policies', 'PolicyNames', UserName=n),
         lambda n, p: iam.get_user_policy(UserName=n, PolicyName=p)),
        ('group', lambda: iter_items(iam, 'list_groups', 'Groups'), 'GroupName',
         lambda n: iter_items(iam, 'list_group_policies', 'PolicyNames', GroupName=n),
         lambda n, p: iam.get_group_policy(GroupName=n, PolicyName=p)),
        ('role', lambda: iter_items(iam, 'list_roles', 'Roles'), 'RoleName',
         lambda n: iter_items(iam, 'list_role_policies', 'PolicyNames', RoleName=n),
         lambda n, p: iam.get_role_policy(RoleName=n, PolicyName=p)),
    )
    for kind, list_principals, name_key, list_policies, get_policy in inline_sources:
        try:
            for principal in list_principals():
                if kind == 'role' and is_service_linked_role(principal):
                    continue
                name = principal[name_key]
                try:
                    for pname in list_policies(name):
                        evaluate(name, principal.get('Arn', ''), get_policy(name, pname)['PolicyDocument'],
                                 f" (inline policy '{pname}' on {kind})")
                except Exception as _exc:
                    handle_check_error(_exc)
        except Exception as _exc:
            handle_check_error(_exc)
    try:
        for page in iam.get_paginator('list_policies').paginate(Scope='Local', OnlyAttached=True):
            for policy in page['Policies']:
                try:
                    doc = iam.get_policy_version(PolicyArn=policy['Arn'],
                                                 VersionId=policy['DefaultVersionId'])['PolicyVersion']['Document']
                    evaluate(policy['PolicyName'], policy['Arn'], doc)
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


@register_check(check_id="aws-iam-014", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find policies granting iam:PassRole with wildcard resource", region_scope="global")
def check_passrole_permissions(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag policies enabling privilege escalation via role passing."""
    return _policies_granting(session, region, 'iam:PassRole', "aws-iam-014",
                              "iam:PassRole with wildcard resource",
                              "Can pass any role to any service — privilege escalation")


@register_check(check_id="aws-iam-015", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find policies granting sts:AssumeRole with wildcard", region_scope="global")
def check_wildcard_assume_role(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag policies allowing assumption of any role in the account."""
    return _policies_granting(session, region, 'sts:AssumeRole', "aws-iam-015",
                              "sts:AssumeRole with wildcard resource",
                              "Can assume any role — full privilege escalation")
