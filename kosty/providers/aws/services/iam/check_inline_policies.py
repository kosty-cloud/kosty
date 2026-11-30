from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam import _authz as authz
from kosty.providers.aws.services.iam._permissions import is_service_linked_role
from typing import List, TYPE_CHECKING
from kosty.providers.aws.pagination import iter_items

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-013", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find inline policies on users, roles, and groups", region_scope="global")
def check_inline_policies(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag inline policies — harder to audit than managed policies."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    def flag(name, arn, pname, kind):
        findings.append(Finding(
            check_id="aws-iam-013", service="IAM",
            resource_id=name, region=region, account_id=account_id,
            issue=f'Inline policy "{pname}" on {kind}',
            severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
            risk="Inline policies are harder to audit and reuse", arn=arn,
        ))

    snap = authz.snapshot(session, iam)
    if snap is not None:
        for kind, items, name_key, inline_key in (
                ('user', snap.users, 'UserName', 'UserPolicyList'),
                ('group', list(snap.groups.values()), 'GroupName', 'GroupPolicyList'),
                ('role', snap.roles, 'RoleName', 'RolePolicyList')):
            for principal in items:
                try:  # one unexpected entry must not abort the whole account
                    if kind == 'role' and is_service_linked_role(principal):
                        continue
                    for policy in principal.get(inline_key, []) or []:
                        flag(principal[name_key], principal['Arn'], policy.get('PolicyName'), kind)
                except Exception as _exc:
                    handle_check_error(_exc)
        return findings
    try:
        paginator_users = iam.get_paginator('list_users')
        for page in paginator_users.paginate():
            for user in page['Users']:
                try:
                    for pname in iter_items(iam, 'list_user_policies', 'PolicyNames', UserName=user['UserName']):
                        findings.append(Finding(
                            check_id="aws-iam-013", service="IAM",
                            resource_id=user['UserName'], region=region, account_id=account_id,
                            issue=f'Inline policy "{pname}" on user',
                            severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                            risk="Inline policies are harder to audit and reuse", arn=user['Arn'],
                        ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        for page in iam.get_paginator('list_groups').paginate():
            for group in page['Groups']:
                try:
                    for pname in iter_items(iam, 'list_group_policies', 'PolicyNames', GroupName=group['GroupName']):
                        findings.append(Finding(
                            check_id="aws-iam-013", service="IAM",
                            resource_id=group['GroupName'], region=region, account_id=account_id,
                            issue=f'Inline policy "{pname}" on group',
                            severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                            risk="Inline policies are harder to audit and reuse", arn=group['Arn'],
                        ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
        paginator_roles = iam.get_paginator('list_roles')
        for page in paginator_roles.paginate():
            for role in page['Roles']:
                if is_service_linked_role(role):
                    continue
                try:
                    for pname in iter_items(iam, 'list_role_policies', 'PolicyNames', RoleName=role['RoleName']):
                        findings.append(Finding(
                            check_id="aws-iam-013", service="IAM",
                            resource_id=role['RoleName'], region=region, account_id=account_id,
                            issue=f'Inline policy "{pname}" on role',
                            severity=Severity.MEDIUM, finding_type=FindingType.SECURITY,
                            risk="Inline policies are harder to audit and reuse", arn=role['Arn'],
                        ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
