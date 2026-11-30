from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam import _authz as authz
from kosty.providers.aws.services.iam._permissions import (_get_actions, admin_policy_attached, grants_everything,
                                                           permissions_from_snapshot)
from typing import List, TYPE_CHECKING
from kosty.providers.aws.pagination import iter_items

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-008", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find admin users without MFA", region_scope="global")
def check_admin_no_mfa(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag users with AdministratorAccess but no MFA — one phish away from total compromise."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    try:
        snap = authz.snapshot(session, iam)
        users = snap.users if snap is not None else [
            u for page in iam.get_paginator('list_users').paginate() for u in page['Users']]
        for user in users:
            try:
                # Admin = the AWS AdministratorAccess policy (user or group), or
                # an inline / customer-managed policy allowing '*' on '*'.
                # A name containing "Administrator" (AWSCloud9Administrator,
                # AdministratorAccess-Amplify) is not admin.
                if snap is not None:
                    sources = [user] + snap.user_groups(user)
                    has_admin = any(admin_policy_attached(s.get('AttachedManagedPolicies'))
                                    for s in sources)
                    if not has_admin:
                        has_admin = grants_everything(permissions_from_snapshot(snap, 'User', user, iam))
                else:
                    has_admin = admin_policy_attached(
                        iter_items(iam, 'list_attached_user_policies', 'AttachedPolicies', UserName=user['UserName']))
                    if not has_admin:
                        for g in iter_items(iam, 'list_groups_for_user', 'Groups', UserName=user['UserName']):
                            if admin_policy_attached(
                                    iter_items(iam, 'list_attached_group_policies', 'AttachedPolicies', GroupName=g['GroupName'])):
                                has_admin = True
                                break
                    if not has_admin:
                        has_admin = grants_everything(_get_actions(iam, 'User', user['UserName']))
                if has_admin and not iam.list_mfa_devices(UserName=user['UserName'])['MFADevices']:
                    findings.append(Finding(
                        check_id="aws-iam-008", service="IAM",
                        resource_id=user['UserName'], region=region, account_id=account_id,
                        issue="Admin access without MFA",
                        severity=Severity.HIGH, finding_type=FindingType.SECURITY,
                        risk="Account takeover via phishing", arn=user['Arn'],
                    ))
            except Exception as _exc:
                handle_check_error(_exc)
                continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings
