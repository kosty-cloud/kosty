from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam import _authz as authz
from kosty.providers.aws.services.iam._permissions import (_context, _extract_attached, _get_actions,
                                                           grants_everything, is_service_linked_role,
                                                           permissions_from_snapshot)
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-001", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find unused IAM roles (admin roles flagged critical)", region_scope="global")
def check_unused_roles(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag roles not used in 30+ days. Admin roles get critical severity."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
    snapshot = []   # (the account's IAM snapshot, its roles by name), read at the first unused role
    try:
        cutoff = datetime.now(timezone.utc) - timedelta(days=days)
        paginator = iam.get_paginator('list_roles')
        for page in paginator.paginate():
            for role in page['Roles']:
                if is_service_linked_role(role):
                    continue
                try:
                    detail = iam.get_role(RoleName=role['RoleName'])['Role']
                    last_used = detail.get('RoleLastUsed', {}).get('LastUsedDate')
                    # Never used: judge by age, so a role created today is not "unused for 30+ days".
                    reference = last_used or detail.get('CreateDate') or role.get('CreateDate')
                    if reference and _utc(reference) >= cutoff:
                        continue
                    has_admin = _is_admin(session, iam, role, detail, snapshot)
                    findings.append(Finding(
                        check_id="aws-iam-001", service="IAM",
                        resource_id=role['RoleName'], region=region, account_id=account_id,
                        issue=f"{'Unused admin role' if has_admin else 'Unused role'} ({days}+ days)",
                        severity=Severity.CRITICAL if has_admin else Severity.HIGH,
                        finding_type=FindingType.SECURITY,
                        risk="Dormant admin role — prime target for escalation" if has_admin else f"Stale role unused for {days}+ days",
                        arn=role['Arn'],
                    ))
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _is_admin(session, iam, role, detail, snapshot) -> bool:
    """Administrator as iam-008 and iam-018 judge it (grants_everything): every action
    on every resource, the IAM writes not denied, no narrower permissions boundary,
    whichever policy grants it (AdministratorAccess, an inline or customer-managed
    Allow *:*). Only the AWS-managed AdministratorAccess counted: an inline Allow *:*
    role was an "Unused role" (high) (lot 176). Read from the IAM snapshot
    (GetAccountAuthorizationDetails, shared with the other IAM checks) when it can be
    fetched, else policy by policy, with the boundary GetRole returns (*detail*; *role* is
    the ListRoles entry)."""
    if not snapshot:
        snap = authz.snapshot(session, iam)
        snapshot.append((snap, {r.get('RoleName'): r for r in snap.roles} if snap is not None else {}))
    snap, by_name = snapshot[0]
    listed = by_name.get(role['RoleName'])
    if listed is not None:
        return grants_everything(permissions_from_snapshot(snap, 'Role', listed, iam))
    perms = _get_actions(iam, 'Role', role['RoleName'], role.get('Arn'))
    boundary_arn = (detail.get('PermissionsBoundary') or {}).get('PermissionsBoundaryArn')
    if boundary_arn:
        # read as the snapshot path reads it; unreadable (error recorded): ignored, as there
        bounded = _context(perms.account, perms.user_path, perms.partition, None, perms.role_arn)
        perms.boundary = bounded if _extract_attached(iam, boundary_arn, bounded) else None
    return grants_everything(perms)


def _utc(value):
    """Return *value* as an aware UTC datetime (botocore dates are aware)."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
