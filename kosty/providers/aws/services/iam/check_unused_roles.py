from datetime import datetime, timedelta, timezone
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.services.iam._permissions import is_service_linked_role
from typing import List, TYPE_CHECKING
from kosty.providers.aws.pagination import iter_items

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-001", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find unused IAM roles (admin roles flagged critical)", region_scope="global")
def check_unused_roles(session: 'boto3.Session', region: str, days=30, **kwargs) -> List[Finding]:
    """Flag roles not used in 30+ days. Admin roles get critical severity."""
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []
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
                    has_admin = False
                    for p in iter_items(iam, 'list_attached_role_policies', 'AttachedPolicies', RoleName=role['RoleName']):
                        if p['PolicyArn'].endswith('/AdministratorAccess'):
                            has_admin = True
                            break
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

def _utc(value):
    """Return *value* as an aware UTC datetime (botocore dates are aware)."""
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
