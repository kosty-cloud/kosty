from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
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
        _extract(doc, perms)
        if perms.allows(action):
            findings.append(Finding(
                check_id=check_id, service="IAM",
                resource_id=name, region=region, account_id=account_id,
                issue=issue + where, severity=Severity.CRITICAL, finding_type=FindingType.SECURITY,
                risk=risk, arn=arn,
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
