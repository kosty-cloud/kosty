import fnmatch
import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from kosty.providers.aws.policy_utils import statements
from kosty.providers.aws.services.iam import _authz as authz
from typing import List, TYPE_CHECKING

if TYPE_CHECKING:  # annotations only
    import boto3


@register_check(check_id="aws-iam-009", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find policies with Action:* or Resource:*", region_scope="global")
def check_wildcard_policies(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag overly permissive policies granting god-mode access.

    Covers inline policies of users, roles and groups, plus customer-managed
    policies that are attached to at least one principal.
    """
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    def flag(resource_id, arn, label, level='high'):
        read_only = level == 'low'
        findings.append(Finding(
            check_id="aws-iam-009", service="IAM",
            resource_id=resource_id, region=region, account_id=account_id,
            issue=(f"{label} grants read-only actions on Resource:*" if read_only
                   else f"{label} uses Action:* or Resource:*"),
            severity=Severity.LOW if read_only else Severity.HIGH, finding_type=FindingType.SECURITY,
            risk="Broad read access" if read_only else "Privilege escalation risk", arn=arn,
        ))

    snap = authz.snapshot(session, iam)
    if snap is not None:
        # Everything is in the account snapshot: no per-principal call.
        for kind, items, name_key, inline_key in (
                ('user', snap.users, 'UserName', 'UserPolicyList'),
                ('role', snap.roles, 'RoleName', 'RolePolicyList'),
                ('group', list(snap.groups.values()), 'GroupName', 'GroupPolicyList')):
            for principal in items:
                try:  # one unexpected entry must not abort the whole account
                    for policy in principal.get(inline_key, []) or []:
                        level = _wildcard_level(policy.get('PolicyDocument'))
                        if level:
                            flag(principal[name_key], principal['Arn'], f"Policy '{policy.get('PolicyName')}'", level)
                except Exception as _exc:
                    handle_check_error(_exc)
        for arn, policy in snap.policies.items():
            try:
                if not policy.get('AttachmentCount'):
                    continue
                level = _wildcard_level(snap.policy_document(arn))
                if level:
                    flag(policy['PolicyName'], arn, f"Managed policy '{policy['PolicyName']}'", level)
            except Exception as _exc:
                handle_check_error(_exc)
        return findings

    inline_sources = (
        ('list_users', 'Users', 'UserName', 'list_user_policies', 'get_user_policy'),
        ('list_roles', 'Roles', 'RoleName', 'list_role_policies', 'get_role_policy'),
        ('list_groups', 'Groups', 'GroupName', 'list_group_policies', 'get_group_policy'),
    )
    for list_op, key, name_key, list_policies_op, get_policy_op in inline_sources:
        try:
            for page in iam.get_paginator(list_op).paginate():
                for principal in page[key]:
                    name = principal[name_key]
                    try:
                        for pname in getattr(iam, list_policies_op)(**{name_key: name}).get('PolicyNames', []):
                            doc = getattr(iam, get_policy_op)(**{name_key: name, 'PolicyName': pname})['PolicyDocument']
                            level = _wildcard_level(doc)
                            if level:
                                flag(name, principal['Arn'], f"Policy '{pname}'", level)
                    except Exception as _exc:
                        handle_check_error(_exc)
                        continue
        except Exception as _exc:
            handle_check_error(_exc)

    try:
        for page in iam.get_paginator('list_policies').paginate(Scope='Local', OnlyAttached=True):
            for policy in page['Policies']:
                try:
                    version = iam.get_policy_version(PolicyArn=policy['Arn'],
                                                     VersionId=policy['DefaultVersionId'])
                    level = _wildcard_level(version['PolicyVersion']['Document'])
                    if level:
                        flag(policy['PolicyName'], policy['Arn'], f"Managed policy '{policy['PolicyName']}'", level)
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


_READ_ONLY_PREFIXES = ('describe', 'list', 'get', 'batchget', 'head', 'view', 'lookup', 'search')

# Reads that return data, not metadata: on Resource * they expose every
# secret / object / parameter of the account, so they are not "read-only".
_SENSITIVE_READS = ('secretsmanager:getsecretvalue', 's3:getobject', 's3:getobjectversion',
                    'ssm:getparameter', 'ssm:getparameters', 'ssm:getparametersbypath',
                    'ssm:getparameterhistory', 'kms:decrypt', 'lambda:getfunction',
                    'ec2:getpassworddata', 'dynamodb:getitem', 'dynamodb:batchgetitem',
                    'ecr:getdownloadurlforlayer', 'ecr:batchgetimage', 'logs:getlogevents')


def _wildcard_level(doc):
    """'high' for Action * (or service:*) or write actions on Resource *,
    'low' when only read-only actions (Describe*/List*/Get*...) use Resource *,
    None when the document has no wildcard. Read-only Describe calls only
    accept Resource *, so they are not a privilege escalation risk.
    """
    level = None
    for stmt in statements(doc):
        if stmt.get('Effect') != 'Allow':
            continue
        if 'NotAction' in stmt:
            # Allow everything except the listed actions: near administrator
            # whatever the Resource (NotAction [iam:*] is PowerUser-like).
            return 'high'
        actions = stmt.get('Action', [])
        resources = stmt.get('Resource', [])
        if not isinstance(actions, list):
            actions = [actions]
        if not isinstance(resources, list):
            resources = [resources]
        actions = [str(a) for a in actions]
        if '*' in actions or any(a.endswith(':*') for a in actions):
            return 'high'
        if '*' in resources:
            verbs = [a.split(':', 1)[-1].lower() for a in actions]
            if any(fnmatch.fnmatchcase(sensitive, a.lower()) for a in actions for sensitive in _SENSITIVE_READS):
                return 'high'
            if all(v.startswith(_READ_ONLY_PREFIXES) for v in verbs):
                level = level or 'low'
            else:
                return 'high'
    return level


def _has_wildcard(doc):
    """Backward-compatible boolean form of _wildcard_level."""
    return _wildcard_level(doc) is not None
