import json
from kosty.core.registry import register_check
from kosty.core.models import Finding, FindingType, Severity
from kosty.providers.aws.session_utils import get_account_id
from kosty.providers.aws.error_utils import handle_check_error
from typing import List


@register_check(check_id="aws-iam-009", service="IAM", provider="aws", finding_type=FindingType.SECURITY, description="Find policies with Action:* or Resource:*", region_scope="global")
def check_wildcard_policies(session: 'boto3.Session', region: str, **kwargs) -> List[Finding]:
    """Flag overly permissive policies granting god-mode access.

    Covers inline policies of users, roles and groups, plus customer-managed
    policies that are attached to at least one principal.
    """
    iam = session.client('iam')
    account_id = get_account_id(session)
    findings = []

    def flag(resource_id, arn, label):
        findings.append(Finding(
            check_id="aws-iam-009", service="IAM",
            resource_id=resource_id, region=region, account_id=account_id,
            issue=f"{label} uses Action:* or Resource:*",
            severity=Severity.HIGH, finding_type=FindingType.SECURITY,
            risk="Privilege escalation risk", arn=arn,
        ))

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
                            if _has_wildcard(doc):
                                flag(name, principal['Arn'], f"Policy '{pname}'")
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
                    if _has_wildcard(version['PolicyVersion']['Document']):
                        flag(policy['PolicyName'], policy['Arn'], f"Managed policy '{policy['PolicyName']}'")
                except Exception as _exc:
                    handle_check_error(_exc)
                    continue
    except Exception as _exc:
        handle_check_error(_exc)
    return findings


def _has_wildcard(doc):
    if isinstance(doc, str):
        doc = json.loads(doc)
    statements = doc.get('Statement', [])
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements:
        if not isinstance(stmt, dict) or stmt.get('Effect') != 'Allow':
            continue
        actions = stmt.get('Action', [])
        resources = stmt.get('Resource', [])
        if not isinstance(actions, list):
            actions = [actions]
        if not isinstance(resources, list):
            resources = [resources]
        if '*' in actions or '*' in resources:
            return True
    return False
